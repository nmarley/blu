//! Shared transport policy for every storage backend.
//!
//! One concurrency budget and one retry policy cover local disk and S3
//! alike. A [`Transport`] gates how many operations may be in flight,
//! retries transient failures with jittered backoff, and caps how long a
//! metadata call may hang before it is abandoned.
//!
//! Bulk transfers are deliberately not wall-clock capped: a slow link
//! downloading a large blob must be allowed to make progress, and the S3
//! connect/read timeouts plus stalled-stream protection already catch a
//! stream that stops moving entirely.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;

use crate::error::BluError;
use crate::retry::{is_retryable_storage_error, retry_with_policy_if};

/// Default number of concurrent storage operations.
///
/// Three keeps a slow link busy without blowing the bounded-memory RSS
/// budget restore relies on.
pub const DEFAULT_CONCURRENCY: usize = 3;

/// Default attempts per storage operation, including the first.
pub const DEFAULT_MAX_ATTEMPTS: usize = 3;

/// Default base delay for storage backoff; doubles per retry.
pub const DEFAULT_RETRY_BASE_DELAY: Duration = Duration::from_secs(1);

/// Default ceiling for a single storage backoff sleep.
pub const DEFAULT_RETRY_MAX_DELAY: Duration = Duration::from_secs(30);

/// Default connect timeout for a storage request.
///
/// The SDK default is 3.1s, which concurrent TLS handshakes can exceed
/// on a high-latency link before the request is even sent.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default read timeout: the time allowed to read the first response
/// byte after the request is sent, not a cap on total transfer time.
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Default grace period before a body that stops moving is cancelled.
pub const DEFAULT_STALL_GRACE_PERIOD: Duration = Duration::from_secs(30);

/// Default wall-clock cap on one metadata call (HEAD, DELETE, LIST,
/// RestoreObject).
///
/// Bulk GET/PUT are not capped this way; only the small RPCs that can
/// otherwise hang a whole command.
pub const DEFAULT_METADATA_TIMEOUT: Duration = Duration::from_secs(90);

/// Tunable policy applied to every backend operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportConfig {
    /// Maximum operations in flight at once (at least 1).
    pub max_concurrency: usize,
    /// Attempts per operation, including the first (at least 1).
    pub max_attempts: usize,
    /// Base delay for retry backoff; doubles per retry.
    pub retry_base_delay: Duration,
    /// Ceiling for a single retry backoff sleep.
    pub retry_max_delay: Duration,
    /// Connect timeout for a single request.
    pub connect_timeout: Duration,
    /// Read timeout for the first response byte.
    pub read_timeout: Duration,
    /// Grace period before a stalled stream is cancelled.
    pub stall_grace_period: Duration,
    /// Wall-clock cap on one metadata call.
    pub metadata_timeout: Duration,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            max_concurrency: DEFAULT_CONCURRENCY,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            retry_base_delay: DEFAULT_RETRY_BASE_DELAY,
            retry_max_delay: DEFAULT_RETRY_MAX_DELAY,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            stall_grace_period: DEFAULT_STALL_GRACE_PERIOD,
            metadata_timeout: DEFAULT_METADATA_TIMEOUT,
        }
    }
}

impl TransportConfig {
    /// Set the concurrency budget, clamped to at least one.
    pub fn with_concurrency(mut self, jobs: usize) -> Self {
        self.max_concurrency = jobs.max(1);
        self
    }
}

/// Concurrency budget plus retry policy shared by every backend clone.
///
/// Cloning is cheap: the permit pool lives behind an `Arc`, so a cloned
/// backend and its original draw from the same budget.
#[derive(Debug, Clone)]
pub struct Transport {
    config: TransportConfig,
    semaphore: Arc<Semaphore>,
}

impl Default for Transport {
    fn default() -> Self {
        Self::new(TransportConfig::default())
    }
}

impl Transport {
    /// Build a transport from an explicit policy.
    pub fn new(config: TransportConfig) -> Self {
        let permits = config.max_concurrency.max(1);
        Self {
            config,
            semaphore: Arc::new(Semaphore::new(permits)),
        }
    }

    /// The policy this transport applies.
    pub fn config(&self) -> &TransportConfig {
        &self.config
    }

    /// Maximum operations in flight at once (at least 1).
    pub fn concurrency(&self) -> usize {
        self.config.max_concurrency.max(1)
    }

    /// Run a bulk transfer with retries and the shared concurrency budget.
    ///
    /// There is no total wall-clock cap: a slow but progressing transfer
    /// must be allowed to finish.
    pub async fn execute_bulk<T, F, Fut>(&self, op: F) -> Result<T, BluError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, BluError>>,
    {
        self.execute_bulk_observed(
            op,
            |_: usize, _: usize, _: &BluError| std::future::ready(()),
        )
        .await
    }

    /// Run a bulk transfer with retries, reporting each retry first.
    ///
    /// `on_retry` receives the upcoming attempt number, the attempt
    /// limit, and the error that triggered it. It runs after the failed
    /// attempt's permit was released and before the backoff sleep.
    pub async fn execute_bulk_observed<T, F, Fut, H, HFut>(
        &self,
        mut op: F,
        mut on_retry: H,
    ) -> Result<T, BluError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, BluError>>,
        H: FnMut(usize, usize, &BluError) -> HFut,
        HFut: Future<Output = ()>,
    {
        let config = self.config.clone();
        let semaphore = Arc::clone(&self.semaphore);

        retry_with_policy_if(
            || {
                let semaphore = Arc::clone(&semaphore);
                let attempt = op();
                async move {
                    let permit = semaphore
                        .acquire_owned()
                        .await
                        .map_err(|_| BluError::Internal("storage semaphore closed".to_string()))?;
                    let result = attempt.await;
                    // Release the slot before any caller-visible backoff
                    // so other tasks keep making progress.
                    drop(permit);
                    result
                }
            },
            config.max_attempts,
            config.retry_base_delay,
            config.retry_max_delay,
            is_retryable_storage_error,
            &mut on_retry,
        )
        .await
    }

    /// Run a single-attempt operation under the shared concurrency budget.
    ///
    /// Bulk writes that own their buffer use this: a retry would need the
    /// buffer twice, so the op is attempted exactly once and the bytes are
    /// moved in without a copy. The operation still counts against
    /// `max_concurrency`, so a single-attempt write cannot oversubscribe
    /// the link.
    pub async fn execute_once<T, Fut>(&self, fut: Fut) -> Result<T, BluError>
    where
        Fut: Future<Output = Result<T, BluError>>,
    {
        let permit = Arc::clone(&self.semaphore)
            .acquire_owned()
            .await
            .map_err(|_| BluError::Internal("storage semaphore closed".to_string()))?;
        let result = fut.await;
        drop(permit);
        result
    }

    /// Run a small metadata RPC with retries, a wall-clock cap, and the
    /// shared concurrency budget.
    ///
    /// The per-attempt `metadata_timeout` maps an elapsed attempt to a
    /// retryable [`BluError::S3Error`], so a hung HEAD, DELETE, LIST, or
    /// RestoreObject call is abandoned and retried with jitter instead of
    /// stalling the command forever.
    pub async fn execute_metadata<T, F, Fut>(&self, mut op: F) -> Result<T, BluError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, BluError>>,
    {
        let config = self.config.clone();
        let semaphore = Arc::clone(&self.semaphore);
        let timeout = config.metadata_timeout;

        retry_with_policy_if(
            || {
                let semaphore = Arc::clone(&semaphore);
                let attempt = op();
                async move {
                    let permit = semaphore
                        .acquire_owned()
                        .await
                        .map_err(|_| BluError::Internal("storage semaphore closed".to_string()))?;
                    let result = match tokio::time::timeout(timeout, attempt).await {
                        Ok(result) => result,
                        Err(_) => Err(BluError::S3Error(format!(
                            "storage metadata operation timed out after {:?}",
                            timeout
                        ))),
                    };
                    drop(permit);
                    result
                }
            },
            config.max_attempts,
            config.retry_base_delay,
            config.retry_max_delay,
            is_retryable_storage_error,
            |_: usize, _: usize, _: &BluError| std::future::ready(()),
        )
        .await
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A config that withdraws after the first attempt so tests do not
    /// sleep, but still retries the requested number of times.
    fn fast_config(concurrency: usize, max_attempts: usize) -> TransportConfig {
        let mut config = TransportConfig::default().with_concurrency(concurrency);
        config.max_attempts = max_attempts;
        config.retry_base_delay = Duration::ZERO;
        config
    }

    /// Track the high-water mark of concurrent attempts.
    struct Peak {
        current: AtomicUsize,
        peak: AtomicUsize,
    }

    impl Peak {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                current: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
            })
        }

        fn enter(&self) {
            let now = self.current.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
        }

        fn leave(&self) {
            self.current.fetch_sub(1, Ordering::SeqCst);
        }

        fn peak(&self) -> usize {
            self.peak.load(Ordering::SeqCst)
        }
    }

    /// The permit pool must never admit more than `max_concurrency`
    /// simultaneous operations.
    #[tokio::test]
    async fn bulk_respects_concurrency_budget() {
        for limit in [1usize, 2, 4] {
            let transport = Transport::new(fast_config(limit, 1));
            let peak = Peak::new();
            let mut tasks = tokio::task::JoinSet::new();

            for _ in 0..16 {
                let transport = transport.clone();
                let peak = Arc::clone(&peak);
                tasks.spawn(async move {
                    transport
                        .execute_bulk(|| {
                            let peak = Arc::clone(&peak);
                            async move {
                                peak.enter();
                                tokio::time::sleep(Duration::from_millis(1)).await;
                                peak.leave();
                                Ok::<(), BluError>(())
                            }
                        })
                        .await
                });
            }

            while let Some(joined) = tasks.join_next().await {
                joined.unwrap().unwrap();
            }

            let observed = peak.peak();
            assert!(
                observed <= limit,
                "peak {observed} exceeded concurrency limit {limit}"
            );
            assert!(observed >= 1, "no operation ever ran");
        }
    }

    /// Two tasks of `max_concurrency == 1` must serialize, proving the
    /// budget is shared rather than per-task.
    #[tokio::test]
    async fn concurrency_one_serializes_tasks() {
        let transport = Transport::new(fast_config(1, 1));
        let peak = Peak::new();
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..4 {
            let transport = transport.clone();
            let peak = Arc::clone(&peak);
            tasks.spawn(async move {
                transport
                    .execute_bulk(|| {
                        let peak = Arc::clone(&peak);
                        async move {
                            peak.enter();
                            tokio::time::sleep(Duration::from_millis(2)).await;
                            peak.leave();
                            Ok::<(), BluError>(())
                        }
                    })
                    .await
            });
        }
        while let Some(joined) = tasks.join_next().await {
            joined.unwrap().unwrap();
        }
        assert_eq!(peak.peak(), 1);
    }

    /// A metadata call that overruns its cap is cancelled and retried,
    /// and the caller sees the timeout message only after the final
    /// attempt.
    #[tokio::test]
    async fn metadata_timeout_cancels_and_retries() {
        let mut config = fast_config(1, 3);
        config.metadata_timeout = Duration::from_millis(10);
        let transport = Transport::new(config);
        let attempts = Arc::new(AtomicUsize::new(0));

        let started = std::time::Instant::now();
        let err = transport
            .execute_metadata(|| {
                let attempts = Arc::clone(&attempts);
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Ok::<(), BluError>(())
                }
            })
            .await
            .unwrap_err();

        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "timeout did not cancel the attempt promptly"
        );
    }

    /// A non-retryable error must fail fast on the first attempt.
    #[tokio::test]
    async fn non_retryable_error_fails_fast() {
        let transport = Transport::new(fast_config(2, 5));
        let attempts = Arc::new(AtomicUsize::new(0));

        let err = transport
            .execute_metadata(|| {
                let attempts = Arc::clone(&attempts);
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    Err::<(), BluError>(BluError::StorageFileNotFound {
                        path: std::path::PathBuf::from("blobs/6/missing"),
                    })
                }
            })
            .await
            .unwrap_err();

        assert!(matches!(err, BluError::StorageFileNotFound { .. }));
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    /// The observer fires once per retry with the upcoming attempt
    /// number, and a transient failure still ends in success.
    #[tokio::test]
    async fn observer_sees_each_retry() {
        let transport = Transport::new(fast_config(1, 3));
        let attempts = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));

        let result = transport
            .execute_bulk_observed(
                || {
                    let attempts = Arc::clone(&attempts);
                    async move {
                        let n = attempts.fetch_add(1, Ordering::SeqCst);
                        if n < 2 {
                            Err(BluError::S3Error("code=SlowDown".into()))
                        } else {
                            Ok(7u8)
                        }
                    }
                },
                {
                    let seen = Arc::clone(&seen);
                    move |attempt, max_attempts, _err| {
                        seen.lock().unwrap().push((attempt, max_attempts));
                        std::future::ready(())
                    }
                },
            )
            .await
            .unwrap();

        assert_eq!(result, 7);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert_eq!(*seen.lock().unwrap(), vec![(2, 3), (3, 3)]);
    }

    /// `with_concurrency` clamps to one and `concurrency()` reports the
    /// effective budget.
    #[test]
    fn concurrency_clamps_to_one() {
        assert_eq!(
            TransportConfig::default()
                .with_concurrency(0)
                .max_concurrency,
            1
        );
        let transport = Transport::new(TransportConfig::default().with_concurrency(0));
        assert_eq!(transport.concurrency(), 1);
        assert_eq!(Transport::default().concurrency(), DEFAULT_CONCURRENCY);
    }

    /// `execute_once` runs exactly one attempt and still counts against
    /// the budget.
    #[tokio::test]
    async fn execute_once_attempts_once_and_uses_permit() {
        let transport = Transport::new(fast_config(1, 5));
        let attempts = Arc::new(AtomicUsize::new(0));

        let err = transport
            .execute_once({
                let attempts = Arc::clone(&attempts);
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    Err::<(), BluError>(BluError::S3Error("code=SlowDown".into()))
                }
            })
            .await
            .unwrap_err();

        assert!(matches!(err, BluError::S3Error(_)));
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "execute_once must never retry"
        );

        // The permit was released, so a second call can take it, and the
        // budget still bounds them.
        let peak = Peak::new();
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..4 {
            let transport = transport.clone();
            let peak = Arc::clone(&peak);
            tasks.spawn(async move {
                transport
                    .execute_once({
                        let peak = Arc::clone(&peak);
                        async move {
                            peak.enter();
                            tokio::task::yield_now().await;
                            peak.leave();
                            Ok::<(), BluError>(())
                        }
                    })
                    .await
            });
        }
        while let Some(joined) = tasks.join_next().await {
            joined.unwrap().unwrap();
        }
        assert_eq!(peak.peak(), 1, "execute_once must respect the budget");
    }

    /// A task sleeping out its retry backoff must not keep the permit it
    /// used for the failed attempt: other work has to run while it waits.
    ///
    /// Time is paused, so the ordering below is exact rather than a race
    /// against a wall clock: the first task cannot take its second attempt
    /// until the runtime advances the clock, which the test only does after
    /// the second task has finished.
    #[tokio::test(start_paused = true)]
    async fn permit_released_before_retry_backoff_sleep() {
        let mut config = fast_config(1, 2);
        // Non-zero, so the retry actually sleeps on the (paused) clock.
        config.retry_base_delay = Duration::from_secs(30);
        config.retry_max_delay = Duration::from_secs(30);
        let transport = Transport::new(config);

        let attempts = Arc::new(AtomicUsize::new(0));
        let other_finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (backoff_started_tx, backoff_started_rx) = tokio::sync::oneshot::channel();
        let mut backoff_started_tx = Some(backoff_started_tx);

        let first = {
            let transport = transport.clone();
            let attempts = Arc::clone(&attempts);
            let other_finished = Arc::clone(&other_finished);
            tokio::spawn(async move {
                transport
                    .execute_bulk_observed(
                        || {
                            let attempts = Arc::clone(&attempts);
                            let other_finished = Arc::clone(&other_finished);
                            async move {
                                let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                                if attempt == 1 {
                                    Err(BluError::S3Error("code=SlowDown".into()))
                                } else {
                                    // Reaching this with the flag set proves
                                    // the permit was free during the sleep.
                                    assert!(
                                        other_finished.load(Ordering::SeqCst),
                                        "second attempt ran before the other task finished"
                                    );
                                    Ok(())
                                }
                            }
                        },
                        move |_, _, _| {
                            // Fires after this attempt's permit was released
                            // and before the backoff sleep begins.
                            if let Some(tx) = backoff_started_tx.take() {
                                let _ = tx.send(());
                            }
                            std::future::ready(())
                        },
                    )
                    .await
            })
        };

        backoff_started_rx
            .await
            .expect("first attempt should report its backoff");
        assert_eq!(attempts.load(Ordering::SeqCst), 1);

        // With the permit still held by the sleeping task this would block
        // until the clock advanced, and the assertion below would fail.
        transport
            .execute_bulk(|| async { Ok::<(), BluError>(()) })
            .await
            .unwrap();
        other_finished.store(true, Ordering::SeqCst);

        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert!(
            !first.is_finished(),
            "first task must still be sleeping out its backoff"
        );

        // Past the 30s ceiling (equal jitter lands in [15s, 30s]).
        tokio::time::advance(Duration::from_secs(31)).await;
        first.await.unwrap().unwrap();
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }
}
