//! Bounded retry with exponential backoff for backend operations.

use std::future::Future;
use std::time::Duration;

use crate::error::BluError;

/// Run `op` with a bounded number of attempts and exponential backoff.
///
/// Every [`BluError`] is treated as retryable. Use
/// [`retry_with_backoff_if`] to supply a retry predicate and observe
/// each retry.
pub async fn retry_with_backoff<F, Fut, T>(
    op: F,
    max_attempts: usize,
    base_delay: Duration,
) -> Result<T, BluError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, BluError>>,
{
    retry_with_backoff_if(
        op,
        max_attempts,
        base_delay,
        |_: &BluError| true,
        |_: usize, _: usize, _: &BluError| std::future::ready(()),
    )
    .await
}

/// Run `op` with a bounded number of attempts, retrying only errors
/// accepted by `should_retry`.
///
/// After a failed attempt that will be retried, `on_retry` runs with
/// the upcoming attempt number before the backoff sleep. The sleep is
/// `base_delay * 2^(attempt-1)`: with a 1s base, 1s then 2s.
///
/// Returns the first `Ok`, or the last error once `should_retry`
/// declines or the final attempt fails. Every failed attempt is logged
/// at `warn` level. When `base_delay` is zero the sleeps return
/// immediately, which keeps the unit tests fast.
pub async fn retry_with_backoff_if<F, Fut, T, P, H, HFut>(
    mut op: F,
    max_attempts: usize,
    base_delay: Duration,
    should_retry: P,
    mut on_retry: H,
) -> Result<T, BluError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, BluError>>,
    P: Fn(&BluError) -> bool,
    H: FnMut(usize, usize, &BluError) -> HFut,
    HFut: Future<Output = ()>,
{
    let max_attempts = max_attempts.max(1);
    let mut last_err: Option<BluError> = None;

    for attempt in 1..=max_attempts {
        match op().await {
            Ok(v) => return Ok(v),
            Err(e) => {
                let will_retry = attempt < max_attempts && should_retry(&e);
                if will_retry {
                    warn!(
                        "attempt {}/{} failed, retrying: {}",
                        attempt, max_attempts, e
                    );
                    on_retry(attempt + 1, max_attempts, &e).await;
                    let delay = base_delay * 2u32.pow((attempt - 1) as u32);
                    tokio::time::sleep(delay).await;
                } else {
                    warn!("attempt {}/{} failed: {}", attempt, max_attempts, e);
                }
                last_err = Some(e);
                if !will_retry {
                    break;
                }
            }
        }
    }

    // `max_attempts >= 1` guarantees the loop body ran at least once
    // and populated `last_err`.
    Err(last_err.expect("max_attempts >= 1 guarantees an error"))
}

#[cfg(test)]
mod test {
    use super::*;
    use std::path::PathBuf;

    /// A closure fails the first two attempts then succeeds; the
    /// retry helper must keep calling until `Ok`, and the attempt
    /// counter must reflect exactly three invocations. `base_delay`
    /// is zero so the backoff sleeps return immediately.
    #[tokio::test]
    async fn retry_with_backoff_succeeds_after_transient_failure() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let attempts = AtomicUsize::new(0);

        let result = retry_with_backoff(
            || {
                let count = attempts.fetch_add(1, Ordering::SeqCst);
                async move {
                    if count < 2 {
                        Err(BluError::StorageError("transient backend".to_string()))
                    } else {
                        Ok(())
                    }
                }
            },
            5,
            Duration::ZERO,
        )
        .await;

        assert!(result.is_ok(), "expected eventual success, got {result:?}");
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
    }

    /// When every attempt fails, the helper returns the last error
    /// and stops after exactly `max_attempts` tries.
    #[tokio::test]
    async fn retry_with_backoff_exhausts_attempts_returns_last_error() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let attempts = AtomicUsize::new(0);

        let result = retry_with_backoff(
            || {
                attempts.fetch_add(1, Ordering::SeqCst);
                async move {
                    Result::<(), BluError>::Err(BluError::StorageError("persistent".to_string()))
                }
            },
            3,
            Duration::ZERO,
        )
        .await;

        assert!(result.is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert!(matches!(result.unwrap_err(), BluError::StorageError(_)));
    }

    /// A first-try success must not retry.
    #[tokio::test]
    async fn retry_with_backoff_succeeds_first_try() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let attempts = AtomicUsize::new(0);

        let result = retry_with_backoff(
            || {
                attempts.fetch_add(1, Ordering::SeqCst);
                async move { Ok(42u8) }
            },
            5,
            Duration::ZERO,
        )
        .await;

        assert_eq!(result.unwrap(), 42);
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    /// A rejected error must not be retried even when attempts remain.
    #[tokio::test]
    async fn retry_with_backoff_if_stops_on_non_retryable_error() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let attempts = AtomicUsize::new(0);

        let result = retry_with_backoff_if(
            || {
                attempts.fetch_add(1, Ordering::SeqCst);
                async move {
                    Result::<(), BluError>::Err(BluError::ObjectArchived {
                        path: PathBuf::from("blobs/6/example"),
                        storage_class: None,
                        access_tier: None,
                    })
                }
            },
            5,
            Duration::ZERO,
            |e| matches!(e, BluError::S3Error(_)),
            |_, _, _| std::future::ready(()),
        )
        .await;

        assert!(matches!(
            result.unwrap_err(),
            BluError::ObjectArchived { .. }
        ));
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    /// The observer sees the upcoming attempt number, never the failed
    /// one, and runs once per retry.
    #[tokio::test]
    async fn retry_with_backoff_if_reports_upcoming_attempts() {
        use std::sync::{Arc, Mutex};
        let seen = Arc::new(Mutex::new(Vec::new()));

        let result = retry_with_backoff_if(
            || async { Result::<(), BluError>::Err(BluError::S3Error("stalled".to_string())) },
            3,
            Duration::ZERO,
            |_| true,
            {
                let seen = Arc::clone(&seen);
                move |attempt, max_attempts, _err| {
                    seen.lock().unwrap().push((attempt, max_attempts));
                    std::future::ready(())
                }
            },
        )
        .await;

        assert!(result.is_err());
        assert_eq!(*seen.lock().unwrap(), vec![(2, 3), (3, 3)]);
    }
}
