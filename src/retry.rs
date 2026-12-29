//! Bounded retry with jittered exponential backoff for backend operations.

use std::future::Future;
use std::time::Duration;

use crate::error::BluError;

/// Default ceiling for a single backoff sleep.
///
/// Exponential growth without a ceiling turns a handful of retries into a
/// multi-minute stall, which is worse than failing and letting the caller
/// schedule the work again.
pub const DEFAULT_RETRY_MAX_DELAY: Duration = Duration::from_secs(30);

/// Largest exponent used when doubling the base delay.
///
/// Shifting past this is pointless (the result is clamped to the ceiling
/// anyway) and would overflow the shift amount on older targets.
const MAX_BACKOFF_SHIFT: u32 = 30;

/// Run `op` with a bounded number of attempts and jittered exponential
/// backoff.
///
/// Every [`BluError`] is treated as retryable. Use
/// [`retry_with_backoff_if`] to supply a retry predicate and observe
/// each retry, or [`retry_with_policy_if`] to also set the backoff
/// ceiling.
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
/// drawn from the equal-jitter window `[d/2, d]`, where `d` is the
/// exponential delay clamped to [`DEFAULT_RETRY_MAX_DELAY`].
///
/// Returns the first `Ok`, or the last error once `should_retry`
/// declines or the final attempt fails. Every failed attempt is logged
/// at `warn` level. When `base_delay` is zero the sleeps return
/// immediately, which keeps the unit tests fast.
pub async fn retry_with_backoff_if<F, Fut, T, P, H, HFut>(
    op: F,
    max_attempts: usize,
    base_delay: Duration,
    should_retry: P,
    on_retry: H,
) -> Result<T, BluError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, BluError>>,
    P: Fn(&BluError) -> bool,
    H: FnMut(usize, usize, &BluError) -> HFut,
    HFut: Future<Output = ()>,
{
    retry_with_policy_if(
        op,
        max_attempts,
        base_delay,
        DEFAULT_RETRY_MAX_DELAY,
        should_retry,
        on_retry,
    )
    .await
}

/// Run `op` with a bounded number of attempts, a retry predicate, a
/// retry observer, and an explicit backoff ceiling.
///
/// This is the fully parameterized form of [`retry_with_backoff_if`].
/// Sleeps use equal jitter (see [`jittered_backoff_delay`]) so
/// concurrent retries spread out instead of colliding on the next
/// attempt.
pub async fn retry_with_policy_if<F, Fut, T, P, H, HFut>(
    mut op: F,
    max_attempts: usize,
    base_delay: Duration,
    max_delay: Duration,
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
                    let delay = jittered_backoff_delay(base_delay, max_delay, attempt);
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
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

/// Equal-jitter backoff delay for `attempt`, using `sample` as the
/// randomness source.
///
/// The exponential delay `d` is `base_delay * 2^(attempt-1)` clamped to
/// `max_delay`; the returned delay lands uniformly in `[d/2, d]`. The
/// arithmetic runs in `u128` nanoseconds so a large `attempt` or a large
/// base delay saturates instead of overflowing or rounding through a
/// float.
///
/// `Duration::ZERO` as the base (or ceiling) yields `Duration::ZERO`,
/// which keeps fast unit tests instant.
pub fn jittered_backoff_delay_with_sample(
    base_delay: Duration,
    max_delay: Duration,
    attempt: usize,
    sample: u64,
) -> Duration {
    let attempt = attempt.max(1);
    let shift = (attempt - 1).min(MAX_BACKOFF_SHIFT as usize) as u32;
    let growth = 1u128 << shift;
    let exp_nanos = base_delay
        .as_nanos()
        .saturating_mul(growth)
        .min(max_delay.as_nanos());

    if exp_nanos == 0 {
        return Duration::ZERO;
    }

    // Equal jitter: half the window is fixed, the other half is random.
    let half = exp_nanos / 2;
    let span = exp_nanos - half;
    let offset = (sample as u128) % (span + 1);
    duration_from_nanos_saturating(half + offset)
}

/// Live equal-jitter backoff delay for `attempt`.
///
/// See [`jittered_backoff_delay_with_sample`] for the window. This form
/// draws eight random bytes so separate processes and tasks do not
/// retry in lockstep.
pub fn jittered_backoff_delay(
    base_delay: Duration,
    max_delay: Duration,
    attempt: usize,
) -> Duration {
    let mut buf = [0u8; 8];
    rand::fill(&mut buf);
    jittered_backoff_delay_with_sample(base_delay, max_delay, attempt, u64::from_le_bytes(buf))
}

/// Build a `Duration` from a nanosecond count, saturating at the
/// representable maximum instead of panicking.
fn duration_from_nanos_saturating(nanos: u128) -> Duration {
    const NANOS_PER_SEC: u128 = 1_000_000_000;
    let secs = nanos / NANOS_PER_SEC;
    let subsec_nanos = (nanos % NANOS_PER_SEC) as u32;
    Duration::new(u64::try_from(secs).unwrap_or(u64::MAX), subsec_nanos)
}

/// True when a storage error is worth another attempt.
///
/// Only transient S3 transport and service failures qualify. Permanent
/// client, authentication, and configuration failures never heal on a
/// retry, and neither does a local I/O fault, a missing object, an
/// archived object, or a decryption failure.
pub fn is_retryable_storage_error(err: &BluError) -> bool {
    /// Service error codes that mean "your request or credentials are
    /// wrong", not "try again".
    const PERMANENT_S3_MARKERS: [&str; 6] = [
        "AccessDenied",
        "InvalidAccessKeyId",
        "SignatureDoesNotMatch",
        "NoSuchBucket",
        "NoSuchKey",
        "InvalidBucketName",
    ];

    let BluError::S3Error(message) = err else {
        return false;
    };
    !PERMANENT_S3_MARKERS
        .iter()
        .any(|marker| message.contains(marker))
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

    /// The exponential window doubles from the base and then holds at
    /// the ceiling; the sampled delay always lands inside `[d/2, d]`.
    #[test]
    fn jittered_delay_grows_then_caps() {
        let base = Duration::from_millis(100);
        let max = Duration::from_millis(500);

        // Sample 0 is the low edge of the window; sample u64::MAX is
        // clamped by the modulo into the same window.
        for attempt in 1..=6usize {
            let expected = (base * 2u32.pow((attempt - 1).min(3) as u32)).min(max);
            let low = jittered_backoff_delay_with_sample(base, max, attempt, 0);
            let high = jittered_backoff_delay_with_sample(base, max, attempt, u64::MAX);
            assert_eq!(low, expected / 2, "attempt {attempt} low edge");
            assert!(
                high >= expected / 2 && high <= expected,
                "attempt {attempt} high edge {high:?} outside [{:?}, {:?}]",
                expected / 2,
                expected
            );
        }
    }

    /// A ceiling below the base delay holds from the first attempt.
    #[test]
    fn jittered_delay_respects_low_ceiling() {
        let base = Duration::from_secs(5);
        let max = Duration::from_millis(200);
        let delay = jittered_backoff_delay_with_sample(base, max, 1, 12_345);
        assert!(delay >= max / 2 && delay <= max, "{delay:?}");
    }

    /// A zero base or zero ceiling must not sleep at all.
    #[test]
    fn jittered_delay_zero_is_instant() {
        let max = Duration::from_secs(30);
        assert_eq!(
            jittered_backoff_delay_with_sample(Duration::ZERO, max, 1, 7),
            Duration::ZERO
        );
        assert_eq!(
            jittered_backoff_delay_with_sample(Duration::from_secs(1), Duration::ZERO, 4, 7),
            Duration::ZERO
        );
    }

    /// A large attempt must saturate at the ceiling, not overflow.
    #[test]
    fn jittered_delay_saturates_for_large_attempt() {
        let base = Duration::from_secs(1);
        let max = Duration::from_secs(30);
        let delay = jittered_backoff_delay_with_sample(base, max, usize::MAX, u64::MAX);
        assert!(delay >= max / 2 && delay <= max, "{delay:?}");

        // An enormous base delay saturates the u128 nanosecond math and
        // still clamps to the ceiling.
        let huge = Duration::new(u64::MAX, 999_999_999);
        let delay = jittered_backoff_delay_with_sample(huge, max, usize::MAX, u64::MAX);
        assert!(delay >= max / 2 && delay <= max, "{delay:?}");
    }

    /// The live helper must be inside the same window and actually vary
    /// between draws.
    #[test]
    fn live_jitter_stays_in_window_and_varies() {
        let base = Duration::from_millis(400);
        let max = Duration::from_secs(10);
        let exp = base;
        let mut seen = std::collections::HashSet::new();

        for _ in 0..64 {
            let delay = jittered_backoff_delay(base, max, 1);
            assert!(
                delay >= exp / 2 && delay <= exp,
                "{delay:?} outside [{:?}, {exp:?}]",
                exp / 2
            );
            seen.insert(delay);
        }
        assert!(
            seen.len() > 1,
            "64 draws produced a single delay; jitter is not applied"
        );
    }

    /// Transient S3 failures retry; permanent and non-S3 errors do not.
    #[test]
    fn retryable_storage_error_matrix() {
        assert!(is_retryable_storage_error(&BluError::S3Error(
            "service error: code=SlowDown: Please reduce your request rate".into()
        )));
        assert!(is_retryable_storage_error(&BluError::S3Error(
            "service error: dispatch failure: connection reset by peer".into()
        )));
        assert!(is_retryable_storage_error(&BluError::S3Error(
            "service error: code=InternalError".into()
        )));
        assert!(is_retryable_storage_error(&BluError::S3Error(
            "storage metadata operation timed out after 90s".into()
        )));

        for permanent in [
            "service error: code=AccessDenied: Access Denied",
            "service error: code=InvalidAccessKeyId",
            "service error: code=SignatureDoesNotMatch",
            "service error: code=NoSuchBucket",
            "service error: code=NoSuchKey",
            "service error: code=InvalidBucketName",
        ] {
            assert!(
                !is_retryable_storage_error(&BluError::S3Error(permanent.into())),
                "{permanent} must not retry"
            );
        }

        assert!(!is_retryable_storage_error(&BluError::ObjectArchived {
            path: PathBuf::from("blobs/6/example"),
            storage_class: Some("INTELLIGENT_TIERING".into()),
            access_tier: Some("ARCHIVE_ACCESS".into()),
        }));
        assert!(!is_retryable_storage_error(
            &BluError::StorageFileNotFound {
                path: PathBuf::from("blobs/6/missing"),
            }
        ));
        assert!(!is_retryable_storage_error(&BluError::StorageError(
            "missing blob".into()
        )));
        assert!(!is_retryable_storage_error(&BluError::Io(
            std::io::Error::other("disk read")
        )));
        assert!(!is_retryable_storage_error(&BluError::DecryptionFailed(
            "bad key".into()
        )));
        assert!(!is_retryable_storage_error(&BluError::Internal(
            "bug".into()
        )));
    }
}
