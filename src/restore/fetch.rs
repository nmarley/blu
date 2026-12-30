//! Blob fetching and decryption for restore.
//!
//! A producer admits at most `max_inflight_blobs` blob groups, each one
//! fetched, decrypted under a single decrypt slot, and handed to the writer
//! together with its in-flight permit. The writer drops that permit only after
//! the blob's chunks are on disk, so memory is bounded end to end.
//!
//! Fetching uses the contiguous segment spans the plan computed: a bulk
//! restore reads the whole object in one GET, and a narrow selection reads one
//! span from its first needed segment to its last. Only the planned spans are
//! ever decrypted, so no padding and no unrequested chunk is touched.
//!
//! What crosses the producer/writer seam is decrypted *span* bytes
//! ([`DecryptedBlobSpans`]), never decoded chunks: a blob's hold is bounded by
//! its own payload (at most 16 MiB), and the writer decodes one chunk at a
//! time. Per-blob peak memory is therefore the span buffer plus one chunk,
//! not the sum of every chunk's decompressed size.
//!
//! Retries live in the backend [`Transport`](crate::storage::Transport), not
//! here: each read goes through the observed variant so this layer still
//! reports every retry as a [`RestoreEvent::BlobRetrying`].
//!
//! [`RestoreEvent::BlobRetrying`]: super::RestoreEvent::BlobRetrying

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

use crate::blob::format::{self, BlobHeader, TocEntry, ON_DISK_SEGMENT_SIZE, SEGMENT_SIZE_USIZE};
use crate::blob::{segment_span_for_entry, EncBlobReader};
use crate::dek_provider::DekProvider;
use crate::error::BluError;
use crate::storage;

/// One blob fetch handed to a producer task.
pub(super) struct BlobFetchJob {
    /// Index into the plan's blob order.
    pub(super) blob_idx: usize,
    /// Backend path of the blob.
    pub(super) blob_path: PathBuf,
    /// The blob's geometry and wrapped DEK.
    pub(super) header: BlobHeader,
    /// Contiguous segment spans the plan needs, in ascending order.
    pub(super) spans: Vec<(u32, u32)>,
    /// ToC entries to decode out of those spans.
    pub(super) entries: Vec<TocEntry>,
}

/// Decrypted plaintext for the planned segment spans of one blob.
///
/// Each entry is `(first_segment, decrypted_segment_bytes)`, so the whole
/// structure holds at most the blob's own payload (`<= 16 MiB`). The writer
/// slices one chunk's stored payload out of it and decodes that chunk alone,
/// which keeps per-blob restore memory at "span buffer plus one chunk" instead
/// of the sum of every chunk's decompressed size.
pub(super) struct DecryptedBlobSpans {
    /// `(first segment index, decrypted plaintext of those segments)`.
    spans: Vec<(u32, Vec<u8>)>,
}

impl DecryptedBlobSpans {
    /// Wrap the decrypted spans of one blob.
    fn new(spans: Vec<(u32, Vec<u8>)>) -> Self {
        Self { spans }
    }

    /// The stored payload bytes of one ToC entry, borrowed from its span.
    pub(super) fn stored(&self, entry: &TocEntry) -> Result<&[u8], BluError> {
        let (entry_first, entry_last) = segment_span_for_entry(entry)?;
        let (span_first, plaintext) = self
            .spans
            .iter()
            .find(|(first, plaintext)| {
                let segments = plaintext.len() / SEGMENT_SIZE_USIZE;
                if segments == 0 {
                    return false;
                }
                let last = first + segments as u32 - 1;
                *first <= entry_first && entry_last <= last
            })
            .ok_or_else(|| {
                BluError::Internal(format!(
                    "chunk {} needs segments {}..={}, which the restore did not fetch",
                    entry.chunk_hash.dbg_short(12),
                    entry_first,
                    entry_last
                ))
            })?;

        let start = entry.payload_offset as usize - *span_first as usize * SEGMENT_SIZE_USIZE;
        let end = start
            .checked_add(entry.stored_len as usize)
            .ok_or_else(|| BluError::Internal("chunk extent overflows".into()))?;
        plaintext.get(start..end).ok_or_else(|| {
            BluError::Internal(format!(
                "chunk {} extent {}..{} is outside the {} decrypted span bytes",
                entry.chunk_hash.dbg_short(12),
                start,
                end,
                plaintext.len()
            ))
        })
    }

    /// Total decrypted bytes held, for bounds assertions.
    #[cfg(test)]
    pub(super) fn decrypted_bytes(&self) -> usize {
        self.spans
            .iter()
            .map(|(_, plaintext)| plaintext.len())
            .sum()
    }

    /// Number of spans held.
    pub(super) fn span_count(&self) -> usize {
        self.spans.len()
    }
}

/// Everything a producer task needs to fetch, decrypt, and hand back a blob.
pub(super) struct ProducerEnv {
    pub(super) backend: storage::BackendKind,
    pub(super) keys: DekProvider,
    pub(super) inflight_sem: Arc<Semaphore>,
    pub(super) decrypt_sem: Arc<Semaphore>,
    pub(super) cancel: Arc<AtomicBool>,
    pub(super) tx: mpsc::Sender<WorkerMessage>,
}

/// Message from a producer task back to the writer.
pub(super) enum WorkerMessage {
    /// A blob fetch failed and will be attempted again.
    Retrying {
        blob_path: PathBuf,
        attempt: usize,
        max_attempts: usize,
    },
    /// A blob's planned spans are decrypted and ready for the writer.
    BlobReady {
        blob_idx: usize,
        spans: DecryptedBlobSpans,
        fetched_bytes: u64,
        permit: OwnedSemaphorePermit,
    },
    /// A blob could not be produced.
    Failed { blob_path: PathBuf, error: BluError },
}

/// Acquire an in-flight slot before spawning, so at most
/// `max_inflight_blobs` tasks ever exist.
///
/// Finished tasks are reaped at the top of every iteration, so the `JoinSet`
/// stays O(`max_inflight_blobs`) instead of growing with the plan. A panicked
/// worker is reported as a failure rather than silently shrinking the run.
pub(super) async fn run_producer(env: ProducerEnv, jobs: Vec<BlobFetchJob>) {
    let ProducerEnv {
        backend,
        keys,
        inflight_sem,
        decrypt_sem,
        cancel,
        tx,
    } = env;
    let mut tasks: JoinSet<()> = JoinSet::new();
    // Kept alive across the final drain so a panic report still has a sender.
    let reap_tx = tx.clone();

    for job in jobs {
        while let Some(joined) = tasks.try_join_next() {
            report_worker_exit(joined, &reap_tx).await;
        }
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let permit = match inflight_sem.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => break,
        };
        if cancel.load(Ordering::Relaxed) {
            break;
        }

        let backend = backend.clone();
        let keys = keys.clone();
        let decrypt_sem = Arc::clone(&decrypt_sem);
        let cancel = Arc::clone(&cancel);
        let tx = tx.clone();

        tasks.spawn(async move {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            match fetch_blob_chunks(&job, &backend, &keys, &decrypt_sem, &tx).await {
                Ok((spans, fetched_bytes)) => {
                    let _ = tx
                        .send(WorkerMessage::BlobReady {
                            blob_idx: job.blob_idx,
                            spans,
                            fetched_bytes,
                            permit,
                        })
                        .await;
                }
                Err(error) => {
                    let _ = tx
                        .send(WorkerMessage::Failed {
                            blob_path: job.blob_path,
                            error,
                        })
                        .await;
                }
            }
        });
    }

    drop(tx);
    if cancel.load(Ordering::Relaxed) {
        tasks.abort_all();
    }
    while let Some(joined) = tasks.join_next().await {
        report_worker_exit(joined, &reap_tx).await;
    }
    drop(reap_tx);
}

/// Report a worker that died instead of handing back a blob.
///
/// Cancellation is expected during an abort and is ignored; a panic is not,
/// and must surface as a failure so the writer never reports success.
async fn report_worker_exit(
    joined: Result<(), tokio::task::JoinError>,
    tx: &mpsc::Sender<WorkerMessage>,
) {
    let Err(join_err) = joined else {
        return;
    };
    if join_err.is_cancelled() {
        return;
    }
    let _ = tx
        .send(WorkerMessage::Failed {
            blob_path: PathBuf::from("<worker>"),
            error: BluError::Internal(format!("restore worker panicked: {}", join_err)),
        })
        .await;
}

/// Fetch one blob's planned segments and decrypt them.
///
/// A plan that covers every segment reads the object in one GET, after
/// validating its on-disk header against the catalog mirror; otherwise each
/// planned span is one exact-size ranged GET. Only the planned spans are
/// decrypted, so a blob group never holds more than one blob's own payload.
pub(super) async fn fetch_blob_chunks(
    job: &BlobFetchJob,
    backend: &storage::BackendKind,
    keys: &DekProvider,
    decrypt_sem: &Arc<Semaphore>,
    tx: &mpsc::Sender<WorkerMessage>,
) -> Result<(DecryptedBlobSpans, u64), BluError> {
    let path = job.blob_path.as_path();
    let header = &job.header;
    // A catalog header outside the v4 contract cannot describe any readable
    // blob. `build_blob_order` already checked this; a producer that is
    // handed a job directly must not skip it.
    header.validate()?;
    for entry in &job.entries {
        format::validate_toc_entry(entry, header.payload_size())?;
    }

    if job.spans.is_empty() {
        return Ok((DecryptedBlobSpans::new(Vec::new()), 0));
    }

    let last_segment = header.segment_count - 1;
    let planned_bytes: u64 = job
        .spans
        .iter()
        .map(|(first, last)| (last - first + 1) as u64 * ON_DISK_SEGMENT_SIZE as u64)
        .sum();
    let whole_bytes = header.segment_count as u64 * ON_DISK_SEGMENT_SIZE as u64;
    let covers_whole_blob = job.spans.len() == 1 && job.spans[0] == (0, last_segment);

    if covers_whole_blob || planned_bytes >= whole_bytes {
        let raw = read_whole_blob(backend, path, tx).await?;
        let fetched_bytes = raw.len() as u64;

        // A whole-object GET is the one read path that sees the object's own
        // header, so it must refuse a pre-v4 object here rather than letting
        // it fail later as an opaque AEAD error.
        let (on_disk_header, on_disk_header_len) = format::read_header(&raw)?;
        EncBlobReader::verify_header_consistency(header, &on_disk_header)?;
        if raw.len() != on_disk_header.total_size() {
            return Err(BluError::DecryptionFailed(format!(
                "blob {} is {} bytes but its header describes {}; refusing a \
                 truncated or oversized object",
                path.display(),
                raw.len(),
                on_disk_header.total_size()
            )));
        }

        let plaintext = decrypt_span(
            keys,
            header,
            0,
            last_segment,
            raw,
            on_disk_header_len,
            decrypt_sem,
        )
        .await?;
        return Ok((DecryptedBlobSpans::new(vec![(0, plaintext)]), fetched_bytes));
    }

    let mut decrypted = Vec::with_capacity(job.spans.len());
    let mut fetched_bytes = 0u64;
    for (first, last) in &job.spans {
        let payload_start = header.header_size() as u64;
        let start = payload_start + *first as u64 * ON_DISK_SEGMENT_SIZE as u64;
        let end = payload_start + (*last as u64 + 1) * ON_DISK_SEGMENT_SIZE as u64;
        let raw = read_range(backend, path, start, end, tx).await?;

        // The range must be exactly the planned segments: a short range is a
        // truncated object and a long one carries bytes nobody asked for.
        let expected = (*last - *first + 1) as usize * ON_DISK_SEGMENT_SIZE;
        if raw.len() != expected {
            return Err(BluError::DecryptionFailed(format!(
                "blob {} returned {} bytes for segments {}..={} (expected {})",
                path.display(),
                raw.len(),
                first,
                last,
                expected
            )));
        }
        fetched_bytes += raw.len() as u64;
        let plaintext = decrypt_span(keys, header, *first, *last, raw, 0, decrypt_sem).await?;
        decrypted.push((*first, plaintext));
    }

    Ok((DecryptedBlobSpans::new(decrypted), fetched_bytes))
}

/// One whole-blob GET, reporting each transport retry.
async fn read_whole_blob(
    backend: &storage::BackendKind,
    path: &Path,
    tx: &mpsc::Sender<WorkerMessage>,
) -> Result<Vec<u8>, BluError> {
    backend
        .read_data_observed(path, |attempt, max_attempts| {
            report_retry(tx, path, attempt, max_attempts)
        })
        .await
}

/// One ranged GET, reporting each transport retry.
async fn read_range(
    backend: &storage::BackendKind,
    path: &Path,
    start: u64,
    end: u64,
    tx: &mpsc::Sender<WorkerMessage>,
) -> Result<Vec<u8>, BluError> {
    backend
        .read_range_observed(path, start, end, |attempt, max_attempts| {
            report_retry(tx, path, attempt, max_attempts)
        })
        .await
}

/// Forward a transport retry to the writer as a progress fact.
fn report_retry(
    tx: &mpsc::Sender<WorkerMessage>,
    path: &Path,
    attempt: usize,
    max_attempts: usize,
) -> impl std::future::Future<Output = ()> {
    let tx = tx.clone();
    let blob_path = path.to_path_buf();
    async move {
        let _ = tx
            .send(WorkerMessage::Retrying {
                blob_path,
                attempt,
                max_attempts,
            })
            .await;
    }
}

/// Run `work` on the blocking pool while holding the single decrypt slot.
///
/// The permit is moved into the blocking closure, so a cancelled async future
/// still caps decrypt concurrency until the thread finishes and drops its
/// buffers. Aborting the producer can never leave two blobs mid-transition.
async fn with_decrypt_permit<T, F>(decrypt_sem: &Arc<Semaphore>, work: F) -> Result<T, BluError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, BluError> + Send + 'static,
{
    let dec_permit = Arc::clone(decrypt_sem)
        .acquire_owned()
        .await
        .map_err(|_| BluError::Internal("decrypt semaphore closed".into()))?;
    tokio::task::spawn_blocking(move || {
        let _guard = dec_permit;
        work()
    })
    .await
    .map_err(|e| BluError::Internal(format!("decrypt task failed: {}", e)))?
}

/// Decrypt the on-disk segments `first..=last` out of band.
///
/// `raw` holds the ciphertext bytes to decode and `base` is the offset of
/// segment `first` inside it: `0` for a segment range GET, and the header
/// size for a whole-object GET. `raw` is moved into the blocking task so the
/// ciphertext is dropped there, before the plaintext is handed back.
async fn decrypt_span(
    keys: &DekProvider,
    header: &BlobHeader,
    first: u32,
    last: u32,
    raw: Vec<u8>,
    base: usize,
    decrypt_sem: &Arc<Semaphore>,
) -> Result<Vec<u8>, BluError> {
    let keys = keys.clone();
    let header = header.clone();
    with_decrypt_permit(decrypt_sem, move || {
        let span_bytes = (last - first + 1) as usize * ON_DISK_SEGMENT_SIZE;
        let end = base
            .checked_add(span_bytes)
            .ok_or_else(|| BluError::DecryptionFailed("blob segment range overflows".into()))?;
        if raw.len() < end {
            return Err(BluError::DecryptionFailed(format!(
                "blob returned {} bytes but segments {}..={} need {} from offset {}",
                raw.len(),
                first,
                last,
                span_bytes,
                base
            )));
        }

        let dek = keys.unwrap_dek(&header.wrapped_dek, header.kek_version)?;
        let aad = header.segment_aad();
        let mut plaintext = Vec::with_capacity(span_bytes);
        for index in first..=last {
            let offset = base + (index - first) as usize * ON_DISK_SEGMENT_SIZE;
            let record = &raw[offset..offset + ON_DISK_SEGMENT_SIZE];
            plaintext.extend_from_slice(&dek.decrypt_segment(index as u64, &aad, record)?);
        }
        drop(raw);
        Ok(plaintext)
    })
    .await
}
