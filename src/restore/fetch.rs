//! Blob fetching and decryption for restore.
//!
//! A producer admits at most `max_inflight_blobs` blob groups, each one
//! fetched, decrypted under a single decrypt slot, and handed to the writer
//! together with its in-flight permit. The writer drops that permit only after
//! the blob's chunks are on disk, so memory is bounded end to end.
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

use crate::compression::{decompress, IncrementalGzDecoder};
use crate::dek_provider::{
    decrypt_envelope, decrypt_v3_segments_into, last_segment_for, DekProvider,
};
use crate::error::BluError;
use crate::storage;
use crate::v3format;

/// Leading bytes probed to read a blob's format version and v3 header.
///
/// A v3 header is `28 + wrapped_dek_len` bytes; the age-wrapped DEK is far
/// smaller than this window, so a single small range read normally answers
/// both questions.
const V3_HEADER_PROBE_BYTES: u64 = 512;

/// Hard cap on a v3 header read from a blob.
///
/// The length field that drives a header extension is not authenticated, so
/// a corrupt or hostile value must never become an unbounded fetch.
const MAX_V3_HEADER_BYTES: usize = 64 * 1024;

/// One blob fetch handed to a producer task.
pub(super) struct BlobFetchJob {
    /// Index into the plan's blob order.
    pub(super) blob_idx: usize,
    /// Backend path of the blob.
    pub(super) blob_path: PathBuf,
    /// Compressed-stream end to fetch instead of the whole blob.
    pub(super) prefix_compressed_end: Option<u64>,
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
    /// A blob is decrypted and ready to write.
    BlobReady {
        blob_idx: usize,
        decompressed: Vec<u8>,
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
            match fetch_blob_plaintext(&job, &backend, &keys, &decrypt_sem, &tx).await {
                Ok((decompressed, fetched_bytes)) => {
                    let _ = tx
                        .send(WorkerMessage::BlobReady {
                            blob_idx: job.blob_idx,
                            decompressed,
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

/// Fetch one blob and return its decrypted, decompressed plaintext.
///
/// A blob with a bounded prefix target reads only the header probe plus the
/// segments the needed chunks reach; everything else is one whole-blob read.
async fn fetch_blob_plaintext(
    job: &BlobFetchJob,
    backend: &storage::BackendKind,
    keys: &DekProvider,
    decrypt_sem: &Arc<Semaphore>,
    tx: &mpsc::Sender<WorkerMessage>,
) -> Result<(Vec<u8>, u64), BluError> {
    let path = job.blob_path.as_path();

    let Some(max_compressed_end) = job.prefix_compressed_end else {
        let raw = read_whole_blob(backend, path, tx).await?;
        let fetched_bytes = raw.len() as u64;
        let decompressed = decrypt_raw_blob(raw, keys, decrypt_sem).await?;
        return Ok((decompressed, fetched_bytes));
    };

    let probe = read_range(backend, path, 0, V3_HEADER_PROBE_BYTES, tx).await?;

    if v3format::peek_version(&probe) != Some(v3format::FORMAT_VERSION_V3) {
        // v2 (or an unreadable head): the whole box has to be read.
        let raw = read_whole_blob(backend, path, tx).await?;
        let fetched_bytes = probe.len() as u64 + raw.len() as u64;
        let decompressed = decrypt_raw_blob(raw, keys, decrypt_sem).await?;
        return Ok((decompressed, fetched_bytes));
    }

    let (header, payload_offset, mut buffer) = read_v3_header(backend, path, probe, tx).await?;

    let up_to_seg = last_segment_for(max_compressed_end, header.segment_size);
    if up_to_seg >= header.segment_count {
        return Err(BluError::DecryptionFailed(format!(
            "chunk compressed_end {} maps to segment {} but blob {} has {} segments",
            max_compressed_end,
            up_to_seg,
            path.display(),
            header.segment_count
        )));
    }

    let prefix_end = (up_to_seg as u64 + 1)
        .checked_mul(header.on_disk_segment_size() as u64)
        .and_then(|end| end.checked_add(payload_offset as u64))
        .ok_or_else(|| {
            BluError::DecryptionFailed(format!(
                "v3 segment prefix through segment {} overflows the address space",
                up_to_seg
            ))
        })?;

    if prefix_end > buffer.len() as u64 {
        let tail = read_range(backend, path, buffer.len() as u64, prefix_end, tx).await?;
        buffer.extend_from_slice(&tail);
    }
    let fetched_bytes = buffer.len() as u64;

    let decompressed =
        decrypt_v3_prefix(buffer, header, payload_offset, up_to_seg, keys, decrypt_sem).await?;
    Ok((decompressed, fetched_bytes))
}

/// Parse a v3 header out of the probe, fetching the rest of the header when
/// it is larger than the probe window.
async fn read_v3_header(
    backend: &storage::BackendKind,
    path: &Path,
    mut probe: Vec<u8>,
    tx: &mpsc::Sender<WorkerMessage>,
) -> Result<(v3format::V3Header, usize, Vec<u8>), BluError> {
    if let Some(len_field) = probe.get(8..12) {
        let wrapped_dek_len =
            u32::from_le_bytes([len_field[0], len_field[1], len_field[2], len_field[3]]) as usize;
        // 4 magic + 2 version + 2 kek_version + 4 length + DEK + 16 bytes of
        // v3 tail (segment_size, segment_count, plaintext_len).
        let full_header_len = 12usize
            .checked_add(wrapped_dek_len)
            .and_then(|len| len.checked_add(16))
            .ok_or_else(|| {
                BluError::DecryptionFailed(format!(
                    "v3 header length overflows for {}",
                    path.display()
                ))
            })?;
        if full_header_len > MAX_V3_HEADER_BYTES {
            return Err(BluError::DecryptionFailed(format!(
                "v3 header length {} exceeds the {} byte limit for {}",
                full_header_len,
                MAX_V3_HEADER_BYTES,
                path.display()
            )));
        }
        if full_header_len > probe.len() {
            let tail = read_range(
                backend,
                path,
                probe.len() as u64,
                full_header_len as u64,
                tx,
            )
            .await?;
            probe.extend_from_slice(&tail);
        }
    }

    let (header, payload_offset) = v3format::read_header(&probe)?;
    Ok((header, payload_offset, probe))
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

/// Decrypt and decompress a whole blob out of band.
///
/// `raw` is moved into the blocking task so the ciphertext is dropped there,
/// before the plaintext is handed back.
async fn decrypt_raw_blob(
    raw: Vec<u8>,
    keys: &DekProvider,
    decrypt_sem: &Arc<Semaphore>,
) -> Result<Vec<u8>, BluError> {
    let keys = keys.clone();
    with_decrypt_permit(decrypt_sem, move || {
        let plaintext = decrypt_blob_to_plaintext(&raw, &keys);
        drop(raw);
        plaintext
    })
    .await
}

/// Decrypt a v3 segment prefix and decompress it out of band.
///
/// Out-of-band: `buffer` is moved into the blocking task and dropped there.
async fn decrypt_v3_prefix(
    buffer: Vec<u8>,
    header: v3format::V3Header,
    payload_offset: usize,
    up_to_seg: u32,
    keys: &DekProvider,
    decrypt_sem: &Arc<Semaphore>,
) -> Result<Vec<u8>, BluError> {
    let keys = keys.clone();
    with_decrypt_permit(decrypt_sem, move || {
        let segment_bytes = buffer.get(payload_offset..).ok_or_else(|| {
            BluError::DecryptionFailed(format!(
                "v3 payload offset {} is past the {} byte prefix",
                payload_offset,
                buffer.len()
            ))
        })?;

        let mut decoder = IncrementalGzDecoder::new();
        decrypt_v3_segments_into(&header, 0, up_to_seg, segment_bytes, &keys, |plain| {
            decoder
                .push(plain)
                .map_err(|e| BluError::DecryptionFailed(e.to_string()))
        })?;

        if up_to_seg == header.segment_count - 1 {
            decoder
                .finish()
                .map_err(|e| BluError::DecryptionFailed(e.to_string()))
        } else {
            Ok(decoder.into_decompressed())
        }
    })
    .await
}

/// Decrypt and decompress a whole blob file into plaintext chunk packing.
///
/// Handles both v2 (single AEAD box) and v3 (segmented AEAD). The v3 path
/// streams segment-by-segment into the incremental gzip decoder, so the
/// compressed stream is never materialized whole.
pub(super) fn decrypt_blob_to_plaintext(
    raw: &[u8],
    keys: &DekProvider,
) -> Result<Vec<u8>, BluError> {
    match v3format::peek_version(raw) {
        Some(v3format::FORMAT_VERSION_V3) => {
            let (header, _) = v3format::read_header(raw)?;
            let last_seg = header.segment_count.saturating_sub(1);
            crate::dek_provider::decrypt_envelope_segmented_prefix(raw, last_seg, keys)
        }
        _ => {
            let decrypted = decrypt_envelope(raw, keys)?;
            decompress(&decrypted).map_err(|e| {
                BluError::DecryptionFailed(format!("decompress after v2 decrypt: {}", e))
            })
        }
    }
}
