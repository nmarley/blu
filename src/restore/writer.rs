//! Blob-to-file writing for restore.
//!
//! The writer owns the main task: it consumes decrypted blob groups, streams
//! their chunks into sibling `.part` files, verifies every chunk and then the
//! whole file, renames each finished file atomically, and releases the blob's
//! in-flight permit before the next group arrives.

use std::io::Read;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::sync::{mpsc, Semaphore};

use crate::blob::format;
use crate::block::ChunkMeta;
use crate::dek_provider::DekProvider;
use crate::error::BluError;
use crate::hash::{self, Hash, StreamingHash};
use crate::storage;

use super::fetch::{run_producer, BlobFetchJob, DecryptedBlobSpans, ProducerEnv, WorkerMessage};
use super::{BlobWork, PendingFile, RestoreConfig, RestoreEvent, RestorePlan, RestoreSummary};

/// Buffer size used to stream a finished `.part` file through Blake3.
const VERIFY_BUF_BYTES: usize = 256 * 1024;

/// Stream every planned blob group into `.part` files and finalize files.
///
/// At most [`RestoreConfig::max_inflight_blobs`] blob groups are fetched,
/// decrypted, and held at once, and only one blob at a time crosses the
/// decrypt transition. Each group is written, verified, and dropped before
/// the next is admitted.
pub async fn execute_restore(
    plan: RestorePlan,
    backend: &storage::BackendKind,
    keys: &DekProvider,
    config: RestoreConfig,
    mut on_event: impl FnMut(RestoreEvent),
) -> Result<RestoreSummary, BluError> {
    let RestorePlan {
        mut files,
        blob_order,
        mut summary,
        ..
    } = plan;

    if blob_order.is_empty() {
        return Ok(summary);
    }

    let inflight = config.max_inflight_blobs.max(1);
    let (tx, mut rx) = mpsc::channel::<WorkerMessage>(inflight);

    let jobs: Vec<BlobFetchJob> = blob_order
        .iter()
        .enumerate()
        .map(|(blob_idx, work)| BlobFetchJob {
            blob_idx,
            blob_path: work.blob_path.clone(),
            header: work.header.clone(),
            spans: work.spans.clone(),
            entries: work
                .targets
                .iter()
                .map(|target| target.toc_entry.clone())
                .collect(),
        })
        .collect();

    let env = ProducerEnv {
        backend: backend.clone(),
        keys: keys.clone(),
        inflight_sem: Arc::new(Semaphore::new(inflight)),
        decrypt_sem: Arc::new(Semaphore::new(1)),
        cancel: Arc::new(AtomicBool::new(false)),
        tx,
    };
    let cancel = Arc::clone(&env.cancel);
    let producer = tokio::spawn(run_producer(env, jobs));

    let blobs_total = blob_order.len();
    let mut blobs_done = 0usize;
    let mut runtime: Vec<FileRuntime> = files
        .iter()
        .map(|file| FileRuntime {
            part_initialized: false,
            remaining_chunks: file.missing_chunks.len(),
        })
        .collect();

    let mut abort_error: Option<BluError> = None;

    loop {
        let Some(message) = rx.recv().await else {
            break;
        };
        match message {
            WorkerMessage::Retrying {
                blob_path,
                attempt,
                max_attempts,
            } => {
                on_event(RestoreEvent::BlobRetrying {
                    blob_path,
                    attempt,
                    max_attempts,
                });
            }
            WorkerMessage::Failed { blob_path, error } => {
                abort_error = Some(blob_failure(blob_path, error));
                break;
            }
            WorkerMessage::BlobReady {
                blob_idx,
                spans,
                fetched_bytes,
                permit,
            } => {
                let written = write_blob_group(
                    blob_idx,
                    &blob_order,
                    &spans,
                    &mut files,
                    &mut runtime,
                    &mut summary,
                    &mut on_event,
                );
                if let Err(e) = written {
                    drop(spans);
                    drop(permit);
                    abort_error = Some(e);
                    break;
                }

                summary.blobs_fetched += 1;
                summary.bytes_fetched += fetched_bytes;
                blobs_done += 1;
                on_event(RestoreEvent::BlobCompleted {
                    blobs_done,
                    blobs_total,
                    fetched_bytes,
                });
                drop(spans);
                drop(permit);
            }
        }
    }

    if let Some(error) = abort_error {
        cancel.store(true, Ordering::Relaxed);
        drop(rx);
        producer.abort();
        let _ = producer.await;
        return Err(error);
    }

    producer.await?;

    // The channel closing is not proof of success: every planned group must
    // have been written and every file must have its last chunk.
    if blobs_done != blobs_total {
        return Err(BluError::Internal(format!(
            "restore drained {} of {} blob group(s); refusing to report success",
            blobs_done, blobs_total
        )));
    }
    if let Some(idx) = runtime.iter().position(|state| state.remaining_chunks != 0) {
        return Err(BluError::Internal(format!(
            "restore left {} chunk(s) unwritten for {}",
            runtime[idx].remaining_chunks,
            files[idx].restore_path.display()
        )));
    }

    Ok(summary)
}

/// Keep a fetch failure's own category while naming the blob it came from.
///
/// Decryption failures stay [`BluError::DecryptionFailed`] so callers can tell
/// a bad key or tampered ciphertext from an unreadable object.
fn blob_failure(blob_path: PathBuf, error: BluError) -> BluError {
    match error {
        BluError::DecryptionFailed(reason) => BluError::DecryptionFailed(format!(
            "error decrypting blob {}: {}",
            blob_path.display(),
            reason
        )),
        // A panicked worker or a failed helper is not a storage fault, and
        // its message is the only clue we get, so pass it through untouched.
        internal @ BluError::Internal(_) => internal,
        other => BluError::StorageError(format!(
            "error reading blob {}: {}",
            blob_path.display(),
            other
        )),
    }
}

/// Per-file state that only the execution phase knows.
struct FileRuntime {
    /// True once the `.part` file has been created or opened for writing.
    part_initialized: bool,
    /// Chunks of this file still to be written.
    remaining_chunks: usize,
}

/// Open a pending file's `.part` for the next batch of writes.
///
/// A *first* open of a resumed partial file must not truncate: the bytes
/// already verified in planning are part of the result.
fn open_part_for_write(
    file: &PendingFile,
    state: &mut FileRuntime,
) -> Result<std::fs::File, BluError> {
    if state.part_initialized {
        return Ok(std::fs::OpenOptions::new()
            .write(true)
            .open(&file.part_path)?);
    }

    if file.part_exists_valid_len {
        let handle = std::fs::OpenOptions::new()
            .write(true)
            .open(&file.part_path)?;
        state.part_initialized = true;
        return Ok(handle);
    }

    create_parent_dirs(&file.part_path)?;
    let handle = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&file.part_path)?;
    if let Err(e) = handle.set_len(file.file_size) {
        // Never leave a zero-length fragment behind for the next run to
        // mistake for a resumable partial file.
        drop(handle);
        let _ = std::fs::remove_file(&file.part_path);
        return Err(BluError::Io(e));
    }
    state.part_initialized = true;
    Ok(handle)
}

/// Write one decrypted blob into every `.part` file that needs its chunks.
///
/// Each target's stored payload is sliced out of the blob's decrypted spans
/// and decoded on its own, then written and dropped before the next chunk is
/// decoded. Peak memory per blob is therefore the span buffer (at most the
/// blob's 16 MiB payload) plus one decoded chunk (at most 2 MiB), never the
/// sum of every chunk's decompressed size.
fn write_blob_group(
    blob_idx: usize,
    blob_order: &[BlobWork],
    spans: &DecryptedBlobSpans,
    files: &mut [PendingFile],
    runtime: &mut [FileRuntime],
    summary: &mut RestoreSummary,
    on_event: &mut impl FnMut(RestoreEvent),
) -> Result<(), BluError> {
    let work = &blob_order[blob_idx];
    debug!(
        "writing {} chunk(s) from blob {} ({} decrypted span(s))",
        work.targets.len(),
        work.blob_hash.dbg_short(9),
        spans.span_count()
    );

    let mut cursor = 0usize;
    while cursor < work.targets.len() {
        let file_idx = work.targets[cursor].file_idx;
        let mut group_end = cursor;
        while group_end < work.targets.len() && work.targets[group_end].file_idx == file_idx {
            group_end += 1;
        }
        let targets = &work.targets[cursor..group_end];
        cursor = group_end;

        let file = &files[file_idx];
        let state = &mut runtime[file_idx];
        let handle = open_part_for_write(file, state)?;
        let mut batch_bytes = 0u64;

        for target in targets {
            // Decode exactly one chunk out of the span buffer, write it, and
            // drop it before touching the next chunk.
            let chunk_bytes = match decode_target(spans, target) {
                Ok(bytes) => bytes,
                Err(e) => {
                    drop(handle);
                    let _ = std::fs::remove_file(&file.part_path);
                    return Err(e);
                }
            };

            if let Err(e) = verify_chunk_bytes(&chunk_bytes, &target.chunk_meta) {
                drop(handle);
                let _ = std::fs::remove_file(&file.part_path);
                return Err(e);
            }

            handle.write_all_at(&chunk_bytes, target.file_offset)?;
            let written_bytes = chunk_bytes.len() as u64;
            drop(chunk_bytes);

            state.remaining_chunks = state.remaining_chunks.saturating_sub(1);
            batch_bytes += written_bytes;
        }
        drop(handle);

        summary.bytes_written += batch_bytes;
        on_event(RestoreEvent::BytesWritten { bytes: batch_bytes });

        if state.remaining_chunks == 0 {
            let outcome = finalize_part_file(
                &file.part_path,
                &file.restore_path,
                &file.other_paths,
                &file.file_hash,
                file.file_size,
            )
            .map_err(FinalizeError::into_blu_error)?;
            for message in outcome.warnings {
                on_event(RestoreEvent::Warning { message });
            }
            on_event(RestoreEvent::FileCompleted {
                path: file.restore_path.clone(),
                file_hash: file.file_hash.clone(),
                bytes: file.file_size,
                hard_links_created: outcome.hard_links_created,
            });
            summary.files_restored += 1;
        }
    }

    Ok(())
}

/// Slice one target's stored payload out of the blob's spans and decode it.
fn decode_target(
    spans: &DecryptedBlobSpans,
    target: &super::ChunkWriteTarget,
) -> Result<Vec<u8>, BluError> {
    let stored = spans.stored(&target.toc_entry)?;
    format::decode_chunk_payload(&target.toc_entry, stored)
}

/// Verify restored chunk bytes match catalog size and multihash.
pub(super) fn verify_chunk_bytes(data: &[u8], chunkmeta: &ChunkMeta) -> Result<(), BluError> {
    if data.len() != chunkmeta.size {
        return Err(BluError::Internal(format!(
            "chunk size mismatch: expected {}, got {}",
            chunkmeta.size,
            data.len()
        )));
    }
    let actual = Hash::from(hash::multihash(data).to_bytes());
    if actual != chunkmeta.hash {
        return Err(BluError::BlockHashMismatch {
            expected: chunkmeta.hash.to_string(),
            actual: actual.to_string(),
        });
    }
    Ok(())
}

/// Side effects of finishing a partial file.
pub(super) struct FinalizeOutcome {
    /// Hard links created for additional catalog paths.
    pub(super) hard_links_created: usize,
    /// Non-fatal problems worth reporting.
    pub(super) warnings: Vec<String>,
}

/// Why finishing a partial file failed.
///
/// The distinction is load-bearing: only a content mismatch makes throwing the
/// partial file away the right move. An I/O failure leaves the bytes we
/// already verified in place for the next run.
pub(super) enum FinalizeError {
    /// The partial file's length or bytes disagree with the catalog.
    HashMismatch(BluError),
    /// The partial file could not be read, synced, or renamed into place.
    Fatal(BluError),
}

impl FinalizeError {
    /// Collapse to the underlying error for callers that just fail.
    pub(super) fn into_blu_error(self) -> BluError {
        match self {
            FinalizeError::HashMismatch(e) | FinalizeError::Fatal(e) => e,
        }
    }
}

/// Verify a complete `.part` file, fsync it, and rename it into place.
///
/// A content mismatch removes the partial file and reports
/// [`FinalizeError::HashMismatch`], so a corrupt run never leaves a file that
/// looks restorable. I/O failures report [`FinalizeError::Fatal`] and leave
/// the partial file alone: its verified bytes are still worth resuming.
pub(super) fn finalize_part_file(
    part_path: &Path,
    restore_path: &Path,
    other_paths: &[PathBuf],
    file_hash: &Hash,
    file_size: u64,
) -> Result<FinalizeOutcome, FinalizeError> {
    let mut handle = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(part_path)
        .map_err(|e| FinalizeError::Fatal(e.into()))?;

    let (actual_size, actual_hash) = hash_open_file(&mut handle).map_err(FinalizeError::Fatal)?;

    if actual_size != file_size {
        let _ = std::fs::remove_file(part_path);
        return Err(FinalizeError::HashMismatch(BluError::Internal(format!(
            "partial restore size mismatch for {}: {} bytes on disk, catalog size {}",
            restore_path.display(),
            actual_size,
            file_size
        ))));
    }
    if actual_hash != *file_hash {
        let _ = std::fs::remove_file(part_path);
        return Err(FinalizeError::HashMismatch(BluError::Internal(format!(
            "file hash mismatch for {}: expected {}, got {}",
            restore_path.display(),
            file_hash,
            actual_hash
        ))));
    }

    handle
        .sync_all()
        .map_err(|e| FinalizeError::Fatal(e.into()))?;
    drop(handle);

    create_parent_dirs(restore_path).map_err(FinalizeError::Fatal)?;
    std::fs::rename(part_path, restore_path).map_err(|e| FinalizeError::Fatal(e.into()))?;
    Ok(link_extra_paths(restore_path, other_paths))
}

/// Stream a file through Blake3 and return its length and hash.
pub(super) fn hash_file_streaming(path: &Path) -> Result<(u64, Hash), BluError> {
    let mut handle = std::fs::File::open(path)?;
    hash_open_file(&mut handle)
}

/// Hash an already-open file from its current position to EOF.
fn hash_open_file(handle: &mut std::fs::File) -> Result<(u64, Hash), BluError> {
    let mut hasher = StreamingHash::new();
    let mut buffer = vec![0u8; VERIFY_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let read = handle.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total += read as u64;
    }
    Ok((total, hasher.finalize()))
}

/// Create the parent directory of `path` when it is missing.
pub(super) fn create_parent_dirs(path: &Path) -> Result<(), BluError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

/// Hard-link `other_paths` to `source`, reporting failures instead of
/// failing the file.
pub(super) fn link_extra_paths(source: &Path, other_paths: &[PathBuf]) -> FinalizeOutcome {
    let mut hard_links_created = 0usize;
    let mut warnings = Vec::new();
    for other in other_paths {
        if let Some(parent) = other.parent() {
            if !parent.as_os_str().is_empty() {
                if let Err(e) = std::fs::create_dir_all(parent) {
                    warnings.push(format!(
                        "unable to create parent dir for hard link {}: {}",
                        other.display(),
                        e
                    ));
                    continue;
                }
            }
        }
        match std::fs::hard_link(source, other) {
            Ok(()) => hard_links_created += 1,
            Err(e) => warnings.push(format!(
                "unable to create hard link {}: {}",
                other.display(),
                e
            )),
        }
    }
    FinalizeOutcome {
        hard_links_created,
        warnings,
    }
}
