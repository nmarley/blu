//! Bounded-memory streaming restore engine.
//!
//! Restore runs in two phases. [`plan_restore`] is catalog and filesystem
//! work only: it resolves output paths, refuses to clobber unrelated
//! content, skips files that are already complete, repairs missing hard
//! links, and inspects sibling `.part` files to reuse chunks that survived
//! an interrupted run. [`execute_restore`] then streams blob groups into
//! those `.part` files under end-to-end semaphore backpressure, verifies
//! every chunk and the whole-file hash, renames each finished file
//! atomically, and drops the blob before the next one is admitted.
//!
//! Peak memory is bounded by [`RestoreConfig::max_inflight_blobs`] plus the
//! single blob allowed through the decrypt transition, never by the size of
//! the selection.
//!
//! Nothing here writes to stdout or stderr. Callers receive facts through
//! [`RestoreEvent`] and decide how to present them.
//!
//! Layout: [`plan`] decides what still has to happen, [`fetch`] pulls and
//! decrypts blob groups, and [`writer`] lands their chunks on disk.

mod fetch;
mod plan;
mod writer;

#[cfg(test)]
mod tests;

pub use plan::plan_restore;
pub use writer::execute_restore;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::block::ChunkMeta;
use crate::error::BluError;
use crate::hash::Hash;

/// Default number of blobs fetched, decrypted, and held at once.
///
/// Three keeps a slow link busy while capping worst-case resident
/// plaintext near three blob capacities.
pub const DEFAULT_MAX_INFLIGHT_BLOBS: usize = 3;

/// Default attempts per blob fetch, including the first.
pub const DEFAULT_FETCH_MAX_ATTEMPTS: usize = 3;

/// Default base delay for blob fetch backoff: 1s, then 2s.
pub const DEFAULT_FETCH_BACKOFF_BASE: Duration = Duration::from_secs(1);

/// Tuning for [`execute_restore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreConfig {
    /// Maximum number of blob groups held in flight at once (at least 1).
    pub max_inflight_blobs: usize,
    /// Attempts per blob fetch, including the first (at least 1).
    pub max_attempts: usize,
    /// Base delay for fetch backoff; doubles per retry.
    pub backoff_base: Duration,
}

impl Default for RestoreConfig {
    fn default() -> Self {
        Self {
            max_inflight_blobs: DEFAULT_MAX_INFLIGHT_BLOBS,
            max_attempts: DEFAULT_FETCH_MAX_ATTEMPTS,
            backoff_base: DEFAULT_FETCH_BACKOFF_BASE,
        }
    }
}

/// Facts reported while planning and executing a restore.
///
/// Events carry no file contents and no key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreEvent {
    /// A destination file was already complete, so nothing was fetched.
    FileSkipped {
        /// Destination path that already matched the catalog.
        path: PathBuf,
        /// Size in bytes of the skipped file.
        bytes: u64,
    },
    /// A destination path exists with content restore will not overwrite.
    FileConflict {
        /// Destination path that blocked the restore.
        path: PathBuf,
        /// Why the path could not be used.
        reason: String,
    },
    /// A file cannot be restored from the current catalog.
    FileUnavailable {
        /// Catalog hash of the file.
        file_hash: Hash,
        /// Why the file cannot be restored.
        reason: String,
    },
    /// Bytes already present in a `.part` file will be reused.
    PartResumed {
        /// Destination path the partial file belongs to.
        path: PathBuf,
        /// Bytes reused from the existing `.part` file.
        reused_bytes: u64,
        /// Bytes still to fetch.
        remaining_bytes: u64,
    },
    /// A blob fetch failed and will be attempted again.
    BlobRetrying {
        /// Backend path of the blob being fetched.
        blob_path: PathBuf,
        /// Upcoming attempt number.
        attempt: usize,
        /// Total attempts allowed.
        max_attempts: usize,
    },
    /// Bytes were written into a `.part` file.
    BytesWritten {
        /// Bytes written by this batch.
        bytes: u64,
    },
    /// A blob group was fully written and released.
    BlobCompleted {
        /// Blob groups finished so far.
        blobs_done: usize,
        /// Blob groups in the plan.
        blobs_total: usize,
        /// Ciphertext bytes fetched for this blob group.
        fetched_bytes: u64,
    },
    /// A file was verified and atomically renamed into place.
    FileCompleted {
        /// Destination path of the completed file.
        path: PathBuf,
        /// Catalog hash of the completed file.
        file_hash: Hash,
        /// Completed size in bytes.
        bytes: u64,
        /// Hard links created for additional catalog paths.
        hard_links_created: usize,
    },
    /// Non-fatal problem that did not stop the restore.
    Warning {
        /// Human-readable description of the problem.
        message: String,
    },
}

/// Tally of what a restore matched, moved, and skipped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreSummary {
    /// Distinct catalog file hashes the selection matched.
    pub files_matched: usize,
    /// Files verified and renamed into place.
    pub files_restored: usize,
    /// Files skipped because the destination already matched.
    pub files_skipped: usize,
    /// Files left alone because a destination path was occupied.
    pub files_conflicted: usize,
    /// Files that could not be restored from the catalog.
    pub files_unavailable: usize,
    /// Blob groups fetched from the backend.
    pub blobs_fetched: usize,
    /// Ciphertext bytes fetched from the backend.
    pub bytes_fetched: u64,
    /// Plaintext bytes written into `.part` files.
    pub bytes_written: u64,
    /// Plaintext bytes reused from existing `.part` files.
    pub bytes_reused_from_part: u64,
}

/// A chunk of one file that still has to be fetched and written.
#[derive(Debug, Clone)]
struct MissingChunk {
    /// Byte offset of the chunk within the restored file.
    file_offset: u64,
    /// Catalog hash, size, and therefore verification data for the chunk.
    meta: ChunkMeta,
}

/// One file the restore engine still has to produce.
#[derive(Debug)]
struct PendingFile {
    /// Catalog hash of the whole file.
    file_hash: Hash,
    /// Final destination path.
    restore_path: PathBuf,
    /// Sibling partial file the chunks are streamed into.
    part_path: PathBuf,
    /// Additional catalog paths that become hard links.
    other_paths: Vec<PathBuf>,
    /// Exact size the finished file must have.
    file_size: u64,
    /// Chunks still to fetch, in file order.
    missing_chunks: Vec<MissingChunk>,
    /// True when the existing `.part` already holds valid leading chunks.
    part_exists_valid_len: bool,
}

/// One chunk write into a file, located inside a decrypted blob.
#[derive(Debug, Clone)]
struct ChunkWriteTarget {
    /// Index into the plan's pending files.
    file_idx: usize,
    /// Byte offset within the destination file.
    file_offset: u64,
    /// Byte offset of the chunk inside the decrypted blob.
    blob_offset: usize,
    /// Chunk length in bytes.
    size: usize,
    /// Compressed-stream end recorded for this chunk, when the blob is v3.
    compressed_end: Option<u64>,
    /// Catalog metadata used to verify the bytes before writing.
    chunk_meta: ChunkMeta,
}

/// All chunk writes a single blob satisfies.
#[derive(Debug)]
struct BlobWork {
    /// Content hash of the encrypted blob.
    blob_hash: Hash,
    /// Backend path of the encrypted blob.
    blob_path: PathBuf,
    /// Writes this blob feeds, sorted by file then offset.
    targets: Vec<ChunkWriteTarget>,
    /// Compressed-stream end to fetch instead of the whole blob, when a
    /// single range read can satisfy every target.
    prefix_compressed_end: Option<u64>,
}

/// A restore decided but not yet executed.
///
/// Built by [`plan_restore`]. Holds no file contents, so it stays small even
/// for a full-vault selection.
#[derive(Debug)]
pub struct RestorePlan {
    files: Vec<PendingFile>,
    blob_order: Vec<BlobWork>,
    summary: RestoreSummary,
    total_bytes_to_write: u64,
}

impl RestorePlan {
    /// Unique backend blob paths this plan still needs, sorted.
    ///
    /// Empty when every selected file is already accounted for, in which
    /// case no cold-storage probe or fetch is needed at all.
    pub fn needed_blob_paths(&self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = self
            .blob_order
            .iter()
            .map(|work| work.blob_path.clone())
            .collect();
        paths.sort();
        paths.dedup();
        paths
    }

    /// Plaintext bytes the plan still has to write.
    pub fn total_bytes_to_write(&self) -> u64 {
        self.total_bytes_to_write
    }

    /// Number of blob groups the plan will fetch.
    pub fn total_blobs(&self) -> usize {
        self.blob_order.len()
    }

    /// Number of files still waiting on fetched bytes.
    pub fn pending_files_count(&self) -> usize {
        self.files.len()
    }

    /// Summary accrued during planning, before any fetch.
    pub fn initial_summary(&self) -> &RestoreSummary {
        &self.summary
    }
}

/// The sibling `.part` path used while streaming `restore_path`.
///
/// The partial file lives in the same directory so the final
/// [`std::fs::rename`] is atomic. The name is built from `OsString` so
/// non-UTF-8 file names survive untouched.
pub fn part_path_for(restore_path: &Path) -> Result<PathBuf, BluError> {
    let file_name = restore_path.file_name().ok_or_else(|| {
        BluError::Internal(format!(
            "restore path has no file name: {}",
            restore_path.display()
        ))
    })?;
    let mut partial_name = OsString::from(".");
    partial_name.push(file_name);
    partial_name.push(".blu.part");
    Ok(restore_path.with_file_name(partial_name))
}
