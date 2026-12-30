//! Restore planning: what still has to be fetched and written.
//!
//! Everything here is catalog and local-filesystem work. No blob is read,
//! which is what lets restore skip completed files before any HEAD probe.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use crate::block::{FileRef, PlainIndex};
use crate::catalog::BlobIndex;
use crate::error::BluError;
use crate::hash::{self, Hash, StreamingHash};
use crate::storage;

use super::writer::{
    create_parent_dirs, finalize_part_file, hash_file_streaming, link_extra_paths, FinalizeError,
};
use super::{
    part_path_for, BlobWork, ChunkWriteTarget, MissingChunk, PendingFile, RestoreEvent,
    RestorePlan, RestoreSummary,
};

/// Decide what a restore of `file_hashes` still has to do.
///
/// Runs before any backend probe: files already present are skipped, occupied
/// destinations are reported as conflicts, missing hard links are repaired,
/// and a surviving `.part` file contributes its valid leading chunks. The
/// returned plan names exactly the blobs that still have to be read.
pub fn plan_restore(
    plain_index: &PlainIndex,
    blob_index: &BlobIndex,
    file_hashes: &[Hash],
    dest_dir: Option<&Path>,
    on_event: &mut impl FnMut(RestoreEvent),
) -> Result<RestorePlan, BluError> {
    let mut summary = RestoreSummary::default();
    let mut seen: HashSet<Hash> = HashSet::new();
    let mut unique: Vec<Hash> = Vec::with_capacity(file_hashes.len());
    for file_hash in file_hashes {
        if seen.insert(file_hash.clone()) {
            unique.push(file_hash.clone());
        }
    }
    summary.files_matched = unique.len();

    let mut pending: Vec<PendingFile> = Vec::new();

    for file_hash in &unique {
        let Some(fileref) = plain_index.get_fileref_ref(file_hash) else {
            on_event(RestoreEvent::FileUnavailable {
                file_hash: file_hash.clone(),
                reason: "file hash not found in the plain index".to_string(),
            });
            summary.files_unavailable += 1;
            continue;
        };

        let mut paths: Vec<PathBuf> = fileref.paths.iter().cloned().collect();
        paths.sort();
        if paths.is_empty() {
            on_event(RestoreEvent::FileUnavailable {
                file_hash: file_hash.clone(),
                reason: "no paths recorded for the file hash".to_string(),
            });
            summary.files_unavailable += 1;
            continue;
        }

        let (restore_path, other_paths) = resolve_output_paths(&paths, dest_dir);
        let file_size = fileref.total_size();
        let part_path = part_path_for(&restore_path)?;

        let restore_exists = exists(&restore_path);
        let missing_others: Vec<PathBuf> = other_paths
            .iter()
            .filter(|path| !exists(path))
            .cloned()
            .collect();
        let any_other_exists = missing_others.len() < other_paths.len();

        if restore_exists && missing_others.is_empty() {
            // Same size is not evidence of same content: a pre-existing file
            // is only "already restored" when its Blake3 hash matches the
            // catalog. Anything else is a conflict, never an overwrite.
            let already_complete = regular_file_len(&restore_path) == Some(file_size)
                && hash_file_streaming(&restore_path)
                    .map(|(_, actual)| actual == *file_hash)
                    .unwrap_or(false);
            if already_complete {
                on_event(RestoreEvent::FileSkipped {
                    path: restore_path,
                    bytes: file_size,
                });
                summary.files_skipped += 1;
            } else {
                on_event(RestoreEvent::FileConflict {
                    path: restore_path,
                    reason: "destination exists with different content or is not a regular file"
                        .to_string(),
                });
                summary.files_conflicted += 1;
            }
            continue;
        }

        if restore_exists {
            if regular_file_len(&restore_path) == Some(file_size)
                && hash_file_streaming(&restore_path)
                    .map(|(_, actual)| actual == *file_hash)
                    .unwrap_or(false)
            {
                let outcome = link_extra_paths(&restore_path, &missing_others);
                for message in outcome.warnings {
                    on_event(RestoreEvent::Warning { message });
                }
                on_event(RestoreEvent::FileSkipped {
                    path: restore_path,
                    bytes: file_size,
                });
                summary.files_skipped += 1;
            } else {
                on_event(RestoreEvent::FileConflict {
                    path: restore_path,
                    reason: "destination exists and does not match the catalog file".to_string(),
                });
                summary.files_conflicted += 1;
            }
            continue;
        }

        if any_other_exists {
            on_event(RestoreEvent::FileConflict {
                path: restore_path,
                reason: "a linked catalog path already exists".to_string(),
            });
            summary.files_conflicted += 1;
            continue;
        }

        if let Some(missing) = fileref
            .chunkmetas
            .iter()
            .find(|cm| !blob_index.has_chunk(&cm.hash))
        {
            on_event(RestoreEvent::FileUnavailable {
                file_hash: file_hash.clone(),
                reason: format!(
                    "chunk {} has no ciphertext in the blob index",
                    missing.hash.dbg_short(9)
                ),
            });
            summary.files_unavailable += 1;
            continue;
        }

        if fileref.chunkmetas.is_empty() {
            let empty_hash = StreamingHash::new().finalize();
            if empty_hash != *file_hash {
                return Err(BluError::Internal(format!(
                    "catalog hash for zero-byte file {} is not the empty hash",
                    restore_path.display()
                )));
            }
            create_parent_dirs(&part_path)?;
            let handle = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&part_path)?;
            handle.sync_all()?;
            drop(handle);
            std::fs::rename(&part_path, &restore_path)?;
            let outcome = link_extra_paths(&restore_path, &other_paths);
            for message in outcome.warnings {
                on_event(RestoreEvent::Warning { message });
            }
            on_event(RestoreEvent::FileCompleted {
                path: restore_path,
                file_hash: file_hash.clone(),
                bytes: 0,
                hard_links_created: outcome.hard_links_created,
            });
            summary.files_restored += 1;
            continue;
        }

        let inspected = inspect_part_file(&part_path, fileref, file_size);

        if let Some(state) = &inspected {
            if state.missing.is_empty() {
                match finalize_part_file(
                    &part_path,
                    &restore_path,
                    &other_paths,
                    file_hash,
                    file_size,
                ) {
                    Ok(outcome) => {
                        on_event(RestoreEvent::PartResumed {
                            path: restore_path.clone(),
                            reused_bytes: state.reused_bytes,
                            remaining_bytes: 0,
                        });
                        for message in outcome.warnings {
                            on_event(RestoreEvent::Warning { message });
                        }
                        on_event(RestoreEvent::FileCompleted {
                            path: restore_path,
                            file_hash: file_hash.clone(),
                            bytes: file_size,
                            hard_links_created: outcome.hard_links_created,
                        });
                        summary.files_restored += 1;
                        summary.bytes_reused_from_part += state.reused_bytes;
                        continue;
                    }
                    Err(FinalizeError::Fatal(e)) => return Err(e),
                    Err(FinalizeError::HashMismatch(_)) => {
                        // The whole-file hash disagreed with the catalog, so
                        // every chunk is treated as missing and the partial
                        // file is rebuilt from scratch.
                        let rebuilt = PendingFile {
                            file_hash: file_hash.clone(),
                            restore_path,
                            part_path,
                            other_paths,
                            file_size,
                            missing_chunks: all_chunks_with_offsets(fileref),
                            part_exists_valid_len: false,
                        };
                        pending.push(rebuilt);
                        continue;
                    }
                }
            }
        }

        let (reused_chunks, reused_bytes, missing_chunks) = match inspected {
            Some(state) => (state.reused_chunks, state.reused_bytes, state.missing),
            None => (0, 0, all_chunks_with_offsets(fileref)),
        };
        let part_exists_valid_len = reused_chunks > 0 && !missing_chunks.is_empty();

        if part_exists_valid_len {
            on_event(RestoreEvent::PartResumed {
                path: restore_path.clone(),
                reused_bytes,
                remaining_bytes: file_size.saturating_sub(reused_bytes),
            });
        }
        summary.bytes_reused_from_part += reused_bytes;

        pending.push(PendingFile {
            file_hash: file_hash.clone(),
            restore_path,
            part_path,
            other_paths,
            file_size,
            missing_chunks,
            part_exists_valid_len,
        });
    }

    pending.sort_by(|a, b| a.restore_path.cmp(&b.restore_path));

    let (blob_order, total_bytes_to_write) = build_blob_order(blob_index, &pending)?;

    Ok(RestorePlan {
        files: pending,
        blob_order,
        summary,
        total_bytes_to_write,
    })
}

/// Resolve the destination path and its hard-link peers.
///
/// With a destination directory the recorded paths keep their relative
/// shape under it; without one the catalog paths are used as-is.
fn resolve_output_paths(paths: &[PathBuf], dest_dir: Option<&Path>) -> (PathBuf, Vec<PathBuf>) {
    let mut iterator = paths.iter();
    let first = iterator
        .next()
        .expect("caller checked for an empty path list");
    match dest_dir {
        Some(dest) => {
            let restore_path = dest.join(first);
            let others = iterator.map(|path| dest.join(path)).collect();
            (restore_path, others)
        }
        None => (first.clone(), iterator.cloned().collect()),
    }
}

/// Whether anything, including a symlink, occupies `path`.
fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Length of `path` when it is a regular file that is not a symlink.
fn regular_file_len(path: &Path) -> Option<u64> {
    std::fs::symlink_metadata(path)
        .ok()
        .filter(|meta| meta.file_type().is_file())
        .map(|meta| meta.len())
}

/// Every chunk of `fileref` with its offset in the restored file.
fn all_chunks_with_offsets(fileref: &FileRef) -> Vec<MissingChunk> {
    let mut offset = 0u64;
    let mut chunks = Vec::with_capacity(fileref.chunkmetas.len());
    for meta in &fileref.chunkmetas {
        chunks.push(MissingChunk {
            file_offset: offset,
            meta: meta.clone(),
        });
        offset += meta.size as u64;
    }
    chunks
}

/// Chunks a surviving `.part` file already holds validly.
struct PartState {
    /// Valid chunks found on disk.
    reused_chunks: usize,
    /// Bytes covered by those chunks.
    reused_bytes: u64,
    /// Chunks whose bytes do not match the catalog.
    missing: Vec<MissingChunk>,
}

/// Inspect a `.part` file for reusable chunk bytes.
///
/// Returns `None` when there is no usable partial file: absent, not a regular
/// file, or not the exact expected length. A per-chunk hash check keeps the
/// resume stateless, so a `.part` written by any earlier run is safe to reuse.
fn inspect_part_file(part_path: &Path, fileref: &FileRef, file_size: u64) -> Option<PartState> {
    if regular_file_len(part_path) != Some(file_size) {
        return None;
    }
    let handle = std::fs::File::open(part_path).ok()?;
    let mut buffer: Vec<u8> = Vec::new();
    let mut file_offset = 0u64;
    let mut reused_chunks = 0usize;
    let mut reused_bytes = 0u64;
    let mut missing = Vec::new();

    for meta in &fileref.chunkmetas {
        buffer.resize(meta.size, 0);
        if handle.read_exact_at(&mut buffer, file_offset).is_err() {
            return None;
        }
        let actual = Hash::from(hash::multihash(&buffer).to_bytes());
        if actual == meta.hash {
            reused_chunks += 1;
            reused_bytes += meta.size as u64;
        } else {
            missing.push(MissingChunk {
                file_offset,
                meta: meta.clone(),
            });
        }
        file_offset += meta.size as u64;
    }

    Some(PartState {
        reused_chunks,
        reused_bytes,
        missing,
    })
}

/// Group pending chunks into one work item per blob, in file order.
///
/// Walking files in sorted order and chunks in file order means the first
/// file in the plan is satisfied as early as the blob layout allows. Each
/// blob's targets collapse into as few contiguous segment spans as their
/// gaps allow.
fn build_blob_order(
    blob_index: &BlobIndex,
    pending: &[PendingFile],
) -> Result<(Vec<BlobWork>, u64), BluError> {
    let mut blob_order: Vec<BlobWork> = Vec::new();
    let mut index_by_path: HashMap<PathBuf, usize> = HashMap::new();
    let mut total_bytes_to_write = 0u64;

    for (file_idx, file) in pending.iter().enumerate() {
        for chunk in &file.missing_chunks {
            let location = blob_index.get_block_location_ref(&chunk.meta.hash)?;
            let blob_path = location.blob_path().clone();
            let work_idx = match index_by_path.get(&blob_path) {
                Some(&idx) => idx,
                None => {
                    let header =
                        blob_index
                            .get_blob_header(&blob_path)
                            .cloned()
                            .ok_or_else(|| {
                                BluError::DecryptionFailed(format!(
                                    "blob {} has no catalog header; restore needs the mirrored \
                             geometry (run `blu doctor --full`, or re-import the catalog)",
                                    blob_path.display()
                                ))
                            })?;
                    // A catalog header outside the v4 contract cannot
                    // describe a readable blob: refuse it before any fetch.
                    header.validate()?;
                    let idx = blob_order.len();
                    index_by_path.insert(blob_path.clone(), idx);
                    blob_order.push(BlobWork {
                        blob_hash: storage::hash_from_path(&blob_path)?,
                        blob_path,
                        header,
                        targets: Vec::new(),
                        spans: Vec::new(),
                    });
                    idx
                }
            };

            let toc_entry = location.to_toc_entry(chunk.meta.hash.clone());
            total_bytes_to_write += toc_entry.raw_len as u64;
            blob_order[work_idx].targets.push(ChunkWriteTarget {
                file_idx,
                file_offset: chunk.file_offset,
                toc_entry,
                chunk_meta: chunk.meta.clone(),
            });
        }
    }

    for work in &mut blob_order {
        work.targets
            .sort_by_key(|target| (target.file_idx, target.file_offset));
        work.spans = merge_segment_spans(&work.targets)?;
    }

    Ok((blob_order, total_bytes_to_write))
}

/// Collapse target segment intervals into contiguous spans.
///
/// Intervals merge when the next one starts at most one *unrequested*
/// segment past the current span's end (`next.first <= current.last + 2`);
/// a gap of two or more skipped segments splits the read. Everything inside
/// a span is decrypted once, and chunks the selection did not ask for are
/// never decoded.
pub(super) fn merge_segment_spans(
    targets: &[ChunkWriteTarget],
) -> Result<Vec<(u32, u32)>, BluError> {
    let mut intervals: Vec<(u32, u32)> = targets
        .iter()
        .map(|target| crate::blob::segment_span_for_entry(&target.toc_entry))
        .collect::<Result<Vec<_>, _>>()?;
    intervals.sort_unstable();

    let mut spans: Vec<(u32, u32)> = Vec::new();
    for (first, last) in intervals {
        match spans.last_mut() {
            Some(current) if first <= current.1.saturating_add(2) => {
                current.1 = current.1.max(last);
            }
            _ => spans.push((first, last)),
        }
    }
    Ok(spans)
}
