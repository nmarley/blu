//! Blob repacking and rewriting: live chunks are read out of partially
//! dead or outdated blobs and written into fresh v3 blobs, after which the
//! replaced files may be deleted.

use std::collections::HashSet;
use std::path::PathBuf;

use super::{BlobBuffer, EncBlobReader};
use crate::catalog::{BlobBlockLocation, BlobIndex};
use crate::dek_provider::DekProvider;
use crate::error::BluError;
use crate::hash::Hash;
use crate::storage::BackendKind;

/// Result of rewriting or repacking blobs before old blobs are deleted.
///
/// Callers must persist and push the updated `BlobIndex` before calling
/// [`delete_old_blobs`] on `old_blobs`, so a crash or push failure can
/// never remove a blob that the remote catalog still references.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepackResult {
    /// Number of old blobs that were repacked.
    pub blobs_repacked: usize,
    /// Number of live chunks moved into fresh blobs.
    pub chunks_moved: usize,
    /// Replaced old blob paths ready to delete only after the updated
    /// catalog is persisted locally and pushed to the backend.
    pub old_blobs: Vec<PathBuf>,
}

/// Repack partially-dead blobs tracked by `BlobIndex::paths_to_repack`.
///
/// For each candidate blob, the live chunks are read from the backend and
/// written into a fresh `BlobBuffer` (re-compressed, re-encrypted with a
/// new DEK). The `BlobIndex` is updated in place: map entries are
/// overwritten with new locations and stale `path_index` entries are
/// removed. The replaced blob files are returned rather than deleted; see
/// [`RepackResult`] for the required delete ordering.
pub async fn repack_blobs(
    idx: &mut BlobIndex,
    backend: &BackendKind,
    keys: &DekProvider,
) -> Result<RepackResult, BluError> {
    let candidates = idx.drain_paths_to_repack();
    rewrite_blobs(idx, backend, keys, candidates).await
}

/// Rewrite a set of blobs by reading their live chunks and repacking
/// them into fresh `BlobBuffer` output.
///
/// This is the shared machinery behind both [`repack_blobs`] (which
/// passes partially-dead blobs) and `blu defrag-blobs --upgrade-format`
/// (which passes v2 blobs to be re-emitted as v3). Because the writer
/// always emits the current format (v3), rewriting is format-agnostic:
/// the caller only chooses which blobs to feed in.
///
/// The `BlobIndex` is updated in place: map entries are overwritten
/// with new locations and stale `path_index` entries are removed.
///
/// Nothing is deleted here. The returned [`RepackResult::old_blobs`] must
/// only be passed to [`delete_old_blobs`] after the updated catalog has
/// been persisted locally and pushed to the backend.
pub async fn rewrite_blobs(
    idx: &mut BlobIndex,
    backend: &BackendKind,
    keys: &DekProvider,
    candidates: HashSet<PathBuf>,
) -> Result<RepackResult, BluError> {
    if candidates.is_empty() {
        return Ok(RepackResult {
            blobs_repacked: 0,
            chunks_moved: 0,
            old_blobs: Vec::new(),
        });
    }

    // Collect chunk hashes and their locations upfront so we avoid
    // borrow conflicts when mutating idx through BlobBuffer later.
    let mut chunks_to_move: Vec<(Hash, BlobBlockLocation)> = Vec::new();
    for blob_path in &candidates {
        if let Some(chunk_hashes) = idx.path_index.get(blob_path) {
            for chunk_hash in chunk_hashes.iter() {
                if let Some(location) = idx.map.get(chunk_hash) {
                    chunks_to_move.push((chunk_hash.clone(), location.clone()));
                }
            }
        }
    }

    // Read all live chunk data from the old blobs.
    let reader = EncBlobReader::new(keys.clone(), backend.clone());
    let mut chunk_data: Vec<Vec<u8>> = Vec::with_capacity(chunks_to_move.len());
    for (_hash, location) in &chunks_to_move {
        let data = reader.get_bytes(location).await?;
        chunk_data.push(data);
    }
    drop(reader);

    // Remove stale path_index entries for the old blobs. Map entries
    // will be overwritten by add_chunk_location inside BlobBuffer.
    for blob_path in &candidates {
        idx.path_index.remove(blob_path);
    }

    // Write live chunks into fresh blobs.
    let mut blob_buf = BlobBuffer::new(backend, keys.clone());
    let chunks_moved = chunk_data.len();
    for data in chunk_data {
        blob_buf.add_chunk(&data, idx).await?;
    }
    blob_buf.finalize(idx).await?;

    // Schedule the replaced blob paths for deletion, filtered so a path
    // that is once again live (defense in depth) is never removed. The
    // retirement is recorded on the index so it travels with the
    // catalog push and survives a merge that still lists the old blob.
    let blobs_repacked = candidates.len();
    let mut old_blobs: Vec<PathBuf> = candidates
        .into_iter()
        .filter(|p| !idx.path_index.contains_key(p))
        .collect();
    old_blobs.sort();
    for path in &old_blobs {
        idx.retired_blobs.insert(path.clone());
    }

    Ok(RepackResult {
        blobs_repacked,
        chunks_moved,
        old_blobs,
    })
}

/// Delete replaced or dead blob paths from `backend`, returning the count
/// of blobs deleted and a list of non-fatal `(PathBuf, String)` errors.
///
/// Call only after the updated catalog that no longer references these
/// paths has been persisted locally and pushed to the backend. Any
/// deletion error after catalog publish leaves harmless orphans rather
/// than corrupting live data.
pub async fn delete_old_blobs(
    backend: &BackendKind,
    paths: &[PathBuf],
) -> (usize, Vec<(PathBuf, String)>) {
    let mut deleted = 0;
    let mut errors: Vec<(PathBuf, String)> = Vec::new();
    for path in paths {
        match backend.delete(path).await {
            Ok(()) => deleted += 1,
            Err(e) => errors.push((path.clone(), e.to_string())),
        }
    }
    (deleted, errors)
}

#[cfg(test)]
mod test {
    use tempfile::tempdir;

    use super::*;
    use crate::blob::format;
    use crate::blob::test_support::{
        temp_local_backend, test_blobbuf, test_keys, CHUNK1, CHUNK2, CHUNK3,
    };
    use crate::hash;
    use crate::io::Position;
    use crate::storage;
    use crate::storage::{BackendKind, Local};

    #[tokio::test]
    async fn repack_moves_surviving_chunks_to_new_blob() {
        let datadir = tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(&datadir));
        let keys = test_keys();

        let vec: Vec<Vec<u8>> = vec![
            vec![0x0b, 0x0a, 0x00],
            vec![0xde, 0xad, 0xbe, 0xef],
            vec![0xde, 0xad, 0xbe, 0xef, 0xbe, 0xef, 0x2e, 0xad],
        ];
        let mut idx = BlobIndex::new();
        let mut blob_buf = BlobBuffer::new(&backend, keys.clone());
        for v in &vec {
            blob_buf.add_chunk(v, &mut idx).await.unwrap();
        }
        blob_buf.finalize(&mut idx).await.unwrap();

        assert_eq!(idx.count_chunks_indexed(), 3);
        assert_eq!(idx.count_blob_files(), 1);

        // Remember the original blob path
        let original_blob_path = idx
            .get_block_location_ref(&Hash::from(CHUNK1))
            .unwrap()
            .blob_path()
            .clone();
        assert!(backend.exists(&original_blob_path).await.unwrap());

        // Delete one chunk (partial), triggering repack candidacy
        idx.delete_chunk(&Hash::from(CHUNK1)).unwrap();
        assert_eq!(idx.paths_to_repack.len(), 1);

        // Repack with the same keys used to encrypt
        let result = repack_blobs(&mut idx, &backend, &keys).await.unwrap();
        assert_eq!(result.blobs_repacked, 1);
        assert_eq!(result.chunks_moved, 2);
        assert_eq!(result.old_blobs, vec![original_blob_path.clone()]);

        // The replaced blob still exists: deletion belongs to the caller,
        // and only after the catalog is persisted and pushed.
        assert!(backend.exists(&original_blob_path).await.unwrap());

        // Surviving chunks still indexed and in a new blob
        assert_eq!(idx.count_chunks_indexed(), 2);
        assert!(idx.has_chunk(&Hash::from(CHUNK2)));
        assert!(idx.has_chunk(&Hash::from(CHUNK3)));
        assert!(!idx.has_chunk(&Hash::from(CHUNK1)));

        // New blob path differs from the original and is never scheduled
        // for deletion.
        let new_blob_path = idx
            .get_block_location_ref(&Hash::from(CHUNK2))
            .unwrap()
            .blob_path()
            .clone();
        assert_ne!(new_blob_path, original_blob_path);
        assert!(backend.exists(&new_blob_path).await.unwrap());
        assert!(!result.old_blobs.contains(&new_blob_path));

        // paths_to_repack is empty after repack
        assert!(idx.paths_to_repack.is_empty());

        // Only now may the caller delete the replaced blobs.
        let (deleted, errors) = delete_old_blobs(&backend, &result.old_blobs).await;
        assert_eq!(deleted, 1);
        assert_eq!(errors, Vec::new());
        assert!(!backend.exists(&original_blob_path).await.unwrap());
        assert!(backend.exists(&new_blob_path).await.unwrap());
    }

    #[tokio::test]
    async fn repack_noop_when_nothing_to_repack() {
        let backend = temp_local_backend();
        let (mut blob_buf, mut idx) = test_blobbuf(&backend).await;
        blob_buf.finalize(&mut idx).await.unwrap();

        // No deletes, so nothing to repack
        assert!(idx.paths_to_repack.is_empty());

        let result = repack_blobs(&mut idx, &backend, &test_keys())
            .await
            .unwrap();
        assert_eq!(result.blobs_repacked, 0);
        assert_eq!(result.chunks_moved, 0);
        assert!(result.old_blobs.is_empty());
        assert_eq!(idx.count_chunks_indexed(), 3);
    }

    #[tokio::test]
    async fn repack_data_integrity() {
        // Verify that chunk data survives a repack round-trip:
        // write chunks, delete one, repack, then read back the
        // surviving chunks and compare byte-for-byte.
        let datadir = tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(&datadir));
        let keys = test_keys();

        let chunk2_data: Vec<u8> = vec![0xde, 0xad, 0xbe, 0xef];
        let chunk3_data: Vec<u8> = vec![0xde, 0xad, 0xbe, 0xef, 0xbe, 0xef, 0x2e, 0xad];

        let vec: Vec<Vec<u8>> = vec![
            vec![0x0b, 0x0a, 0x00],
            chunk2_data.clone(),
            chunk3_data.clone(),
        ];
        let mut idx = BlobIndex::new();
        let mut blob_buf = BlobBuffer::new(&backend, keys.clone());
        for v in &vec {
            blob_buf.add_chunk(v, &mut idx).await.unwrap();
        }
        blob_buf.finalize(&mut idx).await.unwrap();

        // Delete chunk 1, repack
        idx.delete_chunk(&Hash::from(CHUNK1)).unwrap();
        repack_blobs(&mut idx, &backend, &keys).await.unwrap();

        // Read back surviving chunks through EncBlobReader
        let reader = EncBlobReader::new(keys.clone(), backend.clone());
        let loc2 = idx.get_block_location_ref(&Hash::from(CHUNK2)).unwrap();
        let read2 = reader.get_bytes(&loc2).await.unwrap();
        assert_eq!(read2, chunk2_data.as_slice());

        let loc3 = idx.get_block_location_ref(&Hash::from(CHUNK3)).unwrap();
        let read3 = reader.get_bytes(&loc3).await.unwrap();
        assert_eq!(read3, chunk3_data.as_slice());
    }

    #[tokio::test]
    async fn rewrite_blobs_upgrades_v2_to_v3() {
        use crate::compression::compress;
        use crate::dek_provider::encrypt_envelope;
        use crate::v2format::FileType;

        let datadir = tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(&datadir));
        let keys = test_keys();

        // Manually write a v2 blob holding a single chunk and index it
        // with compressed_end = None (the v2 marker).
        let payload = b"legacy v2 payload awaiting upgrade to segmented v3".to_vec();
        let compressed = compress(&payload).unwrap();
        let encrypted = encrypt_envelope(&compressed, FileType::Blob, &keys).unwrap();
        assert_eq!(format::peek_version(&encrypted), Some(2));

        let blob_hash = Hash::from(hash::multihash(&encrypted).to_bytes());
        backend.write_data(&blob_hash, encrypted).await.unwrap();
        let v2_path = storage::path_for(&blob_hash).unwrap();

        let chunk_hash = Hash::from(hash::multihash(&payload).to_bytes());
        let mut idx = BlobIndex::new();
        idx.add_chunk_location(
            &chunk_hash,
            &BlobBlockLocation::new(
                v2_path.clone(),
                Position {
                    offset: 0,
                    size: payload.len(),
                },
            ),
        );

        // Upgrade: feed the v2 blob path through the shared rewriter.
        let mut candidates = HashSet::new();
        candidates.insert(v2_path.clone());
        let result = rewrite_blobs(&mut idx, &backend, &keys, candidates)
            .await
            .unwrap();
        assert_eq!(result.blobs_repacked, 1);
        assert_eq!(result.chunks_moved, 1);
        assert_eq!(result.old_blobs, vec![v2_path.clone()]);

        // The old v2 blob still exists: the caller deletes it only after
        // the catalog is persisted and pushed.
        assert!(backend.exists(&v2_path).await.unwrap());

        // The chunk now lives in a fresh v3 blob that is never scheduled
        // for deletion.
        let new_loc = idx.get_block_location_ref(&chunk_hash).unwrap();
        assert_ne!(new_loc.blob_path(), &v2_path);
        assert!(!result.old_blobs.contains(new_loc.blob_path()));
        assert!(new_loc.compressed_end.is_some(), "upgraded chunk is v3");

        let new_raw = backend.read_data(new_loc.blob_path()).await.unwrap();
        assert_eq!(
            format::peek_version(&new_raw),
            Some(format::FORMAT_VERSION_V3)
        );

        // Data survives the upgrade byte-for-byte.
        let reader = EncBlobReader::new(keys.clone(), backend.clone());
        let got = reader.get_bytes(&new_loc).await.unwrap();
        assert_eq!(got, payload);

        // Only now may the caller delete the replaced v2 blob.
        let (deleted, errors) = delete_old_blobs(&backend, &result.old_blobs).await;
        assert_eq!(deleted, 1);
        assert_eq!(errors, Vec::new());
        assert!(!backend.exists(&v2_path).await.unwrap());
        assert!(backend.exists(new_loc.blob_path()).await.unwrap());
    }

    #[tokio::test]
    async fn delete_old_blobs_reports_missing_path_without_stopping() {
        let datadir = tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(&datadir));
        let keys = test_keys();

        // Two blobs: one stays, one is deleted behind our back to
        // simulate a path that is already gone.
        let mut idx = BlobIndex::new();
        let mut blob_buf = BlobBuffer::with_capacity(&backend, keys.clone(), 2);
        let chunks: Vec<Vec<u8>> = vec![
            vec![0x11, 0x22],
            vec![0x33, 0x44],
            vec![0x55, 0x66],
            vec![0x77, 0x88],
        ];
        for chunk in &chunks {
            blob_buf.add_chunk(chunk, &mut idx).await.unwrap();
        }
        blob_buf.finalize(&mut idx).await.unwrap();

        let mut paths: Vec<PathBuf> = idx.path_index.keys().cloned().collect();
        paths.sort();
        assert!(paths.len() >= 2, "test needs at least two blobs");

        let existing = paths[0].clone();
        let missing = paths[1].clone();
        backend.delete(&missing).await.unwrap();
        assert!(!backend.exists(&missing).await.unwrap());

        let (deleted, errors) =
            delete_old_blobs(&backend, &[existing.clone(), missing.clone()]).await;

        // The missing path is reported, not fatal, and the existing path
        // was still deleted.
        assert_eq!(deleted, 1);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].0, missing);
        assert!(!errors[0].1.is_empty());
        assert!(!backend.exists(&existing).await.unwrap());
    }

    #[tokio::test]
    async fn delete_old_blobs_on_empty_list_is_a_noop() {
        let backend = temp_local_backend();
        let (deleted, errors) = delete_old_blobs(&backend, &[]).await;
        assert_eq!(deleted, 0);
        assert!(errors.is_empty());
    }
}
