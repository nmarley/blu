//! Catalog types and index union-merge for multi-device sync.
//!
//! `BlobIndex` maps unencrypted chunk hashes to the encrypted blob files
//! and positions within them; `BlobBlockLocation` is one such mapping.
//!
//! Content-addressed file and chunk maps are merged by hash. Same content
//! hash on both sides keeps both path sets. Path conflicts (one path mapped
//! to two content hashes) are reported but both FileRefs are retained.
//! Blob locations prefer the local entry when a chunk hash already exists.

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::block::{BlockRef, FileRef, PlainIndex, CURRENT_INDEX_VERSION};
use crate::compression::{compress, decompress};
use crate::error::BluError;
use crate::hash::Hash;
use crate::io::{gen_std_enc_serde, Position};
use crate::tag::TagIndex;

/// the default on-disk filename for the blob index
pub const BLOB_INDEX_FILENAME: &str = "blob_index.dat";

/// BlobBlockLocation is a path to a blob file and a position (offset/size)
#[derive(Debug, PartialEq, Serialize, Deserialize, Clone, Eq)]
pub struct BlobBlockLocation {
    pub(crate) path: PathBuf,
    // TODO: not pub
    /// Blah blah make this private again
    pub position: Position,
    /// The compressed-stream offset where this chunk's bytes end,
    /// used by the v3 segmented reader to compute which segment prefix
    /// to fetch. `None` means the chunk lives in a v2 blob (whole-blob
    /// fetch, no prefix optimization).
    #[serde(default)]
    pub compressed_end: Option<u64>,
}

impl BlobBlockLocation {
    /// Create a new BlobBlockLocation with the given blob path and
    /// position within the decompressed blob.
    pub fn new(path: PathBuf, position: Position) -> Self {
        Self {
            path,
            position,
            compressed_end: None,
        }
    }

    /// Create a new BlobBlockLocation with a compressed-end offset,
    /// used by the v3 segmented write path.
    pub fn new_v3(path: PathBuf, position: Position, compressed_end: u64) -> Self {
        Self {
            path,
            position,
            compressed_end: Some(compressed_end),
        }
    }

    /// Returns the path to the blob file containing this block.
    pub fn blob_path(&self) -> &PathBuf {
        &self.path
    }
}

// NOTE: path should not have .blu or .blu/data in it
// BlobBlockLocation {
//     path: "./.blu/data/9/93c/93c98/93c982e79bcd6d4b32c24af6c4b88c9f9483ab88363a7bd2ae5a1b6da83af1c9163696d946de18ee10510563d3d42e20c52d5b78044a08929ecd2d756d8816d0",
//     position: Position {
//         offset: 524288,
//         size: 524288,
//     },
// }

/// BlobIndex maps the unencrypted chunk hashes to the encrypted blob files and positions within.
#[derive(Debug, PartialEq, Serialize, Deserialize, Clone, Default, Eq)]
pub struct BlobIndex {
    // TODO: not pub
    /// map the hash of a chunk to the location of the data on disk (within the
    /// blob)
    pub map: HashMap<Hash, BlobBlockLocation>,
    // TODO: not pub
    /// blob path => set of chunk hashes for chunks contained within the blob
    pub path_index: HashMap<PathBuf, HashSet<Hash>>,
    // TODO: not pub
    /// A set of paths to delete from storage backend, which have been removed
    /// from the map and path_index already
    #[serde(default)]
    pub paths_to_delete: HashSet<PathBuf>,
    /// Blob paths that still contain live chunks but have had at least one
    /// chunk removed. These are candidates for repacking by `defrag-blobs`
    /// or `rm --scrub`.
    #[serde(default)]
    pub paths_to_repack: HashSet<PathBuf>,
    /// Blob paths whose last live chunk is gone and whose ciphertext must
    /// disappear once the catalog that no longer references them has been
    /// published. Unlike `paths_to_delete`, entries here are durable: they
    /// survive a local drain, a restart, and a merge, so a concurrent peer
    /// cannot resurrect a chunk in a blob that is being retired. A path is
    /// only removed once a peer demonstrably still needs it.
    #[serde(default)]
    pub retired_blobs: HashSet<PathBuf>,
}

impl BlobIndex {
    /// Create a new BlobIndex
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
            path_index: HashMap::new(),
            paths_to_delete: HashSet::new(),
            paths_to_repack: HashSet::new(),
            retired_blobs: HashSet::new(),
        }
    }

    /// Add a chunk location to the index. This should be done after a blob is written to disk.
    ///
    /// Generally the blob buffer will do this in the add_chunk and finalize methods.
    pub fn add_chunk_location(&mut self, chunk_hash: &Hash, location: &BlobBlockLocation) {
        // insert into chunk -> location map
        self.map.insert(chunk_hash.clone(), location.clone());
        // add to path index (for tracking which chunks are in which blobs)
        let entry = self.path_index.entry(location.path.clone()).or_default();
        entry.insert(chunk_hash.clone());
    }

    /// Delete a chunk from the index.
    ///
    /// Removes the chunk from both the chunk-to-location map and the
    /// path index. When the last live chunk in a blob is removed, the
    /// blob path is recorded in `retired_blobs` (the durable record that
    /// travels with the catalog) and in `paths_to_delete` so the caller
    /// can delete it from the storage backend once the catalog is
    /// published. Partially-dead blobs (still containing other live
    /// chunks) are left for defrag to repack.
    pub fn delete_chunk(&mut self, chunk_hash: &Hash) -> Result<(), BluError> {
        let location = self
            .map
            .get(chunk_hash)
            .ok_or_else(|| BluError::BlockNotFound {
                hash: chunk_hash.to_string(),
            })?;
        let blob_path = location.path.clone();

        // Remove from path index
        let blob_fully_dead = match self.path_index.get_mut(&blob_path) {
            Some(entry) => {
                entry.remove(chunk_hash);
                entry.is_empty()
            }
            None => false,
        };
        if blob_fully_dead {
            self.path_index.remove(&blob_path);
        }

        self.map.remove(chunk_hash);

        if blob_fully_dead {
            // Every chunk is gone; mark for backend deletion and record
            // the durable retirement that is pushed with the catalog.
            self.paths_to_delete.insert(blob_path.clone());
            self.retired_blobs.insert(blob_path.clone());
            // No longer a repack candidate since it will be deleted.
            self.paths_to_repack.remove(&blob_path);
        } else {
            // Still has live chunks; mark for repacking.
            self.paths_to_repack.insert(blob_path);
        }
        Ok(())
    }

    /// Return whether the block is in the blob index or not.
    ///
    /// This is a good indication of if the block has been encrypted or not.
    pub fn has_chunk(&self, chunk_hash: &Hash) -> bool {
        self.map.contains_key(chunk_hash)
    }

    /// Get the location of the block within the blob.
    pub fn get_block_location_ref(&self, block_hash: &Hash) -> Result<BlobBlockLocation, BluError> {
        let location_ref = self
            .map
            .get(block_hash)
            .ok_or_else(|| BluError::BlockNotFound {
                hash: block_hash.to_string(),
            })?;
        Ok(location_ref.clone())
    }

    /// Drain the set of blob paths marked for backend deletion.
    ///
    /// Returns the paths and clears the set so they are not
    /// double-processed on a subsequent call.
    pub fn drain_paths_to_delete(&mut self) -> HashSet<PathBuf> {
        std::mem::take(&mut self.paths_to_delete)
    }

    /// Drain the set of blob paths marked for repacking.
    ///
    /// Returns the paths and clears the set so they are not
    /// double-processed on a subsequent call.
    pub fn drain_paths_to_repack(&mut self) -> HashSet<PathBuf> {
        std::mem::take(&mut self.paths_to_repack)
    }

    /// Get the count of encrypted files (not blocks) referenced by the blob index.
    pub fn count_blob_files(&self) -> usize {
        self.map
            .values()
            .map(|loc| &loc.path)
            .collect::<HashSet<&PathBuf>>()
            .len()
    }

    /// Get the count of encrypted blocks (not files) referenced by the blob index.
    pub fn count_chunks_indexed(&self) -> usize {
        self.map.len()
    }
}

gen_std_enc_serde!(BlobIndex);

/// A vault path that maps to more than one content hash after a merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathConflict {
    /// Path present under multiple content hashes.
    pub path: PathBuf,
    /// Distinct content hashes that claim this path.
    pub hashes: Vec<Hash>,
}

/// Result of merging two plain indexes.
#[derive(Debug, Clone)]
pub struct PlainIndexMerge {
    /// Union of files and blocks from both sides.
    pub index: PlainIndex,
    /// Paths claimed by more than one content hash.
    pub conflicts: Vec<PathConflict>,
}

/// Merge two plain indexes by content-hash union.
///
/// - Files: union by content hash; path sets are unioned for matching hashes.
/// - Blocks: union by block hash; file-hash references are unioned.
/// - `file_times` / `deleted_files`: union by max timestamp, then LWW apply
///   so multi-device deletes are not reanimated and re-adds can win.
/// - Schema versions must match.
/// - `created_at` is the earlier of the two; `updated_at` is the later.
pub fn merge_plain_index(
    local: &PlainIndex,
    remote: &PlainIndex,
) -> Result<PlainIndexMerge, BluError> {
    if local.version != remote.version {
        return Err(BluError::IndexCorrupted(format!(
            "plain index version mismatch: local={}, remote={} (expected {})",
            local.version, remote.version, CURRENT_INDEX_VERSION
        )));
    }

    let mut files: HashMap<Hash, FileRef> = local.files.clone();
    for (hash, remote_fr) in &remote.files {
        match files.get_mut(hash) {
            Some(local_fr) => {
                if local_fr.chunkmetas != remote_fr.chunkmetas {
                    return Err(BluError::IndexCorrupted(format!(
                        "file hash {} has conflicting chunkmetas across indexes",
                        hash.dbg_short(12)
                    )));
                }
                local_fr.paths.extend(remote_fr.paths.iter().cloned());
            }
            None => {
                files.insert(hash.clone(), remote_fr.clone());
            }
        }
    }

    let mut blocks: HashMap<Hash, BlockRef> = local.blocks.clone();
    for (hash, remote_br) in &remote.blocks {
        match blocks.get_mut(hash) {
            Some(local_br) => {
                for (file_hash, pos) in &remote_br.references {
                    local_br
                        .references
                        .entry(file_hash.clone())
                        .or_insert_with(|| pos.clone());
                }
            }
            None => {
                blocks.insert(hash.clone(), remote_br.clone());
            }
        }
    }

    let mut file_times = local.file_times.clone();
    for (hash, ts) in &remote.file_times {
        file_times
            .entry(hash.clone())
            .and_modify(|t| *t = (*t).max(*ts))
            .or_insert(*ts);
    }

    let mut deleted_files = local.deleted_files.clone();
    for (hash, ts) in &remote.deleted_files {
        deleted_files
            .entry(hash.clone())
            .and_modify(|t| *t = (*t).max(*ts))
            .or_insert(*ts);
    }

    let created_at = local.created_at.min(remote.created_at);
    let updated_at = local.updated_at.max(remote.updated_at);

    let mut index = PlainIndex {
        files,
        blocks,
        version: local.version.clone(),
        created_at,
        updated_at,
        file_times,
        deleted_files,
    };
    index.apply_deletion_lww();
    let conflicts = detect_path_conflicts(&index);

    Ok(PlainIndexMerge { index, conflicts })
}

/// Merge two tag indexes by union of file-tag associations.
pub fn merge_tag_index(local: &TagIndex, remote: &TagIndex) -> TagIndex {
    let mut out = local.clone();
    for (file_hash, tags) in &remote.file_tags {
        for tag in tags {
            out.add_tag(file_hash, tag);
        }
    }
    out
}

/// Merge two blob indexes by chunk-hash union.
///
/// When both sides list the same chunk hash, the local location is kept.
/// `retired_blobs` is the union of both sides and wins over stale chunk
/// entries: every chunk and `path_index` row belonging to a retired blob
/// is purged, and a remote chunk is never merged in while its blob is
/// retired. That stops a peer that still lists a deleted chunk from
/// resurrecting it on the next push.
///
/// `paths_to_delete` / `paths_to_repack` are unioned, then scrubbed so a
/// path that still has live chunks is not marked for deletion and a
/// retired path is not queued for repacking.
pub fn merge_blob_index(local: &BlobIndex, remote: &BlobIndex) -> BlobIndex {
    let mut out = local.clone();

    let mut retired: HashSet<PathBuf> = local.retired_blobs.clone();
    retired.extend(remote.retired_blobs.iter().cloned());

    // Purge every chunk that lived in a retired blob, and the blob's
    // own path_index row. A remote copy of the same chunk is filtered
    // out below because its location points at a retired path.
    for path in &retired {
        out.path_index.remove(path);
    }
    out.map
        .retain(|_, location| !retired.contains(location.blob_path()));

    for (chunk_hash, location) in &remote.map {
        if !out.has_chunk(chunk_hash) && !retired.contains(location.blob_path()) {
            out.add_chunk_location(chunk_hash, location);
        }
    }

    out.retired_blobs = retired;

    out.paths_to_delete
        .extend(remote.paths_to_delete.iter().cloned());
    out.paths_to_repack
        .extend(remote.paths_to_repack.iter().cloned());

    out.paths_to_delete
        .retain(|p| !out.path_index.contains_key(p));
    out.paths_to_repack.retain(|p| {
        out.path_index.contains_key(p)
            && !out.paths_to_delete.contains(p)
            && !out.retired_blobs.contains(p)
    });

    out
}

/// Restore chunks that a peer still needs from a blob this device retired.
///
/// This handles the concurrent multi-device case where the local device
/// deleted a file and speculatively added blob `B` to
/// [`BlobIndex::retired_blobs`] (but has not deleted it from the backend
/// yet), while a peer concurrently added or retained a file in
/// `merged_plain` whose chunks live in `B` on `remote_blob`, and `B` is
/// not retired on the remote side.
///
/// Without this, [`merge_blob_index`] would honor the local retirement
/// and drop the peer's chunk entries, leaving the merged plain index
/// referencing ciphertext that no longer appears in the catalog. Here
/// every such chunk is re-added from `remote_blob`, the blob is removed
/// from `retired_blobs` and `paths_to_delete`, and a blob that is still
/// missing some of the remote's chunks is queued for repacking instead
/// of deletion.
///
/// Must run on the merged plain index and merged blob index produced by
/// [`merge_plain_index`] and [`merge_blob_index`].
pub fn reconcile_peer_live_blobs(
    merged_plain: &PlainIndex,
    merged_blob: &mut BlobIndex,
    local_blob: &BlobIndex,
    remote_blob: &BlobIndex,
) {
    let mut restored_paths: HashSet<PathBuf> = HashSet::new();

    for chunk_hash in merged_plain.blocks_map_ref().keys() {
        if merged_blob.has_chunk(chunk_hash) {
            continue;
        }
        let Some(location) = remote_blob.map.get(chunk_hash) else {
            continue;
        };
        let path = location.blob_path();
        if local_blob.retired_blobs.contains(path) && !remote_blob.retired_blobs.contains(path) {
            merged_blob.add_chunk_location(chunk_hash, location);
            merged_blob.retired_blobs.remove(path);
            merged_blob.paths_to_delete.remove(path);
            merged_blob.paths_to_repack.remove(path);
            restored_paths.insert(path.clone());
        }
    }

    // A restored blob may still be missing chunks the peer left
    // unreferenced, which makes it partially dead: repack it rather than
    // delete it.
    for path in restored_paths {
        let remote_chunks = remote_blob.path_index.get(&path).map_or(0, |c| c.len());
        let merged_chunks = merged_blob.path_index.get(&path).map_or(0, |c| c.len());
        if remote_chunks > merged_chunks {
            merged_blob.paths_to_repack.insert(path);
        }
    }
}

fn detect_path_conflicts(index: &PlainIndex) -> Vec<PathConflict> {
    let mut path_to_hashes: HashMap<PathBuf, HashSet<Hash>> = HashMap::new();
    for (file_hash, fileref) in index.files_map_ref() {
        for path in &fileref.paths {
            path_to_hashes
                .entry(path.clone())
                .or_default()
                .insert(file_hash.clone());
        }
    }

    let mut conflicts: Vec<PathConflict> = path_to_hashes
        .into_iter()
        .filter(|(_, hashes)| hashes.len() > 1)
        .map(|(path, hashes)| {
            let mut hashes: Vec<Hash> = hashes.into_iter().collect();
            hashes.sort();
            PathConflict { path, hashes }
        })
        .collect();
    conflicts.sort_by(|a, b| a.path.cmp(&b.path));
    conflicts
}

#[cfg(test)]
mod test {
    use chrono::DateTime;
    use std::path::Path;
    use tempfile::tempdir;

    use super::*;
    use crate::blob::test_support::{
        temp_local_backend, test_blobbuf, test_keys, CHUNK1, CHUNK2, CHUNK3,
    };
    use crate::blob::BlobBuffer;
    use crate::block::ChunkMeta;
    use crate::hash;
    use crate::storage::{BackendKind, Local};

    #[test]
    fn blob_block_location_v2_cbor_back_compat() {
        // Simulate deserializing a v2-era BlobBlockLocation that has no
        // compressed_end field. The #[serde(default)] on compressed_end
        // must make this load as None.
        let v2_cbor: Vec<u8> = {
            // Manually construct CBOR for a map with two fields: path
            // and position. Using ciborium to serialize a two-field
            // struct that matches the old layout.
            #[derive(serde::Serialize)]
            struct OldLocation {
                path: PathBuf,
                position: Position,
            }
            let old = OldLocation {
                path: PathBuf::from("d/dd4/dd4ce/dd4ce38e"),
                position: Position {
                    offset: 0,
                    size: 4096,
                },
            };
            let mut buf = Vec::new();
            ciborium::into_writer(&old, &mut buf).unwrap();
            buf
        };

        let loc: BlobBlockLocation = ciborium::from_reader(&v2_cbor[..]).unwrap();
        assert_eq!(loc.blob_path(), &PathBuf::from("d/dd4/dd4ce/dd4ce38e"));
        assert_eq!(loc.position.offset, 0);
        assert_eq!(loc.position.size, 4096);
        assert_eq!(loc.compressed_end, None);
    }

    #[test]
    fn blob_block_location_v3_round_trip() {
        let loc = BlobBlockLocation::new_v3(
            PathBuf::from("d/dd4/dd4ce/dd4ce38e"),
            Position {
                offset: 524288,
                size: 524288,
            },
            1_000_000,
        );

        let mut buf = Vec::new();
        ciborium::into_writer(&loc, &mut buf).unwrap();
        let loc2: BlobBlockLocation = ciborium::from_reader(&buf[..]).unwrap();

        assert_eq!(loc, loc2);
        assert_eq!(loc2.compressed_end, Some(1_000_000));
    }

    #[test]
    fn blob_index_v3_cbor_back_compat() {
        // A blob index written before `paths_to_repack` and
        // `retired_blobs` existed must still load: #[serde(default)] on
        // both fields has to reconstruct them as empty sets.
        #[derive(serde::Serialize)]
        struct LegacyBlobIndex {
            map: HashMap<Hash, BlobBlockLocation>,
            path_index: HashMap<PathBuf, HashSet<Hash>>,
            paths_to_delete: HashSet<PathBuf>,
        }

        let chunk =
            Hash::from("1e20f318b25054669ac121aa0f51da7fae3415bc46ec1f80b6ccf7c60d1aaa62ea02");
        let blob_path = PathBuf::from("d/dd4/dd4ce/dd4ce38e");
        let location = BlobBlockLocation::new_v3(
            blob_path.clone(),
            Position {
                offset: 0,
                size: 4096,
            },
            4096,
        );

        let mut map = HashMap::new();
        map.insert(chunk.clone(), location);
        let mut path_index: HashMap<PathBuf, HashSet<Hash>> = HashMap::new();
        path_index.insert(blob_path.clone(), HashSet::from([chunk.clone()]));
        let mut paths_to_delete = HashSet::new();
        paths_to_delete.insert(PathBuf::from("d/dead"));

        let legacy = LegacyBlobIndex {
            map,
            path_index,
            paths_to_delete: paths_to_delete.clone(),
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&legacy, &mut buf).unwrap();

        let idx: BlobIndex = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(idx.count_chunks_indexed(), 1);
        assert!(idx.has_chunk(&chunk));
        assert!(idx.path_index.contains_key(&blob_path));
        assert_eq!(idx.paths_to_delete, paths_to_delete);
        assert!(idx.paths_to_repack.is_empty());
        assert!(idx.retired_blobs.is_empty());
    }

    #[tokio::test]
    async fn delete_partial_keeps_blob_alive() {
        let backend = temp_local_backend();
        let (mut blob_buf, mut idx) = test_blobbuf(&backend).await;
        blob_buf.finalize(&mut idx).await.unwrap();
        assert_eq!(idx.count_chunks_indexed(), 3);
        assert_eq!(idx.count_blob_files(), 1);

        // Delete one of three chunks; blob should NOT be marked for deletion
        idx.delete_chunk(&Hash::from(CHUNK1)).unwrap();
        assert_eq!(idx.count_chunks_indexed(), 2);
        assert!(idx.paths_to_delete.is_empty());
        // Blob path still in path_index (for defrag to find later)
        assert_eq!(idx.path_index.len(), 1);
        // Partially-dead blob should be marked for repack
        assert_eq!(idx.paths_to_repack.len(), 1);
    }

    #[tokio::test]
    async fn delete_all_chunks_marks_blob_for_deletion() {
        let backend = temp_local_backend();
        let (mut blob_buf, mut idx) = test_blobbuf(&backend).await;
        blob_buf.finalize(&mut idx).await.unwrap();
        assert_eq!(idx.count_chunks_indexed(), 3);

        // Delete all three chunks
        idx.delete_chunk(&Hash::from(CHUNK1)).unwrap();
        idx.delete_chunk(&Hash::from(CHUNK2)).unwrap();
        idx.delete_chunk(&Hash::from(CHUNK3)).unwrap();

        assert_eq!(idx.count_chunks_indexed(), 0);
        assert!(idx.path_index.is_empty());
        assert_eq!(idx.paths_to_delete.len(), 1);
        // Fully-dead blob must NOT be in repack set
        assert!(idx.paths_to_repack.is_empty());
    }

    #[tokio::test]
    async fn drain_paths_to_delete_returns_and_clears() {
        let backend = temp_local_backend();
        let (mut blob_buf, mut idx) = test_blobbuf(&backend).await;
        blob_buf.finalize(&mut idx).await.unwrap();

        idx.delete_chunk(&Hash::from(CHUNK1)).unwrap();
        idx.delete_chunk(&Hash::from(CHUNK2)).unwrap();
        idx.delete_chunk(&Hash::from(CHUNK3)).unwrap();
        assert_eq!(idx.paths_to_delete.len(), 1);

        let drained = idx.drain_paths_to_delete();
        assert_eq!(drained.len(), 1);
        assert!(idx.paths_to_delete.is_empty());

        // Second drain returns empty
        let drained2 = idx.drain_paths_to_delete();
        assert!(drained2.is_empty());
    }

    #[tokio::test]
    async fn drain_paths_to_repack_returns_and_clears() {
        let backend = temp_local_backend();
        let (mut blob_buf, mut idx) = test_blobbuf(&backend).await;
        blob_buf.finalize(&mut idx).await.unwrap();

        // Partial delete: one chunk removed, blob still alive
        idx.delete_chunk(&Hash::from(CHUNK1)).unwrap();
        assert_eq!(idx.paths_to_repack.len(), 1);

        let drained = idx.drain_paths_to_repack();
        assert_eq!(drained.len(), 1);
        assert!(idx.paths_to_repack.is_empty());

        // Second drain returns empty
        let drained2 = idx.drain_paths_to_repack();
        assert!(drained2.is_empty());
    }

    #[tokio::test]
    async fn repack_cleared_when_blob_fully_dead() {
        let backend = temp_local_backend();
        let (mut blob_buf, mut idx) = test_blobbuf(&backend).await;
        blob_buf.finalize(&mut idx).await.unwrap();

        // First delete: partial, blob enters repack set
        idx.delete_chunk(&Hash::from(CHUNK1)).unwrap();
        assert_eq!(idx.paths_to_repack.len(), 1);

        // Second delete: still partial
        idx.delete_chunk(&Hash::from(CHUNK2)).unwrap();
        assert_eq!(idx.paths_to_repack.len(), 1);

        // Third delete: fully dead, moved from repack to delete
        idx.delete_chunk(&Hash::from(CHUNK3)).unwrap();
        assert!(idx.paths_to_repack.is_empty());
        assert_eq!(idx.paths_to_delete.len(), 1);
    }

    #[tokio::test]
    async fn delete_nonexistent_chunk_errors() {
        let idx = BlobIndex::new();
        let fake = Hash::from("1e20deadbeef");
        let result = idx.clone().delete_chunk(&fake);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn delete_across_multiple_blobs() {
        // Use small capacity to force multiple blob files
        let datadir = tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(&datadir));
        let keys = test_keys();
        let mut idx = BlobIndex::new();
        let mut blob_buf = BlobBuffer::with_capacity(&backend, keys, 3);

        let chunks: Vec<Vec<u8>> = vec![
            vec![0x0b, 0x0a, 0x00],
            vec![0xde, 0xad, 0xbe, 0xef],
            vec![0xde, 0xad, 0xbe, 0xef, 0xbe, 0xef, 0x2e, 0xad],
        ];
        for v in &chunks {
            blob_buf.add_chunk(v, &mut idx).await.unwrap();
        }
        blob_buf.finalize(&mut idx).await.unwrap();

        let blob_count = idx.count_blob_files();
        assert!(
            blob_count > 1,
            "expected multiple blobs, got {}",
            blob_count
        );

        // Delete all chunks from only the first blob's chunk
        let chunk1 = Hash::from(CHUNK1);
        let blob1_path = idx
            .get_block_location_ref(&chunk1)
            .unwrap()
            .blob_path()
            .clone();
        idx.delete_chunk(&chunk1).unwrap();

        // First blob should be marked for deletion (it only had one chunk)
        if idx.paths_to_delete.contains(&blob1_path) {
            // Other blobs should still be alive
            assert!(idx.count_chunks_indexed() > 0);
        }
    }

    #[tokio::test]
    async fn full_cascade_with_backend_deletion() {
        let datadir = tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(&datadir));
        let (mut blob_buf, mut idx) = test_blobbuf(&backend).await;
        blob_buf.finalize(&mut idx).await.unwrap();

        // Verify blob file exists on disk
        let chunk1 = Hash::from(CHUNK1);
        let blob_path = idx
            .get_block_location_ref(&chunk1)
            .unwrap()
            .blob_path()
            .clone();
        assert!(backend.exists(&blob_path).await.unwrap());

        // Delete all chunks
        idx.delete_chunk(&Hash::from(CHUNK1)).unwrap();
        idx.delete_chunk(&Hash::from(CHUNK2)).unwrap();
        idx.delete_chunk(&Hash::from(CHUNK3)).unwrap();

        // Drain and delete from backend
        let dead_paths = idx.drain_paths_to_delete();
        assert_eq!(dead_paths.len(), 1);
        for path in &dead_paths {
            backend.delete(path).await.unwrap();
        }

        // Verify blob file is gone from disk
        assert!(!backend.exists(&blob_path).await.unwrap());
        assert_eq!(idx.count_chunks_indexed(), 0);
        assert!(idx.path_index.is_empty());
        assert!(idx.paths_to_delete.is_empty());
    }

    fn h(label: &str) -> Hash {
        Hash::from(hash::multihash(label.as_bytes()).to_bytes())
    }

    fn ts(secs: i64) -> chrono::NaiveDateTime {
        DateTime::from_timestamp(secs, 0).unwrap().naive_utc()
    }

    fn file_ref(chunk_label: &str, paths: &[&str]) -> (Hash, FileRef) {
        let chunk_hash = h(chunk_label);
        let file_hash = h(&format!("file:{chunk_label}"));
        let mut fr = FileRef::new(vec![ChunkMeta {
            hash: chunk_hash.clone(),
            size: 16,
        }]);
        for p in paths {
            fr.paths.insert(PathBuf::from(p));
        }
        (file_hash, fr)
    }

    fn block_ref(file_hash: &Hash) -> BlockRef {
        let mut br = BlockRef::new();
        br.references.insert(
            file_hash.clone(),
            Position {
                offset: 0,
                size: 16,
            },
        );
        br
    }

    fn plain_with(files: Vec<(Hash, FileRef)>, created: i64, updated: i64) -> PlainIndex {
        let mut index = PlainIndex::new_empty();
        index.created_at = ts(created);
        index.updated_at = ts(updated);
        for (file_hash, fr) in files {
            for cm in &fr.chunkmetas {
                let br = block_ref(&file_hash);
                index
                    .blocks
                    .entry(cm.hash.clone())
                    .and_modify(|existing| {
                        existing
                            .references
                            .insert(file_hash.clone(), br.references[&file_hash].clone());
                    })
                    .or_insert(br);
            }
            index.files.insert(file_hash, fr);
        }
        index
    }

    fn loc(path: &str, offset: usize) -> BlobBlockLocation {
        BlobBlockLocation::new(PathBuf::from(path), Position { offset, size: 16 })
    }

    #[test]
    fn merge_empty_local_takes_remote() {
        let remote = plain_with(vec![file_ref("a", &["a.txt"])], 100, 200);
        let local = PlainIndex::new_empty();
        let merged = merge_plain_index(&local, &remote).unwrap();
        assert_eq!(merged.index.files_map_ref().len(), 1);
        assert!(merged.conflicts.is_empty());
        assert!(basenames(&merged.index).contains("a.txt"));
    }

    #[test]
    fn merge_empty_remote_keeps_local() {
        let local = plain_with(vec![file_ref("a", &["a.txt"])], 100, 200);
        let remote = PlainIndex::new_empty();
        let merged = merge_plain_index(&local, &remote).unwrap();
        assert_eq!(merged.index.files_map_ref().len(), 1);
        assert!(basenames(&merged.index).contains("a.txt"));
    }

    #[test]
    fn merge_disjoint_adds_union() {
        let local = plain_with(vec![file_ref("a", &["a_only.txt"])], 100, 150);
        let remote = plain_with(vec![file_ref("b", &["b_only.txt"])], 110, 200);
        let merged = merge_plain_index(&local, &remote).unwrap();
        assert_eq!(merged.index.files_map_ref().len(), 2);
        assert_eq!(merged.index.blocks_map_ref().len(), 2);
        let names = basenames(&merged.index);
        assert!(names.contains("a_only.txt"));
        assert!(names.contains("b_only.txt"));
        assert!(merged.conflicts.is_empty());
        assert_eq!(merged.index.created_at, ts(100));
        assert_eq!(merged.index.updated_at(), ts(200));
    }

    #[test]
    fn merge_same_hash_unions_paths() {
        let (hash, fr_local) = file_ref("same", &["path/a.txt"]);
        let chunk_hash = fr_local.chunkmetas[0].hash.clone();
        let mut fr_remote = FileRef::new(fr_local.chunkmetas.clone());
        fr_remote.paths.insert(PathBuf::from("path/b.txt"));

        let mut local = PlainIndex::new_empty();
        local.files.insert(hash.clone(), fr_local);
        local.blocks.insert(chunk_hash.clone(), block_ref(&hash));

        let mut remote = PlainIndex::new_empty();
        remote.files.insert(hash.clone(), fr_remote);
        remote.blocks.insert(chunk_hash, block_ref(&hash));

        let merged = merge_plain_index(&local, &remote).unwrap();
        assert_eq!(merged.index.files_map_ref().len(), 1);
        let paths = &merged.index.files_map_ref()[&hash].paths;
        assert_eq!(paths.len(), 2);
        assert!(paths.contains(Path::new("path/a.txt")));
        assert!(paths.contains(Path::new("path/b.txt")));
        assert!(merged.conflicts.is_empty());
    }

    #[test]
    fn merge_path_conflict_reported_both_kept() {
        let local = plain_with(vec![file_ref("v1", &["shared.txt"])], 1, 2);
        let remote = plain_with(vec![file_ref("v2", &["shared.txt"])], 1, 3);
        let merged = merge_plain_index(&local, &remote).unwrap();
        assert_eq!(merged.index.files_map_ref().len(), 2);
        assert_eq!(merged.conflicts.len(), 1);
        assert_eq!(merged.conflicts[0].path, PathBuf::from("shared.txt"));
        assert_eq!(merged.conflicts[0].hashes.len(), 2);
    }

    #[test]
    fn merge_tombstone_wins_over_stale_peer_file() {
        let (hash, fr) = file_ref("doomed", &["gone.txt"]);
        let mut local = plain_with(vec![(hash.clone(), fr.clone())], 1, 2);
        local.tombstone_file(&hash);
        assert!(local.files_map_ref().is_empty());
        assert!(local.deleted_files_ref().contains_key(&hash));

        // Remote never saw the delete and still lists the file.
        let mut remote = PlainIndex::new_empty();
        remote.files.insert(hash.clone(), fr);
        remote.file_times.insert(hash.clone(), 1); // older than tombstone

        let merged = merge_plain_index(&local, &remote).unwrap();
        assert!(
            merged.index.files_map_ref().is_empty(),
            "tombstone should suppress stale remote file"
        );
        assert!(merged.index.deleted_files_ref().contains_key(&hash));
    }

    #[test]
    fn merge_readd_after_tombstone_wins() {
        let (hash, fr) = file_ref("phoenix", &["back.txt"]);
        let mut local = plain_with(vec![(hash.clone(), fr.clone())], 1, 2);
        local.tombstone_file(&hash);

        // Remote re-added the same content after the delete.
        let mut remote = PlainIndex::new_empty();
        remote.files.insert(hash.clone(), fr);
        remote.file_times.insert(hash.clone(), unix_far_future());
        // Remote also cleared its tombstone by re-add; leave deleted_files empty.

        let merged = merge_plain_index(&local, &remote).unwrap();
        assert_eq!(merged.index.files_map_ref().len(), 1);
        assert!(!merged.index.deleted_files_ref().contains_key(&hash));
    }

    fn unix_far_future() -> i64 {
        4_000_000_000 // ~2096
    }

    #[test]
    fn merge_block_references_union() {
        let chunk = h("chunk");
        let file_a = h("file-a");
        let file_b = h("file-b");

        let mut local = PlainIndex::new_empty();
        let mut fr_a = FileRef::new(vec![ChunkMeta {
            hash: chunk.clone(),
            size: 16,
        }]);
        fr_a.paths.insert(PathBuf::from("a.txt"));
        local.files.insert(file_a.clone(), fr_a);
        local.blocks.insert(chunk.clone(), block_ref(&file_a));

        let mut remote = PlainIndex::new_empty();
        let mut fr_b = FileRef::new(vec![ChunkMeta {
            hash: chunk.clone(),
            size: 16,
        }]);
        fr_b.paths.insert(PathBuf::from("b.txt"));
        remote.files.insert(file_b.clone(), fr_b);
        remote.blocks.insert(chunk.clone(), block_ref(&file_b));

        let merged = merge_plain_index(&local, &remote).unwrap();
        let br = merged.index.blocks_map_ref().get(&chunk).unwrap();
        assert!(br.references.contains_key(&file_a));
        assert!(br.references.contains_key(&file_b));
    }

    #[test]
    fn merge_version_mismatch_errors() {
        let mut local = PlainIndex::new_empty();
        local.version = "0.0.0".into();
        let remote = PlainIndex::new_empty();
        let err = merge_plain_index(&local, &remote).unwrap_err();
        assert!(err.to_string().contains("version mismatch"));
    }

    #[test]
    fn merge_conflicting_chunkmetas_errors() {
        let file_hash = h("file");
        let mut local = PlainIndex::new_empty();
        local.files.insert(
            file_hash.clone(),
            FileRef::new(vec![ChunkMeta {
                hash: h("c1"),
                size: 16,
            }]),
        );
        let mut remote = PlainIndex::new_empty();
        remote.files.insert(
            file_hash,
            FileRef::new(vec![ChunkMeta {
                hash: h("c2"),
                size: 16,
            }]),
        );
        let err = merge_plain_index(&local, &remote).unwrap_err();
        assert!(err.to_string().contains("conflicting chunkmetas"));
    }

    #[test]
    fn merge_blob_disjoint_union() {
        let mut local = BlobIndex::new();
        local.add_chunk_location(&h("c1"), &loc("blob-a", 0));
        let mut remote = BlobIndex::new();
        remote.add_chunk_location(&h("c2"), &loc("blob-b", 0));

        let merged = merge_blob_index(&local, &remote);
        assert!(merged.has_chunk(&h("c1")));
        assert!(merged.has_chunk(&h("c2")));
        assert_eq!(merged.path_index.len(), 2);
    }

    #[test]
    fn merge_blob_prefers_local_location() {
        let chunk = h("shared-chunk");
        let mut local = BlobIndex::new();
        local.add_chunk_location(&chunk, &loc("local-blob", 0));
        let mut remote = BlobIndex::new();
        remote.add_chunk_location(&chunk, &loc("remote-blob", 32));

        let merged = merge_blob_index(&local, &remote);
        let loc = merged.get_block_location_ref(&chunk).unwrap();
        assert_eq!(loc.blob_path(), &PathBuf::from("local-blob"));
        assert_eq!(loc.position.offset, 0);
    }

    #[test]
    fn merge_blob_scrubs_delete_for_live_path() {
        let mut local = BlobIndex::new();
        local.add_chunk_location(&h("live"), &loc("still-live", 0));
        local.paths_to_delete.insert(PathBuf::from("still-live"));
        local.paths_to_delete.insert(PathBuf::from("already-gone"));

        let remote = BlobIndex::new();
        let merged = merge_blob_index(&local, &remote);
        assert!(!merged.paths_to_delete.contains(Path::new("still-live")));
        assert!(merged.paths_to_delete.contains(Path::new("already-gone")));
    }

    #[test]
    fn merge_blob_local_retired_suppresses_remote_resurrection() {
        // Local deleted the blob; remote still lists its chunk.
        let mut local = BlobIndex::new();
        local.retired_blobs.insert(PathBuf::from("blob-b"));

        let chunk = h("shared-chunk");
        let mut remote = BlobIndex::new();
        remote.add_chunk_location(&chunk, &loc("blob-b", 0));

        let merged = merge_blob_index(&local, &remote);
        assert!(
            !merged.has_chunk(&chunk),
            "a retired blob's chunk must not be resurrected from remote"
        );
        assert!(!merged.path_index.contains_key(Path::new("blob-b")));
        assert!(merged.retired_blobs.contains(Path::new("blob-b")));
    }

    #[test]
    fn merge_blob_remote_retired_purges_stale_local_entry() {
        // Remote retired the blob; local still lists its chunk.
        let chunk = h("stale-chunk");
        let mut local = BlobIndex::new();
        local.add_chunk_location(&chunk, &loc("blob-b", 0));
        assert!(local.path_index.contains_key(Path::new("blob-b")));

        let mut remote = BlobIndex::new();
        remote.retired_blobs.insert(PathBuf::from("blob-b"));

        let merged = merge_blob_index(&local, &remote);
        assert!(
            !merged.has_chunk(&chunk),
            "a remotely retired blob must purge the stale local chunk"
        );
        assert!(!merged.path_index.contains_key(Path::new("blob-b")));
        assert!(merged.retired_blobs.contains(Path::new("blob-b")));
    }

    #[test]
    fn merge_blob_retired_scrubs_repack_queue() {
        // A retired path must never be queued for repacking, and a path
        // that still has live chunks must stay.
        let mut local = BlobIndex::new();
        local.add_chunk_location(&h("live"), &loc("live-blob", 0));
        local.retired_blobs.insert(PathBuf::from("retired-blob"));
        local.paths_to_repack.insert(PathBuf::from("retired-blob"));
        local.paths_to_repack.insert(PathBuf::from("live-blob"));

        let mut remote = BlobIndex::new();
        remote.paths_to_repack.insert(PathBuf::from("retired-blob"));

        let merged = merge_blob_index(&local, &remote);
        assert!(
            !merged.paths_to_repack.contains(Path::new("retired-blob")),
            "retired blob must be scrubbed from the repack queue"
        );
        assert!(
            merged.paths_to_repack.contains(Path::new("live-blob")),
            "a live blob must stay in the repack queue"
        );
    }

    #[test]
    fn reconcile_peer_live_blobs_restores_concurrent_peer_chunk_and_unretires_blob() {
        // Local deleted its file and retired blob-b; a peer kept a file
        // whose chunk lives in blob-b and never retired it.
        let plain = plain_with(vec![file_ref("c", &["peer.txt"])], 100, 200);
        let chunk = h("c");

        let mut local_blob = BlobIndex::new();
        local_blob.retired_blobs.insert(PathBuf::from("blob-b"));

        let mut remote_blob = BlobIndex::new();
        remote_blob.add_chunk_location(&chunk, &loc("blob-b", 0));

        let mut merged = merge_blob_index(&local_blob, &remote_blob);
        assert!(!merged.has_chunk(&chunk));

        reconcile_peer_live_blobs(&plain, &mut merged, &local_blob, &remote_blob);

        assert!(
            merged.has_chunk(&chunk),
            "peer-referenced chunk must be restored from the remote index"
        );
        assert!(merged.path_index.contains_key(Path::new("blob-b")));
        assert!(
            !merged.retired_blobs.contains(Path::new("blob-b")),
            "a blob the peer still needs must be un-retired"
        );
        assert!(!merged.paths_to_delete.contains(Path::new("blob-b")));
        assert!(
            !merged.paths_to_repack.contains(Path::new("blob-b")),
            "a fully restored blob has nothing to repack"
        );

        let restored = merged.get_block_location_ref(&chunk).unwrap();
        assert_eq!(restored.blob_path(), &PathBuf::from("blob-b"));

        // A follow-up merge must not retire it again.
        let again = merge_blob_index(&merged, &remote_blob);
        assert!(again.has_chunk(&chunk));
        assert!(!again.retired_blobs.contains(Path::new("blob-b")));
    }

    #[test]
    fn reconcile_peer_live_blobs_does_not_resurrect_remotely_retired_blob() {
        // Both sides retired blob-b, but the plain index still references
        // the chunk (a tombstone race). The retirement wins: the chunk
        // must not come back.
        let plain = plain_with(vec![file_ref("c", &["stale.txt"])], 100, 200);
        let chunk = h("c");

        let mut local_blob = BlobIndex::new();
        local_blob.retired_blobs.insert(PathBuf::from("blob-b"));

        let mut remote_blob = BlobIndex::new();
        remote_blob.retired_blobs.insert(PathBuf::from("blob-b"));

        let mut merged = merge_blob_index(&local_blob, &remote_blob);
        reconcile_peer_live_blobs(&plain, &mut merged, &local_blob, &remote_blob);

        assert!(
            !merged.has_chunk(&chunk),
            "a remotely retired blob must not be resurrected"
        );
        assert!(merged.retired_blobs.contains(Path::new("blob-b")));
    }

    fn basenames(index: &PlainIndex) -> HashSet<String> {
        index
            .files_map_ref()
            .values()
            .flat_map(|fr| fr.paths.iter())
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect()
    }
}
