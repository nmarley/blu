//! Catalog types and index union-merge for multi-device sync.
//!
//! `BlobIndex` maps unencrypted chunk hashes to the encrypted blob files
//! and positions within them; `BlobBlockLocation` is one such mapping.
//!
//! Content-addressed file and chunk maps are merged by hash. Same content
//! hash on both sides keeps both path sets. Path conflicts (one path mapped
//! to two content hashes) are reported but both FileRefs are retained.
//! Blob locations prefer the local entry when a chunk hash already exists.

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};

use serde::de::{self, Deserializer};
use serde::ser::{SerializeMap, SerializeSeq, SerializeTuple};
use serde::{Deserialize, Serialize, Serializer};

use crate::blob::format::{self, BlobHeader, TocEntry};
use crate::block::{BlockRef, FileRef, PlainIndex, CURRENT_INDEX_VERSION, MAX_CHUNK_SIZE};
use crate::compression::{compress, decompress};
use crate::error::BluError;
use crate::hash::Hash;
use crate::io::gen_std_enc_serde;
use crate::tag::TagIndex;

/// the default on-disk filename for the blob index
pub const BLOB_INDEX_FILENAME: &str = "blob_index.dat";

/// BlobBlockLocation is a path to a blob file plus one chunk's extent and
/// framing inside that blob's decrypted payload.
#[derive(Debug, PartialEq, Serialize, Deserialize, Clone, Eq)]
pub struct BlobBlockLocation {
    pub(crate) path: PathBuf,
    /// Offset of the stored chunk payload within the decrypted blob payload.
    pub payload_offset: u32,
    /// Stored payload length: raw bytes, or one complete zstd frame.
    pub stored_len: u32,
    /// Decompressed plaintext length.
    pub raw_len: u32,
    /// Chunk codec byte: `0x00` raw, `0x01` zstd.
    pub codec: u8,
}

impl BlobBlockLocation {
    /// Create a location from a blob path and the ToC entry it carries.
    pub fn new(path: PathBuf, entry: &TocEntry) -> Self {
        Self {
            path,
            payload_offset: entry.payload_offset,
            stored_len: entry.stored_len,
            raw_len: entry.raw_len,
            codec: entry.codec,
        }
    }

    /// Returns the path to the blob file containing this block.
    pub fn blob_path(&self) -> &PathBuf {
        &self.path
    }

    /// Rebuild the ToC entry this location describes for `chunk_hash`.
    pub fn to_toc_entry(&self, chunk_hash: Hash) -> TocEntry {
        TocEntry {
            chunk_hash,
            payload_offset: self.payload_offset,
            stored_len: self.stored_len,
            raw_len: self.raw_len,
            codec: self.codec,
        }
    }
}

// NOTE: path should not have .blu or .blu/data in it
// BlobBlockLocation {
//     path: "./.blu/data/9/93c/93c98/93c982e79bcd6d4b32c24af6c4b88c9f9483ab88363a7bd2ae5a1b6da83af1c9163696d946de18ee10510563d3d42e20c52d5b78044a08929ecd2d756d8816d0",
//     payload_offset: 524288,
//     stored_len: 524288,
//     raw_len: 1048576,
//     codec: 1,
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
    /// Blob path => the blob's plaintext header (`kek_version`,
    /// `wrapped_dek`, geometry). Mirrors the object header so a chunk read
    /// goes straight from catalog metadata to a segment range GET, with no
    /// byte-0 probe and no extra round trip.
    #[serde(default)]
    pub blob_headers: HashMap<PathBuf, BlobHeader>,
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
            blob_headers: HashMap::new(),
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
            self.blob_headers.remove(&blob_path);
            // No longer a repack candidate since it will be deleted.
            self.paths_to_repack.remove(&blob_path);
        } else {
            // Still has live chunks; mark for repacking.
            self.paths_to_repack.insert(blob_path);
        }
        Ok(())
    }

    /// Record a blob's plaintext header so catalog-only reads need no
    /// byte-0 probe.
    pub fn set_blob_header(&mut self, blob_path: PathBuf, header: BlobHeader) {
        self.blob_headers.insert(blob_path, header);
    }

    /// Look up a blob's mirrored header.
    pub fn get_blob_header(&self, blob_path: &Path) -> Option<&BlobHeader> {
        self.blob_headers.get(blob_path)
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
/// `blob_headers` follows the surviving live blobs only: a header is taken
/// from either side for a path that still has chunks, and dropped for any
/// retired or dead path.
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

    for (path, header) in &remote.blob_headers {
        out.blob_headers
            .entry(path.clone())
            .or_insert_with(|| header.clone());
    }
    out.blob_headers
        .retain(|path, _| !out.retired_blobs.contains(path) && out.path_index.contains_key(path));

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
            // The un-retired blob needs its header back, or a catalog-only
            // read has no geometry for it.
            if let Some(header) = remote_blob.blob_headers.get(path) {
                merged_blob
                    .blob_headers
                    .insert(path.clone(), header.clone());
            }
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

/// Wire schema version of a [`CatalogPack`].
pub const PACK_SCHEMA_VERSION: u16 = 1;

/// Length of a wrapped blob DEK: nonce (12) || ciphertext (32) || tag (16).
const WRAPPED_DEK_BYTES: usize = 60;

/// Upper bound on a catalog tag's encoded length in bytes.
const MAX_TAG_BYTES: usize = 128;

/// A borrowed hash that serializes only as a CBOR `bstr`.
struct HashBytes<'a>(&'a Hash);

impl Serialize for HashBytes<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0.as_bytes())
    }
}

/// A decoded CBOR `bstr`, kept separate from `Vec<u8>` so an array of
/// integers can never be accepted as a byte string.
struct CborBytes(Vec<u8>);

impl<'de> Deserialize<'de> for CborBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct BytesVisitor;

        impl<'de> de::Visitor<'de> for BytesVisitor {
            type Value = CborBytes;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a CBOR byte string")
            }

            fn visit_bytes<E: de::Error>(
                self,
                value: &[u8],
            ) -> std::result::Result<Self::Value, E> {
                Ok(CborBytes(value.to_vec()))
            }

            fn visit_byte_buf<E: de::Error>(
                self,
                value: Vec<u8>,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CborBytes(value))
            }
        }

        deserializer.deserialize_byte_buf(BytesVisitor)
    }
}

/// A list of hashes that serializes each element as a CBOR `bstr`.
struct HashList<'a>(&'a [Hash]);

impl Serialize for HashList<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for hash in self.0 {
            sequence.serialize_element(&HashBytes(hash))?;
        }
        sequence.end()
    }
}

fn exact_array<E: de::Error>(
    value: ciborium::Value,
    len: usize,
    what: &str,
) -> Result<Vec<ciborium::Value>, E> {
    let items = value
        .into_array()
        .map_err(|_| de::Error::custom(format!("{what} must be a CBOR array")))?;
    if items.len() != len {
        return Err(de::Error::custom(format!(
            "{what} must have exactly {len} elements"
        )));
    }
    Ok(items)
}

fn wire_bytes<E: de::Error>(value: ciborium::Value, what: &str) -> Result<Vec<u8>, E> {
    value
        .deserialized::<CborBytes>()
        .map(|bytes| bytes.0)
        .map_err(|_| de::Error::custom(format!("{what} must be a CBOR byte string")))
}

fn wire_hash<E: de::Error>(value: ciborium::Value, what: &str) -> Result<Hash, E> {
    Ok(Hash::from(wire_bytes::<E>(value, what)?))
}

/// A decoded CBOR map that rejects duplicate and unknown keys.
struct CborFields {
    entries: Vec<(String, ciborium::Value)>,
    used: Vec<bool>,
}

impl CborFields {
    fn from_value<E: de::Error>(value: ciborium::Value, what: &str) -> Result<Self, E> {
        let entries = match value {
            ciborium::Value::Map(entries) => entries,
            _ => return Err(de::Error::custom(format!("{what} must be a CBOR map"))),
        };
        let mut decoded = Vec::with_capacity(entries.len());
        for (key, value) in entries {
            let key = match key {
                ciborium::Value::Text(text) => text,
                _ => return Err(de::Error::custom(format!("{what} keys must be text"))),
            };
            decoded.push((key, value));
        }
        let used = vec![false; decoded.len()];
        Ok(Self {
            entries: decoded,
            used,
        })
    }

    fn take<E: de::Error>(&mut self, key: &str, what: &str) -> Result<Option<ciborium::Value>, E> {
        let mut found = None;
        for (index, (name, value)) in self.entries.iter().enumerate() {
            if name != key {
                continue;
            }
            if found.is_some() {
                return Err(de::Error::custom(format!("{what} repeats key {key:?}")));
            }
            self.used[index] = true;
            found = Some(value.clone());
        }
        Ok(found)
    }

    fn require<E: de::Error>(&mut self, key: &str, what: &str) -> Result<ciborium::Value, E> {
        self.take(key, what)?
            .ok_or_else(|| de::Error::custom(format!("{what} is missing key {key:?}")))
    }

    fn finish<E: de::Error>(self, what: &str) -> Result<(), E> {
        for (index, (name, _)) in self.entries.iter().enumerate() {
            if !self.used[index] {
                return Err(de::Error::custom(format!(
                    "{what} has unknown key {name:?}"
                )));
            }
        }
        Ok(())
    }
}

/// Hybrid logical clock timestamp: one totally ordered catalog fact stamp.
///
/// Ordering compares `timestamp_ms`, then `seq`, then `device_id` bytewise,
/// so every set of facts has exactly one winner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hlc {
    /// Wall-clock milliseconds observed by the writer.
    pub timestamp_ms: u64,
    /// Monotone counter within one millisecond.
    pub seq: u32,
    /// Writer identity, a random UUID generated per checkout.
    pub device_id: [u8; 16],
}

impl Serialize for Hlc {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut tuple = serializer.serialize_tuple(3)?;
        tuple.serialize_element(&self.timestamp_ms)?;
        tuple.serialize_element(&self.seq)?;
        tuple.serialize_element(&CborByteSlice(&self.device_id))?;
        tuple.end()
    }
}

impl<'de> Deserialize<'de> for Hlc {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = ciborium::Value::deserialize(deserializer)?;
        let items = exact_array::<D::Error>(value, 3, "Hlc")?;
        let mut items = items.into_iter();
        let timestamp_ms = items
            .next()
            .expect("exact_array guarantees three elements")
            .deserialized::<u64>()
            .map_err(de::Error::custom)?;
        let seq = items
            .next()
            .expect("exact_array guarantees three elements")
            .deserialized::<u32>()
            .map_err(de::Error::custom)?;
        let device = wire_bytes::<D::Error>(
            items.next().expect("exact_array guarantees three elements"),
            "Hlc device_id",
        )?;
        let device_id: [u8; 16] = device
            .try_into()
            .map_err(|_| de::Error::custom("Hlc device_id must be exactly 16 bytes"))?;
        Ok(Hlc {
            timestamp_ms,
            seq,
            device_id,
        })
    }
}

/// A borrowed byte slice that serializes as a CBOR `bstr`.
struct CborByteSlice<'a>(&'a [u8]);

impl Serialize for CborByteSlice<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0)
    }
}

/// Advance an HLC by one tick, moving the timestamp forward instead of
/// wrapping `seq`.
fn tick(timestamp_ms: u64, seq: u32) -> (u64, u32) {
    match seq.checked_add(1) {
        Some(seq) => (timestamp_ms, seq),
        None => (timestamp_ms.saturating_add(1), 0),
    }
}

/// The local hybrid logical clock state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HlcClock {
    last: Hlc,
}

impl HlcClock {
    /// Create a clock for `device_id`, starting at timestamp and seq zero.
    pub fn new(device_id: [u8; 16]) -> Self {
        Self {
            last: Hlc {
                timestamp_ms: 0,
                seq: 0,
                device_id,
            },
        }
    }

    /// Restore a clock from persisted state.
    pub fn from_state(last: Hlc) -> Self {
        Self { last }
    }

    /// The current clock state, suitable for persisting.
    pub fn state(&self) -> Hlc {
        self.last
    }

    /// The writer identity this clock stamps its facts with.
    pub fn device_id(&self) -> [u8; 16] {
        self.last.device_id
    }

    /// Advance the clock for a local write observed at `now_ms`.
    ///
    /// A `seq` overflow advances the timestamp by one and resets `seq`
    /// rather than wrapping.
    pub fn send(&mut self, now_ms: u64) -> Hlc {
        let timestamp_ms = now_ms.max(self.last.timestamp_ms);
        let seq = if timestamp_ms > self.last.timestamp_ms {
            0
        } else if self.last.seq < u32::MAX {
            self.last.seq + 1
        } else {
            return self.advance_overflow(timestamp_ms);
        };
        self.last = Hlc {
            timestamp_ms,
            seq,
            device_id: self.last.device_id,
        };
        self.last
    }

    /// Observe a remote stamp and advance local state above it.
    ///
    /// After this call every subsequent local fact sorts above every remote
    /// fact the device has already observed. The local `device_id` never
    /// changes.
    pub fn receive(&mut self, remote: Hlc) {
        let next = if remote.timestamp_ms > self.last.timestamp_ms {
            Some(tick(remote.timestamp_ms, remote.seq))
        } else if remote.timestamp_ms == self.last.timestamp_ms && remote.seq >= self.last.seq {
            Some(tick(self.last.timestamp_ms, remote.seq))
        } else {
            None
        };
        if let Some((timestamp_ms, seq)) = next {
            self.last = Hlc {
                timestamp_ms,
                seq,
                device_id: self.last.device_id,
            };
        }
    }

    fn advance_overflow(&mut self, timestamp_ms: u64) -> Hlc {
        self.last = Hlc {
            timestamp_ms: timestamp_ms.saturating_add(1),
            seq: 0,
            device_id: self.last.device_id,
        };
        self.last
    }
}

/// One chunk's extent and framing inside a blob payload.
///
/// Field for field the blob's [`TocEntry`], so a `BlobRecord` mirrors the
/// tail ToC without a separate lookup.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BlobChunkEntry {
    /// Blake3-256 multihash of the chunk's plaintext bytes.
    pub chunk_hash: Hash,
    /// Offset of the stored chunk payload within the decrypted payload.
    pub payload_offset: u32,
    /// Stored payload length: raw bytes, or one complete zstd frame.
    pub stored_len: u32,
    /// Decompressed plaintext length.
    pub raw_len: u32,
    /// Chunk codec byte: `0x00` raw, `0x01` zstd.
    pub codec: u8,
}

impl From<&TocEntry> for BlobChunkEntry {
    fn from(entry: &TocEntry) -> Self {
        Self {
            chunk_hash: entry.chunk_hash.clone(),
            payload_offset: entry.payload_offset,
            stored_len: entry.stored_len,
            raw_len: entry.raw_len,
            codec: entry.codec,
        }
    }
}

impl BlobChunkEntry {
    /// Rebuild the blob ToC entry this catalog entry mirrors.
    pub fn to_toc_entry(&self) -> TocEntry {
        TocEntry {
            chunk_hash: self.chunk_hash.clone(),
            payload_offset: self.payload_offset,
            stored_len: self.stored_len,
            raw_len: self.raw_len,
            codec: self.codec,
        }
    }
}

impl Serialize for BlobChunkEntry {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut tuple = serializer.serialize_tuple(5)?;
        tuple.serialize_element(&HashBytes(&self.chunk_hash))?;
        tuple.serialize_element(&self.payload_offset)?;
        tuple.serialize_element(&self.stored_len)?;
        tuple.serialize_element(&self.raw_len)?;
        tuple.serialize_element(&self.codec)?;
        tuple.end()
    }
}

impl<'de> Deserialize<'de> for BlobChunkEntry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = ciborium::Value::deserialize(deserializer)?;
        let items = exact_array::<D::Error>(value, 5, "BlobChunkEntry")?;
        let mut items = items.into_iter();
        let chunk_hash = wire_hash::<D::Error>(
            items.next().expect("exact_array guarantees five elements"),
            "BlobChunkEntry chunk_hash",
        )?;
        let payload_offset = items
            .next()
            .expect("exact_array guarantees five elements")
            .deserialized::<u32>()
            .map_err(de::Error::custom)?;
        let stored_len = items
            .next()
            .expect("exact_array guarantees five elements")
            .deserialized::<u32>()
            .map_err(de::Error::custom)?;
        let raw_len = items
            .next()
            .expect("exact_array guarantees five elements")
            .deserialized::<u32>()
            .map_err(de::Error::custom)?;
        let codec = items
            .next()
            .expect("exact_array guarantees five elements")
            .deserialized::<u8>()
            .map_err(de::Error::custom)?;
        Ok(BlobChunkEntry {
            chunk_hash,
            payload_offset,
            stored_len,
            raw_len,
            codec,
        })
    }
}

/// The catalog mirror of one sealed blob: geometry, wrapped DEK, and ToC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobRecord {
    /// Blake3-256 multihash of the encrypted blob object.
    pub blob_id: Hash,
    /// Which KEK version wrapped this blob's DEK.
    pub kek_version: u16,
    /// Wrapped DEK: nonce (12) || ciphertext (32) || tag (16).
    pub wrapped_dek: Vec<u8>,
    /// Segment size in bytes; always [`format::SEGMENT_SIZE`].
    pub segment_size: u32,
    /// Segment count, one of the ladder rungs.
    pub segment_count: u32,
    /// Chunk extents in payload order.
    pub chunks: Vec<BlobChunkEntry>,
    /// When the blob was sealed.
    pub created_hlc: Hlc,
}

impl BlobRecord {
    /// The blob header this record mirrors, for a header-free read.
    pub fn to_blob_header(&self) -> BlobHeader {
        BlobHeader {
            kek_version: self.kek_version,
            wrapped_dek: self.wrapped_dek.clone(),
            segment_size: self.segment_size,
            segment_count: self.segment_count,
        }
    }

    /// Build the catalog record for a freshly sealed blob.
    pub fn from_sealed(sealed: &crate::blob::SealedBlob, created_hlc: Hlc) -> Self {
        Self {
            blob_id: sealed.blob_hash.clone(),
            kek_version: sealed.header.kek_version,
            wrapped_dek: sealed.header.wrapped_dek.clone(),
            segment_size: sealed.header.segment_size,
            segment_count: sealed.header.segment_count,
            chunks: sealed.entries.iter().map(BlobChunkEntry::from).collect(),
            created_hlc,
        }
    }

    /// Reject a record that the blob format would refuse to read.
    ///
    /// The chunk list is re-encoded as a `BlobToc` and checked against every
    /// `BlobToc` invariant, so a record can never describe a blob that a v4
    /// reader would reject.
    pub fn validate(&self) -> Result<(), BluError> {
        if !self.blob_id.is_blake3_256() {
            return Err(BluError::IndexCorrupted(format!(
                "blob record id {} is not a Blake3-256 multihash",
                self.blob_id
            )));
        }
        if self.segment_size != format::SEGMENT_SIZE {
            return Err(BluError::IndexCorrupted(format!(
                "blob record segment_size is {} (v4 requires {})",
                self.segment_size,
                format::SEGMENT_SIZE
            )));
        }
        if !format::is_valid_ladder_count(self.segment_count) {
            return Err(BluError::IndexCorrupted(format!(
                "blob record segment_count {} is not a ladder rung ({:?})",
                self.segment_count,
                format::LADDER_SEGMENT_COUNTS
            )));
        }
        if self.wrapped_dek.len() != WRAPPED_DEK_BYTES {
            return Err(BluError::IndexCorrupted(format!(
                "blob record wrapped_dek is {} bytes (expected {})",
                self.wrapped_dek.len(),
                WRAPPED_DEK_BYTES
            )));
        }
        let entries: Vec<TocEntry> = self.chunks.iter().map(|c| c.to_toc_entry()).collect();
        let toc = format::BlobToc::new(entries);
        let toc_bytes = format::encode_toc_entries(&toc.entries, format::TOC_VERSION)?;
        format::validate_toc(
            &toc,
            format::payload_size(self.segment_count),
            toc_bytes.len(),
        )?;
        Ok(())
    }
}

impl Serialize for BlobRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(7))?;
        map.serialize_entry("blob_id", &HashBytes(&self.blob_id))?;
        map.serialize_entry("kek_version", &self.kek_version)?;
        map.serialize_entry("wrapped_dek", &CborByteSlice(&self.wrapped_dek))?;
        map.serialize_entry("segment_size", &self.segment_size)?;
        map.serialize_entry("segment_count", &self.segment_count)?;
        map.serialize_entry("chunks", &self.chunks)?;
        map.serialize_entry("created_hlc", &self.created_hlc)?;
        map.end()
    }
}

impl<'de> Deserialize<'de> for BlobRecord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = ciborium::Value::deserialize(deserializer)?;
        let mut fields = CborFields::from_value::<D::Error>(value, "BlobRecord")?;
        let blob_id = wire_hash::<D::Error>(
            fields.require("blob_id", "BlobRecord")?,
            "BlobRecord blob_id",
        )?;
        let kek_version = fields
            .require("kek_version", "BlobRecord")?
            .deserialized::<u16>()
            .map_err(de::Error::custom)?;
        let wrapped_dek = wire_bytes::<D::Error>(
            fields.require("wrapped_dek", "BlobRecord")?,
            "BlobRecord wrapped_dek",
        )?;
        let segment_size = fields
            .require("segment_size", "BlobRecord")?
            .deserialized::<u32>()
            .map_err(de::Error::custom)?;
        let segment_count = fields
            .require("segment_count", "BlobRecord")?
            .deserialized::<u32>()
            .map_err(de::Error::custom)?;
        let chunks = fields
            .require("chunks", "BlobRecord")?
            .deserialized::<Vec<BlobChunkEntry>>()
            .map_err(de::Error::custom)?;
        let created_hlc = fields
            .require("created_hlc", "BlobRecord")?
            .deserialized::<Hlc>()
            .map_err(de::Error::custom)?;
        fields.finish::<D::Error>("BlobRecord")?;
        Ok(BlobRecord {
            blob_id,
            kek_version,
            wrapped_dek,
            segment_size,
            segment_count,
            chunks,
            created_hlc,
        })
    }
}

/// One chunk of a file manifest: a hash and its plaintext length.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ChunkRef {
    /// Blake3-256 multihash of the chunk's plaintext bytes.
    pub chunk_hash: Hash,
    /// Plaintext length in bytes.
    pub raw_len: u32,
}

impl Serialize for ChunkRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut tuple = serializer.serialize_tuple(2)?;
        tuple.serialize_element(&HashBytes(&self.chunk_hash))?;
        tuple.serialize_element(&self.raw_len)?;
        tuple.end()
    }
}

impl<'de> Deserialize<'de> for ChunkRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = ciborium::Value::deserialize(deserializer)?;
        let items = exact_array::<D::Error>(value, 2, "ChunkRef")?;
        let mut items = items.into_iter();
        let chunk_hash = wire_hash::<D::Error>(
            items.next().expect("exact_array guarantees two elements"),
            "ChunkRef chunk_hash",
        )?;
        let raw_len = items
            .next()
            .expect("exact_array guarantees two elements")
            .deserialized::<u32>()
            .map_err(de::Error::custom)?;
        Ok(ChunkRef {
            chunk_hash,
            raw_len,
        })
    }
}

/// A file's chunk recipe, addressed by its own content-derived id.
///
/// `content_hash` and `total_size` describe the bytes; `chunks` describes how
/// this writer cut them. Two peers that cut the same bytes differently publish
/// the same `content_hash` and two different, non-conflicting manifests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileManifest {
    /// Blake3-256 multihash of the canonical manifest preimage.
    pub manifest_id: Hash,
    /// Blake3-256 multihash of the file's plaintext bytes.
    pub content_hash: Hash,
    /// Sum of `raw_len` over `chunks`.
    pub total_size: u64,
    /// Chunks in file order.
    pub chunks: Vec<ChunkRef>,
}

fn manifest_preimage(
    content_hash: &Hash,
    total_size: u64,
    chunks: &[ChunkRef],
) -> Result<Vec<u8>, BluError> {
    struct Preimage<'a> {
        content_hash: &'a Hash,
        total_size: u64,
        chunks: &'a [ChunkRef],
    }

    impl Serialize for Preimage<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
            let mut tuple = serializer.serialize_tuple(3)?;
            tuple.serialize_element(&HashBytes(self.content_hash))?;
            tuple.serialize_element(&self.total_size)?;
            tuple.serialize_element(self.chunks)?;
            tuple.end()
        }
    }

    let mut out = Vec::new();
    ciborium::into_writer(
        &Preimage {
            content_hash,
            total_size,
            chunks,
        },
        &mut out,
    )
    .map_err(|e| BluError::SerializationError(format!("encoding manifest preimage: {}", e)))?;
    Ok(out)
}

impl FileManifest {
    /// Compute the canonical `manifest_id` for a chunk recipe.
    pub fn compute_manifest_id(
        content_hash: &Hash,
        total_size: u64,
        chunks: &[ChunkRef],
    ) -> Result<Hash, BluError> {
        let preimage = manifest_preimage(content_hash, total_size, chunks)?;
        Ok(Hash::from(crate::hash::multihash(&preimage).to_bytes()))
    }

    /// Build and validate a manifest from a content hash and chunk recipe.
    pub fn new(content_hash: Hash, chunks: Vec<ChunkRef>) -> Result<Self, BluError> {
        let total_size = chunks
            .iter()
            .try_fold(0u64, |sum, chunk| sum.checked_add(chunk.raw_len as u64));
        let total_size = total_size.ok_or_else(|| {
            BluError::IndexCorrupted("file manifest chunk sizes overflow a u64".into())
        })?;
        let manifest_id = Self::compute_manifest_id(&content_hash, total_size, &chunks)?;
        let manifest = Self {
            manifest_id,
            content_hash,
            total_size,
            chunks,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    /// Reject a manifest whose fields disagree with each other.
    pub fn validate(&self) -> Result<(), BluError> {
        if !self.manifest_id.is_blake3_256() {
            return Err(BluError::IndexCorrupted(format!(
                "file manifest id {} is not a Blake3-256 multihash",
                self.manifest_id
            )));
        }
        if !self.content_hash.is_blake3_256() {
            return Err(BluError::IndexCorrupted(format!(
                "file manifest content hash {} is not a Blake3-256 multihash",
                self.content_hash
            )));
        }
        let mut total = 0u64;
        for chunk in &self.chunks {
            if !chunk.chunk_hash.is_blake3_256() {
                return Err(BluError::IndexCorrupted(format!(
                    "file manifest chunk hash {} is not a Blake3-256 multihash",
                    chunk.chunk_hash
                )));
            }
            if chunk.raw_len == 0 || chunk.raw_len as usize > MAX_CHUNK_SIZE {
                return Err(BluError::IndexCorrupted(format!(
                    "file manifest chunk raw_len {} is outside 1..={}",
                    chunk.raw_len, MAX_CHUNK_SIZE
                )));
            }
            total = total.checked_add(chunk.raw_len as u64).ok_or_else(|| {
                BluError::IndexCorrupted("file manifest chunk sizes overflow a u64".into())
            })?;
        }
        if total != self.total_size {
            return Err(BluError::IndexCorrupted(format!(
                "file manifest total_size is {} but its chunks sum to {}",
                self.total_size, total
            )));
        }
        if (self.total_size == 0) != self.chunks.is_empty() {
            return Err(BluError::IndexCorrupted(format!(
                "file manifest total_size {} disagrees with {} chunks",
                self.total_size,
                self.chunks.len()
            )));
        }
        let recomputed =
            Self::compute_manifest_id(&self.content_hash, self.total_size, &self.chunks)?;
        if recomputed != self.manifest_id {
            return Err(BluError::IndexCorrupted(format!(
                "file manifest id {} does not match its recomputed id {}",
                self.manifest_id, recomputed
            )));
        }
        Ok(())
    }
}

impl Serialize for FileManifest {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(4))?;
        map.serialize_entry("manifest_id", &HashBytes(&self.manifest_id))?;
        map.serialize_entry("content_hash", &HashBytes(&self.content_hash))?;
        map.serialize_entry("total_size", &self.total_size)?;
        map.serialize_entry("chunks", &self.chunks)?;
        map.end()
    }
}

impl<'de> Deserialize<'de> for FileManifest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = ciborium::Value::deserialize(deserializer)?;
        let mut fields = CborFields::from_value::<D::Error>(value, "FileManifest")?;
        let manifest_id = wire_hash::<D::Error>(
            fields.require("manifest_id", "FileManifest")?,
            "FileManifest manifest_id",
        )?;
        let content_hash = wire_hash::<D::Error>(
            fields.require("content_hash", "FileManifest")?,
            "FileManifest content_hash",
        )?;
        let total_size = fields
            .require("total_size", "FileManifest")?
            .deserialized::<u64>()
            .map_err(de::Error::custom)?;
        let chunks = fields
            .require("chunks", "FileManifest")?
            .deserialized::<Vec<ChunkRef>>()
            .map_err(de::Error::custom)?;
        fields.finish::<D::Error>("FileManifest")?;
        Ok(FileManifest {
            manifest_id,
            content_hash,
            total_size,
            chunks,
        })
    }
}

/// One catalog fact: a path, tag, or blob mutation stamped with an HLC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogOp {
    /// A path now resolves to a manifest.
    PutPath {
        /// Vault-relative path with `/` separators.
        path: String,
        /// Manifest the path currently uses.
        manifest_id: Hash,
        /// Content hash of the file at that path.
        content_hash: Hash,
        /// File size in bytes.
        size: u64,
        /// Fact timestamp.
        hlc: Hlc,
    },
    /// A path was removed, leaving a tombstone.
    DeletePath {
        /// Vault-relative path with `/` separators.
        path: String,
        /// Fact timestamp.
        hlc: Hlc,
    },
    /// A tag was added to or removed from a path.
    SetTag {
        /// Vault-relative path with `/` separators.
        path: String,
        /// Sanitized tag text.
        tag: String,
        /// `true` adds the tag, `false` removes it.
        present: bool,
        /// Fact timestamp.
        hlc: Hlc,
    },
    /// A blob became a garbage-collection candidate.
    RetireBlob {
        /// Blake3-256 multihash of the encrypted blob object.
        blob_id: Hash,
        /// Fact timestamp.
        hlc: Hlc,
        /// Wall-clock milliseconds when the blob was marked.
        retired_at_ms: u64,
    },
    /// A blob's backend object is gone; terminal.
    PurgeBlob {
        /// Blake3-256 multihash of the encrypted blob object.
        blob_id: Hash,
        /// Fact timestamp.
        hlc: Hlc,
    },
}

/// A borrowed catalog op body that serializes as its positional array.
struct CatalogOpBody<'a>(&'a CatalogOp);

impl Serialize for CatalogOpBody<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self.0 {
            CatalogOp::PutPath {
                path,
                manifest_id,
                content_hash,
                size,
                hlc,
            } => {
                let mut tuple = serializer.serialize_tuple(5)?;
                tuple.serialize_element(path)?;
                tuple.serialize_element(&HashBytes(manifest_id))?;
                tuple.serialize_element(&HashBytes(content_hash))?;
                tuple.serialize_element(size)?;
                tuple.serialize_element(hlc)?;
                tuple.end()
            }
            CatalogOp::DeletePath { path, hlc } => {
                let mut tuple = serializer.serialize_tuple(2)?;
                tuple.serialize_element(path)?;
                tuple.serialize_element(hlc)?;
                tuple.end()
            }
            CatalogOp::SetTag {
                path,
                tag,
                present,
                hlc,
            } => {
                let mut tuple = serializer.serialize_tuple(4)?;
                tuple.serialize_element(path)?;
                tuple.serialize_element(tag)?;
                tuple.serialize_element(present)?;
                tuple.serialize_element(hlc)?;
                tuple.end()
            }
            CatalogOp::RetireBlob {
                blob_id,
                hlc,
                retired_at_ms,
            } => {
                let mut tuple = serializer.serialize_tuple(3)?;
                tuple.serialize_element(&HashBytes(blob_id))?;
                tuple.serialize_element(hlc)?;
                tuple.serialize_element(retired_at_ms)?;
                tuple.end()
            }
            CatalogOp::PurgeBlob { blob_id, hlc } => {
                let mut tuple = serializer.serialize_tuple(2)?;
                tuple.serialize_element(&HashBytes(blob_id))?;
                tuple.serialize_element(hlc)?;
                tuple.end()
            }
        }
    }
}

impl Serialize for CatalogOp {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut tuple = serializer.serialize_tuple(2)?;
        tuple.serialize_element(&self.variant_tag())?;
        tuple.serialize_element(&CatalogOpBody(self))?;
        tuple.end()
    }
}

impl<'de> Deserialize<'de> for CatalogOp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = ciborium::Value::deserialize(deserializer)?;
        let items = exact_array::<D::Error>(value, 2, "CatalogOp")?;
        let mut items = items.into_iter();
        let tag = items
            .next()
            .expect("exact_array guarantees two elements")
            .deserialized::<u8>()
            .map_err(de::Error::custom)?;
        let body = items.next().expect("exact_array guarantees two elements");
        match tag {
            1 => {
                let body = exact_array::<D::Error>(body, 5, "PutPath")?;
                let mut body = body.into_iter();
                let path = body
                    .next()
                    .expect("exact_array guarantees five elements")
                    .deserialized::<String>()
                    .map_err(de::Error::custom)?;
                let manifest_id = wire_hash::<D::Error>(
                    body.next().expect("exact_array guarantees five elements"),
                    "PutPath manifest_id",
                )?;
                let content_hash = wire_hash::<D::Error>(
                    body.next().expect("exact_array guarantees five elements"),
                    "PutPath content_hash",
                )?;
                let size = body
                    .next()
                    .expect("exact_array guarantees five elements")
                    .deserialized::<u64>()
                    .map_err(de::Error::custom)?;
                let hlc = body
                    .next()
                    .expect("exact_array guarantees five elements")
                    .deserialized::<Hlc>()
                    .map_err(de::Error::custom)?;
                Ok(CatalogOp::PutPath {
                    path,
                    manifest_id,
                    content_hash,
                    size,
                    hlc,
                })
            }
            2 => {
                let body = exact_array::<D::Error>(body, 2, "DeletePath")?;
                let mut body = body.into_iter();
                let path = body
                    .next()
                    .expect("exact_array guarantees two elements")
                    .deserialized::<String>()
                    .map_err(de::Error::custom)?;
                let hlc = body
                    .next()
                    .expect("exact_array guarantees two elements")
                    .deserialized::<Hlc>()
                    .map_err(de::Error::custom)?;
                Ok(CatalogOp::DeletePath { path, hlc })
            }
            3 => {
                let body = exact_array::<D::Error>(body, 4, "SetTag")?;
                let mut body = body.into_iter();
                let path = body
                    .next()
                    .expect("exact_array guarantees four elements")
                    .deserialized::<String>()
                    .map_err(de::Error::custom)?;
                let tag = body
                    .next()
                    .expect("exact_array guarantees four elements")
                    .deserialized::<String>()
                    .map_err(de::Error::custom)?;
                let present = body
                    .next()
                    .expect("exact_array guarantees four elements")
                    .deserialized::<bool>()
                    .map_err(de::Error::custom)?;
                let hlc = body
                    .next()
                    .expect("exact_array guarantees four elements")
                    .deserialized::<Hlc>()
                    .map_err(de::Error::custom)?;
                Ok(CatalogOp::SetTag {
                    path,
                    tag,
                    present,
                    hlc,
                })
            }
            4 => {
                let body = exact_array::<D::Error>(body, 3, "RetireBlob")?;
                let mut body = body.into_iter();
                let blob_id = wire_hash::<D::Error>(
                    body.next().expect("exact_array guarantees three elements"),
                    "RetireBlob blob_id",
                )?;
                let hlc = body
                    .next()
                    .expect("exact_array guarantees three elements")
                    .deserialized::<Hlc>()
                    .map_err(de::Error::custom)?;
                let retired_at_ms = body
                    .next()
                    .expect("exact_array guarantees three elements")
                    .deserialized::<u64>()
                    .map_err(de::Error::custom)?;
                Ok(CatalogOp::RetireBlob {
                    blob_id,
                    hlc,
                    retired_at_ms,
                })
            }
            5 => {
                let body = exact_array::<D::Error>(body, 2, "PurgeBlob")?;
                let mut body = body.into_iter();
                let blob_id = wire_hash::<D::Error>(
                    body.next().expect("exact_array guarantees two elements"),
                    "PurgeBlob blob_id",
                )?;
                let hlc = body
                    .next()
                    .expect("exact_array guarantees two elements")
                    .deserialized::<Hlc>()
                    .map_err(de::Error::custom)?;
                Ok(CatalogOp::PurgeBlob { blob_id, hlc })
            }
            other => Err(de::Error::custom(format!(
                "unknown CatalogOp variant tag {other}"
            ))),
        }
    }
}

impl CatalogOp {
    /// The wire variant tag for this op.
    pub fn variant_tag(&self) -> u8 {
        match self {
            CatalogOp::PutPath { .. } => 1,
            CatalogOp::DeletePath { .. } => 2,
            CatalogOp::SetTag { .. } => 3,
            CatalogOp::RetireBlob { .. } => 4,
            CatalogOp::PurgeBlob { .. } => 5,
        }
    }

    /// The fact timestamp this op carries.
    pub fn hlc(&self) -> Hlc {
        match self {
            CatalogOp::PutPath { hlc, .. }
            | CatalogOp::DeletePath { hlc, .. }
            | CatalogOp::SetTag { hlc, .. }
            | CatalogOp::RetireBlob { hlc, .. }
            | CatalogOp::PurgeBlob { hlc, .. } => *hlc,
        }
    }

    /// Canonical writer ordering: `(hlc, variant_tag, primary_key, rest)`.
    ///
    /// The primary key is the path for the path ops (then the tag for
    /// `SetTag`) and the `blob_id` bytes for the blob ops, so every variant
    /// compares on fields it actually has.
    pub fn canonical_cmp(&self, other: &Self) -> Ordering {
        self.hlc()
            .cmp(&other.hlc())
            .then_with(|| self.variant_tag().cmp(&other.variant_tag()))
            .then_with(|| self.primary_key_cmp(other))
            .then_with(|| self.remaining_cmp(other))
    }

    fn primary_key_cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (CatalogOp::PutPath { path: a, .. }, CatalogOp::PutPath { path: b, .. })
            | (CatalogOp::DeletePath { path: a, .. }, CatalogOp::DeletePath { path: b, .. }) => {
                a.as_bytes().cmp(b.as_bytes())
            }
            (
                CatalogOp::SetTag {
                    path: a,
                    tag: tag_a,
                    ..
                },
                CatalogOp::SetTag {
                    path: b,
                    tag: tag_b,
                    ..
                },
            ) => a
                .as_bytes()
                .cmp(b.as_bytes())
                .then_with(|| tag_a.as_bytes().cmp(tag_b.as_bytes())),
            (
                CatalogOp::RetireBlob { blob_id: a, .. },
                CatalogOp::RetireBlob { blob_id: b, .. },
            )
            | (CatalogOp::PurgeBlob { blob_id: a, .. }, CatalogOp::PurgeBlob { blob_id: b, .. }) => {
                a.as_bytes().cmp(b.as_bytes())
            }
            _ => Ordering::Equal,
        }
    }

    fn remaining_cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (
                CatalogOp::PutPath {
                    manifest_id: a_manifest,
                    content_hash: a_content,
                    size: a_size,
                    ..
                },
                CatalogOp::PutPath {
                    manifest_id: b_manifest,
                    content_hash: b_content,
                    size: b_size,
                    ..
                },
            ) => a_manifest
                .as_bytes()
                .cmp(b_manifest.as_bytes())
                .then_with(|| a_content.as_bytes().cmp(b_content.as_bytes()))
                .then_with(|| a_size.cmp(b_size)),
            (CatalogOp::SetTag { present: a, .. }, CatalogOp::SetTag { present: b, .. }) => {
                a.cmp(b)
            }
            (
                CatalogOp::RetireBlob {
                    retired_at_ms: a, ..
                },
                CatalogOp::RetireBlob {
                    retired_at_ms: b, ..
                },
            ) => a.cmp(b),
            _ => Ordering::Equal,
        }
    }

    /// Reject an op whose paths, tags, or hashes are outside the contract.
    pub fn validate(&self) -> Result<(), BluError> {
        match self {
            CatalogOp::PutPath {
                path,
                manifest_id,
                content_hash,
                ..
            } => {
                validate_catalog_path(path)?;
                require_blake3_256(manifest_id, "PutPath manifest_id")?;
                require_blake3_256(content_hash, "PutPath content_hash")?;
            }
            CatalogOp::DeletePath { path, .. } => validate_catalog_path(path)?,
            CatalogOp::SetTag { path, tag, .. } => {
                validate_catalog_path(path)?;
                validate_catalog_tag(tag)?;
            }
            CatalogOp::RetireBlob { blob_id, .. } | CatalogOp::PurgeBlob { blob_id, .. } => {
                require_blake3_256(blob_id, "blob op blob_id")?;
            }
        }
        Ok(())
    }
}

fn require_blake3_256(hash: &Hash, what: &str) -> Result<(), BluError> {
    if hash.is_blake3_256() {
        Ok(())
    } else {
        Err(BluError::IndexCorrupted(format!(
            "{} {} is not a Blake3-256 multihash",
            what, hash
        )))
    }
}

/// Validate a vault-relative catalog path.
///
/// Rejects an empty path, leading or trailing `/`, empty segments, `.` or
/// `..` components, and embedded NUL bytes.
pub fn validate_catalog_path(path: &str) -> Result<(), BluError> {
    if path.is_empty() {
        return Err(BluError::IndexCorrupted("catalog path is empty".into()));
    }
    if path.contains('\0') {
        return Err(BluError::IndexCorrupted(format!(
            "catalog path contains a NUL byte: {path:?}"
        )));
    }
    if path.starts_with('/') {
        return Err(BluError::IndexCorrupted(format!(
            "catalog path is absolute: {path:?}"
        )));
    }
    if path.ends_with('/') {
        return Err(BluError::IndexCorrupted(format!(
            "catalog path has trailing separators: {path:?}"
        )));
    }
    for segment in path.split('/') {
        if segment.is_empty() {
            return Err(BluError::IndexCorrupted(format!(
                "catalog path has an empty segment: {path:?}"
            )));
        }
        if segment == "." || segment == ".." {
            return Err(BluError::IndexCorrupted(format!(
                "catalog path has a relative component: {path:?}"
            )));
        }
    }
    Ok(())
}

/// Validate a sanitized catalog tag.
///
/// Rejects an empty tag, a tag longer than 128 bytes, and any control
/// character.
pub fn validate_catalog_tag(tag: &str) -> Result<(), BluError> {
    if tag.is_empty() {
        return Err(BluError::IndexCorrupted("catalog tag is empty".into()));
    }
    if tag.len() > MAX_TAG_BYTES {
        return Err(BluError::IndexCorrupted(format!(
            "catalog tag is {} bytes (limit {})",
            tag.len(),
            MAX_TAG_BYTES
        )));
    }
    if let Some(bad) = tag.chars().find(|c| c.is_control()) {
        return Err(BluError::IndexCorrupted(format!(
            "catalog tag contains control character {:?}",
            bad
        )));
    }
    Ok(())
}

/// One immutable delta pack of primary catalog facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogPack {
    /// Catalog schema version; always [`PACK_SCHEMA_VERSION`].
    pub schema_version: u16,
    /// Pack tier: 0 for a writer delta, `n + 1` for compaction output.
    pub tier: u8,
    /// When the pack was sealed.
    pub created_hlc: Hlc,
    /// Every pack id this pack supersedes, transitively.
    pub covered_ids: Vec<Hash>,
    /// Blob records introduced by the pack.
    pub blobs: Vec<BlobRecord>,
    /// File manifests introduced by the pack.
    pub manifests: Vec<FileManifest>,
    /// Path, tag, and blob ops.
    pub ops: Vec<CatalogOp>,
}

impl CatalogPack {
    /// Sort the pack's lists into canonical writer order.
    pub fn canonicalize(&mut self) {
        self.covered_ids
            .sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        self.covered_ids.dedup();
        self.blobs
            .sort_by(|a, b| a.blob_id.as_bytes().cmp(b.blob_id.as_bytes()));
        self.manifests
            .sort_by(|a, b| a.manifest_id.as_bytes().cmp(b.manifest_id.as_bytes()));
        self.ops.sort_by(|a, b| a.canonical_cmp(b));
    }

    /// Reject a pack whose schema or contents are outside the contract.
    pub fn validate(&self) -> Result<(), BluError> {
        if self.schema_version != PACK_SCHEMA_VERSION {
            return Err(BluError::IndexCorrupted(format!(
                "catalog pack schema_version is {} (expected {})",
                self.schema_version, PACK_SCHEMA_VERSION
            )));
        }
        for id in &self.covered_ids {
            require_blake3_256(id, "covered_ids entry")?;
        }
        for blob in &self.blobs {
            blob.validate()?;
        }
        for manifest in &self.manifests {
            manifest.validate()?;
        }
        for op in &self.ops {
            op.validate()?;
        }
        Ok(())
    }
}

impl Serialize for CatalogPack {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(7))?;
        map.serialize_entry("schema_version", &self.schema_version)?;
        map.serialize_entry("tier", &self.tier)?;
        map.serialize_entry("created_hlc", &self.created_hlc)?;
        map.serialize_entry("covered_ids", &HashList(&self.covered_ids))?;
        map.serialize_entry("blobs", &self.blobs)?;
        map.serialize_entry("manifests", &self.manifests)?;
        map.serialize_entry("ops", &self.ops)?;
        map.end()
    }
}

impl<'de> Deserialize<'de> for CatalogPack {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = ciborium::Value::deserialize(deserializer)?;
        let mut fields = CborFields::from_value::<D::Error>(value, "CatalogPack")?;
        let schema_version = fields
            .require("schema_version", "CatalogPack")?
            .deserialized::<u16>()
            .map_err(de::Error::custom)?;
        let tier = fields
            .require("tier", "CatalogPack")?
            .deserialized::<u8>()
            .map_err(de::Error::custom)?;
        let created_hlc = fields
            .require("created_hlc", "CatalogPack")?
            .deserialized::<Hlc>()
            .map_err(de::Error::custom)?;
        let covered_values = fields
            .require("covered_ids", "CatalogPack")?
            .into_array()
            .map_err(|_| de::Error::custom("CatalogPack covered_ids must be a CBOR array"))?;
        let mut covered_ids = Vec::with_capacity(covered_values.len());
        for value in covered_values {
            covered_ids.push(wire_hash::<D::Error>(value, "covered_ids entry")?);
        }
        let blobs = fields
            .require("blobs", "CatalogPack")?
            .deserialized::<Vec<BlobRecord>>()
            .map_err(de::Error::custom)?;
        let manifests = fields
            .require("manifests", "CatalogPack")?
            .deserialized::<Vec<FileManifest>>()
            .map_err(de::Error::custom)?;
        let ops = fields
            .require("ops", "CatalogPack")?
            .deserialized::<Vec<CatalogOp>>()
            .map_err(de::Error::custom)?;
        fields.finish::<D::Error>("CatalogPack")?;
        Ok(CatalogPack {
            schema_version,
            tier,
            created_hlc,
            covered_ids,
            blobs,
            manifests,
            ops,
        })
    }
}

/// The winning fact for one path.
///
/// A tombstone is byte-identical regardless of replay order: when `deleted`
/// is true, `manifest_id` and `content_hash` are `None` and `size` is zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathState {
    /// Manifest the path currently uses, absent for a tombstone.
    pub manifest_id: Option<Hash>,
    /// Content hash of the file at the path, absent for a tombstone.
    pub content_hash: Option<Hash>,
    /// File size in bytes; zero for a tombstone.
    pub size: u64,
    /// Winning fact timestamp.
    pub hlc: Hlc,
    /// Whether the winning fact is a `DeletePath`.
    pub deleted: bool,
}

/// The winning tag fact for one `(path, tag)` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagState {
    /// Whether the tag is present.
    pub present: bool,
    /// Winning fact timestamp.
    pub hlc: Hlc,
}

/// One candidate blob location for a chunk, derived during materialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkLocation {
    /// Blob holding the chunk.
    pub blob_id: Hash,
    /// When that blob was sealed.
    pub blob_created_hlc: Hlc,
    /// Offset of the stored chunk payload within the decrypted payload.
    pub payload_offset: u32,
    /// Stored payload length.
    pub stored_len: u32,
    /// Decompressed plaintext length.
    pub raw_len: u32,
    /// Chunk codec byte.
    pub codec: u8,
}

impl ChunkLocation {
    /// Deterministic read preference: newest blob first, then lowest id.
    pub fn sort_key(&self) -> (Reverse<Hlc>, &[u8]) {
        (Reverse(self.blob_created_hlc), self.blob_id.as_bytes())
    }

    /// Rebuild the blob ToC entry for `chunk_hash` at this location.
    pub fn to_toc_entry(&self, chunk_hash: Hash) -> TocEntry {
        TocEntry {
            chunk_hash,
            payload_offset: self.payload_offset,
            stored_len: self.stored_len,
            raw_len: self.raw_len,
            codec: self.codec,
        }
    }
}

/// The winning retirement mark for one blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredBlobState {
    /// Earliest wall-clock mark, in milliseconds.
    pub retired_at_ms: u64,
    /// Winning fact timestamp.
    pub hlc: Hlc,
}

/// Local-only scan cache entry: machine-specific state, never in a pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalStatEntry {
    /// Modification time in nanoseconds since the Unix epoch.
    pub mtime_ns: i128,
    /// File size in bytes.
    pub size: u64,
    /// Content hash recorded when the file was last read.
    pub content_hash: Hash,
    /// Manifest recorded when the file was last read.
    pub manifest_id: Hash,
    /// Clock reading at the scan that produced this entry.
    pub scanned_hlc: Hlc,
}

/// Compare two path states by winning order, with a total tie-break.
fn path_state_order(a: &PathState, b: &PathState) -> Ordering {
    a.hlc
        .cmp(&b.hlc)
        .then_with(|| a.deleted.cmp(&b.deleted))
        .then_with(|| a.manifest_id.cmp(&b.manifest_id))
        .then_with(|| a.content_hash.cmp(&b.content_hash))
        .then_with(|| a.size.cmp(&b.size))
}

/// Compare two tag states by winning order, with a total tie-break.
fn tag_state_order(a: &TagState, b: &TagState) -> Ordering {
    a.hlc.cmp(&b.hlc).then_with(|| a.present.cmp(&b.present))
}

/// Compare two blob records by winning order, with a total tie-break.
fn blob_record_order(a: &BlobRecord, b: &BlobRecord) -> Ordering {
    a.created_hlc
        .cmp(&b.created_hlc)
        .then_with(|| a.kek_version.cmp(&b.kek_version))
        .then_with(|| a.blob_id.as_bytes().cmp(b.blob_id.as_bytes()))
        .then_with(|| a.segment_size.cmp(&b.segment_size))
        .then_with(|| a.segment_count.cmp(&b.segment_count))
        .then_with(|| a.wrapped_dek.cmp(&b.wrapped_dek))
        .then_with(|| a.chunks.cmp(&b.chunks))
}

/// Compare two manifests so a duplicate `manifest_id` resolves deterministically.
fn manifest_order(a: &FileManifest, b: &FileManifest) -> Ordering {
    a.content_hash
        .as_bytes()
        .cmp(b.content_hash.as_bytes())
        .then_with(|| a.total_size.cmp(&b.total_size))
        .then_with(|| a.chunks.cmp(&b.chunks))
        .then_with(|| a.manifest_id.as_bytes().cmp(b.manifest_id.as_bytes()))
}

/// Compare two retired states by winning order.
fn retired_state_order(a: &RetiredBlobState, b: &RetiredBlobState) -> Ordering {
    a.retired_at_ms
        .cmp(&b.retired_at_ms)
        .then_with(|| a.hlc.cmp(&b.hlc))
}

/// Resolve two path facts: the highest HLC wins.
pub fn merge_path_state(existing: Option<&PathState>, incoming: &PathState) -> PathState {
    match existing {
        None => incoming.clone(),
        Some(existing) => {
            if path_state_order(existing, incoming) == Ordering::Greater {
                existing.clone()
            } else {
                incoming.clone()
            }
        }
    }
}

/// Resolve two tag facts: the highest HLC wins, including removal.
pub fn merge_tag_state(existing: Option<&TagState>, incoming: &TagState) -> TagState {
    match existing {
        None => incoming.clone(),
        Some(existing) => {
            if tag_state_order(existing, incoming) == Ordering::Greater {
                existing.clone()
            } else {
                incoming.clone()
            }
        }
    }
}

/// Resolve two blob records: lower `created_hlc`, then lower `kek_version`.
pub fn merge_blob_record(existing: Option<&BlobRecord>, incoming: &BlobRecord) -> BlobRecord {
    match existing {
        None => incoming.clone(),
        Some(existing) => {
            if blob_record_order(existing, incoming) == Ordering::Less {
                existing.clone()
            } else {
                incoming.clone()
            }
        }
    }
}

/// Resolve two retirement marks: the earliest `retired_at_ms` wins.
pub fn merge_retired_state(
    existing: Option<&RetiredBlobState>,
    incoming: &RetiredBlobState,
) -> RetiredBlobState {
    match existing {
        None => incoming.clone(),
        Some(existing) => {
            if retired_state_order(existing, incoming) == Ordering::Less {
                existing.clone()
            } else {
                incoming.clone()
            }
        }
    }
}

/// Resolve two purge facts: the minimum HLC wins, and the result is terminal.
pub fn merge_purged_hlc(existing: Option<Hlc>, incoming: Hlc) -> Hlc {
    match existing {
        None => incoming,
        Some(existing) => existing.min(incoming),
    }
}

/// A byte-identical, order-independent view of materialized catalog state.
///
/// Every collection is a `BTreeMap` or `BTreeSet` so equality does not depend
/// on insertion order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogSnapshot {
    /// Blob records by id, purged blobs excluded.
    pub blobs: BTreeMap<Hash, BlobRecord>,
    /// Derived chunk locations by hash, newest blob first.
    pub chunk_locations: BTreeMap<Hash, Vec<ChunkLocation>>,
    /// File manifests by id.
    pub manifests: BTreeMap<Hash, FileManifest>,
    /// Winning path facts, tombstones included.
    pub paths: BTreeMap<String, PathState>,
    /// Winning tag facts by `(path, tag)`.
    pub tags: BTreeMap<(String, String), TagState>,
    /// Derived present tags as `(tag, path)`.
    pub tag_reverse: BTreeSet<(String, String)>,
    /// Winning retirement marks by blob id, purged blobs excluded.
    pub retired_blobs: BTreeMap<Hash, RetiredBlobState>,
    /// Purge confirmations by blob id.
    pub purged_blobs: BTreeMap<Hash, Hlc>,
}

/// Pure in-memory materialized catalog used to test and drive merge rules.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MaterializedCatalog {
    blobs: BTreeMap<Hash, BlobRecord>,
    chunk_locations: BTreeMap<Hash, Vec<ChunkLocation>>,
    manifests: BTreeMap<Hash, FileManifest>,
    paths: BTreeMap<String, PathState>,
    tags: BTreeMap<(String, String), TagState>,
    tag_reverse: BTreeSet<(String, String)>,
    retired_blobs: BTreeMap<Hash, RetiredBlobState>,
    purged_blobs: BTreeMap<Hash, Hlc>,
}

impl MaterializedCatalog {
    /// Create an empty materialized catalog.
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply one pack's facts with the monotone merge rules.
    ///
    /// The result depends only on the set of facts applied, never on pack
    /// order or duplicates.
    pub fn apply_pack(&mut self, pack: &CatalogPack) {
        for manifest in &pack.manifests {
            let replace = match self.manifests.get(&manifest.manifest_id) {
                Some(existing) => manifest_order(existing, manifest) == Ordering::Greater,
                None => true,
            };
            if replace {
                self.manifests
                    .insert(manifest.manifest_id.clone(), manifest.clone());
            }
        }
        for blob in &pack.blobs {
            if self.purged_blobs.contains_key(&blob.blob_id) {
                continue;
            }
            let merged = merge_blob_record(self.blobs.get(&blob.blob_id), blob);
            self.blobs.insert(blob.blob_id.clone(), merged);
        }
        for op in &pack.ops {
            match op {
                CatalogOp::PutPath {
                    path,
                    manifest_id,
                    content_hash,
                    size,
                    hlc,
                } => {
                    let incoming = PathState {
                        manifest_id: Some(manifest_id.clone()),
                        content_hash: Some(content_hash.clone()),
                        size: *size,
                        hlc: *hlc,
                        deleted: false,
                    };
                    let merged = merge_path_state(self.paths.get(path), &incoming);
                    self.paths.insert(path.clone(), merged);
                }
                CatalogOp::DeletePath { path, hlc } => {
                    let incoming = PathState {
                        manifest_id: None,
                        content_hash: None,
                        size: 0,
                        hlc: *hlc,
                        deleted: true,
                    };
                    let merged = merge_path_state(self.paths.get(path), &incoming);
                    self.paths.insert(path.clone(), merged);
                }
                CatalogOp::SetTag {
                    path,
                    tag,
                    present,
                    hlc,
                } => {
                    let key = (path.clone(), tag.clone());
                    let incoming = TagState {
                        present: *present,
                        hlc: *hlc,
                    };
                    let merged = merge_tag_state(self.tags.get(&key), &incoming);
                    self.tags.insert(key, merged);
                }
                CatalogOp::RetireBlob {
                    blob_id,
                    hlc,
                    retired_at_ms,
                } => {
                    if self.purged_blobs.contains_key(blob_id) {
                        continue;
                    }
                    let incoming = RetiredBlobState {
                        retired_at_ms: *retired_at_ms,
                        hlc: *hlc,
                    };
                    let merged = merge_retired_state(self.retired_blobs.get(blob_id), &incoming);
                    self.retired_blobs.insert(blob_id.clone(), merged);
                }
                CatalogOp::PurgeBlob { blob_id, hlc } => {
                    let merged = merge_purged_hlc(self.purged_blobs.get(blob_id).copied(), *hlc);
                    self.purged_blobs.insert(blob_id.clone(), merged);
                    self.blobs.remove(blob_id);
                    self.retired_blobs.remove(blob_id);
                }
            }
        }
        self.rebuild_derived();
    }

    /// Snapshot the current materialized state.
    pub fn snapshot(&self) -> CatalogSnapshot {
        CatalogSnapshot {
            blobs: self.blobs.clone(),
            chunk_locations: self.chunk_locations.clone(),
            manifests: self.manifests.clone(),
            paths: self.paths.clone(),
            tags: self.tags.clone(),
            tag_reverse: self.tag_reverse.clone(),
            retired_blobs: self.retired_blobs.clone(),
            purged_blobs: self.purged_blobs.clone(),
        }
    }

    /// The compacted pack contents: winning ops plus deduplicated records.
    ///
    /// Purged blobs contribute their `PurgeBlob` fact only; their
    /// `BlobRecord` and `RetireBlob` are dropped.
    pub fn to_compacted_parts(&self) -> (Vec<BlobRecord>, Vec<FileManifest>, Vec<CatalogOp>) {
        let mut blobs: Vec<BlobRecord> = self.blobs.values().cloned().collect();
        blobs.sort_by(|a, b| a.blob_id.as_bytes().cmp(b.blob_id.as_bytes()));

        let mut manifests: Vec<FileManifest> = self.manifests.values().cloned().collect();
        manifests.sort_by(|a, b| a.manifest_id.as_bytes().cmp(b.manifest_id.as_bytes()));

        let mut ops = Vec::new();
        for (path, state) in &self.paths {
            if state.deleted {
                ops.push(CatalogOp::DeletePath {
                    path: path.clone(),
                    hlc: state.hlc,
                });
                continue;
            }
            debug_assert!(
                state.manifest_id.is_some() && state.content_hash.is_some(),
                "a live path state always carries a manifest and content hash"
            );
            if let (Some(manifest_id), Some(content_hash)) =
                (state.manifest_id.clone(), state.content_hash.clone())
            {
                ops.push(CatalogOp::PutPath {
                    path: path.clone(),
                    manifest_id,
                    content_hash,
                    size: state.size,
                    hlc: state.hlc,
                });
            }
        }
        for ((path, tag), state) in &self.tags {
            ops.push(CatalogOp::SetTag {
                path: path.clone(),
                tag: tag.clone(),
                present: state.present,
                hlc: state.hlc,
            });
        }
        for (blob_id, state) in &self.retired_blobs {
            if self.purged_blobs.contains_key(blob_id) {
                continue;
            }
            ops.push(CatalogOp::RetireBlob {
                blob_id: blob_id.clone(),
                hlc: state.hlc,
                retired_at_ms: state.retired_at_ms,
            });
        }
        for (blob_id, hlc) in &self.purged_blobs {
            ops.push(CatalogOp::PurgeBlob {
                blob_id: blob_id.clone(),
                hlc: *hlc,
            });
        }
        ops.sort_by(|a, b| a.canonical_cmp(b));
        (blobs, manifests, ops)
    }

    fn rebuild_derived(&mut self) {
        self.chunk_locations.clear();
        for (blob_id, blob) in &self.blobs {
            if self.retired_blobs.contains_key(blob_id) || self.purged_blobs.contains_key(blob_id) {
                continue;
            }
            for chunk in &blob.chunks {
                self.chunk_locations
                    .entry(chunk.chunk_hash.clone())
                    .or_default()
                    .push(ChunkLocation {
                        blob_id: blob_id.clone(),
                        blob_created_hlc: blob.created_hlc,
                        payload_offset: chunk.payload_offset,
                        stored_len: chunk.stored_len,
                        raw_len: chunk.raw_len,
                        codec: chunk.codec,
                    });
            }
        }
        for locations in self.chunk_locations.values_mut() {
            locations.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        }
        self.tag_reverse = self
            .tags
            .iter()
            .filter(|(_, state)| state.present)
            .map(|((path, tag), _)| (tag.clone(), path.clone()))
            .collect();
    }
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
    use crate::io::Position;
    use crate::storage::{BackendKind, Local};

    #[test]
    fn blob_block_location_round_trips() {
        let entry = TocEntry {
            chunk_hash: Hash::from(
                "1e20f318b25054669ac121aa0f51da7fae3415bc46ec1f80b6ccf7c60d1aaa62ea02",
            ),
            payload_offset: 524_288,
            stored_len: 400_000,
            raw_len: 524_288,
            codec: 1,
        };
        let loc = BlobBlockLocation::new(PathBuf::from("d/dd4/dd4ce/dd4ce38e"), &entry);

        let mut buf = Vec::new();
        ciborium::into_writer(&loc, &mut buf).unwrap();
        let loc2: BlobBlockLocation = ciborium::from_reader(&buf[..]).unwrap();

        assert_eq!(loc, loc2);
        assert_eq!(loc2.blob_path(), &PathBuf::from("d/dd4/dd4ce/dd4ce38e"));
        assert_eq!(loc2.to_toc_entry(entry.chunk_hash.clone()), entry);
    }

    #[test]
    fn blob_index_round_trips_with_headers() {
        let blob_path = PathBuf::from("d/dd4/dd4ce/dd4ce38e");
        let chunk =
            Hash::from("1e20f318b25054669ac121aa0f51da7fae3415bc46ec1f80b6ccf7c60d1aaa62ea02");
        let entry = TocEntry {
            chunk_hash: chunk.clone(),
            payload_offset: 0,
            stored_len: 4096,
            raw_len: 4096,
            codec: 0,
        };

        let mut idx = BlobIndex::new();
        idx.add_chunk_location(&chunk, &BlobBlockLocation::new(blob_path.clone(), &entry));
        idx.set_blob_header(blob_path.clone(), test_header());

        let mut buf = Vec::new();
        ciborium::into_writer(&idx, &mut buf).unwrap();
        let idx2: BlobIndex = ciborium::from_reader(&buf[..]).unwrap();

        assert_eq!(idx2.count_chunks_indexed(), 1);
        assert_eq!(idx2.get_blob_header(&blob_path), Some(&test_header()));
    }

    #[test]
    fn blob_index_loads_without_a_header_map() {
        // A catalog written before `blob_headers` existed must still load:
        // #[serde(default)] reconstructs it empty rather than failing.
        #[derive(serde::Serialize)]
        struct LegacyBlobIndex {
            map: HashMap<Hash, BlobBlockLocation>,
            path_index: HashMap<PathBuf, HashSet<Hash>>,
            paths_to_delete: HashSet<PathBuf>,
        }

        let chunk =
            Hash::from("1e20f318b25054669ac121aa0f51da7fae3415bc46ec1f80b6ccf7c60d1aaa62ea02");
        let blob_path = PathBuf::from("d/dd4/dd4ce/dd4ce38e");
        let entry = TocEntry {
            chunk_hash: chunk.clone(),
            payload_offset: 0,
            stored_len: 4096,
            raw_len: 4096,
            codec: 0,
        };
        let location = BlobBlockLocation::new(blob_path.clone(), &entry);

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
        assert!(idx.blob_headers.is_empty());
    }

    fn test_header() -> BlobHeader {
        BlobHeader {
            kek_version: 0,
            wrapped_dek: vec![0xAA; 60],
            segment_size: crate::blob::format::SEGMENT_SIZE,
            segment_count: 16,
        }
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
        assert!(
            idx.blob_headers.is_empty(),
            "a retired blob's header must not survive"
        );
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
        let entry = TocEntry {
            chunk_hash: Hash::from(
                hash::multihash(format!("{path}:{offset}").as_bytes()).to_bytes(),
            ),
            payload_offset: offset as u32,
            stored_len: 16,
            raw_len: 16,
            codec: 0,
        };
        BlobBlockLocation::new(PathBuf::from(path), &entry)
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
        assert_eq!(loc.payload_offset, 0);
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

    #[test]
    fn merge_blob_index_carries_headers_for_live_blobs_only() {
        let mut local = BlobIndex::new();
        local.add_chunk_location(&h("c1"), &loc("blob-a", 0));
        local.set_blob_header(PathBuf::from("blob-a"), test_header());

        let mut remote = BlobIndex::new();
        remote.add_chunk_location(&h("c2"), &loc("blob-b", 0));
        remote.set_blob_header(PathBuf::from("blob-b"), test_header());
        remote.set_blob_header(PathBuf::from("blob-retired"), test_header());
        remote.retired_blobs.insert(PathBuf::from("blob-retired"));

        let merged = merge_blob_index(&local, &remote);
        assert_eq!(
            merged.get_blob_header(Path::new("blob-a")),
            Some(&test_header())
        );
        assert_eq!(
            merged.get_blob_header(Path::new("blob-b")),
            Some(&test_header())
        );
        assert_eq!(merged.get_blob_header(Path::new("blob-retired")), None);
    }

    #[test]
    fn reconcile_restores_the_header_of_an_un_retired_blob() {
        let plain = plain_with(vec![file_ref("c", &["peer.txt"])], 100, 200);
        let chunk = h("c");

        let mut local_blob = BlobIndex::new();
        local_blob.retired_blobs.insert(PathBuf::from("blob-b"));

        let mut remote_blob = BlobIndex::new();
        remote_blob.add_chunk_location(&chunk, &loc("blob-b", 0));
        remote_blob.set_blob_header(PathBuf::from("blob-b"), test_header());

        let mut merged = merge_blob_index(&local_blob, &remote_blob);
        assert_eq!(merged.get_blob_header(Path::new("blob-b")), None);

        reconcile_peer_live_blobs(&plain, &mut merged, &local_blob, &remote_blob);
        assert_eq!(
            merged.get_blob_header(Path::new("blob-b")),
            Some(&test_header()),
            "an un-retired blob needs its header back"
        );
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

#[cfg(test)]
mod v4_test {
    use serde::de::DeserializeOwned;

    use super::*;

    fn h(label: &str) -> Hash {
        Hash::from(crate::hash::multihash(label.as_bytes()).to_bytes())
    }

    fn device(tag: u8) -> [u8; 16] {
        [tag; 16]
    }

    fn hlc(timestamp_ms: u64, seq: u32, device_tag: u8) -> Hlc {
        Hlc {
            timestamp_ms,
            seq,
            device_id: device(device_tag),
        }
    }

    fn encode<T: Serialize>(value: &T) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(value, &mut out).unwrap();
        out
    }

    fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
        ciborium::from_reader(bytes).map_err(|e| e.to_string())
    }

    fn round_trip<T>(value: &T) -> T
    where
        T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let bytes = encode(value);
        let decoded: T = decode(&bytes).unwrap();
        assert_eq!(&decoded, value);
        decoded
    }

    fn entry(chunk: &str, offset: u32) -> BlobChunkEntry {
        BlobChunkEntry {
            chunk_hash: h(chunk),
            payload_offset: offset,
            stored_len: 100,
            raw_len: 100,
            codec: 0,
        }
    }

    fn blob(label: &str, created_hlc: Hlc, chunks: Vec<BlobChunkEntry>) -> BlobRecord {
        BlobRecord {
            blob_id: h(label),
            kek_version: 0,
            wrapped_dek: vec![0xAB; 60],
            segment_size: format::SEGMENT_SIZE,
            segment_count: 16,
            chunks,
            created_hlc,
        }
    }

    fn manifest(content: &str, chunks: &[(&str, u32)]) -> FileManifest {
        let refs = chunks
            .iter()
            .map(|(chunk, raw_len)| ChunkRef {
                chunk_hash: h(chunk),
                raw_len: *raw_len,
            })
            .collect();
        FileManifest::new(h(content), refs).unwrap()
    }

    fn sample_packs() -> Vec<CatalogPack> {
        let m1 = manifest("content-1", &[("chunk-1", 100), ("chunk-2", 100)]);
        let m2 = manifest("content-1", &[("chunk-5", 200)]);
        let m3 = manifest("content-2", &[("chunk-3", 100)]);
        let m4 = manifest("content-3", &[("chunk-4", 100)]);

        let blob_a = blob(
            "blob-a",
            hlc(10, 0, 1),
            vec![entry("chunk-1", 0), entry("chunk-2", 100)],
        );
        let blob_b = blob("blob-b", hlc(12, 0, 2), vec![entry("chunk-1", 0)]);
        let blob_c = blob("blob-c", hlc(15, 0, 3), vec![entry("chunk-3", 0)]);
        let blob_d = blob("blob-d", hlc(9, 0, 1), vec![entry("chunk-4", 0)]);
        let blob_e = blob("blob-e", hlc(8, 0, 4), vec![entry("chunk-1", 0)]);

        let pack1 = CatalogPack {
            schema_version: PACK_SCHEMA_VERSION,
            tier: 0,
            created_hlc: hlc(40, 0, 1),
            covered_ids: vec![],
            blobs: vec![blob_a],
            manifests: vec![m1.clone(), m2.clone()],
            ops: vec![
                CatalogOp::PutPath {
                    path: "a.txt".into(),
                    manifest_id: m1.manifest_id.clone(),
                    content_hash: m1.content_hash.clone(),
                    size: m1.total_size,
                    hlc: hlc(20, 0, 1),
                },
                CatalogOp::SetTag {
                    path: "a.txt".into(),
                    tag: "work".into(),
                    present: true,
                    hlc: hlc(21, 0, 1),
                },
            ],
        };

        let pack2 = CatalogPack {
            schema_version: PACK_SCHEMA_VERSION,
            tier: 0,
            created_hlc: hlc(41, 0, 2),
            covered_ids: vec![],
            blobs: vec![blob_b, blob_e],
            manifests: vec![m3.clone()],
            ops: vec![
                CatalogOp::PutPath {
                    path: "a.txt".into(),
                    manifest_id: m2.manifest_id.clone(),
                    content_hash: m2.content_hash.clone(),
                    size: m2.total_size,
                    hlc: hlc(25, 0, 2),
                },
                CatalogOp::PutPath {
                    path: "b.txt".into(),
                    manifest_id: m3.manifest_id.clone(),
                    content_hash: m3.content_hash.clone(),
                    size: m3.total_size,
                    hlc: hlc(22, 0, 2),
                },
                CatalogOp::SetTag {
                    path: "a.txt".into(),
                    tag: "work".into(),
                    present: false,
                    hlc: hlc(24, 0, 2),
                },
                CatalogOp::SetTag {
                    path: "b.txt".into(),
                    tag: "keep".into(),
                    present: true,
                    hlc: hlc(23, 0, 2),
                },
            ],
        };

        let pack3 = CatalogPack {
            schema_version: PACK_SCHEMA_VERSION,
            tier: 0,
            created_hlc: hlc(42, 0, 3),
            covered_ids: vec![],
            blobs: vec![blob_c],
            manifests: vec![],
            ops: vec![
                CatalogOp::RetireBlob {
                    blob_id: h("blob-a"),
                    hlc: hlc(30, 0, 1),
                    retired_at_ms: 1_000,
                },
                CatalogOp::RetireBlob {
                    blob_id: h("blob-a"),
                    hlc: hlc(28, 0, 2),
                    retired_at_ms: 500,
                },
                CatalogOp::DeletePath {
                    path: "a.txt".into(),
                    hlc: hlc(31, 0, 1),
                },
                CatalogOp::SetTag {
                    path: "a.txt".into(),
                    tag: "work".into(),
                    present: true,
                    hlc: hlc(29, 0, 3),
                },
                CatalogOp::PurgeBlob {
                    blob_id: h("blob-d"),
                    hlc: hlc(32, 0, 3),
                },
            ],
        };

        let pack4 = CatalogPack {
            schema_version: PACK_SCHEMA_VERSION,
            tier: 0,
            created_hlc: hlc(43, 0, 1),
            covered_ids: vec![],
            blobs: vec![blob_d],
            manifests: vec![m4],
            ops: vec![
                CatalogOp::RetireBlob {
                    blob_id: h("blob-d"),
                    hlc: hlc(27, 0, 1),
                    retired_at_ms: 200,
                },
                CatalogOp::PutPath {
                    path: "a.txt".into(),
                    manifest_id: m1.manifest_id.clone(),
                    content_hash: m1.content_hash.clone(),
                    size: m1.total_size,
                    hlc: hlc(35, 0, 1),
                },
                CatalogOp::SetTag {
                    path: "a.txt".into(),
                    tag: "work".into(),
                    present: false,
                    hlc: hlc(34, 0, 1),
                },
            ],
        };

        vec![pack1, pack2, pack3, pack4]
    }

    fn materialize(packs: &[CatalogPack]) -> MaterializedCatalog {
        let mut catalog = MaterializedCatalog::new();
        for pack in packs {
            catalog.apply_pack(pack);
        }
        catalog
    }

    fn shuffled<T: Clone>(items: &[T], seed: u64) -> Vec<T> {
        let mut out = items.to_vec();
        let mut state = seed;
        for index in (1..out.len()).rev() {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_402);
            let other = ((state >> 33) as usize) % (index + 1);
            out.swap(index, other);
        }
        out
    }

    #[test]
    fn hlc_send_local_ahead_resets_seq() {
        let mut clock = HlcClock::new(device(7));
        assert_eq!(clock.send(1_000), hlc(1_000, 0, 7));
        assert_eq!(clock.state(), hlc(1_000, 0, 7));
        assert_eq!(clock.send(1_001), hlc(1_001, 0, 7));
    }

    #[test]
    fn hlc_send_behind_last_advances_seq() {
        let mut clock = HlcClock::new(device(1));
        clock.send(1_000);
        assert_eq!(clock.send(900), hlc(1_000, 1, 1));
        assert_eq!(clock.send(900), hlc(1_000, 2, 1));
    }

    #[test]
    fn hlc_send_seq_overflow_advances_timestamp_without_wrapping() {
        let mut clock = HlcClock::from_state(Hlc {
            timestamp_ms: 5,
            seq: u32::MAX,
            device_id: device(2),
        });
        assert_eq!(clock.send(5), hlc(6, 0, 2));
        assert_eq!(clock.send(5), hlc(6, 1, 2));
    }

    #[test]
    fn hlc_receive_remote_ahead() {
        let mut clock = HlcClock::from_state(hlc(10, 3, 1));
        clock.receive(hlc(20, 7, 2));
        assert_eq!(clock.state(), hlc(20, 8, 1));
    }

    #[test]
    fn hlc_receive_equal_timestamp_higher_seq() {
        let mut clock = HlcClock::from_state(hlc(10, 3, 1));
        clock.receive(hlc(10, 5, 2));
        assert_eq!(clock.state(), hlc(10, 6, 1));
    }

    #[test]
    fn hlc_receive_equal_timestamp_equal_seq() {
        let mut clock = HlcClock::from_state(hlc(10, 3, 1));
        clock.receive(hlc(10, 3, 2));
        assert_eq!(clock.state(), hlc(10, 4, 1));
    }

    #[test]
    fn hlc_receive_equal_timestamp_lower_seq_unchanged() {
        let mut clock = HlcClock::from_state(hlc(10, 3, 1));
        clock.receive(hlc(10, 2, 2));
        assert_eq!(clock.state(), hlc(10, 3, 1));
    }

    #[test]
    fn hlc_receive_older_timestamp_unchanged() {
        let mut clock = HlcClock::from_state(hlc(10, 3, 1));
        clock.receive(hlc(9, 9, 2));
        assert_eq!(clock.state(), hlc(10, 3, 1));
    }

    #[test]
    fn hlc_receive_seq_overflow_advances_timestamp() {
        let mut clock = HlcClock::from_state(hlc(10, 3, 1));
        clock.receive(hlc(10, u32::MAX, 2));
        assert_eq!(clock.state(), hlc(11, 0, 1));

        let mut ahead = HlcClock::from_state(hlc(10, 3, 1));
        ahead.receive(hlc(20, u32::MAX, 2));
        assert_eq!(ahead.state(), hlc(21, 0, 1));
    }

    #[test]
    fn hlc_clock_keeps_its_device_id() {
        let mut clock = HlcClock::new(device(9));
        assert_eq!(clock.device_id(), device(9));
        clock.send(100);
        clock.receive(hlc(500, 4, 3));
        assert_eq!(clock.device_id(), device(9));
        assert_eq!(clock.state(), hlc(500, 5, 9));
    }

    #[test]
    fn hlc_cbor_is_a_three_element_array_with_a_bstr_device_id() {
        let stamp = hlc(42, 7, 3);
        let value: ciborium::Value = decode(&encode(&stamp)).unwrap();
        let items = value.as_array().unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(i128::from(items[0].as_integer().unwrap()), 42);
        assert_eq!(i128::from(items[1].as_integer().unwrap()), 7);
        assert_eq!(items[2].as_bytes().unwrap().len(), 16);
        round_trip(&stamp);
    }

    #[test]
    fn hlc_cbor_rejects_an_integer_device_id() {
        let bad = ciborium::Value::Array(vec![
            ciborium::Value::from(1u64),
            ciborium::Value::from(0u32),
            ciborium::Value::Array(vec![ciborium::Value::from(0u8); 16]),
        ]);
        assert!(decode::<Hlc>(&encode(&bad)).is_err());
    }

    #[test]
    fn hlc_cbor_rejects_wrong_arity_and_device_length() {
        let two = ciborium::Value::Array(vec![
            ciborium::Value::from(1u64),
            ciborium::Value::from(0u32),
        ]);
        assert!(decode::<Hlc>(&encode(&two)).is_err());

        let short_device = ciborium::Value::Array(vec![
            ciborium::Value::from(1u64),
            ciborium::Value::from(0u32),
            ciborium::Value::Bytes(vec![0u8; 15]),
        ]);
        assert!(decode::<Hlc>(&encode(&short_device)).is_err());
    }

    #[test]
    fn manifest_preimage_has_the_canonical_byte_layout() {
        let content = h("content");
        let chunk = h("chunk");
        let chunks = vec![ChunkRef {
            chunk_hash: chunk.clone(),
            raw_len: 3,
        }];

        let preimage = manifest_preimage(&content, 3, &chunks).unwrap();

        let mut expected = vec![0x83, 0x58, 0x22];
        expected.extend_from_slice(content.as_bytes());
        expected.push(0x03);
        expected.push(0x81);
        expected.push(0x82);
        expected.push(0x58);
        expected.push(0x22);
        expected.extend_from_slice(chunk.as_bytes());
        expected.push(0x03);

        assert_eq!(preimage, expected);
        let manifest = FileManifest::new(content.clone(), chunks).unwrap();
        assert_eq!(
            manifest.manifest_id,
            Hash::from(crate::hash::multihash(&expected).to_bytes())
        );
    }

    #[test]
    fn manifest_id_mismatch_is_rejected() {
        let mut manifest = self::manifest("content", &[("chunk", 4)]);
        manifest.manifest_id = h("other");
        let err = manifest.validate().unwrap_err().to_string();
        assert!(err.contains("does not match"), "{err}");
    }

    #[test]
    fn manifest_total_size_mismatch_is_rejected() {
        let mut manifest = self::manifest("content", &[("chunk", 4)]);
        manifest.total_size = 5;
        let err = manifest.validate().unwrap_err().to_string();
        assert!(err.contains("sum to"), "{err}");
    }

    #[test]
    fn empty_file_manifest_is_valid() {
        let manifest = FileManifest::new(h("empty-content"), Vec::new()).unwrap();
        assert_eq!(manifest.total_size, 0);
        assert!(manifest.chunks.is_empty());
        manifest.validate().unwrap();
    }

    #[test]
    fn non_empty_file_with_no_chunks_is_rejected() {
        let content = h("content");
        let manifest = FileManifest {
            manifest_id: FileManifest::compute_manifest_id(&content, 5, &[]).unwrap(),
            content_hash: content,
            total_size: 5,
            chunks: Vec::new(),
        };
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn two_chunkings_of_one_content_are_both_retained() {
        let first = manifest("same-content", &[("chunk-a", 100), ("chunk-b", 100)]);
        let second = manifest("same-content", &[("chunk-c", 200)]);
        assert_eq!(first.content_hash, second.content_hash);
        assert_ne!(first.manifest_id, second.manifest_id);
        first.validate().unwrap();
        second.validate().unwrap();

        let pack = CatalogPack {
            schema_version: PACK_SCHEMA_VERSION,
            tier: 0,
            created_hlc: hlc(1, 0, 1),
            covered_ids: vec![],
            blobs: vec![],
            manifests: vec![first.clone(), second.clone()],
            ops: vec![
                CatalogOp::PutPath {
                    path: "peer-a.txt".into(),
                    manifest_id: first.manifest_id.clone(),
                    content_hash: first.content_hash.clone(),
                    size: first.total_size,
                    hlc: hlc(2, 0, 1),
                },
                CatalogOp::PutPath {
                    path: "peer-b.txt".into(),
                    manifest_id: second.manifest_id.clone(),
                    content_hash: second.content_hash.clone(),
                    size: second.total_size,
                    hlc: hlc(2, 0, 2),
                },
            ],
        };
        let snapshot = materialize(&[pack]).snapshot();
        assert_eq!(snapshot.manifests.len(), 2);
        assert_eq!(snapshot.paths.len(), 2);
    }

    #[test]
    fn blob_record_round_trips_and_mirrors_its_header() {
        let record = blob(
            "blob",
            hlc(10, 0, 1),
            vec![entry("chunk-1", 0), entry("chunk-2", 100)],
        );
        record.validate().unwrap();
        round_trip(&record);

        let header = record.to_blob_header();
        assert_eq!(header.kek_version, record.kek_version);
        assert_eq!(header.wrapped_dek, record.wrapped_dek);
        assert_eq!(header.segment_size, record.segment_size);
        assert_eq!(header.segment_count, record.segment_count);
    }

    #[test]
    fn blob_record_from_sealed_mirrors_the_writer() {
        let header = BlobHeader {
            kek_version: 3,
            wrapped_dek: vec![0x11; 60],
            segment_size: format::SEGMENT_SIZE,
            segment_count: 16,
        };
        let sealed = crate::blob::SealedBlob {
            blob_hash: h("sealed"),
            header: header.clone(),
            entries: vec![TocEntry {
                chunk_hash: h("chunk-1"),
                payload_offset: 0,
                stored_len: 100,
                raw_len: 100,
                codec: 0,
            }],
            encrypted_bytes: Vec::new(),
        };
        let record = BlobRecord::from_sealed(&sealed, hlc(5, 0, 1));
        assert_eq!(record.blob_id, h("sealed"));
        assert_eq!(record.to_blob_header(), header);
        assert_eq!(record.chunks.len(), 1);
        record.validate().unwrap();
    }

    #[test]
    fn blob_record_rejects_bad_geometry() {
        let mut record = blob("blob", hlc(1, 0, 1), vec![entry("chunk-1", 0)]);
        record.segment_size = 4_096;
        assert!(record.validate().is_err());

        let mut record = blob("blob", hlc(1, 0, 1), vec![entry("chunk-1", 0)]);
        record.segment_count = 17;
        assert!(record.validate().is_err());

        let mut record = blob("blob", hlc(1, 0, 1), vec![entry("chunk-1", 0)]);
        record.wrapped_dek.truncate(59);
        assert!(record.validate().is_err());
    }

    #[test]
    fn blob_record_rejects_bad_chunk_entries() {
        let mut overlapping = blob("blob", hlc(1, 0, 1), vec![entry("chunk-1", 0)]);
        overlapping.chunks.push(entry("chunk-2", 50));
        assert!(overlapping.validate().is_err());

        let duplicate = blob(
            "blob",
            hlc(1, 0, 1),
            vec![entry("chunk-1", 0), entry("chunk-1", 100)],
        );
        assert!(duplicate.validate().is_err());

        let mut bad_codec = blob("blob", hlc(1, 0, 1), vec![entry("chunk-1", 0)]);
        bad_codec.chunks[0].codec = 2;
        assert!(bad_codec.validate().is_err());
    }

    #[test]
    fn catalog_ops_round_trip_and_use_the_documented_wire_layout() {
        let ops = [
            CatalogOp::PutPath {
                path: "dir/a.txt".into(),
                manifest_id: h("manifest"),
                content_hash: h("content"),
                size: 10,
                hlc: hlc(1, 0, 1),
            },
            CatalogOp::DeletePath {
                path: "dir/a.txt".into(),
                hlc: hlc(2, 0, 1),
            },
            CatalogOp::SetTag {
                path: "dir/a.txt".into(),
                tag: "work".into(),
                present: true,
                hlc: hlc(3, 0, 1),
            },
            CatalogOp::RetireBlob {
                blob_id: h("blob"),
                hlc: hlc(4, 0, 1),
                retired_at_ms: 99,
            },
            CatalogOp::PurgeBlob {
                blob_id: h("blob"),
                hlc: hlc(5, 0, 1),
            },
        ];
        let body_lengths = [5usize, 2, 4, 3, 2];

        for (op, body_len) in ops.iter().zip(body_lengths) {
            let value: ciborium::Value = decode(&encode(op)).unwrap();
            let outer = value.as_array().unwrap();
            assert_eq!(outer.len(), 2);
            assert_eq!(
                i128::from(outer[0].as_integer().unwrap()),
                op.variant_tag() as i128
            );
            let body = outer[1].as_array().unwrap();
            assert_eq!(body.len(), body_len);
            round_trip(op);
        }
    }

    #[test]
    fn catalog_ops_reject_unknown_tags_and_integer_hashes() {
        let unknown = ciborium::Value::Array(vec![
            ciborium::Value::from(9u8),
            ciborium::Value::Array(Vec::new()),
        ]);
        assert!(decode::<CatalogOp>(&encode(&unknown)).is_err());

        let integer_hash = ciborium::Value::Array(vec![
            ciborium::Value::from(1u8),
            ciborium::Value::Array(vec![
                ciborium::Value::Text("a.txt".into()),
                ciborium::Value::Array(vec![ciborium::Value::from(1u8); 34]),
                ciborium::Value::Array(vec![ciborium::Value::from(2u8); 34]),
                ciborium::Value::from(1u64),
                ciborium::Value::Array(vec![
                    ciborium::Value::from(1u64),
                    ciborium::Value::from(0u32),
                    ciborium::Value::Bytes(vec![0u8; 16]),
                ]),
            ]),
        ]);
        assert!(decode::<CatalogOp>(&encode(&integer_hash)).is_err());
    }

    #[test]
    fn catalog_path_validation_rejects_bad_shapes() {
        for bad in [
            "",
            "/abs",
            "trail/",
            "double//slash",
            "./dot",
            "a/../b",
            "nul\0byte",
        ] {
            assert!(
                validate_catalog_path(bad).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
        for good in ["a.txt", "dir/sub/a.txt", "a.b/c"] {
            validate_catalog_path(good).unwrap();
        }
    }

    #[test]
    fn catalog_tag_validation_rejects_bad_shapes() {
        assert!(validate_catalog_tag("").is_err());
        assert!(validate_catalog_tag(&"a".repeat(129)).is_err());
        assert!(validate_catalog_tag("bad\ntag").is_err());
        assert!(validate_catalog_tag("bad\ttag").is_err());
        validate_catalog_tag(&"a".repeat(128)).unwrap();
        validate_catalog_tag("work-item").unwrap();
    }

    #[test]
    fn catalog_op_validation_rejects_bad_hashes() {
        let op = CatalogOp::PutPath {
            path: "a.txt".into(),
            manifest_id: Hash::from(vec![1, 2, 3]),
            content_hash: h("content"),
            size: 1,
            hlc: hlc(1, 0, 1),
        };
        assert!(op.validate().is_err());

        let op = CatalogOp::PurgeBlob {
            blob_id: Hash::from(vec![0u8; 34]),
            hlc: hlc(1, 0, 1),
        };
        assert!(op.validate().is_err());
    }

    #[test]
    fn catalog_op_canonical_order_is_total_and_tie_broken() {
        let same_hlc = hlc(10, 0, 1);
        let put_low = CatalogOp::PutPath {
            path: "a.txt".into(),
            manifest_id: h("manifest-a"),
            content_hash: h("content"),
            size: 1,
            hlc: same_hlc,
        };
        let put_high = CatalogOp::PutPath {
            path: "a.txt".into(),
            manifest_id: h("manifest-b"),
            content_hash: h("content"),
            size: 1,
            hlc: same_hlc,
        };
        let delete = CatalogOp::DeletePath {
            path: "a.txt".into(),
            hlc: same_hlc,
        };

        assert_eq!(put_low.canonical_cmp(&put_low), Ordering::Equal);
        assert_eq!(put_low.canonical_cmp(&put_high), Ordering::Less);
        assert_eq!(put_high.canonical_cmp(&put_low), Ordering::Greater);
        assert_eq!(delete.canonical_cmp(&put_low), Ordering::Greater);

        let mut ops = [delete, put_high, put_low];
        ops.sort_by(|a, b| a.canonical_cmp(b));
        assert_eq!(ops[0].variant_tag(), 1);
        assert_eq!(ops[1].variant_tag(), 1);
        assert_eq!(ops[2].variant_tag(), 2);
    }

    #[test]
    fn catalog_pack_canonicalize_sorts_and_dedups() {
        let m_a = manifest("content-a", &[("chunk-a", 1)]);
        let m_b = manifest("content-b", &[("chunk-b", 1)]);
        let mut pack = CatalogPack {
            schema_version: PACK_SCHEMA_VERSION,
            tier: 0,
            created_hlc: hlc(1, 0, 1),
            covered_ids: vec![h("pack-b"), h("pack-a"), h("pack-a")],
            blobs: vec![
                blob("blob-z", hlc(1, 0, 1), vec![entry("chunk-a", 0)]),
                blob("blob-a", hlc(1, 0, 1), vec![entry("chunk-b", 0)]),
            ],
            manifests: vec![m_b.clone(), m_a.clone()],
            ops: vec![
                CatalogOp::DeletePath {
                    path: "z.txt".into(),
                    hlc: hlc(9, 0, 1),
                },
                CatalogOp::DeletePath {
                    path: "a.txt".into(),
                    hlc: hlc(2, 0, 1),
                },
            ],
        };
        pack.canonicalize();

        assert_eq!(pack.covered_ids.len(), 2);
        assert!(pack.covered_ids.contains(&h("pack-a")));
        assert!(pack.covered_ids.contains(&h("pack-b")));
        assert!(pack
            .covered_ids
            .windows(2)
            .all(|pair| pair[0].as_bytes() <= pair[1].as_bytes()));

        assert_eq!(pack.blobs.len(), 2);
        assert!(pack
            .blobs
            .windows(2)
            .all(|pair| pair[0].blob_id.as_bytes() <= pair[1].blob_id.as_bytes()));

        assert_eq!(pack.manifests.len(), 2);
        assert!(pack
            .manifests
            .windows(2)
            .all(|pair| pair[0].manifest_id.as_bytes() <= pair[1].manifest_id.as_bytes()));

        assert_eq!(pack.ops[0].hlc(), hlc(2, 0, 1));
        assert_eq!(pack.ops[1].hlc(), hlc(9, 0, 1));
    }

    #[test]
    fn catalog_pack_round_trips_and_validates() {
        let mut pack = sample_packs().remove(0);
        pack.canonicalize();
        pack.validate().unwrap();
        round_trip(&pack);
    }

    #[test]
    fn catalog_pack_rejects_bad_schema_and_bad_covered_ids() {
        let mut pack = sample_packs().remove(0);
        pack.schema_version = 2;
        assert!(pack.validate().is_err());

        let mut pack = sample_packs().remove(0);
        pack.covered_ids = vec![Hash::from(vec![0u8; 3])];
        assert!(pack.validate().is_err());
    }

    fn pack_entries(pack: &CatalogPack) -> Vec<(ciborium::Value, ciborium::Value)> {
        match decode::<ciborium::Value>(&encode(pack)).unwrap() {
            ciborium::Value::Map(entries) => entries,
            other => panic!("expected a CBOR map, got {other:?}"),
        }
    }

    fn decode_pack(
        entries: Vec<(ciborium::Value, ciborium::Value)>,
    ) -> Result<CatalogPack, String> {
        decode(&encode(&ciborium::Value::Map(entries)))
    }

    #[test]
    fn catalog_pack_rejects_strict_map_violations() {
        let pack = sample_packs().remove(0);

        let mut unknown = pack_entries(&pack);
        unknown.push((
            ciborium::Value::Text("bogus".into()),
            ciborium::Value::from(1u8),
        ));
        assert!(decode_pack(unknown).is_err());

        let mut missing = pack_entries(&pack);
        missing.retain(|(key, _)| key.as_text() != Some("schema_version"));
        assert!(decode_pack(missing).is_err());

        let mut duplicate = pack_entries(&pack);
        let first = duplicate[0].clone();
        duplicate.push(first);
        assert!(decode_pack(duplicate).is_err());

        let mut integer_ids = pack_entries(&pack);
        for (key, value) in &mut integer_ids {
            if key.as_text() == Some("covered_ids") {
                *value = ciborium::Value::Array(vec![ciborium::Value::from(1u8)]);
            }
        }
        assert!(decode_pack(integer_ids).is_err());
    }

    #[test]
    fn path_merge_prefers_the_highest_hlc_and_keeps_tombstones() {
        let older = PathState {
            manifest_id: Some(h("manifest-a")),
            content_hash: Some(h("content-a")),
            size: 10,
            hlc: hlc(1, 0, 1),
            deleted: false,
        };
        let newer = PathState {
            manifest_id: Some(h("manifest-b")),
            content_hash: Some(h("content-b")),
            size: 20,
            hlc: hlc(2, 0, 1),
            deleted: false,
        };
        assert_eq!(merge_path_state(Some(&older), &newer), newer);
        assert_eq!(merge_path_state(Some(&newer), &older), newer);

        let tombstone = PathState {
            manifest_id: None,
            content_hash: None,
            size: 0,
            hlc: newer.hlc,
            deleted: true,
        };
        let merged = merge_path_state(Some(&newer), &tombstone);
        assert!(merged.deleted);
        assert!(merged.manifest_id.is_none());
        assert!(merged.content_hash.is_none());
        assert_eq!(merged.size, 0);
        assert_eq!(merge_path_state(Some(&tombstone), &newer), merged);
    }

    #[test]
    fn tag_merge_prefers_the_highest_hlc_including_removal() {
        let present = TagState {
            present: true,
            hlc: hlc(1, 0, 1),
        };
        let removed = TagState {
            present: false,
            hlc: hlc(2, 0, 1),
        };
        assert_eq!(merge_tag_state(Some(&present), &removed), removed);
        assert_eq!(merge_tag_state(Some(&removed), &present), removed);

        let tie = TagState {
            present: true,
            hlc: removed.hlc,
        };
        assert_eq!(merge_tag_state(Some(&removed), &tie), tie);
        assert_eq!(merge_tag_state(Some(&tie), &removed), tie);
    }

    #[test]
    fn blob_merge_prefers_lower_created_hlc_then_lower_kek() {
        let older = blob("blob", hlc(1, 0, 1), vec![entry("chunk-a", 0)]);
        let mut newer = blob("blob", hlc(2, 0, 1), vec![entry("chunk-b", 0)]);
        assert_eq!(
            merge_blob_record(Some(&newer), &older).created_hlc,
            older.created_hlc
        );
        assert_eq!(
            merge_blob_record(Some(&older), &newer).created_hlc,
            older.created_hlc
        );

        newer.created_hlc = older.created_hlc;
        newer.kek_version = 5;
        assert_eq!(merge_blob_record(Some(&newer), &older).kek_version, 0);

        let mut twin = older.clone();
        twin.wrapped_dek = vec![0xCD; 60];
        assert_eq!(
            merge_blob_record(Some(&twin), &older),
            merge_blob_record(Some(&older), &twin)
        );
    }

    #[test]
    fn retired_merge_prefers_the_earliest_mark() {
        let late = RetiredBlobState {
            retired_at_ms: 1_000,
            hlc: hlc(1, 0, 1),
        };
        let early = RetiredBlobState {
            retired_at_ms: 500,
            hlc: hlc(2, 0, 1),
        };
        assert_eq!(merge_retired_state(Some(&late), &early), early);
        assert_eq!(merge_retired_state(Some(&early), &late), early);
    }

    #[test]
    fn purge_merge_keeps_the_minimum_hlc() {
        assert_eq!(merge_purged_hlc(None, hlc(5, 0, 1)), hlc(5, 0, 1));
        assert_eq!(
            merge_purged_hlc(Some(hlc(5, 0, 1)), hlc(3, 0, 1)),
            hlc(3, 0, 1)
        );
        assert_eq!(
            merge_purged_hlc(Some(hlc(3, 0, 1)), hlc(9, 0, 1)),
            hlc(3, 0, 1)
        );
    }

    #[test]
    fn retired_before_blob_removes_chunk_locations() {
        let retire = CatalogPack {
            schema_version: PACK_SCHEMA_VERSION,
            tier: 0,
            created_hlc: hlc(1, 0, 1),
            covered_ids: vec![],
            blobs: vec![],
            manifests: vec![],
            ops: vec![CatalogOp::RetireBlob {
                blob_id: h("blob"),
                hlc: hlc(2, 0, 1),
                retired_at_ms: 10,
            }],
        };
        let record = CatalogPack {
            schema_version: PACK_SCHEMA_VERSION,
            tier: 0,
            created_hlc: hlc(2, 0, 1),
            covered_ids: vec![],
            blobs: vec![blob("blob", hlc(1, 0, 1), vec![entry("chunk-a", 0)])],
            manifests: vec![],
            ops: vec![],
        };

        let snapshot = materialize(&[retire, record]).snapshot();
        assert!(snapshot.blobs.contains_key(&h("blob")));
        assert!(snapshot.retired_blobs.contains_key(&h("blob")));
        assert!(snapshot.chunk_locations.is_empty());
    }

    #[test]
    fn purge_is_terminal_regardless_of_arrival_order() {
        let purge = CatalogPack {
            schema_version: PACK_SCHEMA_VERSION,
            tier: 0,
            created_hlc: hlc(1, 0, 1),
            covered_ids: vec![],
            blobs: vec![],
            manifests: vec![],
            ops: vec![CatalogOp::PurgeBlob {
                blob_id: h("blob"),
                hlc: hlc(4, 0, 1),
            }],
        };
        let record_and_retire = CatalogPack {
            schema_version: PACK_SCHEMA_VERSION,
            tier: 0,
            created_hlc: hlc(2, 0, 1),
            covered_ids: vec![],
            blobs: vec![blob("blob", hlc(1, 0, 1), vec![entry("chunk-a", 0)])],
            manifests: vec![],
            ops: vec![CatalogOp::RetireBlob {
                blob_id: h("blob"),
                hlc: hlc(3, 0, 1),
                retired_at_ms: 10,
            }],
        };

        for order in [
            vec![purge.clone(), record_and_retire.clone()],
            vec![record_and_retire, purge],
        ] {
            let snapshot = materialize(&order).snapshot();
            assert!(snapshot.blobs.is_empty());
            assert!(snapshot.retired_blobs.is_empty());
            assert!(snapshot.purged_blobs.contains_key(&h("blob")));
            assert!(snapshot.chunk_locations.is_empty());
        }
    }

    #[test]
    fn compacted_parts_drop_purged_records_and_keep_the_purge() {
        let catalog = materialize(&sample_packs());
        let (blobs, manifests, ops) = catalog.to_compacted_parts();

        assert!(blobs_none(&blobs, "blob-d"));
        assert_eq!(manifests.len(), 4);
        assert!(manifests
            .iter()
            .any(|manifest| manifest.content_hash == h("content-3")));
        assert!(ops.iter().any(|op| matches!(
            op,
            CatalogOp::PurgeBlob { blob_id, .. } if *blob_id == h("blob-d")
        )));
        assert!(!ops.iter().any(|op| matches!(
            op,
            CatalogOp::RetireBlob { blob_id, .. } if *blob_id == h("blob-d")
        )));
    }

    #[test]
    fn shuffled_replay_and_compacted_replay_are_byte_identical() {
        let packs = sample_packs();
        let reference = materialize(&packs).snapshot();

        let final_state = &reference;
        assert_eq!(final_state.paths.len(), 2);
        let a = &final_state.paths["a.txt"];
        assert_eq!(a.hlc, hlc(35, 0, 1));
        assert!(!a.deleted);
        let b = &final_state.paths["b.txt"];
        assert_eq!(b.hlc, hlc(22, 0, 2));
        assert!(!b.deleted);

        assert!(!final_state.tags[&("a.txt".to_string(), "work".to_string())].present);
        assert!(final_state.tags[&("b.txt".to_string(), "keep".to_string())].present);
        assert_eq!(final_state.tag_reverse.len(), 1);
        assert!(final_state
            .tag_reverse
            .contains(&("keep".to_string(), "b.txt".to_string())));

        assert!(final_state.blobs.contains_key(&h("blob-a")));
        assert!(final_state.blobs.contains_key(&h("blob-b")));
        assert!(final_state.blobs.contains_key(&h("blob-c")));
        assert!(final_state.blobs.contains_key(&h("blob-e")));
        assert!(!final_state.blobs.contains_key(&h("blob-d")));
        assert_eq!(final_state.retired_blobs[&h("blob-a")].retired_at_ms, 500);
        assert!(!final_state.retired_blobs.contains_key(&h("blob-d")));
        assert_eq!(final_state.purged_blobs[&h("blob-d")], hlc(32, 0, 3));

        let chunk_one = &final_state.chunk_locations[&h("chunk-1")];
        assert_eq!(chunk_one.len(), 2);
        assert_eq!(chunk_one[0].blob_id, h("blob-b"));
        assert_eq!(chunk_one[1].blob_id, h("blob-e"));
        assert!(!final_state.chunk_locations.contains_key(&h("chunk-2")));
        assert_eq!(final_state.manifests.len(), 4);

        let mut duplicated = Vec::new();
        for pack in &packs {
            duplicated.push(pack.clone());
            duplicated.push(pack.clone());
        }

        for seed in 0..60u64 {
            let order = shuffled(&duplicated, seed + 1);
            assert_eq!(materialize(&order).snapshot(), reference, "seed {seed}");
        }

        let (blobs, manifests, ops) = materialize(&packs).to_compacted_parts();
        let mut compacted = CatalogPack {
            schema_version: PACK_SCHEMA_VERSION,
            tier: 1,
            created_hlc: hlc(100, 0, 9),
            covered_ids: vec![h("pack-1"), h("pack-2")],
            blobs,
            manifests,
            ops,
        };
        compacted.canonicalize();
        compacted.validate().unwrap();

        assert_eq!(
            materialize(std::slice::from_ref(&compacted)).snapshot(),
            reference
        );
        assert_eq!(
            materialize(&[compacted.clone(), compacted]).snapshot(),
            reference
        );
    }

    fn blobs_none(blobs: &[BlobRecord], label: &str) -> bool {
        !blobs.iter().any(|blob| blob.blob_id == h(label))
    }

    fn value_entries<T: Serialize>(value: &T) -> Vec<(ciborium::Value, ciborium::Value)> {
        match decode::<ciborium::Value>(&encode(value)).unwrap() {
            ciborium::Value::Map(entries) => entries,
            other => panic!("expected a CBOR map, got {other:?}"),
        }
    }

    fn set_field(
        entries: &mut [(ciborium::Value, ciborium::Value)],
        key: &str,
        replacement: ciborium::Value,
    ) {
        for (name, value) in entries {
            if name.as_text() == Some(key) {
                *value = replacement.clone();
            }
        }
    }

    #[test]
    fn blob_record_cbor_is_strict_about_bytes_and_keys() {
        let record = blob("blob", hlc(1, 0, 1), vec![entry("chunk-a", 0)]);
        round_trip(&record);

        let mut integer_id = value_entries(&record);
        set_field(
            &mut integer_id,
            "blob_id",
            ciborium::Value::Array(vec![ciborium::Value::from(1u8); 34]),
        );
        assert!(decode::<BlobRecord>(&encode(&ciborium::Value::Map(integer_id))).is_err());

        let mut integer_dek = value_entries(&record);
        set_field(
            &mut integer_dek,
            "wrapped_dek",
            ciborium::Value::Array(vec![ciborium::Value::from(2u8); 60]),
        );
        assert!(decode::<BlobRecord>(&encode(&ciborium::Value::Map(integer_dek))).is_err());

        let mut unknown = value_entries(&record);
        unknown.push((
            ciborium::Value::Text("bogus".into()),
            ciborium::Value::from(0u8),
        ));
        assert!(decode::<BlobRecord>(&encode(&ciborium::Value::Map(unknown))).is_err());

        let mut missing = value_entries(&record);
        missing.retain(|(key, _)| key.as_text() != Some("chunks"));
        assert!(decode::<BlobRecord>(&encode(&ciborium::Value::Map(missing))).is_err());

        let mut duplicate = value_entries(&record);
        let first = duplicate[0].clone();
        duplicate.push(first);
        assert!(decode::<BlobRecord>(&encode(&ciborium::Value::Map(duplicate))).is_err());
    }

    #[test]
    fn file_manifest_cbor_is_strict_about_bytes_and_keys() {
        let manifest = self::manifest("content", &[("chunk-a", 4)]);
        round_trip(&manifest);

        let mut integer_id = value_entries(&manifest);
        set_field(
            &mut integer_id,
            "manifest_id",
            ciborium::Value::Array(vec![ciborium::Value::from(3u8); 34]),
        );
        assert!(decode::<FileManifest>(&encode(&ciborium::Value::Map(integer_id))).is_err());

        let mut integer_content = value_entries(&manifest);
        set_field(
            &mut integer_content,
            "content_hash",
            ciborium::Value::Array(vec![ciborium::Value::from(4u8); 34]),
        );
        assert!(decode::<FileManifest>(&encode(&ciborium::Value::Map(integer_content))).is_err());

        let mut unknown = value_entries(&manifest);
        unknown.push((
            ciborium::Value::Text("bogus".into()),
            ciborium::Value::from(0u8),
        ));
        assert!(decode::<FileManifest>(&encode(&ciborium::Value::Map(unknown))).is_err());

        let mut missing = value_entries(&manifest);
        missing.retain(|(key, _)| key.as_text() != Some("total_size"));
        assert!(decode::<FileManifest>(&encode(&ciborium::Value::Map(missing))).is_err());

        let mut duplicate = value_entries(&manifest);
        let first = duplicate[0].clone();
        duplicate.push(first);
        assert!(decode::<FileManifest>(&encode(&ciborium::Value::Map(duplicate))).is_err());
    }
}
