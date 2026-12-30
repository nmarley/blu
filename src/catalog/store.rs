//! redb-backed local index store for `blu serve`.
//!
//! The local redb database is the working copy; encrypted CBOR on the
//! backend is the source of truth and the interchange format. redb
//! pages data in and out through the OS page cache, so the daemon does
//! not pin hundreds of megabytes of deserialized HashMaps in resident
//! memory.
//!
//! Eight tables map directly onto the existing index types:
//!
//! | Table | Key | Value | Source |
//! |-------|-----|-------|--------|
//! | `path_index` | relative path (`&str`) | file hash bytes (`&[u8]`) | `PlainIndex::build_path_index()` |
//! | `file_index` | file hash bytes (`&[u8]`) | `FileRef` CBOR (`&[u8]`) | `PlainIndex::files` |
//! | `blob_index` | chunk hash bytes (`&[u8]`) | `BlobBlockLocation` CBOR (`&[u8]`) | `BlobIndex::map` |
//! | `blob_headers` | blob path (`&str`) | `BlobHeader` CBOR (`&[u8]`) | `BlobIndex::blob_headers` |
//! | `tag_index` | tag string (`&str`) | `HashSet<Hash>` CBOR (`&[u8]`) | `TagIndex::tag_files` |
//! | `block_index` | chunk hash bytes (`&[u8]`) | `BlockRef` CBOR (`&[u8]`) | `PlainIndex::blocks` |
//! | `file_times` | file hash bytes (`&[u8]`) | Unix seconds (`i64`) | `PlainIndex::file_times` |
//! | `deleted_files` | file hash bytes (`&[u8]`) | Unix seconds (`i64`) | `PlainIndex::deleted_files` |
//!
//! The last two carry the last-write-wins ordering data for multi-device
//! merge. Keeping them in redb means a restart cannot resurrect a file
//! whose tombstone was never flushed, and a re-PUT after a DELETE can be
//! ordered strictly after the tombstone it supersedes.
//!
//! Values are CBOR-encoded via `EncryptedSerializable::serialize_bytes()`
//! / `deserialize_bytes()`. Keys use raw bytes (hash) or UTF-8 strings
//! (paths, tags) for efficient range scans and prefix queries.

use std::collections::{HashMap, HashSet};
use std::ops::Bound;
use std::path::{Path, PathBuf};

use chrono::Timelike;
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};

use crate::blob::format::BlobHeader;
use crate::block::BlockRef;
use crate::block::FileRef;
use crate::block::PlainIndex;
use crate::catalog::BlobBlockLocation;
use crate::catalog::BlobIndex;
use crate::error::BluError;
use crate::hash::Hash;
use crate::io::Position;
use crate::tag::TagIndex;

/// path -> file_hash. Keys are relative user paths (UTF-8).
const PATH_INDEX: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("path_index");

/// file_hash -> FileRef CBOR. Keys are raw multihash bytes.
const FILE_INDEX: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("file_index");

/// chunk_hash -> BlobBlockLocation CBOR. Keys are raw multihash bytes.
const BLOB_INDEX: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("blob_index");

/// blob path -> BlobHeader CBOR. Keys are relative blob paths (UTF-8).
///
/// Mirrors the plaintext header of every live blob so a chunk read needs
/// no byte-0 probe and no extra round trip.
const BLOB_HEADERS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("blob_headers");

/// tag -> file_hashes CBOR. Keys are sanitized tag strings (UTF-8).
const TAG_INDEX: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("tag_index");

/// chunk_hash -> BlockRef CBOR. Keys are raw multihash bytes.
///
/// Maps onto `PlainIndex::blocks` (chunk_hash -> file_hash ->
/// Position). Used by the delete cascade to find which files
/// reference a given chunk without scanning all FileRefs.
const BLOCK_INDEX: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("block_index");

/// file_hash -> last add/update time (Unix UTC seconds). Keys are raw
/// multihash bytes. Maps onto `PlainIndex::file_times` and feeds the
/// last-write-wins merge against [`DELETED_FILES`].
const FILE_TIMES: TableDefinition<'_, &[u8], i64> = TableDefinition::new("file_times");

/// file_hash -> delete time (Unix UTC seconds). Keys are raw multihash
/// bytes. Maps onto `PlainIndex::deleted_files`: a tombstone must outlive
/// a restart and a resync so a peer that still lists the file cannot
/// reanimate it.
const DELETED_FILES: TableDefinition<'_, &[u8], i64> = TableDefinition::new("deleted_files");

/// blob path -> (). Maps onto `BlobIndex::retired_blobs`: fully-dead
/// blob paths that were retired locally. Repopulated from the catalog on
/// every sync, and published with it so a peer cannot resurrect a chunk
/// in a blob this daemon has retired.
const RETIRED_BLOBS: TableDefinition<'_, &str, ()> = TableDefinition::new("retired_blobs");

/// blob path -> (). The local durable post-flush delete queue: blob
/// paths whose ciphertext must be removed from the backend once the
/// catalog that no longer references them has been published. Unlike
/// [`RETIRED_BLOBS`], this table is never cleared by a resync: it is
/// this daemon's own outstanding work, and it must survive a crash so
/// the delete is retried on the next flush.
const PENDING_DELETE_BLOBS: TableDefinition<'_, &str, ()> =
    TableDefinition::new("pending_delete_blobs");

/// redb database handle held by the serve daemon for the lifetime of
/// the process.
pub struct RedbStore {
    db: Database,
}

/// Statistics returned by [`RedbStore::delete_object_index`]. Useful
/// for logging and for the eventual `DeleteObject` response body.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DeleteStats {
    /// Number of BlockRef entries deleted because the file was their
    /// last remaining reference.
    pub blocks_removed: usize,
    /// Number of blob_index entries (chunk -> BlobBlockLocation)
    /// removed because their BlockRef became unreferenced.
    pub chunks_removed: usize,
    /// Number of tag_index entries updated to drop this file_hash,
    /// including entries that became empty and were deleted.
    pub tags_touched: usize,
    /// Blob file paths that became fully dead (no surviving chunks)
    /// as a result of this delete cascade. These are not deleted here:
    /// they are queued in `retired_blobs` and `pending_delete_blobs` so
    /// the ciphertext is only removed from the storage backend after the
    /// catalog that no longer references it has been published. Removing
    /// them earlier lets a concurrent peer or an unflushed delete pull
    /// live ciphertext out from under the catalog.
    pub blobs_dead: Vec<std::path::PathBuf>,
}

impl RedbStore {
    /// Open an existing redb database, or create one at the given path
    /// if it does not exist. The parent directory must already exist.
    /// All ten tables are created if they do not already exist.
    pub fn open(path: &Path) -> Result<Self, BluError> {
        let db = Database::create(path)?;

        // Create tables eagerly so subsequent read transactions do not
        // hit TableDoesNotExist on a fresh database.
        let txn = db.begin_write()?;
        {
            let _ = txn.open_table(PATH_INDEX)?;
            let _ = txn.open_table(FILE_INDEX)?;
            let _ = txn.open_table(BLOB_INDEX)?;
            let _ = txn.open_table(BLOB_HEADERS)?;
            let _ = txn.open_table(TAG_INDEX)?;
            let _ = txn.open_table(BLOCK_INDEX)?;
            let _ = txn.open_table(FILE_TIMES)?;
            let _ = txn.open_table(DELETED_FILES)?;
            let _ = txn.open_table(RETIRED_BLOBS)?;
            let _ = txn.open_table(PENDING_DELETE_BLOBS)?;
        }
        txn.commit()?;

        Ok(Self { db })
    }

    /// Bulk-insert all entries from the deserialized indexes into
    /// redb. This is the "fresh machine" path: pull encrypted indexes
    /// from backend, decrypt+deserialize, load into redb. It is also the
    /// post-push path: after the merged indexes are published, redb is
    /// rebuilt from them so remote additions show up immediately.
    ///
    /// Populates nine tables: path_index, file_index, blob_index,
    /// blob_headers, tag_index, block_index, file_times, deleted_files,
    /// and retired_blobs.
    ///
    /// Every one of those tables is cleared inside the same write
    /// transaction before the fresh rows are inserted. Inserting over the
    /// top is not enough: a row that exists only in redb (a deleted file,
    /// a dead path, an orphan block or blob, a stale tag, a superseded
    /// tombstone) would survive the resync as a phantom the
    /// authoritative indexes no longer describe.
    ///
    /// `pending_delete_blobs` is deliberately exempt: it is this
    /// daemon's own post-flush delete queue, not catalog content, and it
    /// must survive the rebuild so an interrupted delete is retried.
    pub fn populate_from_indexes(
        &self,
        plain: &PlainIndex,
        blob: &BlobIndex,
        tag: &TagIndex,
    ) -> Result<(), BluError> {
        let txn = self.db.begin_write()?;
        {
            let mut path_table = txn.open_table(PATH_INDEX)?;
            let mut file_table = txn.open_table(FILE_INDEX)?;
            let mut blob_table = txn.open_table(BLOB_INDEX)?;
            let mut blob_headers_table = txn.open_table(BLOB_HEADERS)?;
            let mut tag_table = txn.open_table(TAG_INDEX)?;
            let mut block_table = txn.open_table(BLOCK_INDEX)?;
            let mut file_times_table = txn.open_table(FILE_TIMES)?;
            let mut deleted_table = txn.open_table(DELETED_FILES)?;
            let mut retired_table = txn.open_table(RETIRED_BLOBS)?;

            // Clear first, in the same transaction, so the replace is
            // atomic with respect to readers and nothing stale survives.
            path_table.retain(|_, _| false)?;
            file_table.retain(|_, _| false)?;
            blob_table.retain(|_, _| false)?;
            blob_headers_table.retain(|_, _| false)?;
            tag_table.retain(|_, _| false)?;
            block_table.retain(|_, _| false)?;
            file_times_table.retain(|_, _| false)?;
            deleted_table.retain(|_, _| false)?;
            retired_table.retain(|_, _| false)?;

            for (file_hash, fileref) in plain.files_map_ref() {
                let key = file_hash.to_bytes();
                let value = serialize_cbor(fileref)?;
                file_table.insert(key.as_slice(), value.as_slice())?;

                for path in &fileref.paths {
                    let path_str = path.to_string_lossy();
                    path_table.insert(path_str.as_ref(), key.as_slice())?;
                }
            }
            for (chunk_hash, location) in &blob.map {
                let key = chunk_hash.to_bytes();
                let value = serialize_cbor(location)?;
                blob_table.insert(key.as_slice(), value.as_slice())?;
            }
            for (blob_path, header) in &blob.blob_headers {
                let path_str = blob_path.to_string_lossy();
                let value = serialize_cbor(header)?;
                blob_headers_table.insert(path_str.as_ref(), value.as_slice())?;
            }
            for (chunk_hash, blockref) in plain.blocks_map_ref() {
                let key = chunk_hash.to_bytes();
                let value = serialize_cbor(blockref)?;
                block_table.insert(key.as_slice(), value.as_slice())?;
            }
            for tag_name in tag.list_all_tags() {
                let file_hashes: Vec<Hash> = tag.search(&tag_name).cloned().collect();
                let value = serialize_tag_value(&file_hashes)?;
                tag_table.insert(tag_name.as_str(), value.as_slice())?;
            }
            for (file_hash, ts) in &plain.file_times {
                let key = file_hash.to_bytes();
                file_times_table.insert(key.as_slice(), *ts)?;
            }
            for (file_hash, ts) in &plain.deleted_files {
                let key = file_hash.to_bytes();
                deleted_table.insert(key.as_slice(), *ts)?;
            }
            for path in &blob.retired_blobs {
                let path_str = path.to_string_lossy();
                retired_table.insert(path_str.as_ref(), ())?;
            }
        }
        txn.commit()?;

        Ok(())
    }

    /// Look up a file hash by its virtual path. Returns the raw
    /// multihash bytes of the file hash, or `None` if the path is not
    /// in the index.
    pub fn get_file_hash_by_path(&self, path: &str) -> Result<Option<Hash>, BluError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(PATH_INDEX)?;
        match table.get(path)? {
            Some(guard) => {
                let bytes = guard.value();
                Ok(Some(Hash::from(bytes)))
            }
            None => Ok(None),
        }
    }

    /// Look up a `FileRef` by file hash. Returns `None` if the hash is
    /// not in the index.
    pub fn get_fileref(&self, file_hash: &Hash) -> Result<Option<FileRef>, BluError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(FILE_INDEX)?;
        let key = file_hash.to_bytes();
        match table.get(key.as_slice())? {
            Some(guard) => {
                let fileref = deserialize_cbor(guard.value())?;
                Ok(Some(fileref))
            }
            None => Ok(None),
        }
    }

    /// Look up a `BlobBlockLocation` by chunk hash. Returns `None` if
    /// the chunk is not in the blob index.
    pub fn get_blob_location(
        &self,
        chunk_hash: &Hash,
    ) -> Result<Option<BlobBlockLocation>, BluError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(BLOB_INDEX)?;
        let key = chunk_hash.to_bytes();
        match table.get(key.as_slice())? {
            Some(guard) => {
                let location = deserialize_cbor(guard.value())?;
                Ok(Some(location))
            }
            None => Ok(None),
        }
    }

    /// Look up a `BlockRef` by chunk hash. Returns `None` if the
    /// chunk is not in the block index.
    ///
    /// The block index maps chunk_hash -> BlockRef, where BlockRef
    /// contains a set of file_hash -> Position references. This is
    /// the reverse mapping of `FileRef::chunkmetas`, used by the
    /// delete cascade to find which files reference a given chunk.
    pub fn get_blockref(&self, chunk_hash: &Hash) -> Result<Option<BlockRef>, BluError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(BLOCK_INDEX)?;
        let key = chunk_hash.to_bytes();
        match table.get(key.as_slice())? {
            Some(guard) => {
                let blockref = deserialize_cbor(guard.value())?;
                Ok(Some(blockref))
            }
            None => Ok(None),
        }
    }

    /// Insert or replace a `BlockRef` for the given chunk hash.
    pub fn put_blockref(&self, chunk_hash: &Hash, blockref: &BlockRef) -> Result<(), BluError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(BLOCK_INDEX)?;
            let key = chunk_hash.to_bytes();
            let value = serialize_cbor(blockref)?;
            table.insert(key.as_slice(), value.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Delete the `BlockRef` for the given chunk hash. Returns `true`
    /// if an entry was removed, `false` if it did not exist.
    pub fn delete_blockref(&self, chunk_hash: &Hash) -> Result<bool, BluError> {
        let txn = self.db.begin_write()?;
        let removed = {
            let mut table = txn.open_table(BLOCK_INDEX)?;
            let key = chunk_hash.to_bytes();
            let guard = table.remove(key.as_slice())?;
            guard.is_some()
        };
        txn.commit()?;
        Ok(removed)
    }

    /// Insert or replace a `BlobBlockLocation` for the given chunk
    /// hash in the blob index.
    pub fn put_blob_location(
        &self,
        chunk_hash: &Hash,
        location: &BlobBlockLocation,
    ) -> Result<(), BluError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(BLOB_INDEX)?;
            let key = chunk_hash.to_bytes();
            let value = serialize_cbor(location)?;
            table.insert(key.as_slice(), value.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Delete the `BlobBlockLocation` for the given chunk hash.
    /// Returns `true` if an entry was removed, `false` if it did not
    /// exist.
    pub fn delete_blob_location(&self, chunk_hash: &Hash) -> Result<bool, BluError> {
        let txn = self.db.begin_write()?;
        let removed = {
            let mut table = txn.open_table(BLOB_INDEX)?;
            let key = chunk_hash.to_bytes();
            let guard = table.remove(key.as_slice())?;
            guard.is_some()
        };
        txn.commit()?;
        Ok(removed)
    }

    /// Look up a blob's mirrored plaintext header by blob path.
    pub fn get_blob_header(&self, blob_path: &Path) -> Result<Option<BlobHeader>, BluError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(BLOB_HEADERS)?;
        let path_str = blob_path.to_string_lossy();
        match table.get(path_str.as_ref())? {
            Some(guard) => Ok(Some(deserialize_cbor(guard.value())?)),
            None => Ok(None),
        }
    }

    /// Insert or replace a `FileRef` for the given file hash, and
    /// update the path index for all paths in the `FileRef`.
    ///
    /// This is the write-path counterpart to `get_fileref`. It
    /// updates both the file_index and path_index tables in a single
    /// transaction.
    pub fn put_fileref(&self, file_hash: &Hash, fileref: &FileRef) -> Result<(), BluError> {
        let txn = self.db.begin_write()?;
        {
            let mut file_table = txn.open_table(FILE_INDEX)?;
            let mut path_table = txn.open_table(PATH_INDEX)?;
            let key = file_hash.to_bytes();
            let value = serialize_cbor(fileref)?;
            file_table.insert(key.as_slice(), value.as_slice())?;
            for path in &fileref.paths {
                let path_str = path.to_string_lossy();
                path_table.insert(path_str.as_ref(), key.as_slice())?;
            }
        }
        txn.commit()?;
        Ok(())
    }

    /// Atomically write all index updates for one `PutObject` request
    /// under a single redb write transaction.
    ///
    /// Inserts the `FileRef` into `file_index`, the `path -> file_hash`
    /// mapping into `path_index`, new chunk locations into `blob_index`
    /// (dedup-skipped chunks are left untouched), and merges `file_hash
    /// -> position` entries into existing `BlockRef`s in `block_index`,
    /// creating new BlockRefs for chunks not yet present.
    ///
    /// It also records the write in `file_times` and clears any
    /// `deleted_files` tombstone for this content hash, both in the same
    /// transaction. The recorded time is pushed strictly past the
    /// tombstone it supersedes: `PlainIndex::apply_deletion_lww` treats
    /// `del_ts >= file_ts` as tombstone-wins, so a re-PUT in the same
    /// second as the DELETE would otherwise be undone by the merge.
    ///
    /// The `new_blob_locations` slice contains only chunks that were
    /// freshly packed into a blob this request; chunks already in the
    /// blob index (dedup hits) must not be re-inserted, so the caller
    /// filters them out before calling.
    ///
    /// `blob_headers` carries the mirrored plaintext header of every blob
    /// this request created, so a read straight from the catalog has the
    /// blob's geometry and wrapped DEK without probing byte 0.
    ///
    /// The `blockref_updates` slice carries `(chunk_hash, file_hash,
    /// position)` triples for every chunk in the new file, deduped or
    /// not. Each triple is merged into the existing BlockRef for that
    /// chunk_hash (or a fresh `BlockRef` if none exists), then written
    /// back. This keeps the BlockRef's `references` map in lockstep
    /// with the FileRef's chunk list so the delete cascade can find
    /// every file that references a chunk via a single point lookup.
    pub fn put_object(
        &self,
        file_hash: &Hash,
        fileref: &FileRef,
        path: &str,
        new_blob_locations: &[(Hash, BlobBlockLocation)],
        blob_headers: &HashMap<PathBuf, BlobHeader>,
        blockref_updates: &[(Hash, Hash, Position)],
    ) -> Result<(), BluError> {
        let txn = self.db.begin_write()?;
        {
            let mut file_table = txn.open_table(FILE_INDEX)?;
            let mut path_table = txn.open_table(PATH_INDEX)?;
            let mut blob_table = txn.open_table(BLOB_INDEX)?;
            let mut blob_headers_table = txn.open_table(BLOB_HEADERS)?;
            let mut block_table = txn.open_table(BLOCK_INDEX)?;
            let mut file_times_table = txn.open_table(FILE_TIMES)?;
            let mut deleted_table = txn.open_table(DELETED_FILES)?;

            let file_key = file_hash.to_bytes();

            // If a FileRef already exists for this file_hash (dedup:
            // same content already stored under a different path),
            // merge the new path into the existing paths set instead
            // of overwriting it. This preserves all paths that
            // reference this content so the delete cascade can
            // correctly track when the last path is removed.
            let file_value = if let Some(existing_guard) = file_table.get(file_key.as_slice())? {
                let mut existing: FileRef = deserialize_cbor(existing_guard.value())?;
                existing.paths.extend(fileref.paths.iter().cloned());
                serialize_cbor(&existing)?
            } else {
                serialize_cbor(fileref)?
            };
            file_table.insert(file_key.as_slice(), file_value.as_slice())?;
            path_table.insert(path, file_key.as_slice())?;

            // Order this write after any tombstone it supersedes, and
            // never move the recorded add time backwards.
            let now = chrono::Utc::now().timestamp();
            let prev_del: Option<i64> = deleted_table
                .get(file_key.as_slice())?
                .map(|guard| guard.value());
            if prev_del.is_some() {
                deleted_table.remove(file_key.as_slice())?;
            }
            let mut ts = match prev_del {
                Some(del_ts) => now.max(del_ts.saturating_add(1)),
                None => now,
            };
            let prev_ft: Option<i64> = file_times_table
                .get(file_key.as_slice())?
                .map(|guard| guard.value());
            if let Some(prev_ts) = prev_ft {
                ts = ts.max(prev_ts);
            }
            file_times_table.insert(file_key.as_slice(), ts)?;

            for (chunk_hash, location) in new_blob_locations {
                let key = chunk_hash.to_bytes();
                let value = serialize_cbor(location)?;
                blob_table.insert(key.as_slice(), value.as_slice())?;
            }
            for (blob_path, header) in blob_headers {
                let path_str = blob_path.to_string_lossy();
                let value = serialize_cbor(header)?;
                blob_headers_table.insert(path_str.as_ref(), value.as_slice())?;
            }

            // Build a per-chunk_hash accumulator so multiple chunk
            // references in the same file (dedup hits within the file)
            // collapse to a single BlockRef write.
            let mut by_chunk: HashMap<Hash, BlockRef> = HashMap::new();
            for (chunk_hash, file_hash, position) in blockref_updates {
                let blockref = match by_chunk.entry(chunk_hash.clone()) {
                    std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                    std::collections::hash_map::Entry::Vacant(e) => {
                        let key = chunk_hash.to_bytes();
                        let br = match block_table.get(key.as_slice())? {
                            Some(g) => deserialize_cbor(g.value())?,
                            None => BlockRef::new(),
                        };
                        e.insert(br)
                    }
                };
                blockref
                    .references
                    .insert(file_hash.clone(), position.clone());
            }
            for (chunk_hash, blockref) in &by_chunk {
                let key = chunk_hash.to_bytes();
                let value = serialize_cbor(blockref)?;
                block_table.insert(key.as_slice(), value.as_slice())?;
            }
        }
        txn.commit()?;
        Ok(())
    }

    /// Atomically remove a path from a file and, when the last path
    /// referencing the file_hash is removed, cascade through the
    /// block, blob, and tag indexes, all under a single redb write
    /// transaction.
    ///
    /// Removes the single `path` from `path_index` and from the
    /// FileRef's `paths` set. If the FileRef still has other paths
    /// after this removal, the updated FileRef is written back and no
    /// cascade occurs: the file content and its blobs survive because
    /// another key still references them.
    ///
    /// Only when `path` was the last entry in the FileRef's `paths`
    /// set does the full cascade run: the FileRef is deleted, each
    /// chunk's BlockRef is decremented (dropping chunks that become
    /// unreferenced from blob_index and block_index), the file_hash is
    /// stripped from tag_index entries, and a `deleted_files` tombstone
    /// replaces the `file_times` entry so the delete wins any later
    /// merge against a peer that still lists the content.
    ///
    /// Dead blob detection: when a chunk is removed from blob_index,
    /// its blob path is recorded. After all chunk removals, the method
    /// scans the surviving blob_index entries for each touched path. A
    /// path with no surviving entries is fully dead: it is queued in
    /// `retired_blobs` (published with the catalog) and in
    /// `pending_delete_blobs` (this daemon's post-flush delete queue)
    /// and returned in [`DeleteStats::blobs_dead`].
    ///
    /// Nothing is deleted from the storage backend here: the ciphertext
    /// must outlive the catalog that still references it.
    ///
    /// Returns [`DeleteStats`] so the caller can log or surface the
    /// work performed. Returns `Ok(DeleteStats::default())` if the
    /// file_hash is not present or if the FileRef survives the path
    /// removal (non-empty `paths`).
    ///
    /// [`DeleteStats`]: crate::catalog::store::DeleteStats
    pub fn delete_object_index(
        &self,
        file_hash: &Hash,
        path: &str,
    ) -> Result<DeleteStats, BluError> {
        self.unlink_path_inner(file_hash, path, true)
    }

    /// Unlink a path from an old FileRef without removing the
    /// `path_index` entry.
    ///
    /// Used by the overwrite path in
    /// [`put_object_full`](crate::serve::server::put_object_full):
    /// [`put_object_inner`](crate::serve::server::put_object_inner)
    /// has already committed the new FileRef and repointed
    /// `path_index[key]` to the new file_hash, so removing the
    /// path_index entry here would destroy the just-written mapping.
    /// Instead this method only removes `path` from the old
    /// FileRef's `paths` set (and cascades block/blob/tag cleanup
    /// when that was the last path), leaving `path_index` untouched.
    ///
    /// See [`delete_object_index`](Self::delete_object_index) for the
    /// full cascade semantics; the only difference is the
    /// `path_index` entry is preserved.
    pub fn unlink_overwritten_path(
        &self,
        file_hash: &Hash,
        path: &str,
    ) -> Result<DeleteStats, BluError> {
        self.unlink_path_inner(file_hash, path, false)
    }

    /// Shared body of [`delete_object_index`] and
    /// [`unlink_overwritten_path`].
    ///
    /// When `remove_path_index` is true the `path_index` entry for
    /// `path` is removed (the DeleteObject case). When false it is
    /// left in place (the overwrite case, where `put_object_inner`
    /// has already repointed it at the new file_hash).
    fn unlink_path_inner(
        &self,
        file_hash: &Hash,
        path: &str,
        remove_path_index: bool,
    ) -> Result<DeleteStats, BluError> {
        let txn = self.db.begin_write()?;
        let stats = {
            let mut file_table = txn.open_table(FILE_INDEX)?;
            let mut path_table = txn.open_table(PATH_INDEX)?;
            let mut blob_table = txn.open_table(BLOB_INDEX)?;
            let mut blob_headers_table = txn.open_table(BLOB_HEADERS)?;
            let mut block_table = txn.open_table(BLOCK_INDEX)?;
            let mut tag_table = txn.open_table(TAG_INDEX)?;
            let mut file_times_table = txn.open_table(FILE_TIMES)?;
            let mut deleted_table = txn.open_table(DELETED_FILES)?;
            let mut retired_table = txn.open_table(RETIRED_BLOBS)?;
            let mut pending_table = txn.open_table(PENDING_DELETE_BLOBS)?;

            let file_key = file_hash.to_bytes();

            // Fetch the FileRef so we know which chunks to cascade.
            // If missing, the file was already deleted; treat as a
            // no-op (no writes, transaction commits empty).
            let fileref_opt: Option<FileRef> = match file_table.get(file_key.as_slice())? {
                Some(g) => Some(deserialize_cbor(g.value())?),
                None => None,
            };

            match fileref_opt {
                None => DeleteStats::default(),
                Some(mut fileref) => {
                    // Remove the single requested path from
                    // path_index (unless the caller is preserving it
                    // for an overwrite) and from the FileRef's paths
                    // set.
                    if remove_path_index {
                        path_table.remove(path)?;
                    }
                    fileref.paths.retain(|p| p.to_string_lossy() != path);

                    if !fileref.paths.is_empty() {
                        // The FileRef still has other paths: write it
                        // back and stop. The file content and blobs
                        // survive because another key still references
                        // this file_hash.
                        let value = serialize_cbor(&fileref)?;
                        file_table.insert(file_key.as_slice(), value.as_slice())?;
                        DeleteStats::default()
                    } else {
                        // Last path removed: delete the FileRef and
                        // cascade through block/blob/tag indexes.
                        let chunk_hashes: Vec<Hash> = fileref
                            .chunkmetas
                            .iter()
                            .map(|cm| cm.hash.clone())
                            .collect();
                        file_table.remove(file_key.as_slice())?;

                        // Record the tombstone so the delete survives a
                        // restart, a resync, and a merge against a peer
                        // that still lists this content. The delete time
                        // is clamped to at least the last recorded add
                        // time so `del_ts >= file_ts` holds even when the
                        // add and the delete land in the same second.
                        let now = chrono::Utc::now().timestamp();
                        let prev_ft: Option<i64> = file_times_table
                            .get(file_key.as_slice())?
                            .map(|guard| guard.value());
                        file_times_table.remove(file_key.as_slice())?;
                        let prev_del: Option<i64> = deleted_table
                            .get(file_key.as_slice())?
                            .map(|guard| guard.value());
                        let mut del_ts = match prev_ft {
                            Some(file_ts) => now.max(file_ts),
                            None => now,
                        };
                        if let Some(prev) = prev_del {
                            del_ts = del_ts.max(prev);
                        }
                        deleted_table.insert(file_key.as_slice(), del_ts)?;

                        let mut stats = DeleteStats::default();

                        // Cascade through block_index. For each chunk,
                        // remove this file_hash from the BlockRef's
                        // references. If empty, the chunk is
                        // unreferenced: drop BlockRef and blob_index.
                        // Capture the blob path of each removed chunk
                        // so we can detect fully-dead blobs after all
                        // removals.
                        let mut touched_blob_paths: HashSet<PathBuf> = HashSet::new();
                        for chunk_hash in &chunk_hashes {
                            let key = chunk_hash.to_bytes();
                            let existing: Option<BlockRef> =
                                match block_table.get(key.as_slice())? {
                                    Some(g) => Some(deserialize_cbor(g.value())?),
                                    None => None,
                                };
                            let mut blockref = match existing {
                                Some(b) => b,
                                None => continue,
                            };
                            let was_present = blockref.references.remove(file_hash).is_some();
                            let _ = was_present;
                            if blockref.references.is_empty() {
                                block_table.remove(key.as_slice())?;

                                // Capture the blob path before removing
                                // the entry so we can check for dead
                                // blobs afterwards.
                                if let Some(blob_guard) = blob_table.get(key.as_slice())? {
                                    let location: BlobBlockLocation =
                                        deserialize_cbor(blob_guard.value())?;
                                    touched_blob_paths.insert(location.blob_path().clone());
                                }
                                blob_table.remove(key.as_slice())?;
                                stats.blocks_removed += 1;
                                stats.chunks_removed += 1;
                            } else {
                                let value = serialize_cbor(&blockref)?;
                                block_table.insert(key.as_slice(), value.as_slice())?;
                            }
                        }

                        // Detect fully-dead blobs. For each touched blob
                        // path, scan the surviving blob_index for any
                        // entry whose location references that path. If
                        // none survive, the blob is dead and the caller
                        // should delete it from the backend.
                        if !touched_blob_paths.is_empty() {
                            // Build the set of blob paths that still
                            // have at least one surviving chunk in
                            // blob_index.
                            let mut live_blob_paths: HashSet<PathBuf> = HashSet::new();
                            for item in blob_table.iter()? {
                                let (_k, v) = item?;
                                let location: BlobBlockLocation = deserialize_cbor(v.value())?;
                                live_blob_paths.insert(location.blob_path().clone());
                            }
                            for path in &touched_blob_paths {
                                if !live_blob_paths.contains(path) {
                                    // Queue the ciphertext for deletion
                                    // after the catalog publish, and
                                    // record the durable retirement so
                                    // the publish itself carries it.
                                    let path_str = path.to_string_lossy();
                                    retired_table.insert(path_str.as_ref(), ())?;
                                    pending_table.insert(path_str.as_ref(), ())?;
                                    blob_headers_table.remove(path_str.as_ref())?;
                                    stats.blobs_dead.push(path.clone());
                                }
                            }
                        }

                        // Cascade through tag_index. Remove this
                        // file_hash from every tag whose value contains
                        // it; drop tags that become empty.
                        let tags_to_update: Vec<(String, Vec<Hash>)> = {
                            let mut hits = Vec::new();
                            for item in tag_table.iter()? {
                                let (k, v) = item?;
                                let tag_name = k.value().to_string();
                                let hashes_set: HashSet<Hash> = deserialize_tag_value(v.value())?;
                                if hashes_set.iter().any(|h| h == file_hash) {
                                    let mut hashes: Vec<Hash> = hashes_set.into_iter().collect();
                                    hashes.retain(|h| h != file_hash);
                                    hits.push((tag_name, hashes));
                                }
                            }
                            hits
                        };
                        for (tag_name, remaining) in tags_to_update {
                            if remaining.is_empty() {
                                tag_table.remove(tag_name.as_str())?;
                            } else {
                                let value = serialize_tag_value(&remaining)?;
                                tag_table.insert(tag_name.as_str(), value.as_slice())?;
                            }
                            stats.tags_touched += 1;
                        }

                        stats
                    }
                }
            }
        };
        txn.commit()?;
        Ok(stats)
    }

    /// Remove a path from the path_index table. Returns `true` if an
    /// entry was removed.
    pub fn delete_path(&self, path: &str) -> Result<bool, BluError> {
        let txn = self.db.begin_write()?;
        let removed = {
            let mut table = txn.open_table(PATH_INDEX)?;
            let guard = table.remove(path)?;
            guard.is_some()
        };
        txn.commit()?;
        Ok(removed)
    }

    /// Look up the set of file hashes for a given tag. Returns an empty
    /// set if the tag is not in the index.
    pub fn get_file_hashes_for_tag(&self, tag: &str) -> Result<HashSet<Hash>, BluError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(TAG_INDEX)?;
        match table.get(tag)? {
            Some(guard) => {
                let hashes = deserialize_tag_value(guard.value())?;
                Ok(hashes)
            }
            None => Ok(HashSet::new()),
        }
    }

    /// List paths under a prefix, in lexicographic (UTF-8 byte) order.
    ///
    /// Returns up to `limit` `(path, file_hash)` pairs whose keys start
    /// with `prefix`. If `start_after` is provided, listing begins after
    /// that key (exclusive); otherwise it begins at the prefix itself
    /// (inclusive). This is the core primitive for `ListObjectsV2`.
    ///
    /// redb's btree returns keys in lexicographic byte order, which
    /// matches S3's required sort order for object listings.
    pub fn list_paths(
        &self,
        prefix: &str,
        start_after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, Hash)>, BluError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(PATH_INDEX)?;

        let start_bound = match start_after {
            Some(key) => Bound::Excluded(key),
            None => Bound::Included(prefix),
        };
        let next = next_prefix(prefix);
        let end_bound = match &next {
            Some(s) => Bound::Excluded(s.as_str()),
            None => Bound::Unbounded,
        };

        let mut results = Vec::with_capacity(limit);
        if limit == 0 {
            return Ok(results);
        }
        for item in table.range::<&str>((start_bound, end_bound))? {
            let (key_guard, value_guard) = item?;
            let path = key_guard.value().to_string();
            let hash = Hash::from(value_guard.value());
            results.push((path, hash));
            if results.len() >= limit {
                break;
            }
        }
        Ok(results)
    }

    /// Count the number of entries in the path index.
    pub fn path_count(&self) -> Result<u64, BluError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(PATH_INDEX)?;
        Ok(table.len()?)
    }

    /// Count the number of entries in the file index.
    pub fn file_count(&self) -> Result<u64, BluError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(FILE_INDEX)?;
        Ok(table.len()?)
    }

    /// Count the number of entries in the blob index.
    pub fn blob_count(&self) -> Result<u64, BluError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(BLOB_INDEX)?;
        Ok(table.len()?)
    }

    /// Count the number of entries in the tag index.
    pub fn tag_count(&self) -> Result<u64, BluError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(TAG_INDEX)?;
        Ok(table.len()?)
    }

    /// Count the number of entries in the block index.
    pub fn block_count(&self) -> Result<u64, BluError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(BLOCK_INDEX)?;
        Ok(table.len()?)
    }

    /// List the blob paths queued for post-flush deletion.
    ///
    /// These are fully-dead blobs whose ciphertext must be removed from
    /// the storage backend only after the catalog that no longer
    /// references them has been published. The queue is durable: it
    /// survives a restart and is never cleared by a resync.
    pub fn list_pending_delete_blobs(&self) -> Result<Vec<PathBuf>, BluError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(PENDING_DELETE_BLOBS)?;
        let mut paths = Vec::new();
        for item in table.iter()? {
            let (key, _) = item?;
            paths.push(PathBuf::from(key.value()));
        }
        paths.sort();
        Ok(paths)
    }

    /// Remove blob paths from the post-flush delete queue.
    ///
    /// Call after the backend delete settled for each path, whether the
    /// ciphertext was removed, was already gone, or turned out to still
    /// be live in the published catalog.
    pub fn remove_pending_delete_blobs(&self, paths: &[PathBuf]) -> Result<(), BluError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(PENDING_DELETE_BLOBS)?;
            for path in paths {
                let path_str = path.to_string_lossy();
                table.remove(path_str.as_ref())?;
            }
        }
        txn.commit()?;
        Ok(())
    }

    /// List the blob paths this daemon has retired.
    ///
    /// Retired paths are fully-dead blobs whose ciphertext may still
    /// exist on the backend. They are published with the catalog so a
    /// peer cannot resurrect a chunk living in one of them, and are
    /// un-retired by the merge when a peer still needs the blob.
    pub fn list_retired_blobs(&self) -> Result<HashSet<PathBuf>, BluError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(RETIRED_BLOBS)?;
        let mut paths = HashSet::new();
        for item in table.iter()? {
            let (key, _) = item?;
            paths.insert(PathBuf::from(key.value()));
        }
        Ok(paths)
    }

    /// Dump all redb tables back into in-memory index structs.
    ///
    /// This is the reverse of [`populate_from_indexes`]. It reads
    /// every entry from the tables that mirror catalog content and
    /// reconstructs `PlainIndex`, `BlobIndex`, and `TagIndex`. Used by
    /// the index flush strategy to serialize redb state to encrypted
    /// CBOR and push to the backend.
    ///
    /// `pending_delete_blobs` is not catalog content and is not dumped;
    /// it stays in redb until the backend delete settles.
    ///
    /// The returned `PlainIndex` carries `file_times` and
    /// `deleted_files` as well as `files` and `blocks`, so the published
    /// index keeps its last-write-wins ordering data. The returned
    /// `BlobIndex` carries `retired_blobs`, so the published catalog
    /// records which blobs are being retired.
    ///
    /// The returned `PlainIndex` has `updated_at` set to the current
    /// time, and `created_at` copied from the existing index if
    /// available (otherwise also set to now).
    pub fn dump_to_indexes(&self) -> Result<(PlainIndex, BlobIndex, TagIndex), BluError> {
        let txn = self.db.begin_read()?;

        // Dump file_index -> PlainIndex.files
        let mut files: HashMap<Hash, FileRef> = HashMap::new();
        {
            let file_table = txn.open_table(FILE_INDEX)?;
            for item in file_table.iter()? {
                let (key_guard, value_guard) = item?;
                let file_hash = Hash::from(key_guard.value());
                let fileref: FileRef = deserialize_cbor(value_guard.value())?;
                files.insert(file_hash, fileref);
            }
        }

        // Dump block_index -> PlainIndex.blocks
        let mut blocks: HashMap<Hash, BlockRef> = HashMap::new();
        {
            let block_table = txn.open_table(BLOCK_INDEX)?;
            for item in block_table.iter()? {
                let (key_guard, value_guard) = item?;
                let chunk_hash = Hash::from(key_guard.value());
                let blockref: BlockRef = deserialize_cbor(value_guard.value())?;
                blocks.insert(chunk_hash, blockref);
            }
        }

        // Dump blob_index -> BlobIndex
        let mut blob_index = BlobIndex::new();
        {
            let blob_table = txn.open_table(BLOB_INDEX)?;
            for item in blob_table.iter()? {
                let (key_guard, value_guard) = item?;
                let chunk_hash = Hash::from(key_guard.value());
                let location: BlobBlockLocation = deserialize_cbor(value_guard.value())?;
                blob_index.add_chunk_location(&chunk_hash, &location);
            }
        }

        // Dump blob_headers -> BlobIndex.blob_headers
        {
            let headers_table = txn.open_table(BLOB_HEADERS)?;
            for item in headers_table.iter()? {
                let (key_guard, value_guard) = item?;
                let header: BlobHeader = deserialize_cbor(value_guard.value())?;
                blob_index
                    .blob_headers
                    .insert(PathBuf::from(key_guard.value()), header);
            }
        }

        // Dump retired_blobs -> BlobIndex.retired_blobs
        {
            let retired_table = txn.open_table(RETIRED_BLOBS)?;
            for item in retired_table.iter()? {
                let (key_guard, _) = item?;
                blob_index
                    .retired_blobs
                    .insert(PathBuf::from(key_guard.value()));
            }
        }

        // Dump tag_index -> TagIndex
        let mut tag_index = TagIndex::new();
        {
            let tag_table = txn.open_table(TAG_INDEX)?;
            for item in tag_table.iter()? {
                let (key_guard, value_guard) = item?;
                let tag_name = key_guard.value().to_string();
                let file_hashes = deserialize_tag_value(value_guard.value())?;
                for fh in &file_hashes {
                    tag_index.add_tag(fh, &tag_name);
                }
            }
        }

        // Dump file_times -> PlainIndex.file_times
        let mut file_times: HashMap<Hash, i64> = HashMap::new();
        {
            let file_times_table = txn.open_table(FILE_TIMES)?;
            for item in file_times_table.iter()? {
                let (key_guard, value_guard) = item?;
                file_times.insert(Hash::from(key_guard.value()), value_guard.value());
            }
        }

        // Dump deleted_files -> PlainIndex.deleted_files
        let mut deleted_files: HashMap<Hash, i64> = HashMap::new();
        {
            let deleted_table = txn.open_table(DELETED_FILES)?;
            for item in deleted_table.iter()? {
                let (key_guard, value_guard) = item?;
                deleted_files.insert(Hash::from(key_guard.value()), value_guard.value());
            }
        }

        // Build PlainIndex starting from new_empty() (which sets
        // version, created_at, updated_at), then overwrite files,
        // blocks, and the LWW ordering maps with the dumped data and
        // refresh updated_at.
        let mut plain = PlainIndex::new_empty();
        plain.files = files;
        plain.blocks = blocks;
        plain.file_times = file_times;
        plain.deleted_files = deleted_files;
        plain.updated_at = chrono::Utc::now().naive_utc().with_nanosecond(0).unwrap();

        Ok((plain, blob_index, tag_index))
    }
}

/// Serialize a `Vec<Hash>` as CBOR for the tag index value.
fn serialize_tag_value(hashes: &[Hash]) -> Result<Vec<u8>, BluError> {
    serialize_cbor(hashes)
}

/// Deserialize a `Vec<Hash>` from CBOR for the tag index value.
fn deserialize_tag_value(data: &[u8]) -> Result<HashSet<Hash>, BluError> {
    let hashes: Vec<Hash> = deserialize_cbor(data)?;
    Ok(hashes.into_iter().collect())
}

/// Serialize any `Serialize` type to CBOR bytes.
fn serialize_cbor<T: serde::Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, BluError> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf)
        .map_err(|e| BluError::SerializationError(e.to_string()))?;
    Ok(buf)
}

/// Deserialize any `Deserialize` type from CBOR bytes.
fn deserialize_cbor<T: for<'de> serde::Deserialize<'de>>(data: &[u8]) -> Result<T, BluError> {
    ciborium::from_reader(data).map_err(|e| BluError::DeserializationError(e.to_string()))
}

/// Compute the next lexicographic prefix for a UTF-8 string.
///
/// Returns `Some(next)` where `next` is the smallest string that is
/// lexicographically greater than all strings starting with `prefix`.
/// This is used as the exclusive upper bound for a prefix scan: all keys
/// in the range `[prefix, next)` share the given prefix.
///
/// Returns `None` when there is no lexicographic successor (every byte
/// either is `0xFF` or would produce invalid UTF-8 when incremented),
/// meaning the caller should use an unbounded upper bound instead.
///
/// The algorithm increments the last byte of the UTF-8 representation.
/// If the result is not valid UTF-8 (e.g., incrementing a single-byte
/// char's `0x7F` to `0x80`, or a continuation byte past `0xBF`), that
/// byte is removed and the process recurses on the remaining prefix.
/// This is the standard lexicographic-prefix-termination trick, adapted
/// for UTF-8 validity.
fn next_prefix(prefix: &str) -> Option<String> {
    let mut bytes = prefix.as_bytes().to_vec();
    while let Some(last) = bytes.last_mut() {
        if *last == 0xFF {
            bytes.pop();
            continue;
        }
        *last += 1;
        if std::str::from_utf8(&bytes).is_ok() {
            return Some(
                String::from_utf8(bytes).expect("checked valid UTF-8 before constructing String"),
            );
        }
        bytes.pop();
    }
    None
}

#[cfg(test)]
impl RedbStore {
    /// Write garbage bytes into the `file_index` entry for the given
    /// file_hash, simulating CBOR corruption.
    pub fn corrupt_fileref(&self, file_hash: &Hash) {
        let txn = self.db.begin_write().unwrap();
        {
            let mut table = txn.open_table(FILE_INDEX).unwrap();
            let key = file_hash.to_bytes();
            table
                .insert(key.as_slice(), b"corrupt garbage bytes".as_slice())
                .unwrap();
        }
        txn.commit().unwrap();
    }

    /// Write garbage bytes into the `block_index` entry for the given
    /// chunk_hash, simulating CBOR corruption.
    pub fn corrupt_blockref(&self, chunk_hash: &Hash) {
        let txn = self.db.begin_write().unwrap();
        {
            let mut table = txn.open_table(BLOCK_INDEX).unwrap();
            let key = chunk_hash.to_bytes();
            table
                .insert(key.as_slice(), b"corrupt garbage bytes".as_slice())
                .unwrap();
        }
        txn.commit().unwrap();
    }
}

#[cfg(test)]
mod test {
    use std::collections::HashSet;
    use std::path::PathBuf;

    use super::*;
    use crate::blob::format::{TocEntry, SEGMENT_SIZE};
    use crate::block::ChunkMeta;
    use crate::io::Position;

    // Reuse the well-known test hashes from block/index tests.
    const HASH_A: &str = "1e2096327aafb1bea0248a1c5f68b02750f868fcf92e3b2255931f3de99703188354";
    const HASH_B: &str = "1e206106a79494135bbf061a6e13606ae548d8d4bf62b315e115ddb3f3fac5f97f88";
    const HASH_FILE1: &str = "1e20ba3a13d579f962c37f18a8f51080b0e768cb6459934e0f3f279e9f18ab86a887";

    fn test_plain_index() -> PlainIndex {
        let chunk_a = ChunkMeta {
            hash: Hash::from(HASH_A),
            size: 4096,
        };
        let chunk_b = ChunkMeta {
            hash: Hash::from(HASH_B),
            size: 4096,
        };

        let file1_ref = FileRef {
            chunkmetas: vec![chunk_a.clone(), chunk_b.clone()],
            paths: HashSet::from(["docs/readme.txt".into()]),
        };
        let file2_ref = FileRef {
            chunkmetas: vec![chunk_a],
            paths: HashSet::from(["photos/img.jpg".into(), "photos/copy.jpg".into()]),
        };

        let mut plain = PlainIndex::new_empty();
        plain.files.insert(Hash::from(HASH_FILE1), file1_ref);
        plain.files.insert(Hash::from(HASH_A), file2_ref);
        plain
    }

    fn test_blob_index() -> BlobIndex {
        let mut blob = BlobIndex::default();
        let path = PathBuf::from("d/dd4/dd4ce/dd4ce38e");

        // location_b is zstd-framed to verify the codec round-trips
        // through the redb blob_index table.
        let location_a = BlobBlockLocation::new(path.clone(), &test_toc_entry(HASH_A, 0, 4096, 0));
        let location_b =
            BlobBlockLocation::new(path.clone(), &test_toc_entry(HASH_B, 4096, 8000, 1));

        blob.add_chunk_location(&Hash::from(HASH_A), &location_a);
        blob.add_chunk_location(&Hash::from(HASH_B), &location_b);
        blob.set_blob_header(path, test_blob_header());
        blob
    }

    fn test_toc_entry(chunk_hash: &str, offset: u32, stored_len: u32, codec: u8) -> TocEntry {
        TocEntry {
            chunk_hash: Hash::from(chunk_hash),
            payload_offset: offset,
            stored_len,
            raw_len: if codec == 0 { stored_len } else { 8192 },
            codec,
        }
    }

    fn test_blob_header() -> BlobHeader {
        BlobHeader {
            kek_version: 0,
            wrapped_dek: vec![0xAA; 60],
            segment_size: SEGMENT_SIZE,
            segment_count: 16,
        }
    }

    fn test_tag_index() -> TagIndex {
        let mut tag = TagIndex::new();
        tag.add_tag(&Hash::from(HASH_FILE1), "important");
        tag.add_tag(&Hash::from(HASH_FILE1), "docs");
        tag.add_tag(&Hash::from(HASH_A), "photos");
        tag
    }

    #[test]
    fn round_trip_all_tables() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("test.redb")).unwrap();

        let plain = test_plain_index();
        let blob = test_blob_index();
        let tag = test_tag_index();

        store.populate_from_indexes(&plain, &blob, &tag).unwrap();

        // Verify counts.
        assert_eq!(store.path_count().unwrap(), 3);
        assert_eq!(store.file_count().unwrap(), 2);
        assert_eq!(store.blob_count().unwrap(), 2);
        assert_eq!(store.tag_count().unwrap(), 3);

        // Verify path -> file_hash lookups.
        let hash_from_path = store
            .get_file_hash_by_path("docs/readme.txt")
            .unwrap()
            .unwrap();
        assert_eq!(hash_from_path, Hash::from(HASH_FILE1));

        let hash_from_path2 = store
            .get_file_hash_by_path("photos/img.jpg")
            .unwrap()
            .unwrap();
        assert_eq!(hash_from_path2, Hash::from(HASH_A));

        assert!(store
            .get_file_hash_by_path("nonexistent")
            .unwrap()
            .is_none());

        // Verify file_hash -> FileRef lookups.
        let fileref = store.get_fileref(&Hash::from(HASH_FILE1)).unwrap().unwrap();
        assert_eq!(fileref.chunkmetas.len(), 2);
        assert_eq!(fileref.chunkmetas[0].hash, Hash::from(HASH_A));
        assert_eq!(fileref.chunkmetas[0].size, 4096);
        assert_eq!(fileref.chunkmetas[1].hash, Hash::from(HASH_B));
        assert_eq!(fileref.chunkmetas[1].size, 4096);
        assert!(fileref.paths.contains(&PathBuf::from("docs/readme.txt")));
        assert_eq!(fileref.total_size(), 8192);

        let fileref2 = store.get_fileref(&Hash::from(HASH_A)).unwrap().unwrap();
        assert_eq!(fileref2.chunkmetas.len(), 1);
        assert_eq!(fileref2.total_size(), 4096);
        assert_eq!(fileref2.paths.len(), 2);

        assert!(store
            .get_fileref(&Hash::from("1e20deadbeef"))
            .unwrap()
            .is_none());

        // Verify chunk_hash -> BlobBlockLocation lookups.
        let loc = store
            .get_blob_location(&Hash::from(HASH_A))
            .unwrap()
            .unwrap();
        assert_eq!(loc.blob_path(), &PathBuf::from("d/dd4/dd4ce/dd4ce38e"));
        assert_eq!(loc.payload_offset, 0);
        assert_eq!(loc.stored_len, 4096);
        assert_eq!(loc.codec, 0);
        assert_eq!(
            store
                .get_blob_header(Path::new("d/dd4/dd4ce/dd4ce38e"))
                .unwrap(),
            Some(test_blob_header())
        );

        let loc2 = store
            .get_blob_location(&Hash::from(HASH_B))
            .unwrap()
            .unwrap();
        assert_eq!(loc2.payload_offset, 4096);
        assert_eq!(loc2.stored_len, 8000);
        assert_eq!(loc2.raw_len, 8192);
        // The zstd codec byte round-trips through redb.
        assert_eq!(loc2.codec, 1);

        assert!(store
            .get_blob_location(&Hash::from("1e20deadbeef"))
            .unwrap()
            .is_none());

        // Verify tag -> file_hashes lookups.
        let docs_hashes = store.get_file_hashes_for_tag("docs").unwrap();
        assert_eq!(docs_hashes.len(), 1);
        assert!(docs_hashes.contains(&Hash::from(HASH_FILE1)));

        let photos_hashes = store.get_file_hashes_for_tag("photos").unwrap();
        assert_eq!(photos_hashes.len(), 1);
        assert!(photos_hashes.contains(&Hash::from(HASH_A)));

        let important_hashes = store.get_file_hashes_for_tag("important").unwrap();
        assert_eq!(important_hashes.len(), 1);
        assert!(important_hashes.contains(&Hash::from(HASH_FILE1)));

        // Unknown tag returns empty set.
        let unknown = store.get_file_hashes_for_tag("nonexistent").unwrap();
        assert!(unknown.is_empty());
    }

    #[test]
    fn open_existing_database() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("persist.redb");

        {
            let store = RedbStore::open(&db_path).unwrap();
            let plain = test_plain_index();
            let blob = test_blob_index();
            let tag = test_tag_index();
            store.populate_from_indexes(&plain, &blob, &tag).unwrap();
        }

        // Reopen and verify data persisted.
        let store = RedbStore::open(&db_path).unwrap();
        assert_eq!(store.path_count().unwrap(), 3);
        assert_eq!(store.file_count().unwrap(), 2);
        assert_eq!(store.blob_count().unwrap(), 2);
        assert_eq!(store.tag_count().unwrap(), 3);

        let hash = store
            .get_file_hash_by_path("docs/readme.txt")
            .unwrap()
            .unwrap();
        assert_eq!(hash, Hash::from(HASH_FILE1));
    }

    #[test]
    fn empty_indexes() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("empty.redb")).unwrap();

        let plain = PlainIndex::new_empty();
        let blob = BlobIndex::default();
        let tag = TagIndex::new();

        store.populate_from_indexes(&plain, &blob, &tag).unwrap();

        assert_eq!(store.path_count().unwrap(), 0);
        assert_eq!(store.file_count().unwrap(), 0);
        assert_eq!(store.blob_count().unwrap(), 0);
        assert_eq!(store.tag_count().unwrap(), 0);

        assert!(store.get_file_hash_by_path("anything").unwrap().is_none());
    }

    fn prefix_store() -> RedbStore {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("prefix.redb")).unwrap();

        let mut plain = PlainIndex::new_empty();
        let paths = [
            "docs/readme.txt",
            "docs/api/intro.md",
            "docs/api/v2.md",
            "docs/changelog.txt",
            "photos/img.jpg",
            "photos/2024/jan/heavy.raw",
            "photos/2024/feb/sunset.raw",
            "photos/copy.jpg",
            "videos/clip.mp4",
            "videos/trailer.mp4",
        ];

        let dummy_chunk = ChunkMeta {
            hash: Hash::from("1e20aaaa"),
            size: 100,
        };

        for (i, path) in paths.iter().enumerate() {
            let fileref = FileRef {
                chunkmetas: vec![dummy_chunk.clone()],
                paths: HashSet::from([PathBuf::from(path)]),
            };
            let file_hash = Hash::from(format!("1e20{:030x}", i).as_str());
            plain.files.insert(file_hash, fileref);
        }

        let blob = BlobIndex::default();
        let tag = TagIndex::new();
        store.populate_from_indexes(&plain, &blob, &tag).unwrap();
        store
    }

    #[test]
    fn list_paths_full_scan() {
        let store = prefix_store();
        let results = store.list_paths("", None, 100).unwrap();
        assert_eq!(results.len(), 10);
        assert_eq!(results[0].0, "docs/api/intro.md");
        assert_eq!(results[9].0, "videos/trailer.mp4");
    }

    #[test]
    fn list_paths_prefix_filter() {
        let store = prefix_store();
        let results = store.list_paths("docs/", None, 100).unwrap();
        assert_eq!(results.len(), 4);
        assert_eq!(results[0].0, "docs/api/intro.md");
        assert_eq!(results[1].0, "docs/api/v2.md");
        assert_eq!(results[2].0, "docs/changelog.txt");
        assert_eq!(results[3].0, "docs/readme.txt");
    }

    #[test]
    fn list_paths_nested_prefix() {
        let store = prefix_store();
        let results = store.list_paths("docs/api/", None, 100).unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].0, "docs/api/intro.md");
        assert_eq!(results[1].0, "docs/api/v2.md");
    }

    #[test]
    fn list_paths_start_after() {
        let store = prefix_store();
        let results = store
            .list_paths("docs/", Some("docs/api/v2.md"), 100)
            .unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].0, "docs/changelog.txt");
        assert_eq!(results[1].0, "docs/readme.txt");
    }

    #[test]
    fn list_paths_limit_truncation() {
        let store = prefix_store();
        let results = store.list_paths("docs/", None, 2).unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].0, "docs/api/intro.md");
        assert_eq!(results[1].0, "docs/api/v2.md");
    }

    #[test]
    fn list_paths_prefix_no_match() {
        let store = prefix_store();
        let results = store.list_paths("nonexistent/", None, 100).unwrap();
        assert!(results.is_empty());
    }

    #[test]
    fn list_paths_empty_store() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("empty.redb")).unwrap();
        let plain = PlainIndex::new_empty();
        let blob = BlobIndex::default();
        let tag = TagIndex::new();
        store.populate_from_indexes(&plain, &blob, &tag).unwrap();

        let results = store.list_paths("", None, 100).unwrap();
        assert!(results.is_empty());
    }

    #[test]
    fn list_paths_limit_zero() {
        let store = prefix_store();
        let results = store.list_paths("", None, 0).unwrap();
        assert!(results.is_empty());
    }

    #[test]
    fn next_prefix_simple() {
        assert_eq!(next_prefix("abc"), Some("abd".to_string()));
        assert_eq!(next_prefix("a"), Some("b".to_string()));
        assert_eq!(next_prefix("docs/"), Some("docs0".to_string()));
    }

    #[test]
    fn next_prefix_carry() {
        // "ab~" has last byte 0x7E (~), incrementing gives 0x7F (DEL)
        assert_eq!(next_prefix("ab~"), Some("ab\u{7F}".to_string()));
        // Incrementing 0x7F (DEL) to 0x80 would produce invalid UTF-8
        // (0x80 is a continuation byte), so the byte is popped and the
        // algorithm recurses on "ab", incrementing 'b' to 'c'.
        assert_eq!(next_prefix("ab\u{7F}"), Some("ac".to_string()));
    }

    #[test]
    fn next_prefix_all_ff() {
        // 0xFF is not valid in UTF-8, so use a string whose bytes all
        // either are 0xFF or increment to invalid UTF-8. The string "\xFF"
        // is itself invalid UTF-8 so we cannot construct it as &str.
        // Instead, test with a valid UTF-8 string that has no successor:
        // a string ending in U+10FFFF (the max Unicode scalar value),
        // encoded as 0xF4 0x8F 0xBF 0xBF. Incrementing any byte produces
        // invalid UTF-8, so the whole string is consumed and None is
        // returned.
        let max_char = "\u{10FFFF}";
        assert_eq!(next_prefix(max_char), None);
    }

    #[test]
    fn next_prefix_empty() {
        assert_eq!(next_prefix(""), None);
    }

    #[test]
    fn next_prefix_multibyte_utf8() {
        // The byte-increment operates on the raw UTF-8 bytes. For a
        // multi-byte char like "é" (0xC3 0xA9), incrementing the last
        // byte gives 0xC3 0xAA which is "ê". The result is still valid
        // UTF-8 because we only incremented a non-continuation byte
        // position... actually 0xA9 is a continuation byte. Incrementing
        // it to 0xAA is still a valid continuation byte range (0x80-0xBF),
        // so the result is valid UTF-8: "ê".
        assert_eq!(next_prefix("é"), Some("ê".to_string()));
    }

    #[test]
    fn dump_to_indexes_preserves_extents_and_headers() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("dump.redb")).unwrap();

        let plain = test_plain_index();
        let blob = test_blob_index();
        let tag = test_tag_index();

        store.populate_from_indexes(&plain, &blob, &tag).unwrap();

        let (dumped_plain, dumped_blob, _) = store.dump_to_indexes().unwrap();

        // The dumped blob index should have both chunk locations with
        // their extents intact.
        let loc_a = dumped_blob
            .get_block_location_ref(&Hash::from(HASH_A))
            .unwrap();
        assert_eq!(loc_a.payload_offset, 0);
        assert_eq!(loc_a.codec, 0);

        let loc_b = dumped_blob
            .get_block_location_ref(&Hash::from(HASH_B))
            .unwrap();
        assert_eq!(loc_b.payload_offset, 4096);
        assert_eq!(loc_b.codec, 1);
        assert_eq!(
            dumped_blob
                .blob_headers
                .get(Path::new("d/dd4/dd4ce/dd4ce38e")),
            Some(&test_blob_header())
        );

        // Plain index should round-trip too.
        assert_eq!(dumped_plain.files.len(), 2);
    }

    #[test]
    fn retired_blobs_round_trip_and_pending_queue_survives_populate() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("retired.redb")).unwrap();

        // Queue a pending delete, then populate with a catalog that
        // retires a blob.
        let pending = PathBuf::from("d/dead/pending");
        {
            let txn = store.db.begin_write().unwrap();
            {
                let mut table = txn.open_table(PENDING_DELETE_BLOBS).unwrap();
                let key = pending.to_string_lossy();
                table.insert(key.as_ref(), ()).unwrap();
            }
            txn.commit().unwrap();
        }
        assert_eq!(
            store.list_pending_delete_blobs().unwrap(),
            vec![pending.clone()]
        );

        let mut blob = test_blob_index();
        let retired = PathBuf::from("d/dd4/dd4ce/retired");
        blob.retired_blobs.insert(retired.clone());
        store
            .populate_from_indexes(&test_plain_index(), &blob, &test_tag_index())
            .unwrap();

        // Retirement mirrors the catalog...
        assert_eq!(
            store.list_retired_blobs().unwrap(),
            HashSet::from([retired.clone()])
        );
        // ...and the pending queue is untouched by the resync.
        assert_eq!(store.list_pending_delete_blobs().unwrap(), vec![pending]);

        // Both survive a dump and a second population cycle.
        let (_, dumped_blob, _) = store.dump_to_indexes().unwrap();
        assert_eq!(dumped_blob.retired_blobs, HashSet::from([retired.clone()]));

        store
            .populate_from_indexes(&test_plain_index(), &dumped_blob, &test_tag_index())
            .unwrap();
        assert_eq!(
            store.list_retired_blobs().unwrap(),
            HashSet::from([retired])
        );
        assert_eq!(store.list_pending_delete_blobs().unwrap().len(), 1);

        // Clearing the queue is explicit and idempotent.
        let queued = store.list_pending_delete_blobs().unwrap();
        store.remove_pending_delete_blobs(&queued).unwrap();
        assert!(store.list_pending_delete_blobs().unwrap().is_empty());
        store.remove_pending_delete_blobs(&queued).unwrap();
        assert!(store.list_pending_delete_blobs().unwrap().is_empty());
    }

    #[test]
    fn delete_object_index_removes_single_path_preserving_fileref() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("dedup.redb")).unwrap();

        // Build a FileRef with two paths so both keys point to the
        // same file_hash (the dedup scenario).
        let chunk_a = ChunkMeta {
            hash: Hash::from(HASH_A),
            size: 4096,
        };
        let fileref = FileRef {
            chunkmetas: vec![chunk_a],
            paths: HashSet::from([
                PathBuf::from("photos/original.jpg"),
                PathBuf::from("photos/copy.jpg"),
            ]),
        };
        let file_hash = Hash::from(HASH_FILE1);

        let mut plain = PlainIndex::new_empty();
        plain.files.insert(file_hash.clone(), fileref);

        // Add a BlockRef so the cascade has something to decrement.
        let mut blockref = BlockRef::new();
        blockref.references.insert(
            file_hash.clone(),
            Position {
                offset: 0,
                size: 4096,
            },
        );
        plain.blocks.insert(Hash::from(HASH_A), blockref);

        let blob = test_blob_index();
        store
            .populate_from_indexes(&plain, &blob, &TagIndex::new())
            .unwrap();

        // Delete one path. The FileRef should survive with the other
        // path, and no chunks/blobs should be removed.
        let stats = store
            .delete_object_index(&file_hash, "photos/original.jpg")
            .unwrap();
        assert_eq!(stats.blocks_removed, 0);
        assert_eq!(stats.chunks_removed, 0);
        assert!(stats.blobs_dead.is_empty());

        // The surviving path must still resolve.
        assert!(store
            .get_file_hash_by_path("photos/copy.jpg")
            .unwrap()
            .is_some());

        // The deleted path must be gone.
        assert!(store
            .get_file_hash_by_path("photos/original.jpg")
            .unwrap()
            .is_none());

        // The FileRef must still exist with one path.
        let surviving = store.get_fileref(&file_hash).unwrap().unwrap();
        assert_eq!(surviving.paths.len(), 1);
        assert!(surviving.paths.contains(&PathBuf::from("photos/copy.jpg")));

        // The blob location must still exist.
        assert!(store
            .get_blob_location(&Hash::from(HASH_A))
            .unwrap()
            .is_some());

        // The BlockRef must still exist with one reference.
        let blockref = store.get_blockref(&Hash::from(HASH_A)).unwrap().unwrap();
        assert_eq!(blockref.references.len(), 1);
        assert!(blockref.references.contains_key(&file_hash));
    }

    #[test]
    fn delete_object_index_last_path_cascades_and_drops_blob() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("last.redb")).unwrap();

        let chunk_a = ChunkMeta {
            hash: Hash::from(HASH_A),
            size: 4096,
        };
        let fileref = FileRef {
            chunkmetas: vec![chunk_a],
            paths: HashSet::from([PathBuf::from("docs/readme.txt")]),
        };
        let file_hash = Hash::from(HASH_FILE1);

        let mut blockref = BlockRef::new();
        blockref.references.insert(
            file_hash.clone(),
            Position {
                offset: 0,
                size: 4096,
            },
        );

        let mut plain = PlainIndex::new_empty();
        plain.files.insert(file_hash.clone(), fileref);
        plain.blocks.insert(Hash::from(HASH_A), blockref);

        // Use a blob index where HASH_A is the only chunk in the
        // blob, so removing it makes the blob fully dead.
        let mut blob = BlobIndex::default();
        blob.add_chunk_location(
            &Hash::from(HASH_A),
            &BlobBlockLocation::new(
                PathBuf::from("d/dd4/dd4ce/dd4ce38e"),
                &test_toc_entry(HASH_A, 0, 4096, 0),
            ),
        );

        store
            .populate_from_indexes(&plain, &blob, &TagIndex::new())
            .unwrap();

        // Delete the last path: full cascade should fire.
        let stats = store
            .delete_object_index(&file_hash, "docs/readme.txt")
            .unwrap();
        assert_eq!(stats.blocks_removed, 1);
        assert_eq!(stats.chunks_removed, 1);
        assert_eq!(stats.blobs_dead.len(), 1);

        // The FileRef, BlockRef, and blob location are all gone.
        assert!(store.get_fileref(&file_hash).unwrap().is_none());
        assert!(store.get_blockref(&Hash::from(HASH_A)).unwrap().is_none());
        assert!(store
            .get_blob_location(&Hash::from(HASH_A))
            .unwrap()
            .is_none());
    }

    /// `unlink_overwritten_path` is the overwrite-path counterpart of
    /// [`delete_object_index`](Self::delete_object_index): it must
    /// remove `path` from the old FileRef's `paths` set and cascade
    /// when that was the last path, but it must NOT remove the
    /// `path_index` entry, because [`put_object_inner`] has already
    /// repointed it at the new file_hash.
    ///
    /// This test builds the pre-overwrite state, simulates the new
    /// write committing via [`RedbStore::put_object`] (so `path_index`
    /// repoints to the new file_hash), then calls
    /// `unlink_overwritten_path` for the old file and asserts:
    /// the path_index entry still points at the new file_hash, the old
    /// FileRef is gone, the old-only chunk's blockref/blob entries are
    /// dropped, and the old-only blob is flagged dead while the new
    /// file's blob survives.
    #[test]
    fn unlink_overwritten_path_preserves_path_index_and_cascades() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("unlink.redb")).unwrap();

        // Distinct hashes for the scenario.
        let chunk_x = Hash::from("1e201111"); // old-only chunk
        let chunk_z = Hash::from("1e202222"); // new chunk
        let old_file = Hash::from("1e203333");
        let new_file = Hash::from("1e204444");

        let blob_x = PathBuf::from("x/xx/xxxx");
        let blob_z = PathBuf::from("z/zz/zzzz");
        let pos = Position {
            offset: 0,
            size: 4096,
        };
        let toc_entry = TocEntry {
            chunk_hash: Hash::from(HASH_A),
            payload_offset: 0,
            stored_len: 4096,
            raw_len: 4096,
            codec: 0,
        };

        // Old FileRef owns path "key"; chunk X is its sole chunk.
        let old_fileref = FileRef {
            chunkmetas: vec![ChunkMeta {
                hash: chunk_x.clone(),
                size: 4096,
            }],
            paths: HashSet::from([PathBuf::from("key")]),
        };
        let mut blockref_x = BlockRef::new();
        blockref_x.references.insert(old_file.clone(), pos.clone());

        let mut plain = PlainIndex::new_empty();
        plain.files.insert(old_file.clone(), old_fileref);
        plain.blocks.insert(chunk_x.clone(), blockref_x);

        let mut blob = BlobIndex::default();
        blob.add_chunk_location(
            &chunk_x,
            &BlobBlockLocation::new(blob_x.clone(), &toc_entry),
        );

        store
            .populate_from_indexes(&plain, &blob, &TagIndex::new())
            .unwrap();

        // Sanity: path_index["key"] -> old_file before overwrite.
        assert_eq!(
            store.get_file_hash_by_path("key").unwrap().unwrap(),
            old_file
        );

        // Simulate the new write committing: repoint path_index["key"]
        // to new_file and add new_file's FileRef + chunk Z blob entry
        // via the real put_object path, exactly as put_object_inner
        // would.
        let new_fileref = FileRef {
            chunkmetas: vec![ChunkMeta {
                hash: chunk_z.clone(),
                size: 4096,
            }],
            paths: HashSet::from([PathBuf::from("key")]),
        };
        store
            .put_object(
                &new_file,
                &new_fileref,
                "key",
                &[(
                    chunk_z.clone(),
                    BlobBlockLocation::new(blob_z.clone(), &toc_entry),
                )],
                &HashMap::new(),
                &[(chunk_z.clone(), new_file.clone(), pos.clone())],
            )
            .unwrap();

        // path_index["key"] now points at new_file.
        assert_eq!(
            store.get_file_hash_by_path("key").unwrap().unwrap(),
            new_file
        );

        // Unlink the old file's reference to "key". This must NOT
        // remove path_index["key"].
        let stats = store.unlink_overwritten_path(&old_file, "key").unwrap();
        assert_eq!(stats.blocks_removed, 1);
        assert_eq!(stats.chunks_removed, 1);
        assert_eq!(stats.blobs_dead, vec![blob_x.clone()]);

        // The path_index entry is preserved and still points at the
        // new file_hash (this is the whole point of the overwrite
        // variant).
        assert_eq!(
            store.get_file_hash_by_path("key").unwrap().unwrap(),
            new_file
        );

        // The old FileRef is gone; the new one survives with "key".
        assert!(store.get_fileref(&old_file).unwrap().is_none());
        let surviving_new = store.get_fileref(&new_file).unwrap().unwrap();
        assert!(surviving_new.paths.contains(&PathBuf::from("key")));

        // The old-only chunk X is dropped; chunk Z survives.
        assert!(store.get_blockref(&chunk_x).unwrap().is_none());
        assert!(store.get_blob_location(&chunk_x).unwrap().is_none());
        assert!(store.get_blob_location(&chunk_z).unwrap().is_some());
    }

    /// When the old FileRef still has other paths after unlinking the
    /// overwritten one, `unlink_overwritten_path` must write the
    /// trimmed FileRef back and NOT cascade: no blocks removed, no
    /// blobs dead, and `path_index[key]` still points at the new
    /// file_hash.
    #[test]
    fn unlink_overwritten_path_preserves_fileref_when_other_paths_remain() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("unlink_keep.redb")).unwrap();

        let chunk_x = Hash::from("1e201111");
        let chunk_z = Hash::from("1e202222");
        let old_file = Hash::from("1e203333");
        let new_file = Hash::from("1e204444");

        let blob_x = PathBuf::from("x/xx/xxxx");
        let blob_z = PathBuf::from("z/zz/zzzz");
        let pos = Position {
            offset: 0,
            size: 4096,
        };
        let toc_entry = TocEntry {
            chunk_hash: Hash::from(HASH_A),
            payload_offset: 0,
            stored_len: 4096,
            raw_len: 4096,
            codec: 0,
        };

        // Old FileRef owns two paths: "key" (being overwritten) and
        // "backup" (kept). chunk X is its sole chunk.
        let old_fileref = FileRef {
            chunkmetas: vec![ChunkMeta {
                hash: chunk_x.clone(),
                size: 4096,
            }],
            paths: HashSet::from([PathBuf::from("key"), PathBuf::from("backup")]),
        };
        let mut blockref_x = BlockRef::new();
        blockref_x.references.insert(old_file.clone(), pos.clone());

        let mut plain = PlainIndex::new_empty();
        plain.files.insert(old_file.clone(), old_fileref);
        plain.blocks.insert(chunk_x.clone(), blockref_x);

        let mut blob = BlobIndex::default();
        blob.add_chunk_location(&chunk_x, &BlobBlockLocation::new(blob_x, &toc_entry));

        store
            .populate_from_indexes(&plain, &blob, &TagIndex::new())
            .unwrap();

        // Simulate the new write repointing path_index["key"].
        let new_fileref = FileRef {
            chunkmetas: vec![ChunkMeta {
                hash: chunk_z.clone(),
                size: 4096,
            }],
            paths: HashSet::from([PathBuf::from("key")]),
        };
        store
            .put_object(
                &new_file,
                &new_fileref,
                "key",
                &[(chunk_z.clone(), BlobBlockLocation::new(blob_z, &toc_entry))],
                &HashMap::new(),
                &[(chunk_z.clone(), new_file.clone(), pos.clone())],
            )
            .unwrap();

        // Unlink "key" from the old FileRef. "backup" remains, so no
        // cascade should fire.
        let stats = store.unlink_overwritten_path(&old_file, "key").unwrap();
        assert_eq!(stats.blocks_removed, 0);
        assert_eq!(stats.chunks_removed, 0);
        assert!(stats.blobs_dead.is_empty());

        // path_index["key"] still points at the new file_hash.
        assert_eq!(
            store.get_file_hash_by_path("key").unwrap().unwrap(),
            new_file
        );
        // path_index["backup"] still points at the old file_hash.
        assert_eq!(
            store.get_file_hash_by_path("backup").unwrap().unwrap(),
            old_file
        );

        // The old FileRef survives with only "backup".
        let surviving_old = store.get_fileref(&old_file).unwrap().unwrap();
        assert_eq!(surviving_old.paths.len(), 1);
        assert!(surviving_old.paths.contains(&PathBuf::from("backup")));

        // chunk X is still referenced by the old FileRef via "backup",
        // so its blockref and blob location survive.
        let blockref = store.get_blockref(&chunk_x).unwrap().unwrap();
        assert!(blockref.references.contains_key(&old_file));
        assert!(store.get_blob_location(&chunk_x).unwrap().is_some());
    }

    #[test]
    fn delete_object_index_corrupt_fileref_returns_error() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("corrupt_fileref.redb")).unwrap();

        let plain = test_plain_index();
        let blob = test_blob_index();
        store
            .populate_from_indexes(&plain, &blob, &TagIndex::new())
            .unwrap();

        // Corrupt the FileRef CBOR by writing garbage to file_index.
        store.corrupt_fileref(&Hash::from(HASH_FILE1));

        // delete_object_index must return a hard error instead of
        // silently treating the corrupt fileref as missing.
        let result = store.delete_object_index(&Hash::from(HASH_FILE1), "docs/readme.txt");
        assert!(result.is_err());
    }

    #[test]
    fn delete_object_index_corrupt_blockref_returns_error() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("corrupt_blockref.redb")).unwrap();

        let plain = test_plain_index();
        let blob = test_blob_index();
        store
            .populate_from_indexes(&plain, &blob, &TagIndex::new())
            .unwrap();

        // Corrupt the BlockRef CBOR for chunk A.
        store.corrupt_blockref(&Hash::from(HASH_A));

        // delete_object_index must return a hard error when
        // deserializing the corrupt BlockRef, instead of silently
        // skipping the cascade.
        let result = store.delete_object_index(&Hash::from(HASH_FILE1), "docs/readme.txt");
        assert!(result.is_err());
    }

    #[test]
    fn put_object_corrupt_blockref_returns_error() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("corrupt_put.redb")).unwrap();

        let plain = test_plain_index();
        let blob = test_blob_index();
        store
            .populate_from_indexes(&plain, &blob, &TagIndex::new())
            .unwrap();

        // Corrupt the BlockRef for chunk A.
        store.corrupt_blockref(&Hash::from(HASH_A));

        // Attempting to put_object with a blockref_update that
        // references chunk A must return a hard error instead of
        // silently creating a fresh BlockRef that drops all existing
        // references.
        let fileref = FileRef {
            chunkmetas: vec![ChunkMeta {
                hash: Hash::from(HASH_A),
                size: 4096,
            }],
            paths: HashSet::from([PathBuf::from("new/path.txt")]),
        };
        let result = store.put_object(
            &Hash::from(HASH_FILE1),
            &fileref,
            "new/path.txt",
            &[],
            &HashMap::new(),
            &[(
                Hash::from(HASH_A),
                Hash::from(HASH_FILE1),
                Position {
                    offset: 0,
                    size: 4096,
                },
            )],
        );
        assert!(result.is_err());
    }

    /// Snapshot the `file_times` table. Tests assert on this directly
    /// because the LWW ordering data has no public read path.
    fn file_times_of(store: &RedbStore) -> HashMap<Hash, i64> {
        let txn = store.db.begin_read().unwrap();
        let table = txn.open_table(FILE_TIMES).unwrap();
        let mut out = HashMap::new();
        for item in table.iter().unwrap() {
            let (key, value) = item.unwrap();
            out.insert(Hash::from(key.value()), value.value());
        }
        out
    }

    /// Snapshot the `deleted_files` table.
    fn deleted_files_of(store: &RedbStore) -> HashMap<Hash, i64> {
        let txn = store.db.begin_read().unwrap();
        let table = txn.open_table(DELETED_FILES).unwrap();
        let mut out = HashMap::new();
        for item in table.iter().unwrap() {
            let (key, value) = item.unwrap();
            out.insert(Hash::from(key.value()), value.value());
        }
        out
    }

    /// Build a one-file, one-chunk `(PlainIndex, BlobIndex)` pair whose
    /// names are derived from `label` so successive populations in one
    /// test never collide.
    fn single_file_indexes(
        label: &str,
        path: &str,
        tag: Option<&str>,
        file_ts: Option<i64>,
        tombstone: Option<i64>,
    ) -> (PlainIndex, BlobIndex, TagIndex) {
        let chunk_hash = Hash::from(format!("1e20{}", hex::encode(label)).as_str());
        let file_hash = Hash::from(format!("1e21{}", hex::encode(label)).as_str());
        let chunkmeta = ChunkMeta {
            hash: chunk_hash.clone(),
            size: 4096,
        };
        let fileref = FileRef {
            chunkmetas: vec![chunkmeta],
            paths: HashSet::from([PathBuf::from(path)]),
        };

        let mut blockref = BlockRef::new();
        blockref.references.insert(
            file_hash.clone(),
            Position {
                offset: 0,
                size: 4096,
            },
        );

        let mut plain = PlainIndex::new_empty();
        plain.files.insert(file_hash.clone(), fileref);
        plain.blocks.insert(chunk_hash.clone(), blockref);
        if let Some(ts) = file_ts {
            plain.file_times.insert(file_hash.clone(), ts);
        }
        if let Some(ts) = tombstone {
            plain.deleted_files.insert(file_hash.clone(), ts);
        }

        let mut blob = BlobIndex::default();
        blob.add_chunk_location(
            &chunk_hash,
            &BlobBlockLocation::new(
                PathBuf::from(format!("d/{}", label)),
                &TocEntry {
                    chunk_hash: chunk_hash.clone(),
                    payload_offset: 0,
                    stored_len: 4096,
                    raw_len: 4096,
                    codec: 0,
                },
            ),
        );

        let mut tag_index = TagIndex::new();
        if let Some(tag_name) = tag {
            tag_index.add_tag(&file_hash, tag_name);
        }

        (plain, blob, tag_index)
    }

    /// Re-populating from authoritative indexes must empty every table
    /// first. A row that only redb still knew about (a file deleted on a
    /// peer, then resynced) must not survive as a phantom.
    #[test]
    fn populate_from_indexes_clears_stale_rows_in_every_table() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("stale.redb")).unwrap();

        // First population: file A with a path, chunk, block, tag, add
        // time, and tombstone.
        let (plain_a, blob_a, tag_a) = single_file_indexes(
            "aa",
            "docs/readme.txt",
            Some("important"),
            Some(111),
            Some(222),
        );
        store
            .populate_from_indexes(&plain_a, &blob_a, &tag_a)
            .unwrap();
        assert_eq!(store.path_count().unwrap(), 1);
        assert_eq!(store.file_count().unwrap(), 1);
        assert_eq!(store.blob_count().unwrap(), 1);
        assert_eq!(store.block_count().unwrap(), 1);
        assert_eq!(store.tag_count().unwrap(), 1);
        assert_eq!(file_times_of(&store).len(), 1);
        assert_eq!(deleted_files_of(&store).len(), 1);

        // Second population: only file B, nothing that overlaps A.
        let (plain_b, blob_b, tag_b) = single_file_indexes("bb", "only.txt", None, None, None);
        store
            .populate_from_indexes(&plain_b, &blob_b, &tag_b)
            .unwrap();

        // Exactly the new rows survive, table by table.
        assert_eq!(store.path_count().unwrap(), 1);
        assert_eq!(store.file_count().unwrap(), 1);
        assert_eq!(store.blob_count().unwrap(), 1);
        assert_eq!(store.block_count().unwrap(), 1);
        assert_eq!(store.tag_count().unwrap(), 0);
        assert!(file_times_of(&store).is_empty());
        assert!(deleted_files_of(&store).is_empty());

        // Nothing from file A is reachable through any lookup.
        let (old_plain, _, _) = single_file_indexes(
            "aa",
            "docs/readme.txt",
            Some("important"),
            Some(111),
            Some(222),
        );
        let old_file_hash = old_plain.files.keys().next().cloned().unwrap();
        let old_chunk_hash = old_plain.blocks.keys().next().cloned().unwrap();

        assert!(store
            .get_file_hash_by_path("docs/readme.txt")
            .unwrap()
            .is_none());
        assert!(store.get_fileref(&old_file_hash).unwrap().is_none());
        assert!(store.get_blockref(&old_chunk_hash).unwrap().is_none());
        assert!(store.get_blob_location(&old_chunk_hash).unwrap().is_none());
        assert!(store
            .get_file_hashes_for_tag("important")
            .unwrap()
            .is_empty());

        // The new rows are intact.
        assert!(store.get_file_hash_by_path("only.txt").unwrap().is_some());
        assert_eq_counts(&store, &plain_b, &blob_b);
    }

    /// Small helper: assert redb row counts match the populated indexes.
    fn assert_eq_counts(store: &RedbStore, plain: &PlainIndex, blob: &BlobIndex) {
        assert_eq!(store.file_count().unwrap() as usize, plain.files.len());
        assert_eq!(store.block_count().unwrap() as usize, plain.blocks.len());
        assert_eq!(store.blob_count().unwrap() as usize, blob.map.len());
    }

    /// `file_times` and `deleted_files` must survive a populate -> dump
    /// round trip, so the last-write-wins data reaches the published
    /// index.
    #[test]
    fn file_times_and_deleted_files_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("lww_roundtrip.redb")).unwrap();

        let live = Hash::from(HASH_FILE1);
        let dead = Hash::from(HASH_A);

        let mut plain = PlainIndex::new_empty();
        plain.files.insert(
            live.clone(),
            FileRef {
                chunkmetas: vec![ChunkMeta {
                    hash: Hash::from(HASH_B),
                    size: 4096,
                }],
                paths: HashSet::from([PathBuf::from("live.txt")]),
            },
        );
        plain.file_times.insert(live.clone(), 1_700_000_001);
        plain.deleted_files.insert(dead.clone(), 1_700_000_002);

        store
            .populate_from_indexes(&plain, &BlobIndex::default(), &TagIndex::new())
            .unwrap();

        assert_eq!(file_times_of(&store).get(&live), Some(&1_700_000_001));
        assert_eq!(deleted_files_of(&store).get(&dead), Some(&1_700_000_002));

        let (dumped, _, _) = store.dump_to_indexes().unwrap();
        assert_eq!(dumped.files.len(), 1);
        assert_eq!(dumped.file_times.get(&live), Some(&1_700_000_001));
        assert_eq!(dumped.deleted_files.get(&dead), Some(&1_700_000_002));
    }

    /// A `PutObject` records an add time and drops any tombstone it
    /// supersedes. The add time must come out strictly greater than the
    /// old tombstone, because `apply_deletion_lww` lets a tombstone with
    /// `del_ts >= file_ts` win and would otherwise undo the re-PUT.
    #[test]
    fn put_object_records_file_time_and_clears_tombstone_ahead_of_it() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("lww_put.redb")).unwrap();

        let file_hash = Hash::from(HASH_FILE1);
        // Far-future tombstone: the clock alone cannot beat it, so a
        // passing test proves the `del_ts + 1` step, not just `now`.
        let tombstone_ts: i64 = 4_000_000_000;

        let mut plain = PlainIndex::new_empty();
        plain.deleted_files.insert(file_hash.clone(), tombstone_ts);
        store
            .populate_from_indexes(&plain, &BlobIndex::default(), &TagIndex::new())
            .unwrap();
        assert_eq!(
            deleted_files_of(&store).get(&file_hash),
            Some(&tombstone_ts)
        );

        let chunk_hash = Hash::from(HASH_A);
        let fileref = FileRef {
            chunkmetas: vec![ChunkMeta {
                hash: chunk_hash.clone(),
                size: 4096,
            }],
            paths: HashSet::from([PathBuf::from("docs/readme.txt")]),
        };
        let position = Position {
            offset: 0,
            size: 4096,
        };
        let toc_entry = TocEntry {
            chunk_hash: chunk_hash.clone(),
            payload_offset: 0,
            stored_len: 4096,
            raw_len: 4096,
            codec: 0,
        };
        store
            .put_object(
                &file_hash,
                &fileref,
                "docs/readme.txt",
                &[(
                    chunk_hash.clone(),
                    BlobBlockLocation::new(PathBuf::from("d/dd4/dd4ce/dd4ce38e"), &toc_entry),
                )],
                &HashMap::new(),
                &[(chunk_hash, file_hash.clone(), position)],
            )
            .unwrap();

        let ts = file_times_of(&store)
            .get(&file_hash)
            .copied()
            .expect("put_object must record a file time");
        assert!(
            ts > tombstone_ts,
            "re-PUT add time {ts} must be strictly greater than tombstone {tombstone_ts}"
        );
        assert!(
            deleted_files_of(&store).is_empty(),
            "put_object must clear the tombstone it supersedes"
        );
        assert_eq!(
            store.get_file_hash_by_path("docs/readme.txt").unwrap(),
            Some(file_hash.clone())
        );
    }

    /// Deleting the last path records a tombstone and drops the add
    /// time. The tombstone must be at least the old add time so the
    /// delete wins the merge even within the same second.
    #[test]
    fn delete_object_index_records_tombstone_and_clears_file_time() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("lww_delete.redb")).unwrap();

        let file_hash = Hash::from(HASH_FILE1);
        let chunk_hash = Hash::from(HASH_A);
        // Far-future add time: proves the tombstone is clamped up to it
        // rather than just stamped with the wall clock.
        let add_ts: i64 = 4_000_000_000;

        let mut blockref = BlockRef::new();
        blockref.references.insert(
            file_hash.clone(),
            Position {
                offset: 0,
                size: 4096,
            },
        );
        let mut plain = PlainIndex::new_empty();
        plain.files.insert(
            file_hash.clone(),
            FileRef {
                chunkmetas: vec![ChunkMeta {
                    hash: chunk_hash.clone(),
                    size: 4096,
                }],
                paths: HashSet::from([PathBuf::from("docs/readme.txt")]),
            },
        );
        plain.blocks.insert(chunk_hash.clone(), blockref);
        plain.file_times.insert(file_hash.clone(), add_ts);

        let mut blob = BlobIndex::default();
        blob.add_chunk_location(
            &chunk_hash,
            &BlobBlockLocation::new(
                PathBuf::from("d/dd4/dd4ce/dd4ce38e"),
                &test_toc_entry(HASH_A, 0, 4096, 0),
            ),
        );

        store
            .populate_from_indexes(&plain, &blob, &TagIndex::new())
            .unwrap();

        let stats = store
            .delete_object_index(&file_hash, "docs/readme.txt")
            .unwrap();
        assert_eq!(stats.blocks_removed, 1);

        assert!(
            !file_times_of(&store).contains_key(&file_hash),
            "the add time must be replaced by the tombstone"
        );
        let del_ts = deleted_files_of(&store)
            .get(&file_hash)
            .copied()
            .expect("delete must record a tombstone");
        assert!(
            del_ts >= add_ts,
            "tombstone {del_ts} must be at least the add time {add_ts}"
        );

        // The dump carries the tombstone to the published index.
        let (dumped, _, _) = store.dump_to_indexes().unwrap();
        assert_eq!(dumped.deleted_files.get(&file_hash), Some(&del_ts));
        assert!(dumped.files.is_empty());
    }
}
