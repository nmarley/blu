use core::fmt::Debug;
use lru::LruCache;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio::sync::RwLock;
use tokio::task::JoinSet;

use crate::block::DEFAULT_CHUNK_SIZE;
use crate::compression::{compress, compress_with_progress, decompress, IncrementalGzDecoder};
use crate::dek_provider::{
    decrypt_envelope, decrypt_v3_segments_into, encrypt_envelope_segmented, last_segment_for,
    DekProvider,
};
use crate::error::BluError;
use crate::hash::{self, Hash};
use crate::io::{gen_std_enc_serde, Position};
use crate::storage::{self, BackendKind};
use crate::v3format;

/// the default on-disk filename for the blob index
pub const BLOB_INDEX_FILENAME: &str = "blob_index.dat";

/// Default v3 segment size in bytes (512 KiB). Each encrypted segment
/// is exactly this many plaintext bytes plus a 16-byte tag on disk.
/// Stored per-blob in the v3 header, so it is tunable without a format
/// bump.
pub const DEFAULT_SEGMENT_SIZE: usize = 524_288;

/// Number of leading bytes to fetch when probing a blob's format
/// version and (for v3) parsing its header before a prefix range read.
/// A v3 header is `20 + wrapped_dek_len` bytes; the wrapped DEK is an
/// age-wrapped 32-byte key (well under 512 bytes), so this comfortably
/// covers any real header while staying negligible against a segment.
const V3_HEADER_PROBE_BYTES: u64 = 512;

/// Hard cap on a v3 header read from a blob.
///
/// The length field that drives a header extension is not authenticated,
/// so a corrupt or hostile value must never translate into an unbounded
/// fetch. A real header is `28 + wrapped_dek_len` bytes, where the
/// wrapped DEK is a 32-byte key wrapped by age (well under a kilobyte).
const MAX_V3_HEADER_BYTES: usize = 64 * 1024;
// Default chunk size (4096 * 128) * 128 will fit into a blob file by default
// ... around 64 MiB
const DEFAULT_BLOB_CAPACITY_BYTES: usize = DEFAULT_CHUNK_SIZE << 7;

// backend::Local
// backend::S3
// backend::DO
// backend::AzureBlob
// backend::GCS

/// Telemetry from [`BlobBuffer`] seal/upload work.
///
/// Facts only: no ciphertext or key material. Callers map these into UI
/// events. Delivery is best-effort via `try_send`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlobBufferEvent {
    /// A blob was sealed and handed to a background put.
    Sealed {
        /// Short content id for display.
        short_id: String,
        /// Encrypted blob size in bytes.
        bytes: u64,
    },
    /// A background put completed successfully.
    Uploaded {
        /// Short content id for display.
        short_id: String,
        /// Encrypted blob size in bytes.
        bytes: u64,
    },
    /// A background put failed.
    UploadFailed {
        /// Short content id for display.
        short_id: String,
        /// Display error message.
        error: String,
    },
}

/// Outcome of one background blob put (joined from the inflight set).
struct UploadOutcome {
    short_id: String,
    bytes: u64,
    result: Result<PathBuf, BluError>,
}

/// BlobBuffer writes blob files, re-indexes and re-orgs in case of many blocks
/// (or unused blocks), etc.
///
/// Blob uploads are pipelined: when the buffer fills up, the blob is
/// compressed, encrypted, and handed off to a background upload task.
/// The buffer resets immediately so the next blob can start filling
/// while earlier ones are still uploading, up to the backend's
/// concurrency budget ([`BackendKind::concurrency`]). Completions are
/// polled during [`BlobBuffer::add_chunk`] so backend failures surface
/// early; the tail is drained in [`BlobBuffer::finalize`].
// #[derive(Debug)]
pub struct BlobBuffer {
    storage_backend: BackendKind,

    // encryption
    keys: DekProvider,

    // transient
    data: Vec<u8>,
    blob_capacity: usize,
    offset: usize,
    positions: HashMap<Hash, BlobBlockLocation>,

    // in-flight upload tasks
    inflight: JoinSet<UploadOutcome>,
    /// Max concurrent background puts (at least 1).
    max_inflight: usize,

    // optional telemetry (CLI progress); never carries secrets
    events: Option<mpsc::Sender<BlobBufferEvent>>,
}

impl BlobBuffer {
    /// Create a new BlobBuffer with the default capacity
    pub fn new(backend: &BackendKind, keys: DekProvider) -> Self {
        Self::with_capacity(backend, keys, DEFAULT_BLOB_CAPACITY_BYTES)
    }

    /// Create a new BlobBuffer with a specified capacity.
    ///
    /// Concurrent background puts inherit the backend's concurrency
    /// budget, so a slow link is never oversubscribed by uploads.
    pub fn with_capacity(backend: &BackendKind, keys: DekProvider, capacity: usize) -> Self {
        Self {
            storage_backend: backend.clone(),
            keys,
            data: vec![],
            blob_capacity: capacity,
            offset: 0,
            positions: HashMap::new(),
            inflight: JoinSet::new(),
            max_inflight: backend.concurrency(),
            events: None,
        }
    }

    /// Cap concurrent background blob puts (minimum 1).
    pub fn with_max_inflight(mut self, max: usize) -> Self {
        self.max_inflight = max.max(1);
        self
    }

    /// Attach a telemetry channel for seal/upload events.
    ///
    /// Replaces any previously attached sender. Events are delivered with
    /// `try_send` and may be dropped if the consumer is slow.
    pub fn set_event_sender(&mut self, tx: mpsc::Sender<BlobBufferEvent>) {
        self.events = Some(tx);
    }

    /// Write a block of data to the blob buffer. If the buffer is full, it will be flushed to disk
    /// and a new one started.
    ///
    /// The chunk is copied into the buffer, so the caller keeps ownership.
    ///
    /// To be used with [`BlobBuffer::finalize`].
    pub async fn add_chunk(&mut self, chunk: &[u8], idx: &mut BlobIndex) -> Result<(), BluError> {
        // Surface completed (or failed) puts before doing more work.
        self.poll_completed()?;

        let chunk_hash = Hash::from(hash::multihash(chunk).to_bytes());
        self.data.extend_from_slice(chunk);
        let size = chunk.len();
        // remap the path after writing and then add to the blob_index
        self.positions.insert(
            chunk_hash,
            BlobBlockLocation {
                path: "".into(),
                position: Position {
                    offset: self.offset,
                    size,
                },
                compressed_end: None,
            },
        );
        self.offset += size;

        if self.is_full() {
            let path = self.seal_and_upload(idx).await?;
            debug!("Sealed blob for upload at {:?}!", path);
            // A just-spawned put may already be done on a fast local backend.
            self.poll_completed()?;
            return Ok(());
        }

        trace!("Added chunk to memory!");
        Ok(())
    }

    /// Finalize the blob buffer, writing the last blob to disk and
    /// waiting for all in-flight uploads to complete.
    pub async fn finalize(&mut self, idx: &mut BlobIndex) -> Result<(), BluError> {
        if !self.is_empty() {
            self.seal_and_upload(idx).await?;
        }

        while let Some(joined) = self.inflight.join_next().await {
            self.handle_joined(joined)?;
        }

        Ok(())
    }

    /// Compress, encrypt, derive the path, update the index, spawn
    /// the upload in the background, and reset the buffer.
    ///
    /// The buffered plaintext is taken out of `self` first, so the
    /// buffer is empty and reusable no matter how sealing ends, and each
    /// large buffer is dropped as soon as the next stage no longer needs
    /// it: the plaintext goes before the ciphertext exists, and the
    /// compressed stream goes before the ciphertext is hashed and moved
    /// into the upload task.
    ///
    /// Returns the content-addressed path (known before the upload
    /// completes because it is derived from the hash of the encrypted
    /// blob data). Awaits in-flight puts when at the concurrency cap
    /// so ciphertext and connections cannot pile up without bound.
    async fn seal_and_upload(&mut self, idx: &mut BlobIndex) -> Result<PathBuf, BluError> {
        let data = std::mem::take(&mut self.data);
        let mut positions = std::mem::take(&mut self.positions);
        self.offset = 0;

        // Order chunks by their decompressed offset so the compressed
        // regions line up with insertion order. region_endpoints are
        // cumulative decompressed offsets (each chunk's offset + size).
        let mut ordered: Vec<Hash> = positions.keys().cloned().collect();
        ordered.sort_by_key(|h| positions[h].position.offset);
        let region_endpoints: Vec<usize> = ordered
            .iter()
            .map(|h| {
                let pos = &positions[h].position;
                pos.offset + pos.size
            })
            .collect();

        let (compressed, compressed_ends) = compress_with_progress(&data, &region_endpoints)?;
        drop(data);
        let encrypted = encrypt_envelope_segmented(&compressed, DEFAULT_SEGMENT_SIZE, &self.keys)?;
        drop(compressed);

        let blob_hash = Hash::from(hash::multihash(&encrypted).to_bytes());
        let path = storage::path_for(&blob_hash)?;
        let short_id = blob_hash.dbg_short(7);
        let encrypted_bytes = encrypted.len() as u64;

        // Update the index immediately (path is deterministic). Record
        // each chunk's compressed-end offset so the v3 reader can
        // compute its segment prefix.
        for (i, chunk_hash) in ordered.iter().enumerate() {
            let location = positions
                .get_mut(chunk_hash)
                .expect("hash came from positions keys");
            location.path = path.clone();
            location.compressed_end = Some(compressed_ends[i]);
            idx.add_chunk_location(chunk_hash, location);
        }
        drop(positions);

        self.emit(BlobBufferEvent::Sealed {
            short_id: short_id.clone(),
            bytes: encrypted_bytes,
        });

        // Backpressure: do not spawn past the concurrency cap.
        self.wait_for_upload_slot().await?;

        // Spawn the upload in the background. BluError is Send + Sync,
        // so no stringification workaround is needed.
        let backend = self.storage_backend.clone();
        self.inflight.spawn(async move {
            let result = backend.write_data(&blob_hash, encrypted).await;
            UploadOutcome {
                short_id,
                bytes: encrypted_bytes,
                result,
            }
        });

        Ok(path)
    }

    /// Await completed puts until there is room under `max_inflight`.
    async fn wait_for_upload_slot(&mut self) -> Result<(), BluError> {
        while self.inflight.len() >= self.max_inflight {
            let joined = self
                .inflight
                .join_next()
                .await
                .expect("inflight non-empty when at capacity");
            self.handle_joined(joined)?;
        }
        Ok(())
    }

    /// Drain any uploads that have already finished without awaiting.
    fn poll_completed(&mut self) -> Result<(), BluError> {
        while let Some(joined) = self.inflight.try_join_next() {
            self.handle_joined(joined)?;
        }
        Ok(())
    }

    /// Number of background puts still running (test / diagnostics).
    #[cfg(test)]
    fn inflight_len(&self) -> usize {
        self.inflight.len()
    }

    fn handle_joined(
        &mut self,
        joined: Result<UploadOutcome, tokio::task::JoinError>,
    ) -> Result<(), BluError> {
        let outcome = joined
            .map_err(|e| BluError::Internal(format!("blob upload task failed to join: {}", e)))?;
        match outcome.result {
            Ok(_) => {
                self.emit(BlobBufferEvent::Uploaded {
                    short_id: outcome.short_id,
                    bytes: outcome.bytes,
                });
                Ok(())
            }
            Err(e) => {
                self.emit(BlobBufferEvent::UploadFailed {
                    short_id: outcome.short_id,
                    error: e.to_string(),
                });
                Err(e)
            }
        }
    }

    fn emit(&self, event: BlobBufferEvent) {
        if let Some(tx) = &self.events {
            let _ = tx.try_send(event);
        }
    }

    fn is_full(&self) -> bool {
        self.data.len() >= self.blob_capacity
    }
    fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

/// BlobBlockLocation is a path to a blob file and a position (offset/size)
#[derive(Debug, PartialEq, Serialize, Deserialize, Clone, Eq)]
pub struct BlobBlockLocation {
    path: PathBuf,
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

/// The number of decrypted blobs to keep in the LRU cache. With 512 KiB
/// chunks and 128 chunks per blob, each cached entry is ~64 MiB decompressed,
/// so 10 entries caps memory at ~640 MiB worst case.
pub(crate) const BLOB_CACHE_CAPACITY: usize = 10;

/// Decoded state for one blob, shared by every reader of that blob.
#[derive(Default)]
enum BlobCacheEntry {
    /// Nothing has been decoded yet.
    #[default]
    Empty,
    /// A v3 blob decoded through segment `next_segment - 1` and no
    /// further; `decoder` holds the decompressed prefix decoded so far.
    V3Prefix(Box<V3PrefixState>),
    /// The whole blob, decrypted and decompressed.
    Complete(Vec<u8>),
}

/// Incremental read position inside a v3 blob.
///
/// The plaintext DEK is deliberately not kept here: it is unwrapped for
/// the duration of one segment range and zeroized when that call
/// returns.
struct V3PrefixState {
    /// Parsed v3 header of the blob.
    header: v3format::V3Header,
    /// Byte offset where segment 0 begins.
    payload_offset: usize,
    /// Index of the next segment to fetch and decrypt.
    next_segment: u32,
    /// Decompressed bytes decoded so far. Segments are pushed into it as
    /// they arrive, so no earlier segment is ever decrypted or
    /// decompressed again.
    decoder: IncrementalGzDecoder,
}

/// EncBlobReader reads encrypted blobs from storage, decrypts and
/// decompresses them, and caches the decoded result.
///
/// The reader is shared across concurrent handlers (e.g., multiple
/// `blu serve` streaming requests). Two lock levels keep that safe:
///
/// - `cache` is a `std::sync::Mutex` over the LRU map, locked only to
///   look up or insert the entry for one blob and always released
///   before any `.await` or before taking an entry's own lock.
/// - Each entry has its own `tokio::sync::RwLock`, held for as long as
///   it takes to serve or advance that blob. Nothing that holds an
///   entry lock ever locks `cache`.
///
/// Concurrent readers of the same blob therefore dedupe onto one
/// decode: the first one advances the entry under the write lock and
/// the rest find its work already done.
pub struct EncBlobReader {
    /// Map from blob hash to its shared decode state.
    cache: std::sync::Mutex<LruCache<Hash, Arc<RwLock<BlobCacheEntry>>>>,
    keys: DekProvider,
    backend: BackendKind,
}

impl EncBlobReader {
    /// Create a new EncBlobReader with the default cache capacity.
    pub fn new(keys: DekProvider, backend: BackendKind) -> Self {
        Self::with_capacity(keys, backend, BLOB_CACHE_CAPACITY)
    }

    /// Create a new EncBlobReader with a custom cache capacity (number
    /// of blobs to keep in the LRU cache).
    pub fn with_capacity(keys: DekProvider, backend: BackendKind, capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity.max(1)).expect("max(1) guarantees nonzero");
        Self {
            cache: std::sync::Mutex::new(LruCache::new(cap)),
            keys,
            backend,
        }
    }

    /// Get the bytes for the chunk at the specified position within its
    /// blob.
    ///
    /// The returned `Vec<u8>` is owned, so no lock is ever held across an
    /// await point after the slice is copied out or returned to the
    /// caller.
    ///
    /// v3 blobs are read as a growing prefix: a chunk only needs the
    /// segments covering its compressed bytes, and segments already
    /// decoded are never fetched or decrypted again. v2 blobs are read
    /// whole.
    pub async fn get_bytes(&self, location_ref: &BlobBlockLocation) -> Result<Vec<u8>, BluError> {
        let hash = storage::hash_from_path(&location_ref.path)?;
        let pos = &location_ref.position;
        let chunk_end = pos.offset.checked_add(pos.size).ok_or_else(|| {
            BluError::DecryptionFailed(format!(
                "chunk position overflows: offset {} plus size {} for {}",
                pos.offset,
                pos.size,
                location_ref.path.display()
            ))
        })?;

        // Fetch (or create) the entry for this blob. The map mutex is
        // held only here and dropped before any await.
        let entry = {
            let mut cache = self.cache.lock().expect("blob cache mutex poisoned");
            match cache.get(&hash) {
                Some(entry) => entry.clone(),
                None => {
                    let fresh = Arc::new(RwLock::new(BlobCacheEntry::Empty));
                    cache.put(hash, fresh.clone());
                    fresh
                }
            }
        };

        // Fast path: this chunk is already decoded.
        {
            let guard = entry.read().await;
            if let Some(chunk) = decoded_chunk(&guard, pos.offset, chunk_end, location_ref)? {
                trace!("Blob cache hit: {}", location_ref.path.display());
                return Ok(chunk);
            }
        }

        // Slow path: advance the entry under its write lock. Re-checking
        // coverage under that lock is what dedupes concurrent readers of
        // the same blob.
        let mut guard = entry.write().await;
        if let Some(chunk) = decoded_chunk(&guard, pos.offset, chunk_end, location_ref)? {
            return Ok(chunk);
        }
        self.advance(&mut guard, location_ref, pos.offset, chunk_end)
            .await
    }

    /// Advance `entry` until it covers the chunk `[offset, end)` and
    /// return that chunk.
    ///
    /// The cached state is taken out of the entry first, so a failure
    /// part-way through never leaves a half-advanced decoder behind:
    /// the entry is either restored at its new position or left empty.
    async fn advance(
        &self,
        entry: &mut BlobCacheEntry,
        location_ref: &BlobBlockLocation,
        offset: usize,
        end: usize,
    ) -> Result<Vec<u8>, BluError> {
        match std::mem::take(entry) {
            BlobCacheEntry::Complete(data) => {
                // Full blob data that does not cover the chunk means the
                // index and the blob disagree. Keep the decoded data.
                let chunk = slice_chunk(&data, offset, end, location_ref);
                *entry = BlobCacheEntry::Complete(data);
                chunk
            }
            BlobCacheEntry::V3Prefix(state) => {
                self.extend_v3_prefix(entry, *state, location_ref, offset, end)
                    .await
            }
            BlobCacheEntry::Empty => self.load_initial(entry, location_ref, offset, end).await,
        }
    }

    /// Decode a blob this reader has not seen before.
    ///
    /// The leading probe doubles as the first chunk of the read prefix,
    /// so a small blob costs exactly one backend fetch.
    async fn load_initial(
        &self,
        entry: &mut BlobCacheEntry,
        location_ref: &BlobBlockLocation,
        offset: usize,
        end: usize,
    ) -> Result<Vec<u8>, BluError> {
        debug!(
            "Reading blob file from backend: {}",
            location_ref.path.display()
        );

        let mut probe = self
            .backend
            .read_range(&location_ref.path, 0, V3_HEADER_PROBE_BYTES)
            .await?;

        if v3format::peek_version(&probe) == Some(v3format::FORMAT_VERSION_V3) {
            return self
                .load_v3_initial(entry, location_ref, offset, end, &mut probe)
                .await;
        }

        // v2 whole-blob box: no segmentation to exploit.
        let raw = self.backend.read_data(&location_ref.path).await?;
        let decrypted = decrypt_envelope(&raw, &self.keys)?;
        let decompressed = decompress(&decrypted)?;
        let chunk = slice_chunk(&decompressed, offset, end, location_ref)?;
        *entry = BlobCacheEntry::Complete(decompressed);
        Ok(chunk)
    }

    /// First read of a v3 blob: parse the header, then fetch and decode
    /// only the segments covering this chunk.
    async fn load_v3_initial(
        &self,
        entry: &mut BlobCacheEntry,
        location_ref: &BlobBlockLocation,
        offset: usize,
        end: usize,
        probe: &mut Vec<u8>,
    ) -> Result<Vec<u8>, BluError> {
        let (header, payload_offset) = self.read_v3_header(probe, location_ref.blob_path()).await?;
        let compressed_end = v3_compressed_end(location_ref)?;
        let up_to_seg = segment_for_chunk(&header, compressed_end)?;
        let prefix_end = prefix_end_offset(&header, payload_offset, up_to_seg)?;
        let prefix_len = usize::try_from(prefix_end - payload_offset as u64).map_err(|_| {
            BluError::DecryptionFailed(format!(
                "v3 segment prefix for {} is too large to address",
                location_ref.path.display()
            ))
        })?;

        // The probe already holds the head of the prefix. Reuse it and
        // read only the bytes past it, so no byte of the blob is fetched
        // twice.
        let segment_bytes = match payload_offset
            .checked_add(prefix_len)
            .and_then(|stop| probe.get(payload_offset..stop))
        {
            Some(prefix) => prefix.to_vec(),
            None => {
                let mut buf = probe[payload_offset..].to_vec();
                let tail = self
                    .backend
                    .read_range(&location_ref.path, probe.len() as u64, prefix_end)
                    .await?;
                buf.extend_from_slice(&tail);
                buf
            }
        };

        let mut decoder = IncrementalGzDecoder::new();
        decrypt_v3_segments_into(&header, 0, up_to_seg, &segment_bytes, &self.keys, |plain| {
            decoder.push(plain).map_err(gzip_error)
        })?;

        if up_to_seg == header.segment_count - 1 {
            // Last segment: the whole compressed stream is present, so
            // the gzip trailer can be verified.
            let decompressed = decoder.finish().map_err(gzip_error)?;
            let chunk = slice_chunk(&decompressed, offset, end, location_ref);
            *entry = BlobCacheEntry::Complete(decompressed);
            return chunk;
        }

        let chunk = slice_chunk(decoder.decompressed(), offset, end, location_ref);
        *entry = BlobCacheEntry::V3Prefix(Box::new(V3PrefixState {
            header,
            payload_offset,
            next_segment: up_to_seg + 1,
            decoder,
        }));
        chunk
    }

    /// Parse the v3 header out of the probe window, fetching the rest of
    /// the header when it is larger than the probe.
    async fn read_v3_header(
        &self,
        probe: &mut Vec<u8>,
        path: &std::path::Path,
    ) -> Result<(v3format::V3Header, usize), BluError> {
        if let Some(len_field) = probe.get(8..12) {
            let wrapped_dek_len =
                u32::from_le_bytes([len_field[0], len_field[1], len_field[2], len_field[3]])
                    as usize;
            // 4 magic + 2 version + 2 kek_version + 4 length + DEK +
            // 16 bytes of v3 tail (segment_size, segment_count,
            // plaintext_len).
            let full_header_len = 12usize
                .checked_add(wrapped_dek_len)
                .and_then(|n| n.checked_add(16))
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
                let tail = self
                    .backend
                    .read_range(path, probe.len() as u64, full_header_len as u64)
                    .await?;
                probe.extend_from_slice(&tail);
            }
        }
        v3format::read_header(probe)
    }

    /// Extend a cached v3 prefix with the segments this chunk needs, then
    /// return the chunk.
    ///
    /// Only the segments after `next_segment` are fetched, so a deeper
    /// read pays for new segments alone. A failure that happens before
    /// any segment is decrypted (a bad index offset, overflow, an
    /// unavailable blob) keeps the already-decoded prefix cached:
    /// nothing about it was invalidated.
    async fn extend_v3_prefix(
        &self,
        entry: &mut BlobCacheEntry,
        mut state: V3PrefixState,
        location_ref: &BlobBlockLocation,
        offset: usize,
        end: usize,
    ) -> Result<Vec<u8>, BluError> {
        let (header, up_to_seg, segment_bytes) = match self
            .prepare_v3_extension(&state, location_ref, offset)
            .await
        {
            Ok(prepared) => prepared,
            Err(e) => {
                *entry = BlobCacheEntry::V3Prefix(Box::new(state));
                return Err(e);
            }
        };

        if let Err(e) = decrypt_v3_segments_into(
            &header,
            state.next_segment,
            up_to_seg,
            &segment_bytes,
            &self.keys,
            |plain| state.decoder.push(plain).map_err(gzip_error),
        ) {
            // The decoder may have consumed part of the range, so drop it
            // rather than caching a half-advanced prefix.
            *entry = BlobCacheEntry::Empty;
            return Err(e);
        }
        state.next_segment = up_to_seg + 1;

        if state.next_segment == header.segment_count {
            // Last segment reached: verify the gzip trailer and keep the
            // whole decompressed blob.
            let decompressed = match state.decoder.finish() {
                Ok(decompressed) => decompressed,
                Err(e) => {
                    // An unverifiable stream must not stay decoded.
                    *entry = BlobCacheEntry::Empty;
                    return Err(gzip_error(e));
                }
            };
            let chunk = slice_chunk(&decompressed, offset, end, location_ref);
            *entry = BlobCacheEntry::Complete(decompressed);
            return chunk;
        }

        let chunk = slice_chunk(state.decoder.decompressed(), offset, end, location_ref);
        *entry = BlobCacheEntry::V3Prefix(Box::new(state));
        chunk
    }

    /// Resolve the segment range a chunk needs and fetch only the
    /// segments past the cached prefix, without touching decoded state.
    ///
    /// Returns the blob header, the last segment index the chunk needs,
    /// and the on-disk bytes of `state.next_segment..=up_to_seg`.
    async fn prepare_v3_extension(
        &self,
        state: &V3PrefixState,
        location_ref: &BlobBlockLocation,
        offset: usize,
    ) -> Result<(v3format::V3Header, u32, Vec<u8>), BluError> {
        let compressed_end = v3_compressed_end(location_ref)?;
        let up_to_seg = segment_for_chunk(&state.header, compressed_end)?;
        if up_to_seg < state.next_segment {
            // Everything this chunk's compressed bytes can reach has
            // already been decoded, so its bytes are not there: the
            // cached prefix and the index disagree.
            return Err(BluError::DecryptionFailed(format!(
                "cached v3 prefix for {} stops before chunk at offset {}",
                location_ref.path.display(),
                offset
            )));
        }

        let header = state.header.clone();
        let on_disk_segment = header.on_disk_segment_size() as u64;
        let fetch_start = (state.next_segment as u64)
            .checked_mul(on_disk_segment)
            .and_then(|n| n.checked_add(state.payload_offset as u64))
            .ok_or_else(|| {
                BluError::DecryptionFailed(format!(
                    "v3 segment offset overflows for {}",
                    location_ref.path.display()
                ))
            })?;
        let prefix_end = prefix_end_offset(&header, state.payload_offset, up_to_seg)?;

        let segment_bytes = self
            .backend
            .read_range(&location_ref.path, fetch_start, prefix_end)
            .await?;
        Ok((header, up_to_seg, segment_bytes))
    }
}

/// The chunk `[offset, end)` if the cached entry already covers it.
///
/// Returns `Ok(None)` when more segments have to be decoded first. A
/// fully decoded blob that is shorter than the chunk is a hard error:
/// there is nothing left to fetch.
fn decoded_chunk(
    entry: &BlobCacheEntry,
    offset: usize,
    end: usize,
    location_ref: &BlobBlockLocation,
) -> Result<Option<Vec<u8>>, BluError> {
    match entry {
        BlobCacheEntry::Empty => Ok(None),
        BlobCacheEntry::Complete(data) => slice_chunk(data, offset, end, location_ref).map(Some),
        BlobCacheEntry::V3Prefix(state) => {
            let decoded = state.decoder.decompressed();
            if end <= decoded.len() {
                Ok(Some(decoded[offset..end].to_vec()))
            } else {
                Ok(None)
            }
        }
    }
}

/// Copy the chunk `[offset, end)` out of decoded blob bytes.
fn slice_chunk(
    data: &[u8],
    offset: usize,
    end: usize,
    location_ref: &BlobBlockLocation,
) -> Result<Vec<u8>, BluError> {
    if end > data.len() {
        return Err(BluError::DecryptionFailed(format!(
            "decoded prefix ({} bytes) does not cover chunk end {} for {}",
            data.len(),
            end,
            location_ref.path.display()
        )));
    }
    Ok(data[offset..end].to_vec())
}

/// Map a gzip decoding failure onto a blob decryption error.
fn gzip_error(e: std::io::Error) -> BluError {
    BluError::DecryptionFailed(e.to_string())
}

/// The compressed-stream end offset recorded for a chunk. Only v3 blobs
/// carry one.
fn v3_compressed_end(location_ref: &BlobBlockLocation) -> Result<u64, BluError> {
    location_ref.compressed_end.ok_or_else(|| {
        BluError::DecryptionFailed(format!(
            "v3 blob chunk missing compressed_end: {}",
            location_ref.path.display()
        ))
    })
}

/// The last segment needed for a chunk whose compressed bytes end at
/// `compressed_end`, validated against the blob's segment count.
fn segment_for_chunk(header: &v3format::V3Header, compressed_end: u64) -> Result<u32, BluError> {
    let last = last_segment_for(compressed_end, header.segment_size);
    if last >= header.segment_count {
        return Err(BluError::DecryptionFailed(format!(
            "chunk compressed_end {} maps to segment {} but the blob has {} segments",
            compressed_end, last, header.segment_count
        )));
    }
    Ok(last)
}

/// Absolute end offset of the on-disk prefix covering segments
/// `0..=up_to_seg`.
fn prefix_end_offset(
    header: &v3format::V3Header,
    payload_offset: usize,
    up_to_seg: u32,
) -> Result<u64, BluError> {
    (up_to_seg as u64 + 1)
        .checked_mul(header.on_disk_segment_size() as u64)
        .and_then(|n| n.checked_add(payload_offset as u64))
        .ok_or_else(|| {
            BluError::DecryptionFailed(format!(
                "v3 segment prefix through segment {} overflows the address space",
                up_to_seg
            ))
        })
}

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

#[cfg(test)]
mod test {
    use tempfile::tempdir;

    use super::*;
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

    fn test_keys() -> DekProvider {
        let kek = crate::keys::kek::Kek::generate();
        DekProvider::Local {
            kek,
            kek_version: 0,
        }
    }

    // helper func used in tests below
    fn temp_local_backend() -> BackendKind {
        let datadir = tempdir().unwrap();
        BackendKind::Local(Local::new(datadir))
    }

    async fn test_blobbuf(backend: &BackendKind) -> (BlobBuffer, BlobIndex) {
        let keys = test_keys();
        let vec: Vec<Vec<u8>> = vec![
            vec![0x0b, 0x0a, 0x00],
            vec![0xde, 0xad, 0xbe, 0xef],
            vec![0xde, 0xad, 0xbe, 0xef, 0xbe, 0xef, 0x2e, 0xad],
        ];
        let mut blob_index = BlobIndex::new();
        let mut blob_buf = BlobBuffer::new(backend, keys);
        // load w/some data
        for v in &vec {
            blob_buf.add_chunk(v, &mut blob_index).await.unwrap();
        }
        (blob_buf, blob_index)
    }

    #[tokio::test]
    async fn new() {
        let backend = temp_local_backend();
        let (mut blob_buf, mut idx) = test_blobbuf(&backend).await;
        blob_buf.finalize(&mut idx).await.unwrap();
        assert_eq!(idx.count_blob_files(), 1);
        assert_eq!(idx.count_chunks_indexed(), 3);
    }

    #[tokio::test]
    async fn capacity() {
        // NOTE: do not use `test_blobmgr()` here, as we are testing capacity
        let vec: Vec<Vec<u8>> = vec![
            vec![0x0b, 0x0a, 0x00],
            vec![0xde, 0xad, 0xbe, 0xef],
            vec![0xde, 0xad, 0xbe, 0xef, 0xbe, 0xef, 0x2e, 0xad],
            vec![0xde, 0xad],
            vec![0xde, 0xad],
            vec![0xde, 0xad],
        ];
        let datadir = tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(&datadir));
        let keys = test_keys();
        let mut blob_index = BlobIndex::new();
        let mut blob_buf = BlobBuffer::with_capacity(&backend, keys, 3);
        // load w/some data
        for v in &vec {
            blob_buf.add_chunk(v, &mut blob_index).await.unwrap();
        }
        assert_eq!(blob_index.count_blob_files(), 4);
        assert_eq!(blob_index.count_chunks_indexed(), 4);
    }

    #[tokio::test]
    async fn inflight_uploads_respect_max_cap() {
        let datadir = tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(datadir.path()));
        let keys = test_keys();
        let mut idx = BlobIndex::new();
        // Seal every 2-byte chunk; cap concurrent puts at 1.
        let mut buf = BlobBuffer::with_capacity(&backend, keys, 2).with_max_inflight(1);
        let max = 1;

        for i in 0u8..12 {
            let chunk = vec![i, i.wrapping_add(1)];
            buf.add_chunk(&chunk, &mut idx).await.unwrap();
            assert!(
                buf.inflight_len() <= max,
                "inflight {} exceeded max {}",
                buf.inflight_len(),
                max
            );
        }
        buf.finalize(&mut idx).await.unwrap();
        assert_eq!(buf.inflight_len(), 0);
        assert!(idx.count_blob_files() >= 6);
    }

    #[tokio::test]
    async fn emits_seal_and_upload_events() {
        let datadir = tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(datadir.path()));
        let keys = test_keys();
        let mut idx = BlobIndex::new();
        let mut buf = BlobBuffer::with_capacity(&backend, keys, 3);
        let (tx, mut rx) = mpsc::channel(16);
        buf.set_event_sender(tx);

        let chunks = [
            vec![0x01, 0x02],
            vec![0x03, 0x04],
            vec![0x05, 0x06],
            vec![0x07, 0x08],
        ];
        for chunk in &chunks {
            buf.add_chunk(chunk, &mut idx).await.unwrap();
        }
        buf.finalize(&mut idx).await.unwrap();
        drop(buf);

        let mut sealed = 0u32;
        let mut uploaded = 0u32;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                BlobBufferEvent::Sealed { short_id, bytes } => {
                    assert!(!short_id.is_empty());
                    assert!(bytes > 0);
                    sealed += 1;
                }
                BlobBufferEvent::Uploaded { short_id, bytes } => {
                    assert!(!short_id.is_empty());
                    assert!(bytes > 0);
                    uploaded += 1;
                }
                BlobBufferEvent::UploadFailed { .. } => {
                    panic!("unexpected upload failure on local backend")
                }
            }
        }
        // capacity 3 with 2-byte chunks => a seal every chunk after the first fill
        assert!(sealed >= 1);
        assert_eq!(sealed, uploaded);
    }

    #[tokio::test]
    async fn upload_failure_propagates_and_emits() {
        // Point the backend at a regular file so create_dir_all under it fails.
        let tmp = tempdir().unwrap();
        let bad_root = tmp.path().join("not-a-dir");
        std::fs::write(&bad_root, b"nope").unwrap();
        let backend = BackendKind::Local(Local::new(&bad_root));
        let keys = test_keys();
        let mut idx = BlobIndex::new();
        let mut buf = BlobBuffer::with_capacity(&backend, keys, 2);
        let (tx, mut rx) = mpsc::channel(16);
        buf.set_event_sender(tx);

        let chunk = vec![0xaa, 0xbb, 0xcc];
        // First add may only seal; failure surfaces on poll/finalize.
        let first = buf.add_chunk(&chunk, &mut idx).await;
        let second = if first.is_ok() {
            let chunk2 = vec![0xdd, 0xee];
            buf.add_chunk(&chunk2, &mut idx).await
        } else {
            first
        };
        let result = if second.is_ok() {
            buf.finalize(&mut idx).await
        } else {
            second
        };
        assert!(result.is_err(), "expected upload failure, got {:?}", result);

        let mut saw_sealed = false;
        let mut saw_failed = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                BlobBufferEvent::Sealed { .. } => saw_sealed = true,
                BlobBufferEvent::UploadFailed { short_id, error } => {
                    assert!(!short_id.is_empty());
                    assert!(!error.is_empty());
                    saw_failed = true;
                }
                BlobBufferEvent::Uploaded { .. } => {
                    panic!("upload should not succeed against a file path root")
                }
            }
        }
        assert!(saw_sealed);
        assert!(saw_failed);
    }

    #[tokio::test]
    async fn blob() {
        let backend = temp_local_backend();
        let (mut blob_buf, mut idx) = test_blobbuf(&backend).await;
        blob_buf.finalize(&mut idx).await.unwrap();

        // After finalize, all 3 chunks should be indexed
        assert_eq!(idx.count_chunks_indexed(), 3);
        assert_eq!(idx.count_blob_files(), 1);

        // Verify each chunk has the correct position in the blob
        let loc1 = idx
            .get_block_location_ref(&Hash::from(
                "1e20f318b25054669ac121aa0f51da7fae3415bc46ec1f80b6ccf7c60d1aaa62ea02",
            ))
            .unwrap();
        assert_eq!(loc1.position, Position { offset: 0, size: 3 });

        let loc2 = idx
            .get_block_location_ref(&Hash::from(
                "1e2053147f3ce49ed4f60dfa5b9654c36ba6103c11f5737df3dabd4cbd296c4161bd",
            ))
            .unwrap();
        assert_eq!(loc2.position, Position { offset: 3, size: 4 });

        let loc3 = idx
            .get_block_location_ref(&Hash::from(
                "1e20093a9fd3db12e9d43834ee8a9d553ca06994b9bfabc9d2ec98a89b74de8101c1",
            ))
            .unwrap();
        assert_eq!(loc3.position, Position { offset: 7, size: 8 });
    }

    // Chunk hashes for the three test chunks (used in delete tests)
    const CHUNK1: &str = "1e20f318b25054669ac121aa0f51da7fae3415bc46ec1f80b6ccf7c60d1aaa62ea02";
    const CHUNK2: &str = "1e2053147f3ce49ed4f60dfa5b9654c36ba6103c11f5737df3dabd4cbd296c4161bd";
    const CHUNK3: &str = "1e20093a9fd3db12e9d43834ee8a9d553ca06994b9bfabc9d2ec98a89b74de8101c1";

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

    /// Deterministic incompressible bytes (splitmix64), so a blob's
    /// compressed stream spans as many segments as its plaintext size
    /// implies.
    fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len + 8);
        let mut state = seed;
        while out.len() < len {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            out.extend_from_slice(&(z ^ (z >> 31)).to_le_bytes());
        }
        out.truncate(len);
        out
    }

    #[tokio::test]
    async fn v3_multi_segment_round_trip_every_chunk() {
        let datadir = tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(&datadir));
        let keys = test_keys();

        // Six ~256 KiB incompressible chunks => ~1.5 MiB compressed,
        // spanning several 512 KiB segments in a single blob.
        let chunk_len = 256 * 1024;
        let chunks: Vec<Vec<u8>> = (0..6)
            .map(|i| pseudo_random_bytes(0x9e37_79b9_7f4a_7c15 ^ i as u64, chunk_len))
            .collect();

        let mut idx = BlobIndex::new();
        let mut blob_buf = BlobBuffer::new(&backend, keys.clone());
        let mut hashes = Vec::new();
        for c in &chunks {
            let h = Hash::from(hash::multihash(c).to_bytes());
            hashes.push(h);
            blob_buf.add_chunk(c, &mut idx).await.unwrap();
        }
        blob_buf.finalize(&mut idx).await.unwrap();

        // Single blob written in v3 format.
        assert_eq!(idx.count_blob_files(), 1);
        let first_loc = idx.get_block_location_ref(&hashes[0]).unwrap();
        let raw = backend.read_data(first_loc.blob_path()).await.unwrap();
        assert_eq!(
            v3format::peek_version(&raw),
            Some(v3format::FORMAT_VERSION_V3)
        );
        let (header, _) = v3format::read_header(&raw).unwrap();
        assert!(
            header.segment_count > 1,
            "expected multiple segments, got {}",
            header.segment_count
        );

        // Every chunk has a Some, monotonically increasing compressed_end.
        let mut prev_ce = 0u64;
        for h in &hashes {
            let loc = idx.get_block_location_ref(h).unwrap();
            let ce = loc
                .compressed_end
                .expect("v3 chunk must have compressed_end");
            assert!(ce >= prev_ce, "compressed_end must be non-decreasing");
            prev_ce = ce;
        }

        // Read every chunk back byte-for-byte through the reader.
        let reader = EncBlobReader::new(keys.clone(), backend.clone());
        for (h, expected) in hashes.iter().zip(chunks.iter()) {
            let loc = idx.get_block_location_ref(h).unwrap();
            let got = reader.get_bytes(&loc).await.unwrap();
            assert_eq!(&got, expected, "chunk round-trip mismatch");
        }
    }

    #[tokio::test]
    async fn v3_front_chunk_needs_fewer_segments_than_tail() {
        let datadir = tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(&datadir));
        let keys = test_keys();

        let chunk_len = 256 * 1024;
        let chunks: Vec<Vec<u8>> = (0..6)
            .map(|i| pseudo_random_bytes(0x1234_5678 ^ i as u64, chunk_len))
            .collect();

        let mut idx = BlobIndex::new();
        let mut blob_buf = BlobBuffer::new(&backend, keys.clone());
        let mut hashes = Vec::new();
        for c in &chunks {
            hashes.push(Hash::from(hash::multihash(c).to_bytes()));
            blob_buf.add_chunk(c, &mut idx).await.unwrap();
        }
        blob_buf.finalize(&mut idx).await.unwrap();

        let raw = backend
            .read_data(idx.get_block_location_ref(&hashes[0]).unwrap().blob_path())
            .await
            .unwrap();
        let (header, _) = v3format::read_header(&raw).unwrap();

        // The front chunk's covering-segment index must be strictly
        // smaller than the tail chunk's: the front chunk fetches a
        // shorter compressed prefix. This uses the exact helper the
        // reader uses to decide how many segments to decrypt.
        let front_ce = idx
            .get_block_location_ref(&hashes[0])
            .unwrap()
            .compressed_end
            .unwrap();
        let tail_ce = idx
            .get_block_location_ref(hashes.last().unwrap())
            .unwrap()
            .compressed_end
            .unwrap();

        let front_seg = last_segment_for(front_ce, header.segment_size);
        let tail_seg = last_segment_for(tail_ce, header.segment_size);
        assert!(
            front_seg < tail_seg,
            "front chunk should need fewer segments: front={} tail={}",
            front_seg,
            tail_seg
        );
    }

    #[tokio::test]
    async fn v2_blob_still_reads_via_v2_branch() {
        use crate::compression::compress;
        use crate::dek_provider::encrypt_envelope;
        use crate::v2format::FileType;

        let datadir = tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(&datadir));
        let keys = test_keys();

        // Manually write a v2 blob: compress a payload, seal it as a
        // single v2 box, store it, and index the chunk with
        // compressed_end = None (v2 marker).
        let payload = b"legacy v2 blob payload that predates segmentation".to_vec();
        let compressed = compress(&payload).unwrap();
        let encrypted = encrypt_envelope(&compressed, FileType::Blob, &keys).unwrap();
        assert_eq!(v3format::peek_version(&encrypted), Some(2));

        let blob_hash = Hash::from(hash::multihash(&encrypted).to_bytes());
        backend.write_data(&blob_hash, encrypted).await.unwrap();
        let path = storage::path_for(&blob_hash).unwrap();

        let location = BlobBlockLocation::new(
            path,
            Position {
                offset: 0,
                size: payload.len(),
            },
        );
        assert_eq!(location.compressed_end, None);

        let reader = EncBlobReader::new(keys.clone(), backend.clone());
        let got = reader.get_bytes(&location).await.unwrap();
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn v3_front_chunk_fetches_fewer_bytes_than_whole_blob() {
        // Reading a front chunk of a multi-segment v3 blob fetches
        // strictly fewer backend bytes than the whole blob. Instrument
        // the Local backend's byte counter to measure it
        // deterministically (no wall-clock).
        let datadir = tempdir().unwrap();
        let local = Local::new(&datadir);
        let backend = BackendKind::Local(local.clone());
        let keys = test_keys();

        // Eight ~256 KiB incompressible chunks => a compressed stream
        // spanning several 512 KiB segments in a single blob.
        let chunk_len = 256 * 1024;
        let chunks: Vec<Vec<u8>> = (0..8)
            .map(|i| pseudo_random_bytes(0xabcd_1234 ^ i as u64, chunk_len))
            .collect();

        let mut idx = BlobIndex::new();
        let mut blob_buf = BlobBuffer::new(&backend, keys.clone());
        let mut hashes = Vec::new();
        for c in &chunks {
            hashes.push(Hash::from(hash::multihash(c).to_bytes()));
            blob_buf.add_chunk(c, &mut idx).await.unwrap();
        }
        blob_buf.finalize(&mut idx).await.unwrap();

        // Confirm a single multi-segment v3 blob.
        let front_loc = idx.get_block_location_ref(&hashes[0]).unwrap();
        let whole_blob = backend.read_data(front_loc.blob_path()).await.unwrap();
        let (header, _) = v3format::read_header(&whole_blob).unwrap();
        assert!(header.segment_count > 1, "test needs multiple segments");
        let whole_blob_len = whole_blob.len() as u64;

        // Fresh reader against a fresh counter: read only the front
        // chunk and measure the bytes the backend served.
        let baseline = local.bytes_read();
        let reader = EncBlobReader::new(keys.clone(), backend.clone());
        let got = reader.get_bytes(&front_loc).await.unwrap();
        assert_eq!(&got, &chunks[0], "front chunk must round-trip");

        let fetched = local.bytes_read() - baseline;
        assert!(
            fetched < whole_blob_len,
            "front chunk fetched {} bytes, expected strictly less than whole blob {}",
            fetched,
            whole_blob_len
        );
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
        assert_eq!(v3format::peek_version(&encrypted), Some(2));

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
            v3format::peek_version(&new_raw),
            Some(v3format::FORMAT_VERSION_V3)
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

    /// Write a v3 blob with a caller-chosen segment size and index the
    /// given chunks against it.
    ///
    /// The normal seal path always uses [`DEFAULT_SEGMENT_SIZE`], so a
    /// blob with many small segments has to be assembled directly.
    async fn write_v3_blob(
        backend: &BackendKind,
        keys: &DekProvider,
        chunks: &[Vec<u8>],
        segment_size: usize,
    ) -> (PathBuf, Vec<BlobBlockLocation>, Vec<Hash>) {
        let mut data = Vec::new();
        let mut endpoints = Vec::new();
        for c in chunks {
            data.extend_from_slice(c);
            endpoints.push(data.len());
        }
        let (compressed, compressed_ends) = compress_with_progress(&data, &endpoints).unwrap();
        let blob = encrypt_envelope_segmented(&compressed, segment_size, keys).unwrap();
        let blob_hash = Hash::from(hash::multihash(&blob).to_bytes());
        let path = backend.write_data(&blob_hash, blob).await.unwrap();

        let mut locations = Vec::new();
        let mut hashes = Vec::new();
        let mut offset = 0;
        for (i, c) in chunks.iter().enumerate() {
            hashes.push(Hash::from(hash::multihash(c).to_bytes()));
            locations.push(BlobBlockLocation::new_v3(
                path.clone(),
                Position {
                    offset,
                    size: c.len(),
                },
                compressed_ends[i],
            ));
            offset += c.len();
        }
        (path, locations, hashes)
    }

    /// A multi-segment v3 blob on a local backend, with a byte counter so
    /// tests can prove how much ciphertext a read actually moves.
    struct V3Blob {
        local: Local,
        backend: BackendKind,
        keys: DekProvider,
        path: PathBuf,
        locations: Vec<BlobBlockLocation>,
        chunks: Vec<Vec<u8>>,
        header: v3format::V3Header,
        payload_offset: usize,
        whole_len: u64,
        /// Keeps the backing directory alive for the blob's lifetime.
        _datadir: tempfile::TempDir,
    }

    impl V3Blob {
        /// Write `count` distinct incompressible chunks as one blob with
        /// `segment_size` byte segments.
        async fn build(count: usize, chunk_len: usize, segment_size: usize, seed: u64) -> Self {
            let datadir = tempdir().unwrap();
            let local = Local::new(&datadir);
            let backend = BackendKind::Local(local.clone());
            let keys = test_keys();

            let chunks: Vec<Vec<u8>> = (0..count)
                .map(|i| pseudo_random_bytes(seed ^ i as u64, chunk_len))
                .collect();
            let (path, locations, _hashes) =
                write_v3_blob(&backend, &keys, &chunks, segment_size).await;

            let whole = local.read_data(&path).await.unwrap();
            let (header, payload_offset) = v3format::read_header(&whole).unwrap();

            Self {
                local,
                backend,
                keys,
                path,
                locations,
                chunks,
                header,
                payload_offset,
                whole_len: whole.len() as u64,
                _datadir: datadir,
            }
        }

        fn reader(&self) -> EncBlobReader {
            EncBlobReader::new(self.keys.clone(), self.backend.clone())
        }

        fn on_disk_path(&self) -> PathBuf {
            self.local.datadir().join(&self.path)
        }
    }

    #[tokio::test]
    async fn v3_sequential_read_does_not_refetch_prefix() {
        // 128 segments of 8 KiB: the same segment count as a 64 MiB blob
        // at the default segment size, where a re-fetching reader would
        // move roughly 64x the ciphertext.
        let blob = V3Blob::build(128, 8 * 1024, 8 * 1024, 0x9e37_79b9_7f4a_7c15).await;
        assert!(
            blob.header.segment_count >= 128,
            "test needs at least 128 segments, got {}",
            blob.header.segment_count
        );

        let baseline = blob.local.bytes_read();
        let reader = blob.reader();
        for (i, expected) in blob.chunks.iter().enumerate() {
            let got = reader.get_bytes(&blob.locations[i]).await.unwrap();
            assert_eq!(&got, expected, "chunk {} round-trip mismatch", i);
        }

        let fetched = blob.local.bytes_read() - baseline;
        assert!(fetched > 0, "sequential read fetched nothing");
        assert!(
            fetched <= blob.whole_len,
            "sequential read fetched {} bytes for a {} byte blob: segments were re-fetched",
            fetched,
            blob.whole_len
        );
    }

    #[tokio::test]
    async fn v3_out_of_order_read_does_not_refetch_prefix() {
        let blob = V3Blob::build(16, 16 * 1024, 16 * 1024, 0x1234_5678_9abc_def0).await;
        assert!(
            blob.header.segment_count > 4,
            "test needs several segments, got {}",
            blob.header.segment_count
        );

        let baseline = blob.local.bytes_read();
        let reader = blob.reader();

        // Middle chunk: fetch a deep prefix.
        let middle = blob.chunks.len() / 2;
        let got = reader.get_bytes(&blob.locations[middle]).await.unwrap();
        assert_eq!(got, blob.chunks[middle], "middle chunk mismatch");
        let after_middle = blob.local.bytes_read() - baseline;

        // Front chunk: already inside the cached prefix, no fetch at all.
        let got = reader.get_bytes(&blob.locations[0]).await.unwrap();
        assert_eq!(got, blob.chunks[0], "front chunk mismatch");
        assert_eq!(
            blob.local.bytes_read() - baseline,
            after_middle,
            "reading an already-decoded front chunk must not touch the backend"
        );

        // Tail chunk: extend the prefix with the remaining segments.
        let tail = blob.chunks.len() - 1;
        let got = reader.get_bytes(&blob.locations[tail]).await.unwrap();
        assert_eq!(got, blob.chunks[tail], "tail chunk mismatch");

        // Front chunk again, still from the cache.
        let after_tail = blob.local.bytes_read() - baseline;
        let got = reader.get_bytes(&blob.locations[0]).await.unwrap();
        assert_eq!(got, blob.chunks[0], "front chunk mismatch on re-read");
        assert_eq!(
            blob.local.bytes_read() - baseline,
            after_tail,
            "re-reading a decoded chunk must not touch the backend"
        );

        let fetched = blob.local.bytes_read() - baseline;
        assert!(
            fetched <= blob.whole_len,
            "out-of-order read fetched {} bytes for a {} byte blob",
            fetched,
            blob.whole_len
        );
    }

    #[tokio::test]
    async fn v3_concurrent_reads_deduplicate_fetches() {
        let blob = V3Blob::build(24, 16 * 1024, 16 * 1024, 0x0f1e_2d3c_4b5a_6978).await;
        assert!(
            blob.header.segment_count > 8,
            "test needs several segments, got {}",
            blob.header.segment_count
        );

        let baseline = blob.local.bytes_read();
        let reader = Arc::new(blob.reader());

        let mut tasks = Vec::new();
        for i in 0..blob.chunks.len() {
            let reader = reader.clone();
            let location = blob.locations[i].clone();
            let expected = blob.chunks[i].clone();
            tasks.push(tokio::spawn(async move {
                let got = reader.get_bytes(&location).await.unwrap();
                assert_eq!(got, expected, "concurrent chunk {} mismatch", i);
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }

        let fetched = blob.local.bytes_read() - baseline;
        assert!(
            fetched <= blob.whole_len,
            "concurrent reads fetched {} bytes for a {} byte blob: dedupe failed",
            fetched,
            blob.whole_len
        );
    }

    #[tokio::test]
    async fn v3_small_blob_inside_probe_fetches_once() {
        // A blob smaller than the header probe window: the probe already
        // holds every segment, so nothing is fetched twice.
        let datadir = tempdir().unwrap();
        let local = Local::new(&datadir);
        let backend = BackendKind::Local(local.clone());
        let keys = test_keys();

        let chunk = pseudo_random_bytes(0x1111_2222_3333_4444, 100);
        let (path, locations, _hashes) =
            write_v3_blob(&backend, &keys, std::slice::from_ref(&chunk), 32).await;
        let whole_blob_len = local.read_data(&path).await.unwrap().len() as u64;
        assert!(
            whole_blob_len < V3_HEADER_PROBE_BYTES,
            "test needs a blob smaller than the {} byte probe, got {}",
            V3_HEADER_PROBE_BYTES,
            whole_blob_len
        );

        let baseline = local.bytes_read();
        let reader = EncBlobReader::new(keys.clone(), backend.clone());
        let got = reader.get_bytes(&locations[0]).await.unwrap();
        assert_eq!(got, chunk, "small blob chunk mismatch");

        let fetched = local.bytes_read() - baseline;
        assert!(
            fetched <= whole_blob_len,
            "small blob fetched {} bytes for a {} byte blob",
            fetched,
            whole_blob_len
        );

        // A second read is a pure cache hit.
        let after_first = local.bytes_read();
        let got = reader.get_bytes(&locations[0]).await.unwrap();
        assert_eq!(got, chunk, "small blob chunk mismatch on re-read");
        assert_eq!(
            local.bytes_read(),
            after_first,
            "cached small blob must not re-fetch"
        );
    }

    #[tokio::test]
    async fn v3_corrupt_extension_segment_errors_cleanly_without_poisoning_cache() {
        let blob = V3Blob::build(16, 16 * 1024, 16 * 1024, 0xaaaa_0000).await;
        let header = &blob.header;
        assert!(header.segment_count > 4, "test needs several segments");

        let on_disk = std::fs::read(blob.on_disk_path()).unwrap();
        let front_seg = last_segment_for(
            blob.locations[0].compressed_end.unwrap(),
            header.segment_size,
        );
        let later = blob.locations.len() - 2;
        let later_seg = last_segment_for(
            blob.locations[later].compressed_end.unwrap(),
            header.segment_size,
        );
        assert!(
            later_seg > front_seg,
            "test needs a later chunk past the front prefix: front seg {} later seg {}",
            front_seg,
            later_seg
        );

        let reader = blob.reader();

        // Decode the front chunk first, so the reader caches a prefix.
        let got = reader.get_bytes(&blob.locations[0]).await.unwrap();
        assert_eq!(got, blob.chunks[0], "front chunk mismatch");

        // Corrupt the segment the later chunk needs but the cached
        // prefix does not cover.
        let tamper_at =
            blob.payload_offset + later_seg as usize * header.on_disk_segment_size() + 3;
        let mut corrupt = on_disk.clone();
        corrupt[tamper_at] ^= 0xFF;
        std::fs::write(blob.on_disk_path(), &corrupt).unwrap();

        let err = reader
            .get_bytes(&blob.locations[later])
            .await
            .expect_err("reading a corrupted extension segment must fail");
        assert!(
            err.to_string().contains("authentication failed"),
            "expected an authentication failure, got: {}",
            err
        );

        // Restore the blob: the failed read must not have poisoned the
        // cache, so the next read decodes cleanly.
        std::fs::write(blob.on_disk_path(), &on_disk).unwrap();
        let got = reader.get_bytes(&blob.locations[later]).await.unwrap();
        assert_eq!(
            got, blob.chunks[later],
            "later chunk mismatch after restore"
        );
    }

    #[tokio::test]
    async fn v3_failed_fetch_keeps_already_decoded_prefix() {
        let blob = V3Blob::build(16, 16 * 1024, 16 * 1024, 0xfeed_beef_1234_5678).await;
        assert!(blob.header.segment_count > 4, "test needs several segments");
        let later = blob.locations.len() - 1;

        let reader = blob.reader();

        // Decode the front chunk, caching the leading segments.
        let got = reader.get_bytes(&blob.locations[0]).await.unwrap();
        assert_eq!(got, blob.chunks[0], "front chunk mismatch");

        // Make the next fetch fail before any segment is decrypted.
        let on_disk = std::fs::read(blob.on_disk_path()).unwrap();
        std::fs::remove_file(blob.on_disk_path()).unwrap();
        let err = reader
            .get_bytes(&blob.locations[later])
            .await
            .expect_err("a missing blob must fail the read");
        assert!(!err.to_string().is_empty(), "error must be descriptive");

        // The decoded prefix survives: an earlier chunk still comes out
        // of the cache without a single backend byte.
        std::fs::write(blob.on_disk_path(), &on_disk).unwrap();
        let baseline = blob.local.bytes_read();
        let got = reader.get_bytes(&blob.locations[0]).await.unwrap();
        assert_eq!(got, blob.chunks[0], "front chunk mismatch after failure");
        assert_eq!(
            blob.local.bytes_read(),
            baseline,
            "a fetch failure must not discard the cached prefix"
        );

        // And the prefix is still positioned correctly for deeper reads.
        let got = reader.get_bytes(&blob.locations[later]).await.unwrap();
        assert_eq!(got, blob.chunks[later], "later chunk mismatch after retry");
    }

    /// The 64 MiB acceptance case for v3 prefix reads.
    ///
    /// Writes one 64 MiB incompressible blob through the normal seal path
    /// (128 x 512 KiB chunks, so the whole `BlobBuffer` capacity lands in a
    /// single blob), then reads every chunk back sequentially through one
    /// [`EncBlobReader`]. A reader that re-fetched the growing prefix would
    /// move roughly 4.1 GiB here; the assertion is that the whole sequential
    /// pass moves no more than the blob's ciphertext, with every chunk
    /// compared byte for byte.
    #[tokio::test]
    #[ignore = "reads a 64 MiB blob; run in release with --ignored --nocapture"]
    async fn v3_64mib_sequential_transfer() {
        const CHUNK_LEN: usize = DEFAULT_SEGMENT_SIZE;
        const CHUNKS: usize = 128;
        const SEED: u64 = 0x5eed_64b1_0000_0001;

        let datadir = tempdir().unwrap();
        let local = Local::new(&datadir);
        let backend = BackendKind::Local(local.clone());
        let keys = test_keys();
        let seed_for = |i: usize| SEED ^ (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);

        let mut idx = BlobIndex::new();
        let mut buf = BlobBuffer::new(&backend, keys.clone());
        let mut hashes = Vec::with_capacity(CHUNKS);
        for i in 0..CHUNKS {
            // Each chunk is dropped after packing; the expected bytes are
            // regenerated from the seed during verification.
            let chunk = pseudo_random_bytes(seed_for(i), CHUNK_LEN);
            hashes.push(Hash::from(hash::multihash(&chunk).to_bytes()));
            buf.add_chunk(&chunk, &mut idx).await.unwrap();
        }
        buf.finalize(&mut idx).await.unwrap();
        drop(buf);

        assert_eq!(
            idx.count_blob_files(),
            1,
            "128 x {CHUNK_LEN} chunk(s) must seal into exactly one blob"
        );
        let mut paths: Vec<PathBuf> = idx.path_index.keys().cloned().collect();
        assert_eq!(paths.len(), 1, "test needs exactly one blob path");
        let path = paths.pop().expect("checked for one blob path");

        let whole = local.read_data(&path).await.unwrap();
        assert_eq!(
            v3format::peek_version(&whole),
            Some(v3format::FORMAT_VERSION_V3),
            "the seal path must produce a v3 blob"
        );
        let whole_blob_len = whole.len() as u64;
        drop(whole);
        assert!(
            whole_blob_len >= 64 * 1024 * 1024,
            "test needs at least a 64 MiB ciphertext, got {} bytes",
            whole_blob_len
        );

        let baseline = local.bytes_read();
        let reader = EncBlobReader::new(keys.clone(), backend.clone());
        let started = std::time::Instant::now();
        for (i, chunk_hash) in hashes.iter().enumerate() {
            let expected = pseudo_random_bytes(seed_for(i), CHUNK_LEN);
            let location = idx.get_block_location_ref(chunk_hash).unwrap();
            let got = reader.get_bytes(&location).await.unwrap();
            assert_eq!(got, expected, "chunk {} round-trip mismatch", i);
        }
        let elapsed = started.elapsed();
        let fetched = local.bytes_read() - baseline;

        println!(
            "v3 64 MiB sequential transfer: ciphertext={} bytes, fetched={} bytes, \
             ratio={:.4}x, chunks={}, elapsed={:?}",
            whole_blob_len,
            fetched,
            fetched as f64 / whole_blob_len as f64,
            CHUNKS,
            elapsed,
        );

        assert!(fetched > 0, "sequential read fetched nothing");
        assert!(
            fetched <= whole_blob_len,
            "sequential read fetched {} bytes for a {} byte blob: the prefix was re-fetched",
            fetched,
            whole_blob_len
        );
    }
}
