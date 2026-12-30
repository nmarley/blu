//! Prefix reader for encrypted blobs: decodes only the segments a chunk
//! needs and caches the decoded prefix for later chunks of the same blob.

use std::num::NonZeroUsize;
use std::sync::Arc;

use lru::LruCache;
use tokio::sync::RwLock;

use crate::blob::format;
use crate::catalog::BlobBlockLocation;
use crate::compression::{decompress, IncrementalGzDecoder};
use crate::dek_provider::{
    decrypt_envelope, decrypt_v3_segments_into, last_segment_for, DekProvider,
};
use crate::error::BluError;
use crate::hash::Hash;
use crate::storage::{self, BackendKind};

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
    header: format::V3Header,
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
        let hash = storage::hash_from_path(location_ref.blob_path())?;
        let pos = &location_ref.position;
        let chunk_end = pos.offset.checked_add(pos.size).ok_or_else(|| {
            BluError::DecryptionFailed(format!(
                "chunk position overflows: offset {} plus size {} for {}",
                pos.offset,
                pos.size,
                location_ref.blob_path().display()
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
                trace!("Blob cache hit: {}", location_ref.blob_path().display());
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
            location_ref.blob_path().display()
        );

        let mut probe = self
            .backend
            .read_range(location_ref.blob_path(), 0, V3_HEADER_PROBE_BYTES)
            .await?;

        if format::peek_version(&probe) == Some(format::FORMAT_VERSION_V3) {
            return self
                .load_v3_initial(entry, location_ref, offset, end, &mut probe)
                .await;
        }

        // v2 whole-blob box: no segmentation to exploit.
        let raw = self.backend.read_data(location_ref.blob_path()).await?;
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
                location_ref.blob_path().display()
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
                    .read_range(location_ref.blob_path(), probe.len() as u64, prefix_end)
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
    ) -> Result<(format::V3Header, usize), BluError> {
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
        format::read_header(probe)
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
    ) -> Result<(format::V3Header, u32, Vec<u8>), BluError> {
        let compressed_end = v3_compressed_end(location_ref)?;
        let up_to_seg = segment_for_chunk(&state.header, compressed_end)?;
        if up_to_seg < state.next_segment {
            // Everything this chunk's compressed bytes can reach has
            // already been decoded, so its bytes are not there: the
            // cached prefix and the index disagree.
            return Err(BluError::DecryptionFailed(format!(
                "cached v3 prefix for {} stops before chunk at offset {}",
                location_ref.blob_path().display(),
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
                    location_ref.blob_path().display()
                ))
            })?;
        let prefix_end = prefix_end_offset(&header, state.payload_offset, up_to_seg)?;

        let segment_bytes = self
            .backend
            .read_range(location_ref.blob_path(), fetch_start, prefix_end)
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
            location_ref.blob_path().display()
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
            location_ref.blob_path().display()
        ))
    })
}

/// The last segment needed for a chunk whose compressed bytes end at
/// `compressed_end`, validated against the blob's segment count.
fn segment_for_chunk(header: &format::V3Header, compressed_end: u64) -> Result<u32, BluError> {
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
    header: &format::V3Header,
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

#[cfg(test)]
mod test {
    use std::path::PathBuf;

    use tempfile::tempdir;

    use super::*;
    use crate::blob::test_support::test_keys;
    use crate::blob::BlobBuffer;
    use crate::catalog::BlobIndex;
    use crate::compression::compress_with_progress;
    use crate::dek_provider::encrypt_envelope_segmented;
    use crate::hash;
    use crate::io::Position;
    use crate::storage::{BackendKind, Local};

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
        header: format::V3Header,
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
            let (header, payload_offset) = format::read_header(&whole).unwrap();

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
        assert_eq!(format::peek_version(&raw), Some(format::FORMAT_VERSION_V3));
        let (header, _) = format::read_header(&raw).unwrap();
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
        let (header, _) = format::read_header(&raw).unwrap();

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
        assert_eq!(format::peek_version(&encrypted), Some(2));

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
        let (header, _) = format::read_header(&whole_blob).unwrap();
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
            format::peek_version(&whole),
            Some(format::FORMAT_VERSION_V3),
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
