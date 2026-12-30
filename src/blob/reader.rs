//! Encrypted blob reader: O(1) chunk reads, 512 KiB `serve` windows, a
//! byte-bounded decrypted-segment cache, and bare-bucket tail recovery.
//!
//! Every read path keys off blob geometry and a [`TocEntry`] supplied as
//! values, never off the catalog: that seam is what lets `serve`, the CLI,
//! and a catalog-free bare-bucket recovery share one reader.
//!
//! No lock is ever held across an await point. The segment cache is a
//! `std::sync::Mutex` that is locked only to look up or insert one
//! segment, then released; every backend call happens outside it.

use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::{Arc, Mutex};

use lru::LruCache;

use crate::blob::format::{
    self, BlobHeader, BlobToc, TocEntry, MAX_WRAPPED_DEK_BYTES, ON_DISK_SEGMENT_SIZE, SEGMENT_SIZE,
    SEGMENT_SIZE_USIZE, TOC_FOOTER_SIZE,
};
use crate::dek_provider::DekProvider;
use crate::error::BluError;
use crate::hash::Hash;
use crate::keys::dek::Dek;
use crate::storage::{self, BackendKind};

/// Default decrypted-segment cache budget (64 MiB).
pub const SEGMENT_CACHE_BYTES: usize = 67_108_864;

/// Hard cap on the decrypted-segment cache (256 MiB), well under the
/// daemon's 512 MiB RSS budget once batch buffers and request state are
/// counted.
pub const MAX_SEGMENT_CACHE_BYTES: usize = 256 * 1024 * 1024;

/// Segments per aligned `serve` read window: eight 64 KiB segments, 512 KiB.
pub const SERVE_WINDOW_SEGMENTS: u32 = 8;

/// Leading bytes probed when recovering a bare-bucket header.
const HEADER_PROBE_BYTES: u64 = 4_096;

/// Cache key: blob content hash plus segment index.
type SegmentKey = (Hash, u32);

/// The segment span a ToC entry occupies, as inclusive `(first, last)`.
pub fn segment_span_for_entry(entry: &TocEntry) -> Result<(u32, u32), BluError> {
    if entry.stored_len == 0 {
        return Err(BluError::DecryptionFailed(
            "chunk has a zero-length stored payload".into(),
        ));
    }
    let first = entry.payload_offset / SEGMENT_SIZE;
    let last_byte = entry.payload_offset as u64 + entry.stored_len as u64 - 1;
    let last = (last_byte / SEGMENT_SIZE as u64) as u32;
    Ok((first, last))
}

/// Reads encrypted v4 blobs from storage and caches decrypted segments.
///
/// The cache is byte-bounded: its entry capacity is the configured byte
/// budget divided by [`SEGMENT_SIZE`], and each entry is exactly one
/// decrypted segment. It is shared by concurrent handlers.
pub struct EncBlobReader {
    /// Decrypted segments, keyed by blob hash and segment index.
    segment_cache: Mutex<LruCache<SegmentKey, Arc<[u8]>>>,
    keys: DekProvider,
    backend: BackendKind,
}

impl EncBlobReader {
    /// Create a reader with the default cache budget.
    pub fn new(keys: DekProvider, backend: BackendKind) -> Self {
        Self::with_cache_bytes(keys, backend, SEGMENT_CACHE_BYTES)
    }

    /// Create a reader with an explicit segment cache budget in bytes.
    ///
    /// The budget is clamped to `[SEGMENT_SIZE, MAX_SEGMENT_CACHE_BYTES]`
    /// and converted to a segment count, so the cache can never hold more
    /// than the configured number of 64 KiB segments.
    pub fn with_cache_bytes(keys: DekProvider, backend: BackendKind, cache_bytes: usize) -> Self {
        let budget = cache_bytes.clamp(SEGMENT_SIZE_USIZE, MAX_SEGMENT_CACHE_BYTES);
        let segments = (budget / SEGMENT_SIZE_USIZE).max(1);
        let capacity = NonZeroUsize::new(segments).expect("max(1) guarantees nonzero");
        Self {
            segment_cache: Mutex::new(LruCache::new(capacity)),
            keys,
            backend,
        }
    }

    /// Number of decrypted segments currently cached (diagnostics).
    #[cfg(test)]
    fn cache_len(&self) -> usize {
        self.segment_cache
            .lock()
            .expect("segment cache mutex poisoned")
            .len()
    }

    /// Read one chunk with the minimum possible fetch.
    ///
    /// Fetches exactly `[byte_start, byte_end)` for the segments covering
    /// the entry: no prefix scan and no whole-blob GET. Used by `restore`
    /// and by any caller that walks chunks in its own order.
    pub async fn read_chunk_exact(
        &self,
        blob_path: &Path,
        header: &BlobHeader,
        entry: &TocEntry,
    ) -> Result<Vec<u8>, BluError> {
        format::validate_toc_entry(entry, header.payload_size())?;
        let (first, last) = segment_span_for_entry(entry)?;
        if last >= header.segment_count {
            return Err(BluError::DecryptionFailed(format!(
                "chunk needs segment {} but the blob has {} segments",
                last, header.segment_count
            )));
        }
        let plaintext = self.fetch_segments(blob_path, header, first, last).await?;
        let stored = slice_stored(entry, &plaintext, first)?;
        format::decode_chunk_payload(entry, stored)
    }

    /// Read one chunk through aligned 512 KiB windows and the segment cache.
    ///
    /// Misses are fetched as eight-segment aligned windows, with
    /// contiguous missed windows coalesced into one range GET. Decrypted
    /// segments land in the byte-bounded LRU, so a nearby chunk costs no
    /// backend read at all. This is the interactive `serve` read path.
    pub async fn read_chunk_windowed(
        &self,
        blob_path: &Path,
        header: &BlobHeader,
        entry: &TocEntry,
    ) -> Result<Vec<u8>, BluError> {
        format::validate_toc_entry(entry, header.payload_size())?;
        let (first, last) = segment_span_for_entry(entry)?;
        if last >= header.segment_count {
            return Err(BluError::DecryptionFailed(format!(
                "chunk needs segment {} but the blob has {} segments",
                last, header.segment_count
            )));
        }
        let blob_hash = storage::hash_from_path(blob_path)?;

        // One locked snapshot decides both what is already resolved and what
        // must be fetched. Those slots are never re-queried afterwards, so a
        // concurrent handler evicting an entry can never turn an already
        // resolved segment back into a miss. The mutex is released here,
        // before any await.
        let (mut resolved, missing) = {
            let mut segment_cache = self
                .segment_cache
                .lock()
                .expect("segment cache mutex poisoned");
            let mut resolved: Vec<Option<Arc<[u8]>>> =
                Vec::with_capacity((last - first + 1) as usize);
            for index in first..=last {
                resolved.push(segment_cache.get(&(blob_hash.clone(), index)).cloned());
            }

            let mut missing: Vec<(u32, u32)> = Vec::new();
            let mut window_start = (first / SERVE_WINDOW_SEGMENTS) * SERVE_WINDOW_SEGMENTS;
            while window_start <= last {
                let window_end = (window_start + SERVE_WINDOW_SEGMENTS).min(header.segment_count);
                // Only the part of the window the chunk actually needs can
                // decide whether the window must be fetched.
                let need_start = window_start.max(first);
                let need_end = (window_end - 1).min(last);
                let any_missing = (need_start..=need_end)
                    .any(|index| resolved[(index - first) as usize].is_none());
                if any_missing {
                    match missing.last_mut() {
                        Some(previous) if previous.1 == window_start => previous.1 = window_end,
                        _ => missing.push((window_start, window_end)),
                    }
                }
                window_start = window_end;
            }
            (resolved, missing)
        };

        // Fill the missing slots from the freshly fetched windows, and insert
        // the same segments into the LRU under a brief lock after the await.
        // Correctness only ever depends on the snapshot taken above.
        for (start, end) in missing {
            let plaintext = self
                .fetch_segments(blob_path, header, start, end - 1)
                .await?;
            for index in start..end {
                let offset = (index - start) as usize * SEGMENT_SIZE_USIZE;
                let segment: Arc<[u8]> = plaintext[offset..offset + SEGMENT_SIZE_USIZE]
                    .to_vec()
                    .into();
                if index >= first && index <= last {
                    resolved[(index - first) as usize] = Some(segment.clone());
                }
                self.cache_put((blob_hash.clone(), index), segment);
            }
        }

        let mut plaintext = Vec::with_capacity((last - first + 1) as usize * SEGMENT_SIZE_USIZE);
        for (offset, segment) in resolved.into_iter().enumerate() {
            let segment = segment.ok_or_else(|| {
                BluError::Internal(format!(
                    "segment {} was neither cached nor fetched",
                    first + offset as u32
                ))
            })?;
            plaintext.extend_from_slice(&segment);
        }
        let stored = slice_stored(entry, &plaintext, first)?;
        format::decode_chunk_payload(entry, stored)
    }

    /// Recover a blob's header and full ToC from the object alone.
    ///
    /// Implements the bare-bucket tail recovery sequence: probe the header,
    /// fetch the final segment, read and bound-check the footer, fetch the
    /// preceding segments only when the ToC does not fit the final
    /// segment, then validate ToC invariants 1 through 11. No catalog is
    /// consulted and no padding is read.
    pub async fn recover_header_and_toc(
        &self,
        blob_path: &Path,
    ) -> Result<(BlobHeader, BlobToc), BluError> {
        let (header, _) = self.probe_header(blob_path).await?;
        let payload_len = header.payload_size();
        let last_index = header.segment_count - 1;

        let last_plain = self
            .fetch_segments(blob_path, &header, last_index, last_index)
            .await?;
        let toc_len = format::parse_toc_footer(
            &last_plain[SEGMENT_SIZE_USIZE - TOC_FOOTER_SIZE..],
            payload_len,
        )?;

        let tail_plain = if toc_len + TOC_FOOTER_SIZE <= SEGMENT_SIZE_USIZE {
            last_plain
        } else {
            let spanning = (toc_len + TOC_FOOTER_SIZE).div_ceil(SEGMENT_SIZE_USIZE);
            let preceding = (spanning - 1) as u32;
            let first = last_index.checked_sub(preceding).ok_or_else(|| {
                BluError::DecryptionFailed(format!(
                    "blob ToC of {} bytes cannot fit {} segments",
                    toc_len, header.segment_count
                ))
            })?;
            let mut plaintext = self
                .fetch_segments(blob_path, &header, first, last_index - 1)
                .await?;
            plaintext.extend_from_slice(&last_plain);
            plaintext
        };

        let tail_len = tail_plain.len();
        let footer_start = tail_len - TOC_FOOTER_SIZE;
        let toc_start = footer_start - toc_len;
        let toc = format::decode_toc(&tail_plain[toc_start..footer_start])?;
        format::validate_toc(&toc, payload_len, toc_len)?;
        Ok((header, toc))
    }

    /// Fetch, decrypt, and fully verify one blob, padding included.
    ///
    /// Runs every ToC invariant plus the zero-padding check, so this is the
    /// call for `blu doctor --full` and integrity scans. A single-chunk read
    /// deliberately does not use it.
    pub async fn read_and_verify_full_blob(
        &self,
        blob_path: &Path,
    ) -> Result<(BlobHeader, BlobToc, Vec<u8>), BluError> {
        let raw = self.backend.read_data(blob_path).await?;
        let (header, header_len) = format::read_header(&raw)?;
        if raw.len() != header.total_size() {
            return Err(BluError::DecryptionFailed(format!(
                "blob {} is {} bytes but its geometry says {}",
                blob_path.display(),
                raw.len(),
                header.total_size()
            )));
        }

        let dek = self
            .keys
            .unwrap_dek(&header.wrapped_dek, header.kek_version)?;
        let aad = header.segment_aad();
        let mut payload = Vec::with_capacity(header.payload_size());
        for index in 0..header.segment_count {
            let start = header_len + index as usize * ON_DISK_SEGMENT_SIZE;
            let record = &raw[start..start + ON_DISK_SEGMENT_SIZE];
            payload.extend_from_slice(&dek.decrypt_segment(index as u64, &aad, record)?);
        }
        drop(raw);

        let payload_len = payload.len();
        let toc_len =
            format::parse_toc_footer(&payload[payload_len - TOC_FOOTER_SIZE..], payload_len)?;
        let toc_start = payload_len - TOC_FOOTER_SIZE - toc_len;
        let toc = format::decode_toc(&payload[toc_start..toc_start + toc_len])?;
        let data_end = format::validate_toc(&toc, payload_len, toc_len)?;
        format::validate_padding_zero(&payload, data_end, toc_start)?;
        Ok((header, toc, payload))
    }

    /// Reject a catalog header that disagrees with the object's header.
    ///
    /// A normal read prefers the catalog copy, so the two must never
    /// diverge: a mismatch is a corrupt vault, not a fallback case.
    pub fn verify_header_consistency(
        catalog: &BlobHeader,
        on_disk: &BlobHeader,
    ) -> Result<(), BluError> {
        if catalog.kek_version != on_disk.kek_version {
            return Err(BluError::DecryptionFailed(format!(
                "blob header kek_version mismatch: catalog {} vs object {}",
                catalog.kek_version, on_disk.kek_version
            )));
        }
        if catalog.wrapped_dek != on_disk.wrapped_dek {
            return Err(BluError::DecryptionFailed(
                "blob header wrapped DEK mismatch between catalog and object".into(),
            ));
        }
        if catalog.segment_size != on_disk.segment_size {
            return Err(BluError::DecryptionFailed(format!(
                "blob header segment_size mismatch: catalog {} vs object {}",
                catalog.segment_size, on_disk.segment_size
            )));
        }
        if catalog.segment_count != on_disk.segment_count {
            return Err(BluError::DecryptionFailed(format!(
                "blob header segment_count mismatch: catalog {} vs object {}",
                catalog.segment_count, on_disk.segment_count
            )));
        }
        Ok(())
    }

    /// Probe and parse a blob's header, extending the probe when a legal
    /// header is longer than the probe window.
    async fn probe_header(&self, blob_path: &Path) -> Result<(BlobHeader, usize), BluError> {
        let mut probe = self
            .backend
            .read_range(blob_path, 0, HEADER_PROBE_BYTES)
            .await?;
        if probe.len() >= 12 {
            let wrapped_dek_len =
                u32::from_le_bytes([probe[8], probe[9], probe[10], probe[11]]) as usize;
            if wrapped_dek_len <= MAX_WRAPPED_DEK_BYTES {
                let needed = format::header_size(wrapped_dek_len);
                if needed > probe.len() {
                    let tail = self
                        .backend
                        .read_range(blob_path, probe.len() as u64, needed as u64)
                        .await?;
                    probe.extend_from_slice(&tail);
                }
            }
        }
        format::read_header(&probe)
    }

    /// Fetch the on-disk segments `first..=last` and return their decrypted
    /// plaintexts concatenated in index order.
    async fn fetch_segments(
        &self,
        blob_path: &Path,
        header: &BlobHeader,
        first: u32,
        last: u32,
    ) -> Result<Vec<u8>, BluError> {
        if first > last || last >= header.segment_count {
            return Err(BluError::DecryptionFailed(format!(
                "segment range {}..={} is outside a {} segment blob",
                first, last, header.segment_count
            )));
        }
        let header_len = header.header_size() as u64;
        let start = header_len + first as u64 * ON_DISK_SEGMENT_SIZE as u64;
        let end = header_len + (last as u64 + 1) * ON_DISK_SEGMENT_SIZE as u64;
        let raw = self.backend.read_range(blob_path, start, end).await?;

        let expected = (last - first + 1) as usize * ON_DISK_SEGMENT_SIZE;
        if raw.len() != expected {
            return Err(BluError::DecryptionFailed(format!(
                "blob {} returned {} bytes for segments {}..={} (expected {})",
                blob_path.display(),
                raw.len(),
                first,
                last,
                expected
            )));
        }

        let dek = self
            .keys
            .unwrap_dek(&header.wrapped_dek, header.kek_version)?;
        let mut plaintext = Vec::with_capacity(expected);
        Self::decrypt_segments_into(&dek, header, first, last, &raw, &mut plaintext)?;
        Ok(plaintext)
    }

    /// Decrypt `first..=last` out of `raw`, appending plaintexts in order.
    fn decrypt_segments_into(
        dek: &Dek,
        header: &BlobHeader,
        first: u32,
        last: u32,
        raw: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), BluError> {
        let aad = header.segment_aad();
        for index in first..=last {
            let offset = (index - first) as usize * ON_DISK_SEGMENT_SIZE;
            let record = &raw[offset..offset + ON_DISK_SEGMENT_SIZE];
            out.extend_from_slice(&dek.decrypt_segment(index as u64, &aad, record)?);
        }
        Ok(())
    }

    fn cache_put(&self, key: SegmentKey, segment: Arc<[u8]>) {
        let mut segment_cache = self
            .segment_cache
            .lock()
            .expect("segment cache mutex poisoned");
        segment_cache.put(key, segment);
    }
}

/// Slice an entry's stored payload out of the decrypted segments starting
/// at `first`.
fn slice_stored<'a>(
    entry: &TocEntry,
    plaintext: &'a [u8],
    first: u32,
) -> Result<&'a [u8], BluError> {
    let start = (entry.payload_offset as usize)
        .checked_sub(first as usize * SEGMENT_SIZE_USIZE)
        .ok_or_else(|| {
            BluError::DecryptionFailed("chunk offset precedes its segment span".into())
        })?;
    let end = start
        .checked_add(entry.stored_len as usize)
        .ok_or_else(|| BluError::DecryptionFailed("chunk extent overflows".into()))?;
    plaintext.get(start..end).ok_or_else(|| {
        BluError::DecryptionFailed(format!(
            "chunk extent {}..{} is outside the {} decrypted bytes",
            start,
            end,
            plaintext.len()
        ))
    })
}

#[cfg(test)]
mod test {
    use std::path::PathBuf;

    use tempfile::tempdir;

    use super::*;
    use crate::blob::format::{ChunkCodec, TOC_FOOTER_SIZE, TOC_MAGIC};
    use crate::blob::test_support::test_keys;
    use crate::blob::writer::seal_blob_v4;
    use crate::hash::{self, Hash};
    use crate::keys::kek::Kek;
    use crate::storage::Local;

    /// Deterministic incompressible bytes (splitmix64).
    fn pseudo_random(seed: u64, len: usize) -> Vec<u8> {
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

    fn chunk_hash(chunk: &[u8]) -> Hash {
        Hash::from(hash::multihash(chunk).to_bytes())
    }

    /// A blob stored on a local backend, with its geometry and packing.
    struct Stored {
        path: PathBuf,
        header: BlobHeader,
        entries: Vec<TocEntry>,
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        local: Local,
        backend: BackendKind,
        keys: DekProvider,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempdir().unwrap();
            let local = Local::new(&dir);
            Self {
                _dir: dir,
                backend: BackendKind::Local(local.clone()),
                local,
                keys: test_keys(),
            }
        }

        fn reader(&self) -> EncBlobReader {
            EncBlobReader::new(self.keys.clone(), self.backend.clone())
        }

        async fn store(&self, chunks: Vec<Vec<u8>>) -> Stored {
            let mut data = Vec::new();
            let mut entries = Vec::new();
            for chunk in &chunks {
                let (stored, codec) = format::compress_chunk(chunk).unwrap();
                entries.push(TocEntry {
                    chunk_hash: chunk_hash(chunk),
                    payload_offset: data.len() as u32,
                    stored_len: stored.len() as u32,
                    raw_len: chunk.len() as u32,
                    codec: codec.to_u8(),
                });
                data.extend_from_slice(&stored);
            }
            let sealed = seal_blob_v4(data, entries.clone(), &self.keys).unwrap();
            let path = self
                .backend
                .write_data(&sealed.blob_hash, sealed.encrypted_bytes)
                .await
                .unwrap();
            Stored {
                path,
                header: sealed.header,
                entries,
            }
        }

        async fn put_raw(&self, bytes: Vec<u8>) -> PathBuf {
            let hash = Hash::from(hash::multihash(&bytes).to_bytes());
            self.backend.write_data(&hash, bytes).await.unwrap()
        }

        fn on_disk_path(&self, path: &Path) -> PathBuf {
            self.local.datadir().join(path)
        }
    }

    /// Encrypt an exact-geometry payload with a fresh DEK, bypassing the
    /// writer's own ToC construction. Used to build deliberately malformed
    /// but validly authenticated blobs.
    fn seal_raw_payload(
        keys: &DekProvider,
        payload: Vec<u8>,
        segment_count: u32,
    ) -> (Vec<u8>, BlobHeader) {
        let (dek, wrapped_dek, kek_version) = keys.wrap_dek().unwrap();
        let header = BlobHeader {
            kek_version,
            wrapped_dek,
            segment_size: format::SEGMENT_SIZE,
            segment_count,
        };
        let mut out = Vec::with_capacity(header.total_size());
        format::write_header(
            &mut out,
            header.kek_version,
            &header.wrapped_dek,
            header.segment_size,
            header.segment_count,
        )
        .unwrap();
        dek.encrypt_segments_into(&payload, &header.segment_aad(), &mut out)
            .unwrap();
        (out, header)
    }

    #[tokio::test]
    async fn exact_read_fetches_only_the_covering_segments() {
        let fixture = Fixture::new();
        let chunks: Vec<Vec<u8>> = (0..4u64)
            .map(|i| pseudo_random(0x1000 + i, 512 * 1024))
            .collect();
        let stored = fixture.store(chunks.clone()).await;
        assert_eq!(stored.header.segment_count, 64, "expected a 4 MiB rung");

        let entry = &stored.entries[3];
        let (first, last) = segment_span_for_entry(entry).unwrap();
        assert_eq!((first, last), (24, 31));

        let reader = fixture.reader();
        let before_calls = fixture.local.read_calls();
        let before_bytes = fixture.local.bytes_read();
        let got = reader
            .read_chunk_exact(&stored.path, &stored.header, entry)
            .await
            .unwrap();
        assert_eq!(got, chunks[3]);

        let calls = fixture.local.read_calls() - before_calls;
        let bytes = fixture.local.bytes_read() - before_bytes;
        assert_eq!(calls, 1, "an exact read is one range GET");
        assert_eq!(
            bytes,
            (last - first + 1) as u64 * ON_DISK_SEGMENT_SIZE as u64,
            "the fetch must be exactly the covering segments"
        );
        assert_eq!(
            bytes,
            format::ON_DISK_SEGMENT_SIZE as u64 * 8,
            "8 on-disk segments for a 512 KiB chunk"
        );
    }

    #[tokio::test]
    async fn windowed_read_aligns_to_eight_segments_and_caches() {
        let fixture = Fixture::new();
        // 40 x 16 KiB chunks span segments 0..=9 of a 1 MiB blob.
        let chunks: Vec<Vec<u8>> = (0..40u64)
            .map(|i| pseudo_random(0x2000 + i, 16 * 1024))
            .collect();
        let stored = fixture.store(chunks.clone()).await;
        assert_eq!(stored.header.segment_count, 16);

        let reader = fixture.reader();
        let before_calls = fixture.local.read_calls();
        let before_bytes = fixture.local.bytes_read();

        for index in 0..28usize {
            let got = reader
                .read_chunk_windowed(&stored.path, &stored.header, &stored.entries[index])
                .await
                .unwrap();
            assert_eq!(got, chunks[index], "chunk {} mismatch", index);
        }

        let calls = fixture.local.read_calls() - before_calls;
        let bytes = fixture.local.bytes_read() - before_bytes;
        assert_eq!(calls, 1, "chunks 0..28 share the first 512 KiB window");
        assert_eq!(
            bytes,
            SERVE_WINDOW_SEGMENTS as u64 * ON_DISK_SEGMENT_SIZE as u64,
            "one aligned eight-segment window"
        );
        assert_eq!(reader.cache_len(), 8);

        // Chunk 32 lives in the second window, which is clamped to K.
        let got = reader
            .read_chunk_windowed(&stored.path, &stored.header, &stored.entries[32])
            .await
            .unwrap();
        assert_eq!(got, chunks[32]);
        let calls = fixture.local.read_calls() - before_calls;
        assert_eq!(calls, 2, "the second window is one more GET");
        assert_eq!(reader.cache_len(), 16);

        // Re-reading everything costs no backend read at all.
        let before_calls = fixture.local.read_calls();
        for index in [0usize, 5, 20, 39] {
            let got = reader
                .read_chunk_windowed(&stored.path, &stored.header, &stored.entries[index])
                .await
                .unwrap();
            assert_eq!(got, chunks[index]);
        }
        assert_eq!(
            fixture.local.read_calls(),
            before_calls,
            "a cached chunk must not touch the backend"
        );
    }

    #[tokio::test]
    async fn window_fetch_is_clamped_to_the_segment_count() {
        let fixture = Fixture::new();
        // Fill the 1 MiB rung so the last chunk ends in the final segment.
        // Stored lengths come from the real codec, so the packing decision
        // and the seal agree.
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        let mut total = 0usize;
        let mut seed = 0x3000u64;
        loop {
            let chunk = pseudo_random(seed, 4000);
            let (stored, _) = format::compress_chunk(&chunk).unwrap();
            let entries_after = chunks.len() + 1;
            let footprint = total
                + stored.len()
                + format::max_toc_encoded_bytes(entries_after)
                + TOC_FOOTER_SIZE;
            if footprint + 200 > format::payload_size(16) {
                break;
            }
            total += stored.len();
            seed += 1;
            chunks.push(chunk);
        }
        let stored = fixture.store(chunks.clone()).await;
        assert_eq!(stored.header.segment_count, 16);

        let last = stored.entries.len() - 1;
        let (first, span_last) = segment_span_for_entry(&stored.entries[last]).unwrap();
        assert_eq!(
            span_last,
            stored.header.segment_count - 1,
            "test needs the tail segment"
        );
        let window_start = (first / SERVE_WINDOW_SEGMENTS) * SERVE_WINDOW_SEGMENTS;
        let window_end = (window_start + SERVE_WINDOW_SEGMENTS).min(stored.header.segment_count);
        assert_eq!(window_end, stored.header.segment_count);

        let reader = fixture.reader();
        let before = fixture.local.bytes_read();
        let got = reader
            .read_chunk_windowed(&stored.path, &stored.header, &stored.entries[last])
            .await
            .unwrap();
        assert_eq!(got, chunks[last]);
        assert_eq!(
            fixture.local.bytes_read() - before,
            (window_end - window_start) as u64 * ON_DISK_SEGMENT_SIZE as u64
        );
    }

    #[tokio::test]
    async fn segment_cache_respects_the_byte_budget() {
        let fixture = Fixture::new();
        let chunks: Vec<Vec<u8>> = (0..8u64)
            .map(|i| pseudo_random(0x4000 + i, 16 * 1024))
            .collect();
        let stored = fixture.store(chunks.clone()).await;

        // One segment of budget: every window evicts the previous one.
        let reader = EncBlobReader::with_cache_bytes(
            fixture.keys.clone(),
            fixture.backend.clone(),
            SEGMENT_SIZE_USIZE,
        );
        for chunk in [0usize, 4, 7] {
            let got = reader
                .read_chunk_windowed(&stored.path, &stored.header, &stored.entries[chunk])
                .await
                .unwrap();
            assert_eq!(got, chunks[chunk]);
            assert!(
                reader.cache_len() <= 1,
                "a one-segment budget must hold at most one segment"
            );
        }

        // A zero budget still clamps to one segment rather than panicking.
        let reader =
            EncBlobReader::with_cache_bytes(fixture.keys.clone(), fixture.backend.clone(), 0);
        let got = reader
            .read_chunk_windowed(&stored.path, &stored.header, &stored.entries[0])
            .await
            .unwrap();
        assert_eq!(got, chunks[0]);
        assert!(reader.cache_len() <= 1);
    }

    #[tokio::test]
    async fn concurrent_windowed_reads_survive_a_one_segment_cache() {
        let fixture = Fixture::new();
        let chunks: Vec<Vec<u8>> = (0..48u64)
            .map(|i| pseudo_random(0x9100 + i, 12 * 1024))
            .collect();
        let stored = fixture.store(chunks.clone()).await;
        assert_eq!(stored.header.segment_count, 16);

        // A one-segment budget keeps constant eviction pressure on every
        // window, so any snapshot that re-queried the cache would see
        // already-resolved slots vanish.
        let reader = Arc::new(EncBlobReader::with_cache_bytes(
            fixture.keys.clone(),
            fixture.backend.clone(),
            SEGMENT_SIZE_USIZE,
        ));

        let mut tasks = Vec::new();
        for (index, expected) in chunks.iter().enumerate() {
            let reader = Arc::clone(&reader);
            let path = stored.path.clone();
            let header = stored.header.clone();
            let entry = stored.entries[index].clone();
            let expected = expected.clone();
            tasks.push(tokio::spawn(async move {
                let got = reader
                    .read_chunk_windowed(&path, &header, &entry)
                    .await
                    .unwrap_or_else(|e| panic!("chunk {} failed: {}", index, e));
                assert_eq!(got, expected, "chunk {} plaintext mismatch", index);
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }

        assert!(
            reader.cache_len() <= 1,
            "a one-segment budget must hold at most one segment"
        );
    }

    #[tokio::test]
    async fn recovers_a_single_segment_tail_toc() {
        let fixture = Fixture::new();
        let chunks: Vec<Vec<u8>> = (0..40u64)
            .map(|i| pseudo_random(0x5000 + i, 16 * 1024))
            .collect();
        let stored = fixture.store(chunks.clone()).await;

        // No catalog at all: the object alone must answer.
        let reader = fixture.reader();
        let (header, toc) = reader.recover_header_and_toc(&stored.path).await.unwrap();
        assert_eq!(header, stored.header);
        assert_eq!(toc.entries, stored.entries);
        let toc_len = format::encode_toc(&toc).unwrap().len();
        assert!(
            toc_len + TOC_FOOTER_SIZE <= SEGMENT_SIZE_USIZE,
            "test needs a single-segment ToC"
        );

        // Every chunk is readable through the recovered geometry.
        for (index, chunk) in chunks.iter().enumerate() {
            let got = reader
                .read_chunk_exact(&stored.path, &header, &toc.entries[index])
                .await
                .unwrap();
            assert_eq!(&got, chunk, "chunk {} mismatch after recovery", index);
        }
    }

    #[tokio::test]
    async fn recovers_a_multi_segment_tail_toc() {
        let fixture = Fixture::new();
        // 1,500 tiny chunks put the ToC past one 64 KiB segment.
        let chunks: Vec<Vec<u8>> = (0..1_500u64)
            .map(|i| pseudo_random(0x6000 + i, 300))
            .collect();
        let stored = fixture.store(chunks.clone()).await;

        let toc_len = format::encode_toc_entries(&stored.entries, format::TOC_VERSION)
            .unwrap()
            .len();
        assert!(
            toc_len > SEGMENT_SIZE_USIZE,
            "test needs a multi-segment ToC, got {} bytes",
            toc_len
        );
        assert!(toc_len <= format::MAX_TOC_BYTES);

        let reader = fixture.reader();
        let (header, toc) = reader.recover_header_and_toc(&stored.path).await.unwrap();
        assert_eq!(header, stored.header);
        assert_eq!(toc.entries.len(), 1_500);

        // Full-blob verification decodes every chunk, padding included.
        let (full_header, full_toc, payload) = reader
            .read_and_verify_full_blob(&stored.path)
            .await
            .unwrap();
        assert_eq!(full_header, stored.header);
        assert_eq!(full_toc.entries.len(), 1_500);
        for (entry, chunk) in full_toc.entries.iter().zip(chunks.iter()) {
            let start = entry.payload_offset as usize;
            let end = start + entry.stored_len as usize;
            let decoded = format::decode_chunk_payload(entry, &payload[start..end]).unwrap();
            assert_eq!(&decoded, chunk);
        }

        // Spot-check the O(1) path at the front, middle, and tail.
        for index in [0usize, 750, 1_499] {
            let got = reader
                .read_chunk_exact(&stored.path, &header, &toc.entries[index])
                .await
                .unwrap();
            assert_eq!(got, chunks[index]);
        }
    }

    #[tokio::test]
    async fn corrupt_toc_len_is_rejected_before_fetching_preceding_segments() {
        let fixture = Fixture::new();
        let chunks: Vec<Vec<u8>> = (0..1_500u64)
            .map(|i| pseudo_random(0x7000 + i, 300))
            .collect();
        let stored = fixture.store(chunks).await;

        // Decrypt the payload so the footer can be rewritten and resealed
        // under the same keys: the AEAD stays valid, only the ToC length
        // is hostile.
        let (_, _, mut payload) = fixture
            .reader()
            .read_and_verify_full_blob(&stored.path)
            .await
            .unwrap();
        let payload_len = payload.len();
        let bad_len = (format::MAX_TOC_BYTES + 1) as u32;
        payload[payload_len - TOC_FOOTER_SIZE..payload_len - 4]
            .copy_from_slice(&bad_len.to_le_bytes());
        assert_eq!(&payload[payload_len - 4..], &TOC_MAGIC);

        let (bytes, _header) =
            seal_raw_payload(&fixture.keys, payload, stored.header.segment_count);
        let path = fixture.put_raw(bytes).await;

        let reader = fixture.reader();
        let before_calls = fixture.local.read_calls();
        let err = reader
            .recover_header_and_toc(&path)
            .await
            .expect_err("a ToC length over the cap must be refused");
        assert!(
            err.to_string().contains("exceeds"),
            "expected the ToC length bound, got: {err}"
        );
        assert_eq!(
            fixture.local.read_calls() - before_calls,
            2,
            "only the header probe and the tail segment may be fetched"
        );
    }

    #[tokio::test]
    async fn full_verification_rejects_corrupt_padding_that_chunk_reads_ignore() {
        let fixture = Fixture::new();
        let chunks: Vec<Vec<u8>> = (0..4u64)
            .map(|i| pseudo_random(0x8000 + i, 16 * 1024))
            .collect();
        let stored = fixture.store(chunks.clone()).await;

        let reader = fixture.reader();
        let (_, _, mut payload) = reader
            .read_and_verify_full_blob(&stored.path)
            .await
            .unwrap();
        let payload_len = payload.len();
        let toc_len =
            format::parse_toc_footer(&payload[payload_len - TOC_FOOTER_SIZE..], payload_len)
                .unwrap();
        let toc_start = payload_len - TOC_FOOTER_SIZE - toc_len;
        let data_end = stored
            .entries
            .iter()
            .map(|e| e.payload_offset as usize + e.stored_len as usize)
            .max()
            .unwrap();
        assert!(toc_start > data_end + 1, "test needs a padding gap");

        // Flip one padding byte, inside the authenticated payload.
        payload[data_end + 1] ^= 0xFF;
        let (bytes, resealed) =
            seal_raw_payload(&fixture.keys, payload, stored.header.segment_count);
        let path = fixture.put_raw(bytes).await;

        let err = reader
            .read_and_verify_full_blob(&path)
            .await
            .expect_err("non-zero padding must fail full verification");
        assert!(
            err.to_string().contains("non-zero"),
            "expected a padding error, got: {err}"
        );

        // An O(1) chunk read never touches the padding gap, so it still
        // returns the correct plaintext.
        let got = reader
            .read_chunk_exact(&path, &resealed, &stored.entries[0])
            .await
            .unwrap();
        assert_eq!(got, chunks[0]);
    }

    #[tokio::test]
    async fn refuses_pre_v4_blobs_outright() {
        let fixture = Fixture::new();

        let mut v2 = Vec::new();
        v2.extend_from_slice(&format::MAGIC_BLOB);
        v2.extend_from_slice(&2u16.to_le_bytes());
        v2.extend_from_slice(&[0u8; 200]);
        let v2_path = fixture.put_raw(v2).await;

        let mut v3 = Vec::new();
        v3.extend_from_slice(&format::MAGIC_BLOB);
        v3.extend_from_slice(&3u16.to_le_bytes());
        v3.extend_from_slice(&[0u8; 200]);
        let v3_path = fixture.put_raw(v3).await;

        let reader = fixture.reader();
        for path in [&v2_path, &v3_path] {
            let err = reader
                .recover_header_and_toc(path)
                .await
                .expect_err("a pre-v4 blob must be refused");
            assert!(
                err.to_string().contains("pre-v4"),
                "expected a pre-v4 refusal, got: {err}"
            );

            let err = reader
                .read_and_verify_full_blob(path)
                .await
                .expect_err("a pre-v4 blob must be refused");
            assert!(
                err.to_string().contains("pre-v4"),
                "expected a pre-v4 refusal, got: {err}"
            );
        }
    }

    #[test]
    fn header_consistency_rejects_any_mismatch() {
        let base = BlobHeader {
            kek_version: 0,
            wrapped_dek: vec![0xAA; 60],
            segment_size: format::SEGMENT_SIZE,
            segment_count: 16,
        };
        EncBlobReader::verify_header_consistency(&base, &base.clone()).unwrap();

        let mut other = base.clone();
        other.kek_version = 1;
        assert!(EncBlobReader::verify_header_consistency(&base, &other).is_err());

        let mut other = base.clone();
        other.wrapped_dek[0] ^= 0xFF;
        assert!(EncBlobReader::verify_header_consistency(&base, &other).is_err());

        let mut other = base.clone();
        other.segment_size = 32_768;
        assert!(EncBlobReader::verify_header_consistency(&base, &other).is_err());

        let mut other = base.clone();
        other.segment_count = 32;
        assert!(EncBlobReader::verify_header_consistency(&base, &other).is_err());
    }

    #[tokio::test]
    async fn kek_rotation_only_rewraps_the_header() {
        let fixture = Fixture::new();
        let chunks: Vec<Vec<u8>> = (0..4u64)
            .map(|i| pseudo_random(0x9000 + i, 16 * 1024))
            .collect();
        let stored = fixture.store(chunks.clone()).await;

        let on_disk = fixture.on_disk_path(&stored.path);
        let raw = std::fs::read(&on_disk).unwrap();

        // Re-wrap the same DEK under a new KEK and rewrite only the
        // header fields the contract says rotation may touch.
        let dek = fixture
            .keys
            .unwrap_dek(&stored.header.wrapped_dek, stored.header.kek_version)
            .unwrap();
        let rotated_kek = Kek::generate();
        let rotated_wrapped = dek.wrap(&rotated_kek).unwrap();
        let mut rotated = Vec::new();
        format::write_header(
            &mut rotated,
            1,
            &rotated_wrapped,
            stored.header.segment_size,
            stored.header.segment_count,
        )
        .unwrap();
        rotated.extend_from_slice(&raw[stored.header.header_size()..]);

        let (new_header, header_len) = format::read_header(&rotated).unwrap();
        assert_eq!(new_header.kek_version, 1);
        assert_eq!(header_len, new_header.header_size());

        let path = fixture.put_raw(rotated).await;
        let rotated_keys = DekProvider::Local {
            kek: rotated_kek,
            kek_version: 1,
        };
        let reader = EncBlobReader::new(rotated_keys, fixture.backend.clone());
        for (entry, chunk) in stored.entries.iter().zip(chunks.iter()) {
            let got = reader
                .read_chunk_exact(&path, &new_header, entry)
                .await
                .unwrap();
            assert_eq!(&got, chunk, "rotation must preserve every segment tag");
        }

        // The old provider still has the wrong KEK version for the object.
        let old_reader = fixture.reader();
        assert!(old_reader
            .read_chunk_exact(&path, &new_header, &stored.entries[0])
            .await
            .is_err());
    }

    #[tokio::test]
    async fn segment_tamper_and_geometry_tamper_fail_authentication() {
        let fixture = Fixture::new();
        // Ten 20 KiB chunks fill segments 0..=3 of a 1 MiB blob.
        let chunks: Vec<Vec<u8>> = (0..10u64)
            .map(|i| pseudo_random(0xa000 + i, 20 * 1024))
            .collect();
        let stored = fixture.store(chunks.clone()).await;
        assert!(stored.header.segment_count >= 4);
        let on_disk = fixture.on_disk_path(&stored.path);
        let raw = std::fs::read(&on_disk).unwrap();

        // Flip a byte inside segment 3's ciphertext.
        let mut tampered = raw.clone();
        let segment_start = stored.header.header_size() + 3 * ON_DISK_SEGMENT_SIZE;
        tampered[segment_start + 5] ^= 0xFF;
        std::fs::write(&on_disk, &tampered).unwrap();

        let reader = fixture.reader();
        let entry = stored
            .entries
            .iter()
            .find(|entry| {
                let (first, last) = segment_span_for_entry(entry).unwrap();
                (first..=last).contains(&3)
            })
            .expect("a chunk must cover segment 3");
        let err = reader
            .read_chunk_exact(&stored.path, &stored.header, entry)
            .await
            .expect_err("a tampered segment must fail");
        assert!(
            err.to_string().contains("authentication failed"),
            "expected an authentication failure, got: {err}"
        );

        // Restore the blob, then hand the reader a header with a different
        // segment count: the AAD no longer matches.
        std::fs::write(&on_disk, &raw).unwrap();
        let mut wrong_geometry = stored.header.clone();
        wrong_geometry.segment_count = 32;
        let err = reader
            .read_chunk_exact(&stored.path, &wrong_geometry, &stored.entries[0])
            .await
            .expect_err("a replayed segment must fail");
        assert!(
            err.to_string().contains("authentication failed"),
            "expected an authentication failure, got: {err}"
        );
    }

    #[test]
    fn segment_span_math() {
        let entry = |offset: u32, len: u32| TocEntry {
            chunk_hash: Hash::from(vec![0x1e; 34]),
            payload_offset: offset,
            stored_len: len,
            raw_len: len,
            codec: ChunkCodec::Raw.to_u8(),
        };
        assert_eq!(segment_span_for_entry(&entry(0, 1)).unwrap(), (0, 0));
        assert_eq!(
            segment_span_for_entry(&entry(0, SEGMENT_SIZE)).unwrap(),
            (0, 0)
        );
        assert_eq!(
            segment_span_for_entry(&entry(0, SEGMENT_SIZE + 1)).unwrap(),
            (0, 1)
        );
        assert_eq!(
            segment_span_for_entry(&entry(SEGMENT_SIZE - 1, 2)).unwrap(),
            (0, 1)
        );
        assert_eq!(
            segment_span_for_entry(&entry(15 * SEGMENT_SIZE, 1)).unwrap(),
            (15, 15)
        );
        assert!(segment_span_for_entry(&entry(0, 0)).is_err());
    }
}
