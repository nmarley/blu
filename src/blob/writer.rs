//! Buffered blob writer: chunks accumulate in memory until the packing
//! budget is spent, then the blob is sealed into one ladder rung, uploaded
//! in the background, and a fresh buffer starts filling.
//!
//! Packing is governed by section 4.2 of the format contract: a chunk is
//! admitted only when the running stored payload plus a conservative ToC
//! budget plus the footer still fits [`BLOB_TARGET_BYTES`], the budget
//! stays under [`MAX_TOC_BYTES`], and the entry count stays at or below
//! [`MAX_CHUNKS_PER_BLOB`]. A seal therefore always lands on one of the
//! five ladder rungs, and no sealed payload ever exceeds 16 MiB.

use std::collections::HashSet;
use std::path::PathBuf;

use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::format::{
    self, BlobHeader, TocEntry, MAX_CHUNKS_PER_BLOB, MAX_TOC_BYTES, MAX_WRAPPED_DEK_BYTES,
    TOC_FOOTER_SIZE, TOC_MAGIC, TOC_VERSION,
};
use super::BlobBufferEvent;
use crate::catalog::{BlobBlockLocation, BlobIndex};
use crate::dek_provider::DekProvider;
use crate::error::BluError;
use crate::hash::{self, Hash};
use crate::storage::{self, BackendKind};

/// Payload bytes sealed blobs are packed toward (16 MiB).
pub const BLOB_TARGET_BYTES: usize = 16_777_216;

/// A sealed v4 blob: its content hash, header, ToC entries, and ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBlob {
    /// Blake3-256 multihash of the complete encrypted object.
    pub blob_hash: Hash,
    /// The plaintext header written into the object.
    pub header: BlobHeader,
    /// The ToC entries packed into the object, in payload order.
    pub entries: Vec<TocEntry>,
    /// The complete encrypted object, header and tags included.
    pub encrypted_bytes: Vec<u8>,
}

/// Seal one v4 blob from stored chunk payloads and their ToC entries.
///
/// `payload_data` must be exactly the concatenation of the entries' stored
/// payloads, in `payload_offset` order. The writer appends the ToC and
/// footer, selects the smallest ladder rung that holds them, zero-pads the
/// payload to that rung, and encrypts every segment in place into a single
/// exact-size output buffer.
pub fn seal_blob_v4(
    payload_data: Vec<u8>,
    entries: Vec<TocEntry>,
    keys: &DekProvider,
) -> Result<SealedBlob, BluError> {
    let data_end = entries
        .iter()
        .map(|entry| entry.payload_offset as usize + entry.stored_len as usize)
        .max()
        .unwrap_or(0);
    if data_end != payload_data.len() {
        return Err(BluError::EncryptionFailed(format!(
            "blob ToC covers {} payload bytes but {} were handed over",
            data_end,
            payload_data.len()
        )));
    }

    let toc_bytes = format::encode_toc_entries(&entries, TOC_VERSION)?;
    if toc_bytes.len() > MAX_TOC_BYTES {
        return Err(BluError::EncryptionFailed(format!(
            "blob ToC encodes to {} bytes (limit {})",
            toc_bytes.len(),
            MAX_TOC_BYTES
        )));
    }

    let footprint = data_end + toc_bytes.len() + TOC_FOOTER_SIZE;
    let segment_count = format::select_rung(footprint)?;
    let payload_len = format::payload_size(segment_count);
    let toc_start = payload_len - TOC_FOOTER_SIZE - toc_bytes.len();
    if toc_start < data_end {
        return Err(BluError::Internal(format!(
            "blob of {} payload bytes cannot hold {} data bytes plus a {} byte ToC",
            payload_len,
            data_end,
            toc_bytes.len()
        )));
    }

    let toc_len = toc_bytes.len() as u32;
    let mut payload = payload_data;
    payload.resize(payload_len, 0);
    payload[toc_start..toc_start + toc_bytes.len()].copy_from_slice(&toc_bytes);
    payload[payload_len - TOC_FOOTER_SIZE..payload_len - TOC_FOOTER_SIZE + 4]
        .copy_from_slice(&toc_len.to_le_bytes());
    payload[payload_len - 4..].copy_from_slice(&TOC_MAGIC);
    drop(toc_bytes);

    let (dek, wrapped_dek, kek_version) = keys.wrap_dek()?;
    if wrapped_dek.len() > MAX_WRAPPED_DEK_BYTES {
        return Err(BluError::EncryptionFailed(format!(
            "wrapped DEK is {} bytes (limit {})",
            wrapped_dek.len(),
            MAX_WRAPPED_DEK_BYTES
        )));
    }
    let header = BlobHeader {
        kek_version,
        wrapped_dek,
        segment_size: format::SEGMENT_SIZE,
        segment_count,
    };
    header.validate()?;

    let mut encrypted_bytes =
        Vec::with_capacity(format::total_size(header.wrapped_dek.len(), segment_count));
    format::write_header(
        &mut encrypted_bytes,
        header.kek_version,
        &header.wrapped_dek,
        header.segment_size,
        header.segment_count,
    )
    .map_err(|e| BluError::EncryptionFailed(e.to_string()))?;

    dek.encrypt_segments_into(&payload, &header.segment_aad(), &mut encrypted_bytes)?;
    drop(payload);

    if encrypted_bytes.len() != header.total_size() {
        return Err(BluError::Internal(format!(
            "sealed blob is {} bytes but the geometry says {}",
            encrypted_bytes.len(),
            header.total_size()
        )));
    }

    let blob_hash = Hash::from(hash::multihash(&encrypted_bytes).to_bytes());
    Ok(SealedBlob {
        blob_hash,
        header,
        entries,
        encrypted_bytes,
    })
}

/// Outcome of one background blob put (joined from the inflight set).
struct UploadOutcome {
    short_id: String,
    bytes: u64,
    result: Result<PathBuf, BluError>,
}

/// BlobBuffer packs chunks into v4 blobs and uploads them in the background.
///
/// Uploads are pipelined: when the packing budget is spent, the blob is
/// sealed and handed to a background upload task while the next buffer
/// starts filling, up to the backend's concurrency budget
/// ([`BackendKind::concurrency`]). Completions are polled during
/// [`BlobBuffer::add_chunk`] so backend failures surface early; the tail is
/// drained in [`BlobBuffer::finalize`].
pub struct BlobBuffer {
    storage_backend: BackendKind,

    // encryption
    keys: DekProvider,

    // active packing buffer
    data: Vec<u8>,
    entries: Vec<TocEntry>,
    seen: HashSet<Hash>,
    target_bytes: usize,

    // in-flight upload tasks
    inflight: JoinSet<UploadOutcome>,
    /// Max concurrent background puts (at least 1).
    max_inflight: usize,

    // optional telemetry (CLI progress); never carries secrets
    events: Option<mpsc::Sender<BlobBufferEvent>>,
}

impl BlobBuffer {
    /// Create a new BlobBuffer with the default 16 MiB packing target.
    pub fn new(backend: &BackendKind, keys: DekProvider) -> Self {
        Self::with_capacity(backend, keys, BLOB_TARGET_BYTES)
    }

    /// Create a new BlobBuffer with a smaller packing target.
    ///
    /// The target is clamped to `1..=`[`BLOB_TARGET_BYTES`]. It only
    /// changes when a seal happens: every sealed blob still lands on a
    /// legal ladder rung, so tests can flush small batches without
    /// producing off-ladder objects.
    ///
    /// Concurrent background puts inherit the backend's concurrency
    /// budget, so a slow link is never oversubscribed by uploads.
    pub fn with_capacity(backend: &BackendKind, keys: DekProvider, capacity: usize) -> Self {
        Self {
            storage_backend: backend.clone(),
            keys,
            data: Vec::new(),
            entries: Vec::new(),
            seen: HashSet::new(),
            target_bytes: capacity.clamp(1, BLOB_TARGET_BYTES),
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

    /// Add a chunk to the active buffer, sealing first when it would not
    /// fit the packing budget.
    ///
    /// The chunk is compressed independently, then copied into the
    /// buffer, so the caller keeps ownership. A chunk already present in
    /// the active buffer is skipped: one ToC never repeats a chunk hash.
    ///
    /// To be used with [`BlobBuffer::finalize`].
    pub async fn add_chunk(&mut self, chunk: &[u8], idx: &mut BlobIndex) -> Result<(), BluError> {
        // Surface completed (or failed) puts before doing more work.
        self.poll_completed()?;

        if chunk.is_empty() {
            return Err(BluError::Internal(
                "refusing to pack an empty chunk into a blob".into(),
            ));
        }

        let chunk_hash = Hash::from(hash::multihash(chunk).to_bytes());
        if self.seen.contains(&chunk_hash) {
            trace!("Skipping a chunk already packed into the active blob buffer");
            return Ok(());
        }

        let (stored, codec) = format::compress_chunk(chunk)?;
        if !self.admits(stored.len()) && !self.entries.is_empty() {
            let path = self.seal_and_upload(idx).await?;
            debug!("Sealed blob for upload at {:?}!", path);
            self.poll_completed()?;
        }

        let payload_offset = self.data.len() as u32;
        let stored_len = stored.len() as u32;
        self.data.extend_from_slice(&stored);
        self.entries.push(TocEntry {
            chunk_hash: chunk_hash.clone(),
            payload_offset,
            stored_len,
            raw_len: chunk.len() as u32,
            codec: codec.to_u8(),
        });
        self.seen.insert(chunk_hash);
        trace!("Added chunk to memory!");
        Ok(())
    }

    /// Whether one more chunk of `stored_len` bytes keeps all three
    /// packing rules satisfied.
    fn admits(&self, stored_len: usize) -> bool {
        let entries_after = self.entries.len() + 1;
        let toc_budget_after = format::max_toc_encoded_bytes(entries_after);
        let data_after = self.data.len() + stored_len;
        entries_after <= MAX_CHUNKS_PER_BLOB
            && toc_budget_after <= MAX_TOC_BYTES
            && data_after + toc_budget_after + TOC_FOOTER_SIZE <= self.target_bytes
    }

    /// Finalize the blob buffer: seal the tail blob and wait for every
    /// in-flight upload to complete.
    pub async fn finalize(&mut self, idx: &mut BlobIndex) -> Result<(), BluError> {
        if !self.is_empty() {
            self.seal_and_upload(idx).await?;
        }

        while let Some(joined) = self.inflight.join_next().await {
            self.handle_joined(joined)?;
        }

        Ok(())
    }

    /// Seal the active buffer, record the blob in the index, spawn the
    /// upload in the background, and reset the buffer.
    ///
    /// The buffered payload is taken out of `self` first, so the buffer is
    /// empty and reusable no matter how sealing ends, and each large buffer
    /// is dropped as soon as the next stage no longer needs it: the
    /// plaintext goes before the ciphertext is hashed and moved into the
    /// upload task.
    ///
    /// Returns the content-addressed path (known before the upload
    /// completes because it is derived from the hash of the encrypted
    /// blob data). Awaits in-flight puts when at the concurrency cap.
    async fn seal_and_upload(&mut self, idx: &mut BlobIndex) -> Result<PathBuf, BluError> {
        let data = std::mem::take(&mut self.data);
        let entries = std::mem::take(&mut self.entries);
        self.seen.clear();

        let SealedBlob {
            blob_hash,
            header,
            entries,
            encrypted_bytes,
        } = seal_blob_v4(data, entries, &self.keys)?;

        let path = storage::path_for(&blob_hash)?;
        let short_id = blob_hash.dbg_short(7);
        let encrypted_len = encrypted_bytes.len() as u64;

        idx.set_blob_header(path.clone(), header);
        for entry in &entries {
            idx.add_chunk_location(
                &entry.chunk_hash,
                &BlobBlockLocation::new(path.clone(), entry),
            );
        }
        drop(entries);

        self.emit(BlobBufferEvent::Sealed {
            short_id: short_id.clone(),
            bytes: encrypted_len,
        });

        // Backpressure: do not spawn past the concurrency cap.
        self.wait_for_upload_slot().await?;

        // Spawn the upload in the background. BluError is Send + Sync,
        // so no stringification workaround is needed.
        let backend = self.storage_backend.clone();
        self.inflight.spawn(async move {
            let result = backend.write_data(&blob_hash, encrypted_bytes).await;
            UploadOutcome {
                short_id,
                bytes: encrypted_len,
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

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod test {
    use tempfile::tempdir;

    use super::*;
    use crate::blob::format::{decode_toc, parse_toc_footer, ChunkCodec, SEGMENT_SIZE_USIZE};
    use crate::blob::test_support::{temp_local_backend, test_blobbuf, test_keys};
    use crate::block::MAX_CHUNK_SIZE;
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

    /// Decrypt a whole stored blob and return its header, ToC, and payload.
    fn decode_whole_blob(raw: &[u8], keys: &DekProvider) -> (BlobHeader, format::BlobToc, Vec<u8>) {
        let (header, header_len) = format::read_header(raw).unwrap();
        assert_eq!(raw.len(), header.total_size());
        let dek = keys
            .unwrap_dek(&header.wrapped_dek, header.kek_version)
            .unwrap();
        let aad = header.segment_aad();
        let mut payload = Vec::with_capacity(header.payload_size());
        for i in 0..header.segment_count {
            let start = header_len + i as usize * format::ON_DISK_SEGMENT_SIZE;
            let record = &raw[start..start + format::ON_DISK_SEGMENT_SIZE];
            payload.extend_from_slice(&dek.decrypt_segment(i as u64, &aad, record).unwrap());
        }
        let payload_len = payload.len();
        let toc_len =
            parse_toc_footer(&payload[payload_len - TOC_FOOTER_SIZE..], payload_len).unwrap();
        let toc_start = payload_len - TOC_FOOTER_SIZE - toc_len;
        let toc = decode_toc(&payload[toc_start..toc_start + toc_len]).unwrap();
        format::validate_toc(&toc, payload_len, toc_len).unwrap();
        (header, toc, payload)
    }

    #[tokio::test]
    async fn packs_chunks_into_a_valid_v4_blob() {
        let datadir = tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(&datadir));
        let keys = test_keys();
        let mut idx = BlobIndex::new();
        let mut blob_buf = BlobBuffer::new(&backend, keys.clone());
        for chunk in [b"abc".as_slice(), b"defg", b"hijklmno"] {
            blob_buf.add_chunk(chunk, &mut idx).await.unwrap();
        }
        blob_buf.finalize(&mut idx).await.unwrap();

        assert_eq!(idx.count_blob_files(), 1);
        assert_eq!(idx.count_chunks_indexed(), 3);

        let path = idx.path_index.keys().next().unwrap().clone();
        let header = idx.get_blob_header(&path).expect("indexed blob header");
        assert!(format::is_valid_ladder_count(header.segment_count));

        let raw = backend.read_data(&path).await.unwrap();
        let (on_disk_header, toc, payload) = decode_whole_blob(&raw, &keys);
        assert_eq!(on_disk_header, *header);
        assert_eq!(toc.entries.len(), 3);
        assert_eq!(payload.len(), header.payload_size());

        // The three fixture chunks are 3, 4, and 8 bytes; all fit in one
        // segment, so their stored payloads are contiguous from offset 0.
        let mut next_offset = 0u32;
        for entry in &toc.entries {
            assert_eq!(entry.payload_offset, next_offset);
            assert!(entry.stored_len > 0);
            next_offset += entry.stored_len;
        }
    }

    #[tokio::test]
    async fn every_sealed_blob_is_exactly_one_ladder_size() {
        let datadir = tempdir().unwrap();
        let local = Local::new(&datadir);
        let backend = BackendKind::Local(local.clone());
        let keys = test_keys();
        let mut idx = BlobIndex::new();

        // One MiB chunks: sixteen of them exactly fill the 16 MiB payload
        // budget only once the ToC and footer are counted, so the
        // sixteenth chunk starts a new blob.
        let mut buf = BlobBuffer::new(&backend, keys.clone());
        let mut hashes = Vec::new();
        for i in 0..16u64 {
            let chunk = pseudo_random(0x1000 + i, 1024 * 1024);
            hashes.push(Hash::from(hash::multihash(&chunk).to_bytes()));
            buf.add_chunk(&chunk, &mut idx).await.unwrap();
        }
        buf.finalize(&mut idx).await.unwrap();

        assert_eq!(idx.count_blob_files(), 2, "budget must force a seal");
        let mut sizes: Vec<usize> = Vec::new();
        for path in idx.path_index.keys() {
            let raw = backend.read_data(path).await.unwrap();
            let (header, _) = format::read_header(&raw).unwrap();
            assert!(format::is_valid_ladder_count(header.segment_count));
            assert_eq!(
                header.segment_count as usize * SEGMENT_SIZE_USIZE,
                header.payload_size()
            );
            assert_eq!(raw.len(), header.total_size());
            assert_eq!(
                raw.len(),
                format::header_size(header.wrapped_dek.len())
                    + header.segment_count as usize * format::ON_DISK_SEGMENT_SIZE
            );
            sizes.push(raw.len());
        }
        sizes.sort();
        for size in &sizes {
            assert!(
                [
                    format::total_size(60, 16),
                    format::total_size(60, 32),
                    format::total_size(60, 64),
                    format::total_size(60, 128),
                    format::total_size(60, 256),
                ]
                .contains(size),
                "sealed blob size {} is not a ladder size",
                size
            );
        }
        assert!(
            sizes.contains(&format::total_size(60, 256)),
            "the first blob must fill the 16 MiB rung"
        );
        assert_eq!(idx.count_chunks_indexed(), 16);
    }

    #[tokio::test]
    async fn with_capacity_clamps_to_the_target_budget() {
        let backend = temp_local_backend();
        let keys = test_keys();
        let big = BlobBuffer::with_capacity(&backend, keys.clone(), BLOB_TARGET_BYTES * 4);
        assert_eq!(big.target_bytes, BLOB_TARGET_BYTES);
        let zero = BlobBuffer::with_capacity(&backend, keys, 0);
        assert_eq!(zero.target_bytes, 1);
    }

    #[tokio::test]
    async fn deduplicates_repeated_chunks_within_one_buffer() {
        let datadir = tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(&datadir));
        let keys = test_keys();
        let mut idx = BlobIndex::new();
        let mut buf = BlobBuffer::new(&backend, keys.clone());

        let chunk = b"a chunk the buffer sees more than once".to_vec();
        buf.add_chunk(&chunk, &mut idx).await.unwrap();
        buf.add_chunk(&chunk, &mut idx).await.unwrap();
        buf.finalize(&mut idx).await.unwrap();

        assert_eq!(idx.count_blob_files(), 1);
        let path = idx.path_index.keys().next().unwrap().clone();
        let raw = backend.read_data(&path).await.unwrap();
        let (_, toc, _) = decode_whole_blob(&raw, &keys);
        assert_eq!(toc.entries.len(), 1, "one ToC never repeats a chunk hash");
        assert_eq!(
            toc.entries[0].chunk_hash,
            Hash::from(hash::multihash(&chunk).to_bytes())
        );
    }

    #[tokio::test]
    async fn rejects_empty_and_oversized_chunks() {
        let backend = temp_local_backend();
        let keys = test_keys();
        let mut idx = BlobIndex::new();
        let mut buf = BlobBuffer::new(&backend, keys);

        assert!(buf.add_chunk(&[], &mut idx).await.is_err());
        let oversized = vec![0x5A; MAX_CHUNK_SIZE + 1];
        assert!(buf.add_chunk(&oversized, &mut idx).await.is_err());
        assert_eq!(idx.count_chunks_indexed(), 0);
    }

    #[tokio::test]
    async fn compressible_chunks_are_stored_with_zstd() {
        let datadir = tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(&datadir));
        let keys = test_keys();
        let mut idx = BlobIndex::new();
        let mut buf = BlobBuffer::new(&backend, keys.clone());

        let chunk = vec![b'q'; 200_000];
        buf.add_chunk(&chunk, &mut idx).await.unwrap();
        buf.finalize(&mut idx).await.unwrap();

        let hash = Hash::from(hash::multihash(&chunk).to_bytes());
        let location = idx.get_block_location_ref(&hash).unwrap();
        assert_eq!(location.codec, ChunkCodec::Zstd.to_u8());
        assert!(location.stored_len < location.raw_len);

        let raw = backend.read_data(location.blob_path()).await.unwrap();
        let (_, toc, payload) = decode_whole_blob(&raw, &keys);
        let entry = &toc.entries[0];
        let start = entry.payload_offset as usize;
        let end = start + entry.stored_len as usize;
        let decoded = format::decode_chunk_payload(entry, &payload[start..end]).unwrap();
        assert_eq!(decoded, chunk);
    }

    #[tokio::test]
    async fn incompressible_chunks_are_stored_raw() {
        let datadir = tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(&datadir));
        let keys = test_keys();
        let mut idx = BlobIndex::new();
        let mut buf = BlobBuffer::new(&backend, keys);

        let chunk = pseudo_random(0xdead_beef, 200_000);
        buf.add_chunk(&chunk, &mut idx).await.unwrap();
        buf.finalize(&mut idx).await.unwrap();

        let hash = Hash::from(hash::multihash(&chunk).to_bytes());
        let location = idx.get_block_location_ref(&hash).unwrap();
        assert_eq!(location.codec, ChunkCodec::Raw.to_u8());
        assert_eq!(location.stored_len, location.raw_len);
    }

    #[tokio::test]
    async fn seal_blob_v4_rejects_mismatched_payload() {
        let keys = test_keys();
        let chunk = pseudo_random(0x77, 100);
        let entry = TocEntry {
            chunk_hash: Hash::from(hash::multihash(&chunk).to_bytes()),
            payload_offset: 0,
            stored_len: chunk.len() as u32,
            raw_len: chunk.len() as u32,
            codec: ChunkCodec::Raw.to_u8(),
        };
        let err = seal_blob_v4(vec![0u8; 50], vec![entry], &keys).unwrap_err();
        assert!(
            err.to_string().contains("covers"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn seal_blob_v4_hits_the_exact_ladder_size() {
        let keys = test_keys();
        let chunk = vec![b'x'; 1000];
        let entry = TocEntry {
            chunk_hash: Hash::from(hash::multihash(&chunk).to_bytes()),
            payload_offset: 0,
            stored_len: chunk.len() as u32,
            raw_len: chunk.len() as u32,
            codec: ChunkCodec::Raw.to_u8(),
        };
        let sealed = seal_blob_v4(chunk, vec![entry], &keys).unwrap();

        assert_eq!(sealed.header.segment_count, 16);
        assert_eq!(sealed.header.segment_size, format::SEGMENT_SIZE);
        assert_eq!(
            sealed.encrypted_bytes.len(),
            format::header_size(sealed.header.wrapped_dek.len())
                + 16 * format::ON_DISK_SEGMENT_SIZE
        );
        assert_eq!(
            sealed.blob_hash,
            Hash::from(hash::multihash(&sealed.encrypted_bytes).to_bytes())
        );

        // The payload carries the chunk, zero padding, the ToC, and the
        // footer, and version 4 is on the wire.
        assert_eq!(
            format::peek_version(&sealed.encrypted_bytes),
            Some(format::FORMAT_VERSION_V4)
        );
        let (header, toc, payload) = decode_whole_blob(&sealed.encrypted_bytes, &keys);
        assert_eq!(header, sealed.header);
        assert_eq!(toc.entries, sealed.entries);
        assert_eq!(&payload[..1000], vec![b'x'; 1000].as_slice());
        assert!(payload[1000..payload.len() - 8 - toc_bytes_len(&toc)]
            .iter()
            .all(|b| *b == 0));
    }

    fn toc_bytes_len(toc: &format::BlobToc) -> usize {
        format::encode_toc(toc).unwrap().len()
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
        // A 3-byte target admits one chunk per blob.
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
    async fn indexes_header_and_chunk_locations() {
        let backend = temp_local_backend();
        let (mut blob_buf, mut idx) = test_blobbuf(&backend).await;
        blob_buf.finalize(&mut idx).await.unwrap();

        let chunk_hashes: Vec<Hash> = idx.map.keys().cloned().collect();
        for chunk_hash in &chunk_hashes {
            let location = idx.get_block_location_ref(chunk_hash).unwrap();
            let header = idx.get_blob_header(location.blob_path()).unwrap();
            assert!(format::is_valid_ladder_count(header.segment_count));
            let entry = location.to_toc_entry(chunk_hash.clone());
            format::validate_toc_entry(&entry, header.payload_size()).unwrap();
        }
    }
}
