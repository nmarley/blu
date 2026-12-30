//! Buffered blob writer: chunks accumulate in memory until the buffer is
//! full, then the blob is compressed, sealed, and uploaded in the
//! background while the next buffer starts filling.

use std::collections::HashMap;
use std::path::PathBuf;

use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::{BlobBufferEvent, DEFAULT_SEGMENT_SIZE};
use crate::block::DEFAULT_CHUNK_SIZE;
use crate::catalog::{BlobBlockLocation, BlobIndex};
use crate::compression::compress_with_progress;
use crate::dek_provider::{encrypt_envelope_segmented, DekProvider};
use crate::error::BluError;
use crate::hash::{self, Hash};
use crate::io::Position;
use crate::storage::{self, BackendKind};

// Default chunk size (4096 * 128) * 128 will fit into a blob file by default
// ... around 64 MiB
const DEFAULT_BLOB_CAPACITY_BYTES: usize = DEFAULT_CHUNK_SIZE << 7;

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

#[cfg(test)]
mod test {
    use tempfile::tempdir;

    use super::*;
    use crate::blob::test_support::{temp_local_backend, test_blobbuf, test_keys};
    use crate::storage::{BackendKind, Local};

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
}
