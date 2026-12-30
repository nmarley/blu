//! Encrypted blob storage: the `BLUB` v4 blob format, the buffered writer,
//! the segment reader, and the repack and rewrite helpers.
//!
//! Blobs are content-addressed ciphertext objects. A v4 blob is a plaintext
//! header plus fixed-size, independently authenticated 64 KiB segments, with
//! a tail table of contents inside the encrypted payload ([`format`]). A
//! reader fetches and decrypts only the segments covering one chunk.
//!
//! Nothing in this module opens the catalog: blob code takes geometry and
//! DEK material as values, and `src/catalog/` supplies them.

pub mod format;
mod reader;
mod rewrite;
mod writer;

pub use format::{BlobHeader, BlobToc, ChunkCodec, TocEntry};
pub use reader::{
    segment_span_for_entry, EncBlobReader, MAX_SEGMENT_CACHE_BYTES, SEGMENT_CACHE_BYTES,
    SERVE_WINDOW_SEGMENTS,
};
pub use rewrite::{delete_old_blobs, repack_blobs, rewrite_blobs, RepackResult};
pub use writer::{seal_blob_v4, BlobBuffer, SealedBlob, BLOB_TARGET_BYTES};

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

/// Fixtures shared by the blob and catalog unit tests.
#[cfg(test)]
pub(crate) mod test_support {
    use tempfile::tempdir;

    use crate::blob::BlobBuffer;
    use crate::catalog::BlobIndex;
    use crate::dek_provider::DekProvider;
    use crate::storage::{BackendKind, Local};

    /// Chunk hashes for the three fixture chunks, used by the delete and
    /// repack tests.
    pub(crate) const CHUNK1: &str =
        "1e20f318b25054669ac121aa0f51da7fae3415bc46ec1f80b6ccf7c60d1aaa62ea02";
    /// Second fixture chunk hash.
    pub(crate) const CHUNK2: &str =
        "1e2053147f3ce49ed4f60dfa5b9654c36ba6103c11f5737df3dabd4cbd296c4161bd";
    /// Third fixture chunk hash.
    pub(crate) const CHUNK3: &str =
        "1e20093a9fd3db12e9d43834ee8a9d553ca06994b9bfabc9d2ec98a89b74de8101c1";

    /// A local `DekProvider` backed by a fresh in-process KEK.
    pub(crate) fn test_keys() -> DekProvider {
        let kek = crate::keys::kek::Kek::generate();
        DekProvider::Local {
            kek,
            kek_version: 0,
        }
    }

    /// A local backend rooted in a fresh temporary directory.
    pub(crate) fn temp_local_backend() -> BackendKind {
        let datadir = tempdir().unwrap();
        BackendKind::Local(Local::new(datadir))
    }

    /// A `BlobBuffer` already holding the three fixture chunks, plus the
    /// index those chunks were added to.
    pub(crate) async fn test_blobbuf(backend: &BackendKind) -> (BlobBuffer, BlobIndex) {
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
}
