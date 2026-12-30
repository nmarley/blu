use std::fs::File;
use std::path::Path;

use crate::error::BluError;

use super::fastcdc::FastCdcReader;

/// Chunkerator reads a file and yields its chunks via the iterator, using the
/// shared FastCDC chunking profile.
///
/// Chunk sizes vary between [`MIN_CHUNK_SIZE`] and [`MAX_CHUNK_SIZE`] with an
/// average of [`AVG_CHUNK_SIZE`], and are identical to what the in-memory
/// slice API produces for the same bytes. Read errors are returned as `Err`
/// items rather than ending iteration silently.
///
/// Example:
/// ```rust
/// use blu::block::Chunkerator;
/// let dir = tempfile::tempdir().unwrap();
/// let path = dir.path().join("example.bin");
/// let data = vec![0x42_u8; 300_000];
/// std::fs::write(&path, &data).unwrap();
///
/// let chunks: Vec<Vec<u8>> = Chunkerator::new(&path)
///     .unwrap()
///     .collect::<Result<Vec<_>, _>>()
///     .unwrap();
/// assert_eq!(chunks.concat(), data);
/// ```
///
/// [`MIN_CHUNK_SIZE`]: super::fastcdc::MIN_CHUNK_SIZE
/// [`AVG_CHUNK_SIZE`]: super::fastcdc::AVG_CHUNK_SIZE
/// [`MAX_CHUNK_SIZE`]: super::fastcdc::MAX_CHUNK_SIZE
pub struct Chunkerator {
    inner: FastCdcReader<File>,
}

impl Chunkerator {
    /// Open `filepath` and prepare to yield its chunks.
    pub fn new<P: AsRef<Path>>(filepath: P) -> Result<Self, BluError> {
        let file = File::open(filepath.as_ref())?;
        Ok(Self {
            inner: FastCdcReader::new(file),
        })
    }
}

impl std::iter::Iterator for Chunkerator {
    type Item = Result<Vec<u8>, BluError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next()
    }
}

/// Split an in-memory byte slice into chunks using the shared FastCDC profile.
///
/// This is the in-memory counterpart to [`Chunkerator`], used by write paths
/// where bytes arrive over HTTP rather than from a file. Returns an empty
/// `Vec` if `data` is empty.
pub fn chunk_bytes(data: &[u8]) -> Vec<Vec<u8>> {
    super::fastcdc::chunk_bytes(data)
}

#[cfg(test)]
mod test {
    use super::{chunk_bytes, Chunkerator};
    use crate::block::fastcdc::{MAX_CHUNK_SIZE, MIN_CHUNK_SIZE};

    #[test]
    fn chunk_bytes_uses_shared_profile() {
        let data = vec![0xCD; 3 * 1024 * 1024];
        let chunks = chunk_bytes(&data);
        assert!(chunks.len() > 1);
        for chunk in &chunks[..chunks.len() - 1] {
            assert!(chunk.len() >= MIN_CHUNK_SIZE, "chunk below minimum");
            assert!(chunk.len() <= MAX_CHUNK_SIZE, "chunk above maximum");
        }
        assert_eq!(chunks.concat(), data);
    }

    #[test]
    fn chunk_bytes_empty_input() {
        let data: &[u8] = &[];
        assert!(chunk_bytes(data).is_empty());
    }

    #[test]
    fn chunkerator_empty_file_yields_no_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty.bin");
        std::fs::write(&path, b"").unwrap();

        let chunks: Vec<Vec<u8>> = Chunkerator::new(&path)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(chunks.is_empty());
    }

    #[test]
    fn chunkerator_missing_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("does-not-exist.bin");
        assert!(Chunkerator::new(&path).is_err());
    }
}
