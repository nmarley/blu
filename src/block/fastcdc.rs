//! The single FastCDC chunking profile shared by every write path.
//!
//! Chunk boundaries are part of the on-disk contract: two peers that chunk
//! the same bytes differently cannot deduplicate against each other. Every
//! write path therefore goes through this module instead of picking its own
//! chunk size, and the profile is a fixed constant set rather than a
//! per-command parameter.
//!
//! Boundaries are produced by the pure-Rust `fastcdc` crate (v2020 form) at
//! [`MIN_CHUNK_SIZE`] / [`AVG_CHUNK_SIZE`] / [`MAX_CHUNK_SIZE`] with
//! [`Normalization::Level1`], so the whole-slice API and the streaming API
//! share one gear table and emit identical cut points by construction.
//!
//! Empty input produces zero chunks.

use std::io::{self, Read};

use fastcdc::v2020::{Error as FastCdcError, FastCDC, Normalization, StreamCDC};

use crate::error::BluError;

/// Minimum chunk size in bytes (128 KiB).
pub const MIN_CHUNK_SIZE: usize = 131_072;

/// Average chunk size in bytes (512 KiB).
pub const AVG_CHUNK_SIZE: usize = 524_288;

/// Maximum chunk size in bytes (2 MiB).
pub const MAX_CHUNK_SIZE: usize = 2_097_152;

/// Normalization level fixed by the chunking profile. A stricter mask is used
/// below the average point and a looser one above it, which narrows the chunk
/// size distribution around [`AVG_CHUNK_SIZE`].
const NORMALIZATION: Normalization = Normalization::Level1;

/// Chunk a byte slice, yielding borrowed sub-slices in source order.
///
/// The returned iterator borrows `data` and produces zero items when `data`
/// is empty. This is the in-memory counterpart to [`FastCdcReader`], used by
/// write paths that already hold the bytes.
pub fn chunk_slice(data: &[u8]) -> FastCdcSlices<'_> {
    FastCdcSlices {
        data,
        inner: FastCDC::with_level(
            data,
            MIN_CHUNK_SIZE,
            AVG_CHUNK_SIZE,
            MAX_CHUNK_SIZE,
            NORMALIZATION,
        ),
    }
}

/// Owned counterpart to [`chunk_slice`], returning one `Vec<u8>` per chunk.
///
/// Returns an empty `Vec` when `data` is empty.
pub fn chunk_bytes(data: &[u8]) -> Vec<Vec<u8>> {
    chunk_slice(data).map(|chunk| chunk.to_vec()).collect()
}

/// Iterator over borrowed chunks of an in-memory slice.
#[derive(Debug)]
pub struct FastCdcSlices<'a> {
    data: &'a [u8],
    inner: FastCDC<'a>,
}

impl<'a> Iterator for FastCdcSlices<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        let chunk = self.inner.next()?;
        Some(&self.data[chunk.offset..chunk.offset + chunk.length])
    }
}

/// Streaming chunker over any [`Read`] source.
///
/// Wraps `fastcdc`'s streaming chunker with the shared profile, so a file read
/// here yields the same boundaries as [`chunk_slice`] over the same bytes.
/// Read errors are propagated as `Err` instead of ending iteration silently.
///
/// ```rust
/// use blu::block::fastcdc::FastCdcReader;
/// use std::io::Cursor;
/// let data = vec![0x42; 300_000];
/// let chunks: Vec<Vec<u8>> = FastCdcReader::new(Cursor::new(data.clone()))
///     .collect::<Result<Vec<_>, _>>()
///     .unwrap();
/// assert_eq!(chunks.concat(), data);
/// ```
pub struct FastCdcReader<R: Read> {
    inner: StreamCDC<RetryInterrupted<R>>,
    done: bool,
}

impl<R: Read> FastCdcReader<R> {
    /// Create a streaming chunker over `reader`.
    pub fn new(reader: R) -> Self {
        Self {
            inner: StreamCDC::with_level(
                RetryInterrupted { inner: reader },
                MIN_CHUNK_SIZE,
                AVG_CHUNK_SIZE,
                MAX_CHUNK_SIZE,
                NORMALIZATION,
            ),
            done: false,
        }
    }
}

impl<R: Read> Iterator for FastCdcReader<R> {
    type Item = Result<Vec<u8>, BluError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.inner.next()? {
            Ok(chunk) => Some(Ok(chunk.data)),
            Err(err) => {
                self.done = true;
                Some(Err(match err {
                    FastCdcError::IoError(err) => BluError::Io(err),
                    other => BluError::Io(io::Error::from(other)),
                }))
            }
        }
    }
}

/// Reader adapter that retries [`io::ErrorKind::Interrupted`] reads, so a
/// signal delivered mid-read (EINTR) does not abort chunking.
struct RetryInterrupted<R> {
    inner: R,
}

impl<R: Read> Read for RetryInterrupted<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.inner.read(buf) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                result => return result,
            }
        }
    }
}

#[cfg(test)]
mod test {
    use std::cell::Cell;
    use std::collections::HashSet;
    use std::io::{self, Cursor, Read};
    use std::rc::Rc;

    use fastcdc::v2020::{select_masks, Normalization};

    use super::{
        chunk_bytes, chunk_slice, FastCdcReader, AVG_CHUNK_SIZE, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE,
    };
    use crate::block::Chunkerator;
    use crate::error::BluError;
    use crate::hash::{self, Hash};

    /// Deterministic pseudo-random fixture bytes, so chunk boundaries are
    /// reproducible without a binary fixture file.
    fn fixture(len: usize) -> Vec<u8> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"blu fastcdc fixture");
        let mut out = vec![0u8; len];
        hasher.finalize_xof().fill(&mut out);
        out
    }

    fn chunk_hashes(chunks: &[Vec<u8>]) -> Vec<Hash> {
        chunks
            .iter()
            .map(|chunk| Hash::from(hash::multihash(chunk).to_bytes()))
            .collect()
    }

    fn chunk_lengths(chunks: &[Vec<u8>]) -> Vec<usize> {
        chunks.iter().map(Vec::len).collect()
    }

    /// Read adapter that never returns more than `max_read` bytes, to prove
    /// boundaries do not depend on read sizes.
    struct ShortReadAdapter<'a> {
        data: &'a [u8],
        max_read: usize,
    }

    impl Read for ShortReadAdapter<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(self.max_read).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    /// Read adapter that fails with `Interrupted` before every real read.
    struct InterruptingReader<R> {
        inner: R,
        interrupt_next: bool,
        interrupts: Rc<Cell<usize>>,
    }

    impl<R: Read> Read for InterruptingReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.interrupt_next {
                self.interrupt_next = false;
                self.interrupts.set(self.interrupts.get() + 1);
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            self.interrupt_next = true;
            self.inner.read(buf)
        }
    }

    /// Read adapter that serves `budget` bytes and then fails hard.
    struct FailingReader<'a> {
        data: &'a [u8],
        budget: usize,
    }

    impl Read for FailingReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.budget == 0 {
                return Err(io::Error::other("simulated read failure"));
            }
            let n = buf.len().min(self.budget).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            self.budget -= n;
            Ok(n)
        }
    }

    #[test]
    fn normalization_level1_masks_match_contract() {
        let (mask_s, mask_l) = select_masks(AVG_CHUNK_SIZE, Normalization::Level1);
        // 512 KiB is 2^19, so level 1 uses a 20-bit mask below the average
        // point and an 18-bit mask above it.
        assert_eq!(mask_s, 0x0000_d917_4753_7000);
        assert_eq!(mask_l, 0x0000_d907_0753_7000);
        assert_eq!(mask_s.count_ones(), 20);
        assert_eq!(mask_l.count_ones(), 18);
    }

    #[test]
    fn three_way_boundary_equivalence() {
        let data = fixture(4 * 1024 * 1024);

        let whole = chunk_bytes(&data);
        assert!(whole.len() > 1, "fixture must produce multiple chunks");

        let streamed: Vec<Vec<u8>> = FastCdcReader::new(ShortReadAdapter {
            data: &data,
            max_read: 4096,
        })
        .collect::<Result<Vec<_>, _>>()
        .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture.bin");
        std::fs::write(&path, &data).unwrap();
        let from_file: Vec<Vec<u8>> = Chunkerator::new(&path)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();

        let lengths = chunk_lengths(&whole);
        assert_eq!(chunk_lengths(&streamed), lengths);
        assert_eq!(chunk_lengths(&from_file), lengths);

        let expected_hashes = chunk_hashes(&whole);
        assert_eq!(chunk_hashes(&streamed), expected_hashes);
        assert_eq!(chunk_hashes(&from_file), expected_hashes);

        assert_eq!(whole.concat(), data);
        assert_eq!(streamed.concat(), data);
        assert_eq!(from_file.concat(), data);

        // Content-defined boundaries vary; a fixed-size split would not.
        let non_final: HashSet<usize> = lengths[..lengths.len() - 1].iter().copied().collect();
        assert!(
            non_final.len() > 1,
            "non-final chunk lengths must vary, got {lengths:?}"
        );
    }

    #[test]
    fn prepend_one_byte_preserves_downstream_chunks() {
        let data = fixture(8 * 1024 * 1024);
        let mut shifted = vec![0x7f];
        shifted.extend_from_slice(&data);

        let base: HashSet<Hash> = chunk_hashes(&chunk_bytes(&data)).into_iter().collect();
        let after = chunk_hashes(&chunk_bytes(&shifted));
        assert!(after.len() > 1, "shifted input must produce chunks");

        let preserved = after.iter().filter(|hash| base.contains(*hash)).count();
        assert!(
            preserved * 4 >= after.len() * 3,
            "expected at least 75% of chunks to resync, got {preserved}/{}",
            after.len()
        );
    }

    #[test]
    fn empty_input_produces_zero_chunks() {
        let empty: &[u8] = &[];
        assert!(chunk_bytes(empty).is_empty());
        assert_eq!(chunk_slice(empty).count(), 0);

        let streamed: Vec<Vec<u8>> = FastCdcReader::new(io::empty())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(streamed.is_empty());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty.bin");
        std::fs::write(&path, b"").unwrap();
        let from_file: Vec<Vec<u8>> = Chunkerator::new(&path)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(from_file.is_empty());
    }

    #[test]
    fn size_bounds_respected() {
        let small = fixture(MIN_CHUNK_SIZE - 1);
        let chunks = chunk_bytes(&small);
        assert_eq!(chunks.len(), 1, "input below the minimum is one chunk");
        assert_eq!(chunks[0], small);

        // Pathological input: the mask test never fires, so every non-final
        // chunk lands on the maximum clamp.
        let zeros = vec![0u8; 5 * 1024 * 1024];
        let chunks = chunk_bytes(&zeros);
        assert!(chunks.len() > 1);
        for chunk in &chunks[..chunks.len() - 1] {
            assert!(chunk.len() >= MIN_CHUNK_SIZE, "chunk below minimum");
            assert!(chunk.len() <= MAX_CHUNK_SIZE, "chunk above maximum");
        }
        assert_eq!(chunks[0].len(), MAX_CHUNK_SIZE);
        assert_eq!(chunks[1].len(), MAX_CHUNK_SIZE);
        assert_eq!(chunks.concat(), zeros);
    }

    #[test]
    fn retry_interrupted_read_succeeds() {
        let data = fixture(2 * 1024 * 1024 + 12_345);
        let expected = chunk_bytes(&data);

        let interrupts = Rc::new(Cell::new(0));
        let streamed: Vec<Vec<u8>> = FastCdcReader::new(InterruptingReader {
            inner: Cursor::new(&data[..]),
            interrupt_next: true,
            interrupts: Rc::clone(&interrupts),
        })
        .collect::<Result<Vec<_>, _>>()
        .unwrap();

        assert!(interrupts.get() > 0, "expected interrupts to be retried");
        assert_eq!(streamed, expected);

        // A hard read error surfaces instead of ending iteration silently, and
        // iteration stops after it.
        let mut reader = FastCdcReader::new(FailingReader {
            data: &data,
            budget: 70_000,
        });
        match reader.next() {
            Some(Err(BluError::Io(err))) => {
                assert_eq!(err.kind(), io::ErrorKind::Other);
            }
            other => panic!("expected an I/O error, got {other:?}"),
        }
        assert!(
            reader.next().is_none(),
            "iteration must stop after an error"
        );
    }
}
