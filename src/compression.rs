// TODO: prep for std removal from library if possible
// #![cfg_attr(not(test), no_std)]

use flate2::bufread::{GzDecoder, GzEncoder};
use flate2::Compression;
use std::io::{self, Read, Write};

// TODO: std is necessary for io::Read, unfortunately. Also std::io::Result has
// no `core` equivalent.

pub(crate) fn compress(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut gz = GzEncoder::new(data, Compression::fast());
    let mut buf = Vec::new();
    gz.read_to_end(&mut buf)?;
    Ok(buf)
}

pub(crate) fn decompress(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut gz = GzDecoder::new(data);
    let mut buf = Vec::new();
    gz.read_to_end(&mut buf)?;
    Ok(buf)
}

/// Incremental gzip decoder: feed the compressed stream in slices and
/// read the decompressed bytes decoded so far.
///
/// This is the prefix-decompression primitive for segmented blobs: a
/// reader that fetches a compressed *prefix* (whole segments, cut at a
/// segment boundary) can decode the leading bytes without the rest of
/// the stream, then keep feeding later slices as more segments arrive.
/// No earlier compressed byte is ever decoded twice and the
/// decompressed prefix is never re-materialized.
///
/// [`IncrementalGzDecoder::finish`] must be used once the whole stream
/// (including its 8-byte trailer) has been fed; it verifies the gzip
/// CRC32/ISIZE. [`IncrementalGzDecoder::into_decompressed`] is for
/// non-final prefixes, where no trailer exists yet.
///
/// `flate2` stays encapsulated here: callers only ever pass plain byte
/// slices.
pub(crate) struct IncrementalGzDecoder {
    inner: flate2::write::GzDecoder<Vec<u8>>,
}

impl IncrementalGzDecoder {
    /// Create a decoder that has not seen any compressed bytes yet.
    pub(crate) fn new() -> Self {
        Self {
            inner: flate2::write::GzDecoder::new(Vec::new()),
        }
    }

    /// Feed the next slice of the compressed stream.
    ///
    /// Slices may end anywhere, including mid gzip header, mid deflate
    /// block, or mid trailer; the decoder carries its state across
    /// calls. Everything decodable from the bytes fed so far is
    /// available through [`IncrementalGzDecoder::decompressed`] once
    /// this returns.
    ///
    /// Bytes after the end of the gzip member are ignored. v3 blobs
    /// zero-pad their final segment after the trailer, and a header
    /// that overstates the compressed length can hand over padding;
    /// neither should be mistaken for a stream error. The gzip
    /// CRC32/ISIZE check in [`IncrementalGzDecoder::finish`] still
    /// covers the real stream.
    pub(crate) fn push(&mut self, compressed: &[u8]) -> io::Result<()> {
        let mut buf = compressed;
        while !buf.is_empty() {
            match self.inner.write(buf) {
                // The codec cannot consume another byte: the member has
                // ended and the rest is padding.
                Ok(0) => break,
                Ok(n) => buf = &buf[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        // Z_SYNC_FLUSH drains the codec's output into the inner buffer,
        // so the decompressed view is complete for the bytes pushed.
        self.inner.flush()
    }

    /// The decompressed bytes decoded so far.
    pub(crate) fn decompressed(&self) -> &[u8] {
        self.inner.get_ref().as_slice()
    }

    /// Consume the decoder and take the decompressed bytes decoded so
    /// far, without requiring the gzip trailer.
    ///
    /// Used for non-final prefixes: the stream is legitimately
    /// incomplete, so `finish` would reject it. Taking the buffer out
    /// through `get_mut` moves the `Vec<u8>` instead of cloning it.
    pub(crate) fn into_decompressed(mut self) -> Vec<u8> {
        std::mem::take(self.inner.get_mut())
    }

    /// Finish the stream, verifying the gzip CRC32 and ISIZE trailer,
    /// and return the complete decompressed output.
    ///
    /// Fails if the stream is truncated (trailer missing) or corrupted.
    pub(crate) fn finish(self) -> io::Result<Vec<u8>> {
        self.inner.finish()
    }
}

/// Compress `data` as a single gzip stream while recording the
/// compressed-stream length at each region boundary.
///
/// `region_endpoints` are cumulative *decompressed* byte offsets
/// marking where each region ends (e.g. chunk sizes `[3, 4, 8]` yield
/// endpoints `[3, 7, 15]`). After writing each region the encoder is
/// flushed with `Z_SYNC_FLUSH`, which emits all bytes buffered so far
/// while preserving the LZ77 dictionary so cross-region compression
/// context is retained. The compressed length after each flush is
/// recorded, giving the reader the compressed offset where each
/// region's bytes end.
///
/// Returns the full gzip stream (including the trailer) plus a vector
/// of per-region compressed-end offsets, one per entry in
/// `region_endpoints`.
pub(crate) fn compress_with_progress(
    data: &[u8],
    region_endpoints: &[usize],
) -> io::Result<(Vec<u8>, Vec<u64>)> {
    use flate2::write::GzEncoder as WriteGzEncoder;

    let mut encoder = WriteGzEncoder::new(Vec::new(), Compression::fast());
    let mut compressed_ends = Vec::with_capacity(region_endpoints.len());

    let mut prev = 0usize;
    for &end in region_endpoints {
        // Region endpoints must be non-decreasing and within bounds.
        debug_assert!(end >= prev, "region endpoints must be non-decreasing");
        debug_assert!(end <= data.len(), "region endpoint out of bounds");
        encoder.write_all(&data[prev..end])?;
        // Z_SYNC_FLUSH: emit buffered output, keep the dictionary.
        encoder.flush()?;
        compressed_ends.push(encoder.get_ref().len() as u64);
        prev = end;
    }

    let compressed = encoder.finish()?;
    Ok((compressed, compressed_ends))
}

#[cfg(test)]
mod test {
    use super::{compress, compress_with_progress, decompress, IncrementalGzDecoder};
    use std::path::Path;

    const TEST_BLOCKS_DIR_T1: &str = "test/blocks/t1/";

    /// Deterministic low-compressibility bytes (xorshift), so a stream
    /// cut at region boundaries still spans real compressed bytes.
    fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len + 8);
        let mut state = seed | 1;
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.extend_from_slice(&state.to_le_bytes());
        }
        out.truncate(len);
        out
    }

    #[test]
    fn compress_decompress() {
        let path = Path::new(TEST_BLOCKS_DIR_T1).join("file1.txt");
        let data = std::fs::read(path).unwrap();
        // dbg!(data.len());

        let compressed = compress(&data).unwrap();
        // dbg!(compressed.len());

        let decompressed = decompress(&compressed).unwrap();
        assert_eq!(data, decompressed);
    }

    #[test]
    fn compress_with_progress_monotonic_and_round_trips() {
        // Build a multi-region payload with real, compressible content.
        let mut data = Vec::new();
        let region_sizes = [1000usize, 2000, 500, 3000];
        for (i, &sz) in region_sizes.iter().enumerate() {
            data.extend(std::iter::repeat_n(b'a' + i as u8, sz));
        }
        let mut endpoints = Vec::new();
        let mut acc = 0;
        for &sz in &region_sizes {
            acc += sz;
            endpoints.push(acc);
        }

        let (compressed, ends) = compress_with_progress(&data, &endpoints).unwrap();

        // One compressed-end per region.
        assert_eq!(ends.len(), region_sizes.len());

        // Compressed ends are monotonically non-decreasing.
        for w in ends.windows(2) {
            assert!(w[1] >= w[0], "compressed ends must be non-decreasing");
        }

        // The final compressed-end is <= the full stream length (the
        // gzip trailer is appended by finish() after the last flush).
        assert!(*ends.last().unwrap() <= compressed.len() as u64);

        // The full stream decompresses back to the original input.
        let round_tripped = decompress(&compressed).unwrap();
        assert_eq!(round_tripped, data);
    }

    #[test]
    fn compress_with_progress_single_region_matches_flush() {
        let data = vec![0x42u8; 4096];
        let endpoints = [data.len()];

        let (compressed, ends) = compress_with_progress(&data, &endpoints).unwrap();
        assert_eq!(ends.len(), 1);

        // A single region's compressed-end is the length after the sole
        // flush, before the trailer is written by finish().
        assert!(ends[0] <= compressed.len() as u64);

        let round_tripped = decompress(&compressed).unwrap();
        assert_eq!(round_tripped, data);
    }

    #[test]
    fn compress_with_progress_empty_input() {
        let (compressed, ends) = compress_with_progress(&[], &[]).unwrap();
        assert!(ends.is_empty());
        let round_tripped = decompress(&compressed).unwrap();
        assert!(round_tripped.is_empty());
    }

    #[test]
    fn incremental_decoder_single_push_round_trips() {
        let data = pseudo_random_bytes(0x1234_5678_9abc_def0, 40_000);
        let compressed = compress(&data).unwrap();

        let mut decoder = IncrementalGzDecoder::new();
        assert!(decoder.decompressed().is_empty());
        decoder.push(&compressed).unwrap();
        assert_eq!(decoder.decompressed(), &data[..]);

        let finished = decoder.finish().unwrap();
        assert_eq!(finished, data);
    }

    #[test]
    fn incremental_decoder_incremental_feeding_matches_every_region() {
        // Regions of low-compressibility bytes: each region boundary is
        // a Z_SYNC_FLUSH point, so feeding the compressed stream up to
        // that boundary must decode exactly the regions so far.
        let region_sizes = [9_000usize, 4_321, 20_000, 777, 15_000];
        let mut data = Vec::new();
        for (i, &sz) in region_sizes.iter().enumerate() {
            data.extend_from_slice(&pseudo_random_bytes(0xfeed_0000 ^ i as u64, sz));
        }
        let mut endpoints = Vec::new();
        let mut acc = 0;
        for &sz in &region_sizes {
            acc += sz;
            endpoints.push(acc);
        }

        let (compressed, compressed_ends) = compress_with_progress(&data, &endpoints).unwrap();
        assert_eq!(compressed_ends.len(), endpoints.len());

        let mut decoder = IncrementalGzDecoder::new();
        let mut fed = 0usize;
        for (i, &compressed_end) in compressed_ends.iter().enumerate() {
            decoder
                .push(&compressed[fed..compressed_end as usize])
                .unwrap();
            fed = compressed_end as usize;
            assert_eq!(
                decoder.decompressed(),
                &data[..endpoints[i]],
                "decoded prefix must match region {} endpoint before finish",
                i
            );
        }

        // The trailer is the only part left; finishing verifies it.
        decoder.push(&compressed[fed..]).unwrap();
        assert_eq!(decoder.decompressed(), &data[..]);
        assert_eq!(decoder.finish().unwrap(), data);
    }

    #[test]
    fn incremental_decoder_tiny_slices_decode_progressively() {
        let data = pseudo_random_bytes(0x0bad_c0de_dead_beef, 70_000);
        let compressed = compress(&data).unwrap();

        let mut decoder = IncrementalGzDecoder::new();
        let mut fed = 0usize;
        for slice in compressed.chunks(17) {
            decoder.push(slice).unwrap();
            fed += slice.len();
            let decoded = decoder.decompressed();
            assert!(
                data.starts_with(decoded),
                "decoded bytes must always be a prefix of the input"
            );
        }

        // Every compressed byte was fed exactly once.
        assert_eq!(fed, compressed.len());
        assert_eq!(decoder.finish().unwrap(), data);
    }

    #[test]
    fn incremental_decoder_corrupt_trailer_fails_finish() {
        let data = pseudo_random_bytes(0xabcd_ef01_2345_6789, 10_000);
        let mut compressed = compress(&data).unwrap();

        // Flip a byte in the 8-byte trailer (CRC32 || ISIZE).
        let last = compressed.len() - 1;
        compressed[last] ^= 0xFF;

        let mut decoder = IncrementalGzDecoder::new();
        decoder.push(&compressed).unwrap();
        assert!(
            decoder.finish().is_err(),
            "corrupted gzip trailer must fail finish()"
        );
    }

    #[test]
    fn incremental_decoder_corrupt_body_fails_finish() {
        let data = pseudo_random_bytes(0x5555_aaaa_1111_2222, 10_000);
        let mut compressed = compress(&data).unwrap();

        // Flip a byte in the deflate body (past the 10-byte header).
        compressed[12] ^= 0xFF;

        let mut decoder = IncrementalGzDecoder::new();
        // Decoding may or may not surface the corruption immediately;
        // the trailer check must reject it either way.
        let pushed = decoder.push(&compressed);
        assert!(
            pushed.is_err() || decoder.finish().is_err(),
            "corrupted deflate body must be rejected"
        );
    }

    #[test]
    fn incremental_decoder_ignores_trailing_padding() {
        // v3 blobs zero-pad the final segment after the gzip trailer;
        // those bytes must be ignored rather than rejected.
        let data = pseudo_random_bytes(0x3132_3334_3536_3738, 5_000);
        let mut compressed = compress(&data).unwrap();
        let unpadded_len = compressed.len();
        compressed.extend_from_slice(&[0u8; 4096]);

        let mut decoder = IncrementalGzDecoder::new();
        decoder.push(&compressed[..unpadded_len + 3]).unwrap();
        decoder.push(&compressed[unpadded_len + 3..]).unwrap();
        assert_eq!(decoder.decompressed(), &data[..]);
        assert_eq!(decoder.finish().unwrap(), data);
    }

    #[test]
    fn incremental_decoder_truncated_prefix_yields_leading_bytes() {
        let data = pseudo_random_bytes(0x7f7f_7f7f_0101_0101, 60_000);
        let compressed = compress(&data).unwrap();
        let cut = compressed.len() / 2;

        // A truncated stream has no trailer: into_decompressed must
        // still return the leading bytes rather than failing.
        let mut decoder = IncrementalGzDecoder::new();
        decoder.push(&compressed[..cut]).unwrap();
        let partial = decoder.into_decompressed();
        assert!(
            !partial.is_empty(),
            "half a gzip stream must decode some bytes"
        );
        assert!(
            partial.len() < data.len(),
            "a truncated stream cannot be complete"
        );
        assert_eq!(&data[..partial.len()], &partial[..]);
    }
}
