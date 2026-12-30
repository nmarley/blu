//! Envelope key provider for wrap/unwrap of Data Encryption Keys.
//!
//! `DekProvider` is the central abstraction for key management in the
//! envelope encryption scheme. It handles only KEK/DEK wrapping, while
//! bulk data encryption is performed locally by free functions in this
//! module.
//!
//! Two variants exist:
//!
//! - `Local`: holds an unwrapped KEK in-process. Used during vault
//!   initialization (before the agent daemon is involved).
//! - `Agent`: delegates key wrapping to the agent daemon over a Unix
//!   socket. Key material never leaves the daemon process.

use crate::agent::AgentClient;
use crate::blob::format;
use crate::error::{BluError, Result};
use crate::keys::dek::{Dek, SegmentAad, TAG_SIZE};
use crate::keys::kek::Kek;
use crate::v2format::{self, FileType};

/// Provides DEK wrapping and unwrapping using the vault's KEK.
///
/// This is the key management seam in the envelope encryption scheme.
/// All bulk data encryption happens locally with a DEK; `DekProvider`
/// controls only who holds the KEK and how DEKs are wrapped/unwrapped.
pub enum DekProvider {
    /// KEK held in the current process.
    ///
    /// Used during `blu init` (vault creation) before the agent daemon
    /// is involved. The KEK and its version are held directly.
    Local {
        /// The unwrapped KEK for this session.
        kek: Kek,
        /// Which KEK version this is (written into v2 headers).
        kek_version: u16,
    },
    /// KEK held by the agent daemon.
    ///
    /// The agent manages the KEK lifecycle (loading from disk, caching,
    /// zeroizing on lock/timeout). The client sends wrap/unwrap RPCs
    /// over a Unix socket; plaintext key material never crosses the
    /// process boundary except for ephemeral DEKs.
    Agent {
        /// Client connection to the agent daemon.
        client: AgentClient,
        /// Path to the vault's `.blu/` directory, sent to the agent so
        /// it can lazily load the correct KEK on first use.
        kek_dir: Option<String>,
    },
}

impl Clone for DekProvider {
    fn clone(&self) -> Self {
        match self {
            DekProvider::Local { kek, kek_version } => DekProvider::Local {
                kek: kek.clone(),
                kek_version: *kek_version,
            },
            DekProvider::Agent { kek_dir, .. } => {
                let client = AgentClient::new()
                    .expect("failed to create agent client for DekProvider clone");
                DekProvider::Agent {
                    client,
                    kek_dir: kek_dir.clone(),
                }
            }
        }
    }
}

impl std::fmt::Debug for DekProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DekProvider::Local { kek_version, .. } => f
                .debug_struct("DekProvider::Local")
                .field("kek_version", kek_version)
                .finish(),
            DekProvider::Agent { kek_dir, .. } => f
                .debug_struct("DekProvider::Agent")
                .field("kek_dir", kek_dir)
                .finish(),
        }
    }
}

impl DekProvider {
    /// Generate a fresh DEK and wrap it with the KEK.
    ///
    /// Returns the plaintext DEK (for encrypting data locally), the
    /// wrapped DEK bytes (for storing in the file header), and the
    /// KEK version used.
    pub fn wrap_dek(&self) -> Result<(Dek, Vec<u8>, u16)> {
        match self {
            DekProvider::Local { kek, kek_version } => {
                let dek = Dek::generate();
                let wrapped = dek.wrap(kek)?;
                Ok((dek, wrapped, *kek_version))
            }
            DekProvider::Agent { client, kek_dir } => {
                let (dek_bytes, wrapped_dek, kek_version) = client.wrap_dek(kek_dir.as_deref())?;
                let dek = Dek::from_bytes(&dek_bytes)?;
                Ok((dek, wrapped_dek, kek_version))
            }
        }
    }

    /// Unwrap a DEK from its wrapped form using the KEK.
    ///
    /// The `version` parameter is the KEK version stored in the file
    /// header. For the `Local` variant, it must match the version held
    /// by this provider; otherwise an error is returned. For the
    /// `Agent` variant, version validation is handled by the daemon.
    pub fn unwrap_dek(&self, wrapped: &[u8], version: u16) -> Result<Dek> {
        match self {
            DekProvider::Local { kek, kek_version } => {
                if version != *kek_version {
                    return Err(BluError::DecryptionFailed(format!(
                        "KEK version mismatch: file requires v{}, provider has v{}",
                        version, kek_version
                    )));
                }
                Dek::unwrap(kek, wrapped)
            }
            DekProvider::Agent { client, kek_dir } => {
                let dek_bytes = client.unwrap_dek(wrapped, version, kek_dir.as_deref())?;
                Dek::from_bytes(&dek_bytes)
            }
        }
    }
}

/// Encrypt data in v2 envelope format.
///
/// Wraps a fresh DEK with the provider's KEK, encrypts the payload
/// with ChaCha20-Poly1305, and assembles the complete file
/// (header + encrypted payload).
pub fn encrypt_envelope(data: &[u8], file_type: FileType, keys: &DekProvider) -> Result<Vec<u8>> {
    let (dek, wrapped_dek, kek_version) = keys.wrap_dek()?;
    let encrypted_payload = dek.encrypt_data(data)?;

    let mut output = Vec::new();
    v2format::write_v2(
        &mut output,
        file_type,
        kek_version,
        &wrapped_dek,
        &encrypted_payload,
    )
    .map_err(|e| BluError::EncryptionFailed(e.to_string()))?;

    Ok(output)
}

/// Decrypt v2 envelope-encrypted data.
///
/// Parses the file header, unwraps the DEK via the provider, and
/// decrypts the payload with ChaCha20-Poly1305.
pub fn decrypt_envelope(data: &[u8], keys: &DekProvider) -> Result<Vec<u8>> {
    if !v2format::is_v2(data) {
        return Err(BluError::DecryptionFailed(
            "not a v2 envelope-encrypted file".into(),
        ));
    }

    let (header, payload_offset) = v2format::read_header(data)?;
    let dek = keys.unwrap_dek(&header.wrapped_dek, header.kek_version)?;
    let payload = &data[payload_offset..];
    dek.decrypt_data(payload)
}

/// The index of the last segment covering a chunk whose compressed
/// bytes end at `compressed_end`.
///
/// Segments `0..=last_segment_for(..)` must be fetched and decrypted to
/// recover the chunk. Because `compressed_end` is one-past-the-last
/// compressed byte, the last covered byte is at index
/// `compressed_end - 1`, which lives in segment
/// `(compressed_end - 1) / segment_size`. A `compressed_end` of 0 (an
/// empty leading region) maps to segment 0.
pub fn last_segment_for(compressed_end: u64, segment_size: u32) -> u32 {
    let segment_size = segment_size as u64;
    let last_byte = compressed_end.saturating_sub(1);
    (last_byte / segment_size) as u32
}

/// Encrypt an already-compressed stream into a v3 segmented blob.
///
/// The compressed input is zero-padded up to a `segment_size` multiple
/// and split into `ceil(len / segment_size)` fixed-size segments, each
/// encrypted independently with the blob's DEK under a
/// counter-derived nonce (see [`Dek::encrypt_segment`]). The result is
/// a complete v3 file: header (recording `plaintext_len =
/// compressed.len()`, the pre-pad length) followed by the concatenated
/// `ciphertext || tag` records.
///
/// This is the crypto seam only: it takes bare compressed bytes and
/// returns bare file bytes. Chunk-boundary bookkeeping
/// (`compressed_end` per chunk) is the caller's concern, produced by
/// [`crate::compression::compress_with_progress`].
///
/// The output is built in a single allocation: the header is written
/// straight into it and each segment is encrypted in place, so neither
/// a padded plaintext copy nor an intermediate ciphertext buffer is
/// ever created.
pub fn encrypt_envelope_segmented(
    compressed: &[u8],
    segment_size: usize,
    keys: &DekProvider,
) -> Result<Vec<u8>> {
    if segment_size == 0 {
        return Err(BluError::EncryptionFailed(
            "segment_size must be non-zero".into(),
        ));
    }

    let segment_size_u32 = u32::try_from(segment_size).map_err(|_| {
        BluError::EncryptionFailed(format!(
            "segment_size {} does not fit the v3 header field",
            segment_size
        ))
    })?;

    let (dek, wrapped_dek, kek_version) = keys.wrap_dek()?;

    let wrapped_dek_len = wrapped_dek.len();
    u32::try_from(wrapped_dek_len).map_err(|_| {
        BluError::EncryptionFailed(format!(
            "wrapped DEK length {} does not fit the v3 header field",
            wrapped_dek_len
        ))
    })?;

    let plaintext_len = compressed.len();
    let segment_count = plaintext_len.div_ceil(segment_size).max(1);
    let segment_count_u32 = u32::try_from(segment_count).map_err(|_| {
        BluError::EncryptionFailed(format!(
            "segment count {} does not fit the v3 header field",
            segment_count
        ))
    })?;

    let per_segment = segment_size.checked_add(TAG_SIZE).ok_or_else(|| {
        BluError::EncryptionFailed(format!("segment size {} overflows", segment_size))
    })?;
    let segments_len = segment_count.checked_mul(per_segment).ok_or_else(|| {
        BluError::EncryptionFailed(format!(
            "{} segments of {} bytes overflow the address space",
            segment_count, per_segment
        ))
    })?;
    let total_len = format::header_size_for(wrapped_dek_len)
        .checked_add(segments_len)
        .ok_or_else(|| {
            BluError::EncryptionFailed(format!(
                "v3 blob of {} segment bytes overflows the address space",
                segments_len
            ))
        })?;

    let aad = SegmentAad {
        segment_size: segment_size_u32,
        segment_count: segment_count_u32,
        plaintext_len: plaintext_len as u64,
    };

    let mut output = Vec::with_capacity(total_len);
    format::write_header(
        &mut output,
        kek_version,
        &wrapped_dek,
        segment_size_u32,
        segment_count_u32,
        plaintext_len as u64,
    )
    .map_err(|e| BluError::EncryptionFailed(e.to_string()))?;

    dek.encrypt_segments_into(compressed, &aad, &mut output)?;
    debug_assert_eq!(output.len(), total_len);

    Ok(output)
}

/// Decrypt the segments `start_seg..=end_seg` of a v3 blob, handing each
/// segment's valid plaintext bytes to `on_segment` as it is decrypted.
///
/// `segment_bytes` is the on-disk segment payload that begins at segment
/// `start_seg` and must hold at least one record per requested segment.
/// The DEK is unwrapped once for the whole range and dropped (zeroized)
/// when this returns, so callers never hold key material between
/// fetches.
///
/// Each callback slice is trimmed to the pre-padding byte count, so a
/// caller concatenating the slices sees exactly the blob's compressed
/// stream, with the final segment's zero padding removed.
///
/// Segments are always authenticated before the oversized
/// `plaintext_len` check runs: a tampered header must surface as an
/// authentication failure, while a header that is internally consistent
/// but too long surfaces as a clean error.
pub fn decrypt_v3_segments_into<F>(
    header: &format::V3Header,
    start_seg: u32,
    end_seg: u32,
    segment_bytes: &[u8],
    keys: &DekProvider,
    mut on_segment: F,
) -> Result<()>
where
    F: FnMut(&[u8]) -> Result<()>,
{
    if start_seg > end_seg {
        return Err(BluError::DecryptionFailed(format!(
            "v3 segment range start {} is after end {}",
            start_seg, end_seg
        )));
    }
    if end_seg >= header.segment_count {
        return Err(BluError::DecryptionFailed(format!(
            "requested segment {} but blob has only {} segments",
            end_seg, header.segment_count
        )));
    }

    let on_disk_segment = header.on_disk_segment_size();
    let needed_bytes = (end_seg as usize - start_seg as usize)
        .checked_add(1)
        .and_then(|n| n.checked_mul(on_disk_segment))
        .ok_or_else(|| {
            BluError::DecryptionFailed(format!(
                "v3 segment range {}..={} overflows the address space",
                start_seg, end_seg
            ))
        })?;
    if segment_bytes.len() < needed_bytes {
        return Err(BluError::DecryptionFailed(format!(
            "v3 blob truncated: need {} bytes for segments {}..={}, got {}",
            needed_bytes,
            start_seg,
            end_seg,
            segment_bytes.len()
        )));
    }

    let dek = keys.unwrap_dek(&header.wrapped_dek, header.kek_version)?;
    let aad = SegmentAad {
        segment_size: header.segment_size,
        segment_count: header.segment_count,
        plaintext_len: header.plaintext_len,
    };

    for i in start_seg..=end_seg {
        let rel = (i - start_seg) as usize * on_disk_segment;
        let record = &segment_bytes[rel..rel + on_disk_segment];
        let plain = dek.decrypt_segment(i as u64, &aad, record)?;

        // Trim the final segment's zero padding: the valid bytes are
        // whatever the header's plaintext_len leaves for this segment.
        // Every segment but the last contributes its full plaintext.
        let seg_start = i as u64 * header.segment_size as u64;
        let seg_valid = header
            .plaintext_len
            .saturating_sub(seg_start)
            .min(plain.len() as u64) as usize;
        on_segment(&plain[..seg_valid])?;
    }

    // Only once every requested segment has authenticated is it safe to
    // reject a header whose plaintext_len claims more bytes than the
    // blob geometry can hold. Checking earlier would let a tampered
    // header mask an authentication failure with a size error.
    if end_seg == header.segment_count - 1 {
        let total_decrypted_bytes = header.segment_count as u64 * header.segment_size as u64;
        if header.plaintext_len > total_decrypted_bytes {
            return Err(BluError::DecryptionFailed(format!(
                "v3 header plaintext_len {} exceeds decrypted segment bytes {}",
                header.plaintext_len, total_decrypted_bytes
            )));
        }
    }

    Ok(())
}

/// Decrypt and decompress a prefix of a v3 segmented blob.
///
/// Given the blob bytes `data` (the full file, or any prefix that
/// reaches the end of segment `up_to_seg`), decrypt segments
/// `0..=up_to_seg` and stream the resulting compressed bytes straight
/// into an incremental gzip decoder. When `up_to_seg` is the final
/// segment the whole compressed stream is present, so the decoder
/// verifies the gzip trailer; otherwise the bytes decoded from the
/// fetched segments are returned.
///
/// The compressed stream is never materialized whole: each segment's
/// plaintext goes into the decoder and is dropped.
///
/// The returned bytes are a prefix of the fully-decompressed blob: any
/// chunk whose decompressed end falls within this prefix can be sliced
/// out of it.
pub fn decrypt_envelope_segmented_prefix(
    data: &[u8],
    up_to_seg: u32,
    keys: &DekProvider,
) -> Result<Vec<u8>> {
    let (header, payload_offset) = format::read_header(data)?;

    if up_to_seg >= header.segment_count {
        return Err(BluError::DecryptionFailed(format!(
            "requested segment {} but blob has only {} segments",
            up_to_seg, header.segment_count
        )));
    }

    let needed_bytes = (up_to_seg as usize)
        .checked_add(1)
        .and_then(|n| n.checked_mul(header.on_disk_segment_size()))
        .ok_or_else(|| {
            BluError::DecryptionFailed(format!(
                "v3 segment prefix through segment {} overflows the address space",
                up_to_seg
            ))
        })?;
    let available = data.len() - payload_offset;
    if available < needed_bytes {
        return Err(BluError::DecryptionFailed(format!(
            "v3 blob truncated: need {} bytes for segments 0..={}, got {}",
            needed_bytes, up_to_seg, available
        )));
    }
    let segment_bytes = &data[payload_offset..payload_offset + needed_bytes];

    let mut decoder = crate::compression::IncrementalGzDecoder::new();
    decrypt_v3_segments_into(&header, 0, up_to_seg, segment_bytes, keys, |plain| {
        decoder
            .push(plain)
            .map_err(|e| BluError::DecryptionFailed(e.to_string()))
    })?;

    if up_to_seg == header.segment_count - 1 {
        // The full compressed stream is present: verify the gzip
        // CRC32/ISIZE trailer.
        decoder
            .finish()
            .map_err(|e| BluError::DecryptionFailed(e.to_string()))
    } else {
        Ok(decoder.into_decompressed())
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::keys::kek::Kek;

    fn local_provider(kek: &Kek, version: u16) -> DekProvider {
        DekProvider::Local {
            kek: kek.clone(),
            kek_version: version,
        }
    }

    #[test]
    fn encrypt_decrypt_blob() {
        let kek = Kek::generate();
        let keys = local_provider(&kek, 0);
        let data = b"blob data for v2";

        let encrypted = encrypt_envelope(data, FileType::Blob, &keys).unwrap();
        assert!(v2format::is_v2(&encrypted));

        let decrypted = decrypt_envelope(&encrypted, &keys).unwrap();
        assert_eq!(&decrypted, data);
    }

    #[test]
    fn encrypt_decrypt_index() {
        let kek = Kek::generate();
        let keys = local_provider(&kek, 5);
        let data = b"index data for v2";

        let encrypted = encrypt_envelope(data, FileType::Index, &keys).unwrap();
        assert!(v2format::is_v2(&encrypted));

        let decrypted = decrypt_envelope(&encrypted, &keys).unwrap();
        assert_eq!(&decrypted, data);
    }

    #[test]
    fn decrypt_non_v2_data_errors() {
        let kek = Kek::generate();
        let keys = local_provider(&kek, 0);

        let result = decrypt_envelope(b"not a v2 file at all", &keys);
        assert!(result.is_err());
    }

    #[test]
    fn decrypt_with_wrong_kek_errors() {
        let kek1 = Kek::generate();
        let kek2 = Kek::generate();
        let keys_write = local_provider(&kek1, 0);
        let keys_read = local_provider(&kek2, 0);

        let encrypted = encrypt_envelope(b"secret", FileType::Blob, &keys_write).unwrap();
        let result = decrypt_envelope(&encrypted, &keys_read);
        assert!(result.is_err());
    }

    #[test]
    fn version_mismatch_errors() {
        let kek = Kek::generate();
        let keys_v0 = local_provider(&kek, 0);
        let keys_v1 = local_provider(&kek, 1);

        let encrypted = encrypt_envelope(b"secret", FileType::Blob, &keys_v0).unwrap();
        let result = decrypt_envelope(&encrypted, &keys_v1);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("version mismatch"),
            "expected version mismatch error, got: {}",
            err_msg
        );
    }

    #[test]
    fn clone_preserves_local_state() {
        let kek = Kek::generate();
        let keys = local_provider(&kek, 3);
        let keys2 = keys.clone();

        let encrypted = encrypt_envelope(b"cloned", FileType::Blob, &keys).unwrap();
        let decrypted = decrypt_envelope(&encrypted, &keys2).unwrap();
        assert_eq!(&decrypted, b"cloned");
    }

    #[test]
    fn debug_does_not_leak_key_material() {
        let kek = Kek::generate();
        let keys = local_provider(&kek, 7);
        let debug_str = format!("{:?}", keys);
        assert!(debug_str.contains("kek_version: 7"));
        assert!(
            !debug_str.contains("kek:"),
            "debug output must not contain key material"
        );
    }

    #[test]
    fn last_segment_for_boundaries() {
        // segment_size 1000.
        assert_eq!(last_segment_for(0, 1000), 0);
        assert_eq!(last_segment_for(1, 1000), 0);
        assert_eq!(last_segment_for(1000, 1000), 0); // byte 999 -> seg 0
        assert_eq!(last_segment_for(1001, 1000), 1); // byte 1000 -> seg 1
        assert_eq!(last_segment_for(2000, 1000), 1); // byte 1999 -> seg 1
        assert_eq!(last_segment_for(2001, 1000), 2);
    }

    #[test]
    fn segmented_round_trip_full_read() {
        use crate::compression::compress_with_progress;

        let kek = Kek::generate();
        let keys = local_provider(&kek, 0);

        // Multi-region compressible payload.
        let mut data = Vec::new();
        let region_sizes = [4000usize, 5000, 6000];
        for (i, &sz) in region_sizes.iter().enumerate() {
            data.extend(std::iter::repeat_n(b'a' + i as u8, sz));
        }
        let mut endpoints = Vec::new();
        let mut acc = 0;
        for &sz in &region_sizes {
            acc += sz;
            endpoints.push(acc);
        }

        let (compressed, _ends) = compress_with_progress(&data, &endpoints).unwrap();
        let segment_size = 4096usize;
        let blob = encrypt_envelope_segmented(&compressed, segment_size, &keys).unwrap();

        assert!(crate::blob::format::is_v3(&blob));

        let (header, _) = crate::blob::format::read_header(&blob).unwrap();
        let last_seg = header.segment_count - 1;

        // Full read (up to the last segment) returns the whole input.
        let decoded = decrypt_envelope_segmented_prefix(&blob, last_seg, &keys).unwrap();
        assert_eq!(decoded, data);
    }

    /// Decrypt every segment of `blob` and return the reconstructed
    /// compressed stream.
    fn decrypt_all(keys: &DekProvider, blob: &[u8]) -> Vec<u8> {
        let (header, payload_offset) = format::read_header(blob).unwrap();
        let mut decoded = Vec::new();
        decrypt_v3_segments_into(
            &header,
            0,
            header.segment_count - 1,
            &blob[payload_offset..],
            keys,
            |plain| {
                decoded.extend_from_slice(plain);
                Ok(())
            },
        )
        .unwrap();
        decoded
    }

    #[test]
    fn segmented_blob_round_trips_edge_sizes() {
        let kek = Kek::generate();
        let keys = local_provider(&kek, 0);
        let segment_size = 512usize;

        // Empty input, an exact segment multiple, a partial single
        // segment, and a multi-segment input with a partial tail.
        let mut multi = vec![0x5Au8; segment_size * 2 + 7];
        multi[segment_size + 3] ^= 0xFF;
        let cases: [Vec<u8>; 4] = [
            Vec::new(),
            vec![0xA5u8; segment_size * 3],
            vec![0x11u8; 10],
            multi,
        ];

        for compressed in cases {
            let blob = encrypt_envelope_segmented(&compressed, segment_size, &keys).unwrap();
            assert!(format::is_v3(&blob));
            assert_eq!(
                blob.capacity(),
                blob.len(),
                "sealing a {} byte input must not reallocate",
                compressed.len()
            );

            let (header, _) = format::read_header(&blob).unwrap();
            assert_eq!(header.segment_size as usize, segment_size);
            assert_eq!(header.plaintext_len, compressed.len() as u64);
            assert_eq!(
                header.segment_count as usize,
                compressed.len().div_ceil(segment_size).max(1)
            );
            assert_eq!(header.total_size(), blob.len());

            assert_eq!(
                decrypt_all(&keys, &blob),
                compressed,
                "round-trip mismatch for a {} byte input",
                compressed.len()
            );
        }
    }

    #[test]
    fn segmented_blob_seals_in_one_allocation() {
        let kek = Kek::generate();
        let keys = local_provider(&kek, 0);

        // 2 MiB across four 512 KiB segments (the production segment
        // size) and 100 KiB across ten 10 KiB segments. Varied bytes, so
        // the geometry is what the sizes imply.
        let two_mib: Vec<u8> = (0..2 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        let hundred_kib: Vec<u8> = (0..100 * 1024).map(|i| (i % 241) as u8).collect();
        let cases = [(two_mib, 512 * 1024usize), (hundred_kib, 10 * 1024usize)];

        for (compressed, segment_size) in cases {
            let (blob, stats) = crate::alloc_stats::count_allocations(|| {
                encrypt_envelope_segmented(&compressed, segment_size, &keys)
            });
            let blob = blob.unwrap();

            assert_eq!(
                blob.capacity(),
                blob.len(),
                "sealing {} bytes must use exactly one allocation",
                compressed.len()
            );
            // The old path allocated a padded plaintext copy (~the input
            // size), a full ciphertext buffer, one Vec per segment
            // record, and then copied all of it into the final blob.
            // Staying within one blob's worth of bytes plus a small
            // allowance for the wrapped DEK proves every one of those
            // copies is gone.
            assert!(
                stats.bytes_allocated <= blob.len() + 4096,
                "sealing {} bytes into {} bytes of ciphertext allocated {} bytes in {} calls",
                compressed.len(),
                blob.len(),
                stats.bytes_allocated,
                stats.alloc_count
            );

            let (header, _) = format::read_header(&blob).unwrap();
            assert_eq!(header.segment_size as usize, segment_size);
            assert_eq!(header.total_size(), blob.len());
            assert_eq!(decrypt_all(&keys, &blob), compressed);

            println!(
                "sealed {} bytes in {} x {} segments: ciphertext={} bytes, allocs={}, \
                 allocated={} bytes, headroom={}",
                compressed.len(),
                header.segment_count,
                segment_size,
                blob.len(),
                stats.alloc_count,
                stats.bytes_allocated,
                blob.len() + 4096 - stats.bytes_allocated,
            );
        }
    }

    #[test]
    fn segmented_zero_segment_size_errors() {
        let kek = Kek::generate();
        let keys = local_provider(&kek, 0);
        let result = encrypt_envelope_segmented(b"data", 0, &keys);
        assert!(result.is_err());
    }

    #[test]
    fn segmented_prefix_yields_leading_bytes() {
        use crate::compression::compress_with_progress;

        let kek = Kek::generate();
        let keys = local_provider(&kek, 0);

        // Low-compressibility payload so the compressed stream spans
        // several small segments (a highly-repetitive payload would
        // shrink into a single segment).
        let mut data = Vec::new();
        let mut state = 0x1234_5678_9abc_def0u64;
        for _ in 0..40_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            data.push((state & 0xff) as u8);
        }
        let endpoints = [data.len()];

        let (compressed, _ends) = compress_with_progress(&data, &endpoints).unwrap();
        let segment_size = 1024usize;
        let blob = encrypt_envelope_segmented(&compressed, segment_size, &keys).unwrap();

        let (header, _) = crate::blob::format::read_header(&blob).unwrap();
        assert!(header.segment_count > 1, "test needs multiple segments");

        // Decrypt just the first segment: the decoded bytes must be a
        // leading prefix of the full data.
        let prefix = decrypt_envelope_segmented_prefix(&blob, 0, &keys).unwrap();
        assert!(!prefix.is_empty(), "front segment should decode some bytes");
        assert!(
            prefix.len() < data.len(),
            "front segment is a strict prefix"
        );
        assert_eq!(&data[..prefix.len()], &prefix[..]);
    }

    #[test]
    fn segmented_wrong_key_fails() {
        use crate::compression::compress_with_progress;

        let kek1 = Kek::generate();
        let kek2 = Kek::generate();
        let keys_write = local_provider(&kek1, 0);
        let keys_read = local_provider(&kek2, 0);

        let data = vec![0x42u8; 20_000];
        let (compressed, _) = compress_with_progress(&data, &[data.len()]).unwrap();
        let blob = encrypt_envelope_segmented(&compressed, 4096, &keys_write).unwrap();

        let (header, _) = crate::blob::format::read_header(&blob).unwrap();
        let result = decrypt_envelope_segmented_prefix(&blob, header.segment_count - 1, &keys_read);
        assert!(result.is_err());
    }

    #[test]
    fn segmented_tamper_fails() {
        use crate::compression::compress_with_progress;

        let kek = Kek::generate();
        let keys = local_provider(&kek, 0);

        let data = vec![0x42u8; 20_000];
        let (compressed, _) = compress_with_progress(&data, &[data.len()]).unwrap();
        let mut blob = encrypt_envelope_segmented(&compressed, 4096, &keys).unwrap();

        // Flip a byte inside the first segment's ciphertext (past the
        // header).
        let (header, offset) = crate::blob::format::read_header(&blob).unwrap();
        let _ = header;
        blob[offset + 5] ^= 0xFF;

        let result = decrypt_envelope_segmented_prefix(&blob, 0, &keys);
        assert!(result.is_err());
    }

    #[test]
    fn segmented_out_of_range_segment_fails() {
        use crate::compression::compress_with_progress;

        let kek = Kek::generate();
        let keys = local_provider(&kek, 0);

        let data = vec![0x11u8; 5000];
        let (compressed, _) = compress_with_progress(&data, &[data.len()]).unwrap();
        let blob = encrypt_envelope_segmented(&compressed, 4096, &keys).unwrap();

        let (header, _) = crate::blob::format::read_header(&blob).unwrap();
        // Ask for one past the last segment.
        let result = decrypt_envelope_segmented_prefix(&blob, header.segment_count, &keys);
        assert!(result.is_err());
    }

    #[test]
    fn segmented_tampered_segment_count_fails_auth() {
        use crate::compression::compress_with_progress;

        let kek = Kek::generate();
        let keys = local_provider(&kek, 0);

        // Incompressible data so the compressed stream spans multiple
        // segments (a repetitive payload would shrink into one segment).
        let mut data = Vec::new();
        let mut state = 0x1234_5678_9abc_def0u64;
        for _ in 0..40_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            data.push((state & 0xff) as u8);
        }
        let (compressed, _) = compress_with_progress(&data, &[data.len()]).unwrap();
        let mut blob = encrypt_envelope_segmented(&compressed, 4096, &keys).unwrap();

        let (header, _) = crate::blob::format::read_header(&blob).unwrap();
        assert!(header.segment_count > 1, "test needs multiple segments");

        // Locate the segment_count field in the header tail and
        // decrement it so the AAD no longer matches the encryption AAD.
        let shared = 4 + 2 + 2 + 4 + header.wrapped_dek.len();
        let sc_offset = shared + 4;
        let sc = u32::from_le_bytes([
            blob[sc_offset],
            blob[sc_offset + 1],
            blob[sc_offset + 2],
            blob[sc_offset + 3],
        ]);
        let tampered_sc = sc - 1;
        blob[sc_offset..sc_offset + 4].copy_from_slice(&tampered_sc.to_le_bytes());

        let (tampered_header, _) = crate::blob::format::read_header(&blob).unwrap();
        let result =
            decrypt_envelope_segmented_prefix(&blob, tampered_header.segment_count - 1, &keys);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("authentication failed"),
            "expected authentication failure, got: {}",
            err_msg
        );
    }

    #[test]
    fn segmented_tampered_plaintext_len_fails_auth() {
        use crate::compression::compress_with_progress;

        let kek = Kek::generate();
        let keys = local_provider(&kek, 0);

        let data = vec![0x42u8; 20_000];
        let (compressed, _) = compress_with_progress(&data, &[data.len()]).unwrap();
        let mut blob = encrypt_envelope_segmented(&compressed, 4096, &keys).unwrap();

        // Locate the plaintext_len field in the header tail and bump it
        // so the AAD no longer matches.
        let (header, _) = crate::blob::format::read_header(&blob).unwrap();
        let shared = 4 + 2 + 2 + 4 + header.wrapped_dek.len();
        let pl_offset = shared + 8;
        let pl = u64::from_le_bytes([
            blob[pl_offset],
            blob[pl_offset + 1],
            blob[pl_offset + 2],
            blob[pl_offset + 3],
            blob[pl_offset + 4],
            blob[pl_offset + 5],
            blob[pl_offset + 6],
            blob[pl_offset + 7],
        ]);
        let tampered_pl = pl + 1;
        blob[pl_offset..pl_offset + 8].copy_from_slice(&tampered_pl.to_le_bytes());

        let (tampered_header, _) = crate::blob::format::read_header(&blob).unwrap();
        let result =
            decrypt_envelope_segmented_prefix(&blob, tampered_header.segment_count - 1, &keys);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("authentication failed"),
            "expected authentication failure, got: {}",
            err_msg
        );
    }

    #[test]
    fn segmented_oversized_plaintext_len_returns_clean_error() {
        use crate::blob::format;
        use crate::compression::compress_with_progress;

        let kek = Kek::generate();
        let keys = local_provider(&kek, 0);

        // Build a valid blob, then reconstruct it with an oversized
        // plaintext_len that is still authenticated (AAD matches) so the
        // checked bound -- not the AEAD tag -- is what fires.
        let data = vec![0x42u8; 5000];
        let (compressed, _) = compress_with_progress(&data, &[data.len()]).unwrap();
        let segment_size = 4096usize;
        let real_plaintext_len = compressed.len();

        let (dek, wrapped_dek, kek_version) = keys.wrap_dek().unwrap();
        let segment_count = real_plaintext_len.div_ceil(segment_size).max(1);
        let padded_len = segment_count * segment_size;
        let mut padded = Vec::with_capacity(padded_len);
        padded.extend_from_slice(&compressed);
        padded.resize(padded_len, 0);

        // Use an oversized plaintext_len in both the AAD and the header
        // so segment authentication passes, but the checked bound fires.
        let oversized_len = real_plaintext_len as u64 + 10_000;
        let aad = SegmentAad {
            segment_size: segment_size as u32,
            segment_count: segment_count as u32,
            plaintext_len: oversized_len,
        };

        let mut encrypted_segments = Vec::new();
        for i in 0..segment_count {
            let start = i * segment_size;
            let end = start + segment_size;
            let record = dek
                .encrypt_segment(i as u64, &aad, &padded[start..end])
                .unwrap();
            encrypted_segments.extend_from_slice(&record);
        }

        let mut blob = Vec::new();
        format::write_v3(
            &mut blob,
            kek_version,
            &wrapped_dek,
            segment_size as u32,
            segment_count as u32,
            oversized_len,
            &encrypted_segments,
        )
        .unwrap();

        let (header, _) = format::read_header(&blob).unwrap();
        let result = decrypt_envelope_segmented_prefix(&blob, header.segment_count - 1, &keys);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("exceeds decrypted segment bytes"),
            "expected oversized-plaintext_len error, got: {}",
            err_msg
        );
    }
}
