//! Data Encryption Key (DEK) management.
//!
//! A DEK is a 256-bit symmetric key used to encrypt a single file
//! (blob or index). Each file gets its own DEK, generated fresh at
//! write time. The DEK is wrapped (encrypted) with the vault's KEK
//! using ChaCha20-Poly1305 and stored in the file header.
//!
//! Wrapped DEK wire format: `nonce (12 bytes) || ciphertext || tag (16 bytes)`
//!
//! The plaintext DEK is ephemeral: it exists in memory only during
//! the write or read operation, then is zeroized.

use chacha20poly1305::aead::{Aead, AeadInOut, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{BluError, Result};
use crate::keys::kek::Kek;

/// Size of a DEK in bytes (256 bits).
pub const DEK_SIZE: usize = 32;

/// Size of the ChaCha20-Poly1305 nonce in bytes.
const NONCE_SIZE: usize = 12;

/// Size of the ChaCha20-Poly1305 authentication tag in bytes.
///
/// Every blob segment on disk is `<segment plaintext> || <tag>`, so writers
/// use this to compute a blob's exact encrypted size up front.
pub const TAG_SIZE: usize = 16;

/// Overhead added by wrapping: nonce + tag.
pub const WRAP_OVERHEAD: usize = NONCE_SIZE + TAG_SIZE;

/// Size of the per-segment associated data in bytes.
const AAD_SIZE: usize = 18;

/// Header fields bound into each blob segment's AEAD associated data.
///
/// Binding these fields into the segment tag prevents an attacker from
/// rewriting the (plaintext) header to alter the blob's geometry or its
/// format without breaking authentication. The per-segment index is
/// combined with these fields to form the full 18-byte AAD:
/// `format_version_le(2) || segment_size_le(4) || segment_count_le(4) ||
/// index_le(8)`.
///
/// `kek_version` is deliberately absent: rotating the KEK only rewraps the
/// DEK and rewrites `kek_version` and `wrapped_dek`, which leaves every
/// segment payload and tag valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentAad {
    /// Blob format version that sealed the segment.
    pub format_version: u16,
    /// Segment size S in bytes.
    pub segment_size: u32,
    /// Number of segments K in the blob.
    pub segment_count: u32,
}

impl SegmentAad {
    /// Build the 18-byte AAD buffer for a given segment index.
    fn aad_bytes(&self, index: u64) -> [u8; AAD_SIZE] {
        let mut aad = [0u8; AAD_SIZE];
        aad[0..2].copy_from_slice(&self.format_version.to_le_bytes());
        aad[2..6].copy_from_slice(&self.segment_size.to_le_bytes());
        aad[6..10].copy_from_slice(&self.segment_count.to_le_bytes());
        aad[10..18].copy_from_slice(&index.to_le_bytes());
        aad
    }
}

/// A plaintext DEK. Zeroized on drop.
#[derive(Clone, ZeroizeOnDrop)]
pub struct Dek {
    #[zeroize]
    bytes: [u8; DEK_SIZE],
}

impl Dek {
    /// Generate a new random DEK using the OS CSPRNG.
    pub fn generate() -> Self {
        let mut bytes = [0u8; DEK_SIZE];
        rand::fill(&mut bytes);
        Self { bytes }
    }

    /// Create a DEK from raw bytes. Returns an error if the length
    /// is wrong.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() != DEK_SIZE {
            return Err(BluError::InvalidKeyFormat(format!(
                "DEK must be {} bytes, got {}",
                DEK_SIZE,
                data.len()
            )));
        }
        let mut bytes = [0u8; DEK_SIZE];
        bytes.copy_from_slice(data);
        Ok(Self { bytes })
    }

    /// Access the raw key bytes.
    pub fn as_bytes(&self) -> &[u8; DEK_SIZE] {
        &self.bytes
    }

    /// Wrap (encrypt) this DEK with a KEK using ChaCha20-Poly1305.
    ///
    /// Returns `nonce (12) || ciphertext (32) || tag (16)` = 60 bytes.
    pub fn wrap(&self, kek: &Kek) -> Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new(kek.as_bytes().into());

        let mut nonce_bytes = [0u8; NONCE_SIZE];
        rand::fill(&mut nonce_bytes);
        let nonce = Nonce::from(nonce_bytes);

        let ciphertext = cipher
            .encrypt(&nonce, self.bytes.as_ref())
            .map_err(|e| BluError::EncryptionFailed(format!("DEK wrap: {}", e)))?;

        // nonce || ciphertext+tag
        let mut wrapped = Vec::with_capacity(NONCE_SIZE + ciphertext.len());
        wrapped.extend_from_slice(&nonce_bytes);
        wrapped.extend_from_slice(&ciphertext);

        Ok(wrapped)
    }

    /// Unwrap (decrypt) a DEK from its wrapped form using a KEK.
    ///
    /// Expects the format produced by `wrap()`:
    /// `nonce (12) || ciphertext (32) || tag (16)`.
    pub fn unwrap(kek: &Kek, wrapped: &[u8]) -> Result<Self> {
        if wrapped.len() < NONCE_SIZE + TAG_SIZE {
            return Err(BluError::DecryptionFailed(format!(
                "wrapped DEK too short: {} bytes (minimum {})",
                wrapped.len(),
                NONCE_SIZE + TAG_SIZE
            )));
        }

        let (nonce_bytes, ciphertext_and_tag) = wrapped.split_at(NONCE_SIZE);
        let nonce = Nonce::try_from(nonce_bytes)
            .map_err(|_| BluError::DecryptionFailed("DEK unwrap: bad nonce length".into()))?;

        let cipher = ChaCha20Poly1305::new(kek.as_bytes().into());
        let mut plaintext = cipher
            .decrypt(&nonce, ciphertext_and_tag)
            .map_err(|_| BluError::DecryptionFailed("DEK unwrap: authentication failed".into()))?;

        let dek = Self::from_bytes(&plaintext)?;

        plaintext.zeroize();
        Ok(dek)
    }

    /// Encrypt arbitrary data with this DEK using ChaCha20-Poly1305.
    ///
    /// Returns `nonce (12) || ciphertext || tag (16)`. The AEAD associated
    /// data is empty; use [`encrypt_data_with_aad`](Self::encrypt_data_with_aad)
    /// when the ciphertext must be bound to context such as a container
    /// header.
    pub fn encrypt_data(&self, data: &[u8]) -> Result<Vec<u8>> {
        self.encrypt_data_with_aad(data, &[])
    }

    /// Decrypt data that was encrypted with `encrypt_data()`.
    ///
    /// Expects `nonce (12) || ciphertext || tag (16)`.
    pub fn decrypt_data(&self, data: &[u8]) -> Result<Vec<u8>> {
        self.decrypt_data_with_aad(data, &[])
    }

    /// Encrypt arbitrary data with this DEK and authenticated associated data.
    ///
    /// Returns `nonce (12) || ciphertext || tag (16)`, with a fresh random
    /// nonce per call. `aad` is authenticated but not encrypted, so a caller
    /// can bind the ciphertext to a plaintext header (for example a format
    /// magic and version) without storing the header twice. Decryption
    /// requires the identical `aad`.
    pub fn encrypt_data_with_aad(&self, data: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new((&self.bytes).into());

        let mut nonce_bytes = [0u8; NONCE_SIZE];
        rand::fill(&mut nonce_bytes);
        let nonce = Nonce::from(nonce_bytes);

        let payload = Payload { msg: data, aad };

        let ciphertext = cipher
            .encrypt(&nonce, payload)
            .map_err(|e| BluError::EncryptionFailed(format!("DEK encrypt: {}", e)))?;

        let mut output = Vec::with_capacity(NONCE_SIZE + ciphertext.len());
        output.extend_from_slice(&nonce_bytes);
        output.extend_from_slice(&ciphertext);

        Ok(output)
    }

    /// Decrypt data that was encrypted with `encrypt_data_with_aad()`.
    ///
    /// Expects `nonce (12) || ciphertext || tag (16)` and the same `aad`
    /// used to seal it. A truncated buffer, a tampered ciphertext, or a
    /// mismatched `aad` fails authentication and returns
    /// [`BluError::DecryptionFailed`].
    pub fn decrypt_data_with_aad(&self, data: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        if data.len() < NONCE_SIZE + TAG_SIZE {
            return Err(BluError::DecryptionFailed(format!(
                "ciphertext too short: {} bytes (minimum {})",
                data.len(),
                NONCE_SIZE + TAG_SIZE
            )));
        }

        let (nonce_bytes, ciphertext_and_tag) = data.split_at(NONCE_SIZE);
        let nonce = Nonce::try_from(nonce_bytes)
            .map_err(|_| BluError::DecryptionFailed("DEK decrypt: bad nonce length".into()))?;

        let payload = Payload {
            msg: ciphertext_and_tag,
            aad,
        };

        let cipher = ChaCha20Poly1305::new((&self.bytes).into());
        cipher
            .decrypt(&nonce, payload)
            .map_err(|_| BluError::DecryptionFailed("DEK decrypt: authentication failed".into()))
    }

    /// Encrypt a single segment of a blob with this DEK.
    ///
    /// The nonce is derived deterministically from the format version and
    /// the segment index (see [`segment_nonce`]), not randomly. The
    /// segment index and the geometry in `aad` are passed as AEAD
    /// associated data, so a segment cannot be reordered, spliced into a
    /// different position, or paired with a rewritten header (altered
    /// `segment_size`, `segment_count`, or format version) without failing
    /// authentication.
    ///
    /// Returns `ciphertext || tag (16)` (no inline nonce; the nonce is
    /// derived from the index by the caller's reader).
    pub fn encrypt_segment(
        &self,
        index: u64,
        aad: &SegmentAad,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new((&self.bytes).into());

        let nonce_bytes = segment_nonce(aad.format_version, index);
        let nonce = Nonce::from(nonce_bytes);

        let aad_bytes = aad.aad_bytes(index);
        let payload = Payload {
            msg: plaintext,
            aad: &aad_bytes,
        };

        cipher
            .encrypt(&nonce, payload)
            .map_err(|e| BluError::EncryptionFailed(format!("DEK encrypt_segment: {}", e)))
    }

    /// Encrypt a whole blob payload into `out`, in place and in one pass.
    ///
    /// `payload` is split into `aad.segment_count` fixed-size segments of
    /// `aad.segment_size` bytes and must be exactly that long: callers
    /// zero-pad the payload up to the geometry before sealing. Each
    /// segment is appended to `out`, encrypted in place with
    /// [`encrypt_segment`](Self::encrypt_segment)'s nonce and AAD
    /// derivation, and followed by its 16-byte tag. The result is
    /// byte-for-byte what `encrypt_segment` produces for each segment,
    /// with no intermediate plaintext copy: the only buffer involved is
    /// the caller's `out`.
    ///
    /// `aad` is the single source of truth for the blob geometry, so a
    /// `segment_count` that disagrees with `payload` is rejected rather
    /// than silently truncating plaintext or appending extra all-zero
    /// segments. A failure mid-way leaves `out` exactly as it was on
    /// entry.
    ///
    /// The AEAD cipher is constructed once for the whole blob rather
    /// than once per segment. Callers that want zero reallocations
    /// should reserve `segment_count * (segment_size + TAG_SIZE)` bytes
    /// before calling.
    pub fn encrypt_segments_into(
        &self,
        payload: &[u8],
        aad: &SegmentAad,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let segment_size = aad.segment_size as usize;
        if segment_size == 0 {
            return Err(BluError::EncryptionFailed(
                "segment_size must be non-zero".into(),
            ));
        }
        let expected_len = (aad.segment_count as usize)
            .checked_mul(segment_size)
            .ok_or_else(|| {
                BluError::EncryptionFailed(format!(
                    "{} segments of {} bytes overflow the address space",
                    aad.segment_count, segment_size
                ))
            })?;
        if payload.len() != expected_len {
            return Err(BluError::EncryptionFailed(format!(
                "payload is {} bytes but {} segments of {} bytes need exactly {}",
                payload.len(),
                aad.segment_count,
                segment_size,
                expected_len
            )));
        }

        let cipher = ChaCha20Poly1305::new((&self.bytes).into());
        let initial_len = out.len();

        for i in 0..aad.segment_count as usize {
            let src_start = i * segment_size;
            let dst_start = out.len();
            out.extend_from_slice(&payload[src_start..src_start + segment_size]);

            let index = i as u64;
            let nonce = Nonce::from(segment_nonce(aad.format_version, index));
            let aad_bytes = aad.aad_bytes(index);
            let encrypted = {
                let segment = &mut out[dst_start..dst_start + segment_size];
                cipher.encrypt_inout_detached(&nonce, &aad_bytes, segment.into())
            };

            match encrypted {
                Ok(tag) => out.extend_from_slice(tag.as_slice()),
                Err(e) => {
                    // Never leave partial plaintext or padding behind.
                    out.truncate(initial_len);
                    return Err(BluError::EncryptionFailed(format!(
                        "DEK encrypt_segments_into: {}",
                        e
                    )));
                }
            }
        }

        Ok(())
    }

    /// Decrypt a single segment that was encrypted with
    /// [`encrypt_segment`](Self::encrypt_segment).
    ///
    /// The caller supplies the same segment index and `aad` used during
    /// encryption so the nonce and AAD can be reconstructed. Expects
    /// `ciphertext || tag (16)` (no inline nonce).
    pub fn decrypt_segment(
        &self,
        index: u64,
        aad: &SegmentAad,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        if ciphertext.len() < TAG_SIZE {
            return Err(BluError::DecryptionFailed(format!(
                "segment ciphertext too short: {} bytes (minimum {})",
                ciphertext.len(),
                TAG_SIZE
            )));
        }

        let cipher = ChaCha20Poly1305::new((&self.bytes).into());

        let nonce_bytes = segment_nonce(aad.format_version, index);
        let nonce = Nonce::from(nonce_bytes);

        let aad_bytes = aad.aad_bytes(index);
        let payload = Payload {
            msg: ciphertext,
            aad: &aad_bytes,
        };

        cipher.decrypt(&nonce, payload).map_err(|_| {
            BluError::DecryptionFailed("DEK decrypt_segment: authentication failed".into())
        })
    }
}

/// Construct the deterministic 12-byte nonce for a blob segment.
///
/// The nonce is `format_version.to_be_bytes() || index.to_le_bytes()`. The
/// four leading bytes are the format version, in the four reserved bytes
/// inherited from v3 (where they are zero), so a v3 nonce can never collide
/// with a v4 one even if a DEK were reused across formats. Uniqueness is
/// otherwise guaranteed because each blob gets a fresh DEK, so the
/// `(DEK, index)` pair is never reused.
pub fn segment_nonce(format_version: u16, index: u64) -> [u8; NONCE_SIZE] {
    let mut nonce = [0u8; NONCE_SIZE];
    nonce[0..4].copy_from_slice(&(format_version as u32).to_be_bytes());
    nonce[4..].copy_from_slice(&index.to_le_bytes());
    nonce
}

impl std::fmt::Debug for Dek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dek").finish()
    }
}

/// Generate a new DEK, wrap it with the given KEK, and return both.
///
/// This is the operation the agent performs for the `wrap_dek` RPC:
/// the caller gets the plaintext DEK (for encrypting data in-process)
/// and the wrapped DEK (to store in the file header).
pub fn generate_and_wrap(kek: &Kek) -> Result<(Dek, Vec<u8>)> {
    let dek = Dek::generate();
    let wrapped = dek.wrap(kek)?;
    Ok((dek, wrapped))
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::keys::kek::Kek;

    fn test_aad() -> SegmentAad {
        SegmentAad {
            format_version: 4,
            segment_size: 4096,
            segment_count: 4,
        }
    }

    /// The reference construction: seal every segment of an already
    /// geometry-sized payload with [`Dek::encrypt_segment`].
    fn reference_segments(dek: &Dek, payload: &[u8], aad: &SegmentAad) -> Vec<u8> {
        let segment_size = aad.segment_size as usize;
        let mut out = Vec::new();
        for i in 0..aad.segment_count as usize {
            let start = i * segment_size;
            let record = dek
                .encrypt_segment(i as u64, aad, &payload[start..start + segment_size])
                .unwrap();
            out.extend_from_slice(&record);
        }
        out
    }

    #[test]
    fn generate_dek_is_random() {
        let d1 = Dek::generate();
        let d2 = Dek::generate();
        assert_ne!(d1.as_bytes(), d2.as_bytes());
    }

    #[test]
    fn dek_from_bytes_valid() {
        let bytes = [0xCDu8; DEK_SIZE];
        let dek = Dek::from_bytes(&bytes).unwrap();
        assert_eq!(dek.as_bytes(), &bytes);
    }

    #[test]
    fn dek_from_bytes_wrong_size() {
        assert!(Dek::from_bytes(&[0u8; 16]).is_err());
        assert!(Dek::from_bytes(&[0u8; 64]).is_err());
    }

    #[test]
    fn wrap_unwrap_round_trip() {
        let kek = Kek::generate();
        let dek = Dek::generate();

        let wrapped = dek.wrap(&kek).unwrap();
        assert_eq!(wrapped.len(), NONCE_SIZE + DEK_SIZE + TAG_SIZE);
        assert_ne!(&wrapped[NONCE_SIZE..], dek.as_bytes().as_slice());

        let unwrapped = Dek::unwrap(&kek, &wrapped).unwrap();
        assert_eq!(unwrapped.as_bytes(), dek.as_bytes());
    }

    #[test]
    fn unwrap_with_wrong_kek_fails() {
        let kek1 = Kek::generate();
        let kek2 = Kek::generate();
        let dek = Dek::generate();

        let wrapped = dek.wrap(&kek1).unwrap();
        let result = Dek::unwrap(&kek2, &wrapped);
        assert!(result.is_err());
    }

    #[test]
    fn unwrap_truncated_fails() {
        let kek = Kek::generate();
        let result = Dek::unwrap(&kek, &[0u8; 10]);
        assert!(result.is_err());
    }

    #[test]
    fn unwrap_tampered_fails() {
        let kek = Kek::generate();
        let dek = Dek::generate();
        let mut wrapped = dek.wrap(&kek).unwrap();

        // Flip a byte in the ciphertext
        let mid = NONCE_SIZE + DEK_SIZE / 2;
        wrapped[mid] ^= 0xFF;

        let result = Dek::unwrap(&kek, &wrapped);
        assert!(result.is_err());
    }

    #[test]
    fn encrypt_decrypt_data_round_trip() {
        let dek = Dek::generate();
        let plaintext = b"the quick brown fox jumps over the lazy dog";

        let ciphertext = dek.encrypt_data(plaintext).unwrap();
        assert_ne!(&ciphertext, plaintext.as_slice());
        assert_eq!(ciphertext.len(), NONCE_SIZE + plaintext.len() + TAG_SIZE);

        let decrypted = dek.decrypt_data(&ciphertext).unwrap();
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn encrypt_decrypt_empty_data() {
        let dek = Dek::generate();
        let plaintext = b"";

        let ciphertext = dek.encrypt_data(plaintext).unwrap();
        assert_eq!(ciphertext.len(), NONCE_SIZE + TAG_SIZE);

        let decrypted = dek.decrypt_data(&ciphertext).unwrap();
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn decrypt_with_wrong_key_fails() {
        let dek1 = Dek::generate();
        let dek2 = Dek::generate();

        let ciphertext = dek1.encrypt_data(b"secret").unwrap();
        let result = dek2.decrypt_data(&ciphertext);
        assert!(result.is_err());
    }

    #[test]
    fn decrypt_tampered_data_fails() {
        let dek = Dek::generate();
        let mut ciphertext = dek.encrypt_data(b"secret").unwrap();

        ciphertext[NONCE_SIZE + 2] ^= 0xFF;

        let result = dek.decrypt_data(&ciphertext);
        assert!(result.is_err());
    }

    #[test]
    fn decrypt_truncated_data_fails() {
        let dek = Dek::generate();
        let result = dek.decrypt_data(&[0u8; 10]);
        assert!(result.is_err());
    }

    /// A catalog pack header: `BLUI` magic followed by a little-endian
    /// format version, the shape the pack envelope binds as AAD.
    const PACK_AAD: &[u8] = b"BLUI\x04\x00";

    #[test]
    fn encrypt_decrypt_data_with_aad_round_trip() {
        let dek = Dek::generate();
        let plaintext = b"catalog pack plaintext";

        let ciphertext = dek.encrypt_data_with_aad(plaintext, PACK_AAD).unwrap();
        assert_eq!(ciphertext.len(), NONCE_SIZE + plaintext.len() + TAG_SIZE);

        let decrypted = dek.decrypt_data_with_aad(&ciphertext, PACK_AAD).unwrap();
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn encrypt_decrypt_empty_data_with_aad() {
        let dek = Dek::generate();

        let ciphertext = dek.encrypt_data_with_aad(b"", PACK_AAD).unwrap();
        assert_eq!(ciphertext.len(), NONCE_SIZE + TAG_SIZE);

        let decrypted = dek.decrypt_data_with_aad(&ciphertext, PACK_AAD).unwrap();
        assert!(decrypted.is_empty());
    }

    #[test]
    fn decrypt_data_with_wrong_aad_fails() {
        let dek = Dek::generate();
        let ciphertext = dek.encrypt_data_with_aad(b"secret", PACK_AAD).unwrap();

        // A different version byte in the AAD must not authenticate.
        assert!(dek
            .decrypt_data_with_aad(&ciphertext, b"BLUI\x05\x00")
            .is_err());
        // A different magic must not authenticate either.
        assert!(dek
            .decrypt_data_with_aad(&ciphertext, b"BLUJ\x04\x00")
            .is_err());
        // The empty AAD of the legacy path must not authenticate a bound box.
        assert!(dek.decrypt_data_with_aad(&ciphertext, b"").is_err());
        // The original AAD still works.
        assert_eq!(
            dek.decrypt_data_with_aad(&ciphertext, PACK_AAD).unwrap(),
            b"secret"
        );
    }

    #[test]
    fn decrypt_data_with_aad_tampered_fails() {
        let dek = Dek::generate();
        let mut ciphertext = dek
            .encrypt_data_with_aad(b"secret catalog body", PACK_AAD)
            .unwrap();

        // Flip a byte in the ciphertext body.
        ciphertext[NONCE_SIZE + 2] ^= 0xFF;

        assert!(dek.decrypt_data_with_aad(&ciphertext, PACK_AAD).is_err());
    }

    #[test]
    fn decrypt_data_with_aad_truncated_fails() {
        let dek = Dek::generate();

        // Shorter than nonce plus tag: rejected before touching the cipher.
        assert!(dek.decrypt_data_with_aad(&[0u8; 10], PACK_AAD).is_err());
        // Exactly nonce plus tag but with no valid tag.
        assert!(dek
            .decrypt_data_with_aad(&[0u8; NONCE_SIZE + TAG_SIZE], PACK_AAD)
            .is_err());
    }

    #[test]
    fn generate_and_wrap_works() {
        let kek = Kek::generate();
        let (dek, wrapped) = generate_and_wrap(&kek).unwrap();

        let unwrapped = Dek::unwrap(&kek, &wrapped).unwrap();
        assert_eq!(unwrapped.as_bytes(), dek.as_bytes());
    }

    #[test]
    fn full_pipeline_kek_dek_data() {
        // Simulate the full write/read pipeline:
        // 1. Generate KEK, wrap DEK with it
        // 2. Encrypt data with DEK
        // 3. Unwrap DEK with KEK
        // 4. Decrypt data with DEK
        let kek = Kek::generate();

        // Write path
        let (dek, wrapped_dek) = generate_and_wrap(&kek).unwrap();
        let plaintext = b"important vault data that must be protected";
        let ciphertext = dek.encrypt_data(plaintext).unwrap();
        drop(dek); // DEK is ephemeral

        // Read path (only have KEK and the stored wrapped_dek + ciphertext)
        let recovered_dek = Dek::unwrap(&kek, &wrapped_dek).unwrap();
        let recovered = recovered_dek.decrypt_data(&ciphertext).unwrap();
        assert_eq!(&recovered, plaintext);
    }

    #[test]
    fn segment_nonce_construction() {
        let nonce = segment_nonce(4, 0);
        assert_eq!(nonce, [0u8, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0]);

        let nonce42 = segment_nonce(4, 42);
        assert_eq!(&nonce42[0..4], &[0u8, 0, 0, 4]);
        assert_eq!(u64::from_le_bytes(nonce42[4..12].try_into().unwrap()), 42);

        // The format version occupies the reserved prefix, so a v3 nonce
        // and a v4 nonce can never collide for the same index.
        let v3 = segment_nonce(3, 42);
        assert_eq!(&v3[0..4], &[0u8, 0, 0, 3]);
        assert_ne_bytes(&v3, &nonce42);
    }

    fn assert_ne_bytes(left: &[u8], right: &[u8]) {
        assert_ne!(left, right);
    }

    #[test]
    fn segment_aad_layout_is_eighteen_bytes() {
        let aad = SegmentAad {
            format_version: 4,
            segment_size: 65_536,
            segment_count: 256,
        };
        let bytes = aad.aad_bytes(0x0102_0304_0506_0708);
        assert_eq!(bytes.len(), 18);
        assert_eq!(&bytes[0..2], &4u16.to_le_bytes());
        assert_eq!(&bytes[2..6], &65_536u32.to_le_bytes());
        assert_eq!(&bytes[6..10], &256u32.to_le_bytes());
        assert_eq!(&bytes[10..18], &0x0102_0304_0506_0708u64.to_le_bytes());
    }

    #[test]
    fn encrypt_decrypt_segment_round_trip() {
        let dek = Dek::generate();
        let plaintext = b"segment payload data";
        let aad = test_aad();

        let ciphertext = dek.encrypt_segment(0, &aad, plaintext).unwrap();
        // No inline nonce: ciphertext + tag only.
        assert_eq!(ciphertext.len(), plaintext.len() + TAG_SIZE);

        let decrypted = dek.decrypt_segment(0, &aad, &ciphertext).unwrap();
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn encrypt_decrypt_segment_multiple_indices() {
        let dek = Dek::generate();
        let plaintext = b"same plaintext different segments";
        let aad = test_aad();

        for index in [0u64, 1, 2, 127, 255, 1023] {
            let ciphertext = dek.encrypt_segment(index, &aad, plaintext).unwrap();
            let decrypted = dek.decrypt_segment(index, &aad, &ciphertext).unwrap();
            assert_eq!(
                &decrypted, plaintext,
                "round-trip failed for index {}",
                index
            );
        }
    }

    #[test]
    fn decrypt_segment_wrong_index_fails() {
        let dek = Dek::generate();
        let plaintext = b"segment data";
        let aad = test_aad();

        let ciphertext = dek.encrypt_segment(5, &aad, plaintext).unwrap();

        // Decrypting with a different index should fail (nonce/AAD mismatch).
        let result = dek.decrypt_segment(6, &aad, &ciphertext);
        assert!(result.is_err());
    }

    #[test]
    fn decrypt_segment_tampered_fails() {
        let dek = Dek::generate();
        let aad = test_aad();
        let mut ciphertext = dek.encrypt_segment(0, &aad, b"segment data").unwrap();

        // Flip a byte in the ciphertext body.
        ciphertext[2] ^= 0xFF;

        let result = dek.decrypt_segment(0, &aad, &ciphertext);
        assert!(result.is_err());
    }

    #[test]
    fn decrypt_segment_truncated_fails() {
        let dek = Dek::generate();
        let aad = test_aad();
        let result = dek.decrypt_segment(0, &aad, &[0u8; 8]);
        assert!(result.is_err());
    }

    #[test]
    fn segments_same_plaintext_different_indices_produce_different_ciphertext() {
        let dek = Dek::generate();
        let plaintext = b"identical plaintext";
        let aad = test_aad();

        let ct0 = dek.encrypt_segment(0, &aad, plaintext).unwrap();
        let ct1 = dek.encrypt_segment(1, &aad, plaintext).unwrap();
        let ct2 = dek.encrypt_segment(2, &aad, plaintext).unwrap();

        // All three must be different (different nonces => different ciphertext).
        assert_ne!(ct0, ct1);
        assert_ne!(ct1, ct2);
        assert_ne!(ct0, ct2);

        // But all decrypt back to the same plaintext with their own index.
        assert_eq!(&dek.decrypt_segment(0, &aad, &ct0).unwrap(), plaintext);
        assert_eq!(&dek.decrypt_segment(1, &aad, &ct1).unwrap(), plaintext);
        assert_eq!(&dek.decrypt_segment(2, &aad, &ct2).unwrap(), plaintext);
    }

    #[test]
    fn decrypt_segment_with_wrong_key_fails() {
        let dek1 = Dek::generate();
        let dek2 = Dek::generate();
        let aad = test_aad();

        let ciphertext = dek1.encrypt_segment(0, &aad, b"secret segment").unwrap();
        let result = dek2.decrypt_segment(0, &aad, &ciphertext);
        assert!(result.is_err());
    }

    #[test]
    fn encrypt_decrypt_empty_segment() {
        let dek = Dek::generate();
        let plaintext = b"";
        let aad = test_aad();

        let ciphertext = dek.encrypt_segment(0, &aad, plaintext).unwrap();
        assert_eq!(ciphertext.len(), TAG_SIZE);

        let decrypted = dek.decrypt_segment(0, &aad, &ciphertext).unwrap();
        assert!(decrypted.is_empty());
    }

    #[test]
    fn decrypt_segment_mismatched_segment_size_fails() {
        let dek = Dek::generate();
        let aad = test_aad();
        let ciphertext = dek.encrypt_segment(0, &aad, b"segment data").unwrap();

        let mut bad_aad = aad;
        bad_aad.segment_size += 1;
        let result = dek.decrypt_segment(0, &bad_aad, &ciphertext);
        assert!(result.is_err());
    }

    #[test]
    fn decrypt_segment_mismatched_segment_count_fails() {
        let dek = Dek::generate();
        let aad = test_aad();
        let ciphertext = dek.encrypt_segment(0, &aad, b"segment data").unwrap();

        let mut bad_aad = aad;
        bad_aad.segment_count += 1;
        let result = dek.decrypt_segment(0, &bad_aad, &ciphertext);
        assert!(result.is_err());
    }

    #[test]
    fn decrypt_segment_mismatched_format_version_fails() {
        let dek = Dek::generate();
        let aad = test_aad();
        let ciphertext = dek.encrypt_segment(0, &aad, b"segment data").unwrap();

        let mut bad_aad = aad;
        bad_aad.format_version = 3;
        let result = dek.decrypt_segment(0, &bad_aad, &ciphertext);
        assert!(result.is_err());
    }

    #[test]
    fn encrypt_segments_into_matches_encrypt_segment() {
        let dek = Dek::generate();
        let segment_size = 64usize;

        // An exact geometry multiple is required: a single segment, and a
        // multi-segment payload with a varied tail.
        let mut multi = vec![0xEFu8; segment_size * 3];
        multi[segment_size] ^= 0x01;
        let cases: [Vec<u8>; 2] = [vec![0xCD; segment_size], multi];

        for payload in cases {
            let segment_count = payload.len() / segment_size;
            let aad = SegmentAad {
                format_version: 4,
                segment_size: segment_size as u32,
                segment_count: segment_count as u32,
            };
            let expected = reference_segments(&dek, &payload, &aad);
            let expected_len = segment_count * (segment_size + TAG_SIZE);

            let mut out = Vec::with_capacity(expected_len);
            dek.encrypt_segments_into(&payload, &aad, &mut out).unwrap();

            assert_eq!(
                out,
                expected,
                "ciphertext must match per-segment encryption for a {} byte payload",
                payload.len()
            );
            assert_eq!(
                out.len(),
                expected_len,
                "sealed size mismatch for a {} byte payload",
                payload.len()
            );
            assert_eq!(
                out.capacity(),
                expected_len,
                "a pre-sized buffer must never reallocate for a {} byte payload",
                payload.len()
            );

            // Every segment decrypts back to its plaintext slice.
            for i in 0..segment_count {
                let record =
                    &out[i * (segment_size + TAG_SIZE)..(i + 1) * (segment_size + TAG_SIZE)];
                let plain = dek.decrypt_segment(i as u64, &aad, record).unwrap();
                assert_eq!(plain.len(), segment_size);
                assert_eq!(
                    &plain[..],
                    &payload[i * segment_size..(i + 1) * segment_size]
                );
            }
        }
    }

    #[test]
    fn encrypt_segments_into_rejects_zero_segment_size() {
        let dek = Dek::generate();
        let aad = SegmentAad {
            format_version: 4,
            segment_size: 0,
            segment_count: 1,
        };
        let mut out = Vec::new();
        let result = dek.encrypt_segments_into(b"data", &aad, &mut out);
        assert!(result.is_err());
        assert!(out.is_empty());
    }

    #[test]
    fn encrypt_segments_into_rejects_short_payload() {
        // Three segments of geometry, but only two segments of payload:
        // accepting it would silently seal uninitialized segment data.
        let dek = Dek::generate();
        let payload = vec![0x42u8; 128];
        let aad = SegmentAad {
            format_version: 4,
            segment_size: 64,
            segment_count: 3,
        };

        let mut out = b"untouched".to_vec();
        let result = dek.encrypt_segments_into(&payload, &aad, &mut out);
        assert!(result.is_err());
        assert_eq!(out, b"untouched".to_vec(), "out must be left as it was");
    }

    #[test]
    fn encrypt_segments_into_rejects_long_payload() {
        // One segment of payload, but the AAD claims two: accepting it
        // would drop plaintext the header claims to cover.
        let dek = Dek::generate();
        let payload = vec![0x24u8; 128];
        let aad = SegmentAad {
            format_version: 4,
            segment_size: 64,
            segment_count: 1,
        };

        let mut out = Vec::new();
        let result = dek.encrypt_segments_into(&payload, &aad, &mut out);
        assert!(result.is_err());
        assert!(out.is_empty());
    }
}
