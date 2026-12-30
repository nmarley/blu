//! The `BLUI` v2 envelope used by index files.
//!
//! Index files are small, always read whole, and gain nothing from
//! segmentation, so they keep the original single-box envelope: a header with
//! a wrapped DEK (Data Encryption Key) followed by a payload encrypted with
//! that DEK using ChaCha20-Poly1305. The DEK is wrapped with the vault's KEK.
//!
//! Blob data does not use this module. A blob is a `BLUB` v4 segmented
//! object; see [`crate::blob::format`]. This module therefore accepts only
//! the `BLUI` magic and refuses a `BLUB` object outright.
//!
//! ## File layout
//!
//! ```text
//! Offset   Size     Field
//! 0        4        Magic: "BLUI" (index)
//! 4        2        Format version: 2 (LE u16)
//! 6        2        KEK version (LE u16)
//! 8        4        Wrapped DEK length N (LE u32)
//! 12       N        Wrapped DEK (nonce || ciphertext || tag)
//! 12+N     ...      DEK-encrypted payload
//! ```

use std::io::{self, Write};

use crate::error::{BluError, Result};

/// Magic bytes for a v2 index envelope.
pub const MAGIC_INDEX: [u8; 4] = [0x42, 0x4C, 0x55, 0x49]; // "BLUI"

/// Current format version.
pub const FORMAT_VERSION: u16 = 2;

/// Minimum header size (magic + version + kek_version + wrapped_dek_len).
const HEADER_FIXED_SIZE: usize = 4 + 2 + 2 + 4;

/// The kind of v2 envelope.
///
/// Only the index envelope survives: blob data moved to `BLUB` v4, and this
/// module refuses a `BLUB` object even when its version byte is 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    /// Encrypted index file (`BLUI`).
    Index,
}

impl FileType {
    /// Return the 4-byte magic for this envelope kind.
    pub fn magic(&self) -> &[u8; 4] {
        match self {
            FileType::Index => &MAGIC_INDEX,
        }
    }
}

/// A parsed v2 index header.
#[derive(Debug, Clone)]
pub struct V2Header {
    /// The envelope kind (always [`FileType::Index`]).
    pub file_type: FileType,
    /// Format version (currently always 2).
    pub format_version: u16,
    /// Which KEK version was used to wrap the DEK.
    pub kek_version: u16,
    /// The wrapped DEK bytes (nonce || ciphertext || tag).
    pub wrapped_dek: Vec<u8>,
}

/// Check whether raw file data starts with the v2 index magic.
///
/// A `BLUB` blob, including a pre-v4 one, is not a v2 envelope.
pub fn is_v2(data: &[u8]) -> bool {
    data.len() >= 4 && data[..4] == MAGIC_INDEX
}

/// Parse a v2 index header from raw file data.
///
/// Returns the header and the offset where the encrypted payload begins.
/// Any other magic, including a `BLUB` blob of any version, is refused with a
/// message that names the mismatch.
pub fn read_header(data: &[u8]) -> Result<(V2Header, usize)> {
    if data.len() < HEADER_FIXED_SIZE {
        return Err(BluError::DecryptionFailed(
            "v2 index too short for header".into(),
        ));
    }

    let magic = &data[0..4];
    if magic != MAGIC_INDEX {
        return Err(BluError::DecryptionFailed(format!(
            "v2 index has wrong magic: {:02x}{:02x}{:02x}{:02x} (expected BLUI)",
            magic[0], magic[1], magic[2], magic[3]
        )));
    }
    let file_type = FileType::Index;

    let format_version = u16::from_le_bytes([data[4], data[5]]);
    if format_version != FORMAT_VERSION {
        return Err(BluError::DecryptionFailed(format!(
            "unsupported v2 index version: {} (expected {})",
            format_version, FORMAT_VERSION
        )));
    }

    let kek_version = u16::from_le_bytes([data[6], data[7]]);
    let wrapped_dek_len = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;

    let payload_offset = HEADER_FIXED_SIZE + wrapped_dek_len;
    if data.len() < payload_offset {
        return Err(BluError::DecryptionFailed(format!(
            "v2 index truncated: need {} bytes for header, got {}",
            payload_offset,
            data.len()
        )));
    }

    let wrapped_dek = data[HEADER_FIXED_SIZE..payload_offset].to_vec();

    let header = V2Header {
        file_type,
        format_version,
        kek_version,
        wrapped_dek,
    };

    Ok((header, payload_offset))
}

/// Write a v2 index header to a writer.
fn write_header<W: Write>(
    writer: &mut W,
    file_type: FileType,
    kek_version: u16,
    wrapped_dek: &[u8],
) -> io::Result<()> {
    writer.write_all(file_type.magic())?;
    writer.write_all(&FORMAT_VERSION.to_le_bytes())?;
    writer.write_all(&kek_version.to_le_bytes())?;
    writer.write_all(&(wrapped_dek.len() as u32).to_le_bytes())?;
    writer.write_all(wrapped_dek)?;
    Ok(())
}

/// Assemble a v2 index envelope from pre-computed components.
///
/// Used by the Agent path where DEK wrapping happens over RPC and payload
/// encryption happens in-process. Writes the header followed by the
/// already-encrypted payload.
pub fn write_v2<W: Write>(
    writer: &mut W,
    file_type: FileType,
    kek_version: u16,
    wrapped_dek: &[u8],
    encrypted_payload: &[u8],
) -> io::Result<()> {
    write_header(writer, file_type, kek_version, wrapped_dek)?;
    writer.write_all(encrypted_payload)?;
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn magic_constants() {
        assert_eq!(&MAGIC_INDEX, b"BLUI");
    }

    #[test]
    fn is_v2_detection_accepts_only_the_index_magic() {
        assert!(is_v2(b"BLUI\x02\x00rest"));
        assert!(!is_v2(b"BLUB\x02\x00rest"));
        assert!(!is_v2(b"BLUB\x04\x00rest"));
        assert!(!is_v2(b"age-encryption.org"));
        assert!(!is_v2(b"BLU"));
        assert!(!is_v2(b""));
    }

    #[test]
    fn read_header_rejects_a_blub_v2_blob() {
        let mut data = Vec::new();
        data.extend_from_slice(b"BLUB");
        data.extend_from_slice(&2u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());

        let err = read_header(&data).unwrap_err().to_string();
        assert!(
            err.contains("expected BLUI"),
            "expected an index-magic refusal, got: {err}"
        );
    }

    #[test]
    fn read_header_rejects_a_blub_v4_blob() {
        let mut data = Vec::new();
        data.extend_from_slice(b"BLUB");
        data.extend_from_slice(&4u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&60u32.to_le_bytes());
        data.extend_from_slice(&[0u8; 60]);

        assert!(read_header(&data).is_err());
    }

    #[test]
    fn header_round_trip() {
        let wrapped_dek = vec![0xAA; 60]; // simulated wrapped DEK
        let mut buf = Vec::new();
        write_header(&mut buf, FileType::Index, 7, &wrapped_dek).unwrap();

        // Append some fake payload
        buf.extend_from_slice(b"payload");

        let (header, offset) = read_header(&buf).unwrap();
        assert_eq!(header.file_type, FileType::Index);
        assert_eq!(header.format_version, FORMAT_VERSION);
        assert_eq!(header.kek_version, 7);
        assert_eq!(header.wrapped_dek, wrapped_dek);
        assert_eq!(&buf[offset..], b"payload");
    }

    #[test]
    fn read_header_truncated_input_fails() {
        assert!(read_header(b"BLUI\x02\x00").is_err());
    }

    #[test]
    fn read_header_truncated_wrapped_dek_fails() {
        // Header says wrapped DEK is 100 bytes, but file is too short.
        let mut data = Vec::new();
        data.extend_from_slice(b"BLUI");
        data.extend_from_slice(&2u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&100u32.to_le_bytes());
        data.extend_from_slice(&[0u8; 10]);

        assert!(read_header(&data).is_err());
    }

    #[test]
    fn read_header_bad_version_fails() {
        let mut data = Vec::new();
        data.extend_from_slice(b"BLUI");
        data.extend_from_slice(&99u16.to_le_bytes()); // bad version
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());

        assert!(read_header(&data).is_err());
    }
}
