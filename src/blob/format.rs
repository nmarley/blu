//! `BLUB` v4 blob format: header layout, segment geometry, tail table of
//! contents, and per-chunk compression framing.
//!
//! A v4 blob is a plaintext header followed by `K` fixed-size,
//! independently authenticated 64 KiB segments. The decrypted payload is
//! a concatenation of per-chunk payloads, zero padding, a CBOR tail table
//! of contents, and an 8-byte footer, all covered by the segment tags. A
//! reader fetches only the segments covering the chunk it needs and finds
//! that chunk through the ToC entry, so no prefix scan and no whole-blob
//! GET is required.
//!
//! ## On-disk layout
//!
//! ```text
//! Offset      Size          Field
//! 0           4             magic "BLUB"
//! 4           2             format_version (4, LE u16)
//! 6           2             kek_version (LE u16)
//! 8           4             wrapped_dek_len N (LE u32)
//! 12          12            wrapped DEK nonce
//! 24          N-12          wrapped DEK ciphertext + tag
//! 12+N        4             segment_size S = 65_536 (LE u32)
//! 16+N        4             segment_count K (LE u32, a ladder value)
//! 20+N        K*(S+16)      segments, each ciphertext (S) then tag (16)
//! ```
//!
//! There is deliberately no plaintext length field: the segment geometry
//! gives the payload length `L = K * S`, and the exact data extent lives
//! inside the authenticated payload as the ToC footer.
//!
//! ## Decrypted payload layout
//!
//! ```text
//! [0 .. data_end)             concatenated chunk payloads
//! [data_end .. toc_start)     zero padding
//! [toc_start .. L - 8)        CBOR BlobToc, toc_len bytes
//! [L - 8 .. L)                toc_len (LE u32) then "BTOC"
//! ```

use std::io::{self, Write};

use serde::de::{self, SeqAccess, Visitor};
use serde::ser::SerializeTuple;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::block::MAX_CHUNK_SIZE;
use crate::error::{BluError, Result};
use crate::hash::{self, Hash};
use crate::keys::dek::{SegmentAad, TAG_SIZE};

/// Blob magic bytes, shared by every `BLUB` generation.
pub const MAGIC_BLOB: [u8; 4] = *b"BLUB";

/// The only blob format version this build writes or reads.
pub const FORMAT_VERSION_V4: u16 = 4;

/// Plaintext bytes per segment (64 KiB).
pub const SEGMENT_SIZE: u32 = 65_536;

/// [`SEGMENT_SIZE`] as a `usize`, for buffer math.
pub const SEGMENT_SIZE_USIZE: usize = 65_536;

/// Bytes a single segment occupies on disk: plaintext plus its AEAD tag.
pub const ON_DISK_SEGMENT_SIZE: usize = SEGMENT_SIZE_USIZE + TAG_SIZE;

/// Maximum chunks one blob may carry.
pub const MAX_CHUNKS_PER_BLOB: usize = 16_384;

/// Maximum encoded `BlobToc` length in bytes (1 MiB).
pub const MAX_TOC_BYTES: usize = 1_048_576;

/// Maximum stored bytes for one chunk: the raw cap plus bounded zstd frame
/// overhead.
pub const MAX_STORED_CHUNK_BYTES: usize = MAX_CHUNK_SIZE + 4_096;

/// ToC footer magic; follows the little-endian `toc_len` u32.
pub const TOC_MAGIC: [u8; 4] = *b"BTOC";

/// Footer size in bytes: `toc_len` (4) plus [`TOC_MAGIC`] (4).
pub const TOC_FOOTER_SIZE: usize = 8;

/// The only supported `BlobToc` schema version.
pub const TOC_VERSION: u16 = 1;

/// Fixed `BlobToc` overhead outside its entry array, for the worst case of
/// 256 to 65,535 entries: array header (1), version (1), entries array
/// header (3).
pub const TOC_OUTER_OVERHEAD_BYTES: usize = 5;

/// Worst-case encoded size of one `TocEntry`.
pub const TOC_ENTRY_MAX_BYTES: usize = 53;

/// Allowed payload segment counts: 1, 2, 4, 8, and 16 MiB of plaintext.
pub const LADDER_SEGMENT_COUNTS: [u32; 5] = [16, 32, 64, 128, 256];

/// Maximum wrapped DEK length a header may declare.
pub const MAX_WRAPPED_DEK_BYTES: usize = 4_096;

/// Length of a Blake3-256 multihash on the wire.
const MULTIHASH_BYTES: usize = 34;

/// Header bytes that precede the wrapped DEK plus the 8 bytes that follow
/// it (`wrapped_dek_len`, then `segment_size` and `segment_count`).
const FIXED_HEADER_BYTES: usize = 20;

/// zstd level used by [`compress_chunk`].
///
/// Writer policy, not wire format: readers dispatch on the ToC codec and
/// never infer a level.
const ZSTD_LEVEL: i32 = 3;

/// Upper bound on the zstd window a decoder will allocate (8 MiB), well
/// above what our own writer emits for a 2 MiB chunk.
const ZSTD_WINDOW_LOG_MAX: u32 = 23;

/// On-disk bytes of a full header whose wrapped DEK is `wrapped_dek_len`.
pub fn header_size(wrapped_dek_len: usize) -> usize {
    FIXED_HEADER_BYTES + wrapped_dek_len
}

/// On-disk bytes of `segment_count` segments, tags included.
pub fn segments_size(segment_count: u32) -> usize {
    segment_count as usize * ON_DISK_SEGMENT_SIZE
}

/// On-disk bytes of a whole blob.
pub fn total_size(wrapped_dek_len: usize, segment_count: u32) -> usize {
    header_size(wrapped_dek_len) + segments_size(segment_count)
}

/// Decrypted payload bytes of a blob with `segment_count` segments.
pub fn payload_size(segment_count: u32) -> usize {
    segment_count as usize * SEGMENT_SIZE_USIZE
}

/// Whether `segment_count` is one of the five legal ladder rungs.
pub fn is_valid_ladder_count(segment_count: u32) -> bool {
    LADDER_SEGMENT_COUNTS.contains(&segment_count)
}

/// The smallest ladder rung whose payload holds `min_payload_bytes`.
pub fn select_rung(min_payload_bytes: usize) -> Result<u32> {
    LADDER_SEGMENT_COUNTS
        .iter()
        .copied()
        .find(|count| payload_size(*count) >= min_payload_bytes)
        .ok_or_else(|| {
            BluError::EncryptionFailed(format!(
                "{} bytes of chunk data plus ToC exceed the largest blob rung ({} payload bytes)",
                min_payload_bytes,
                payload_size(*LADDER_SEGMENT_COUNTS.last().expect("ladder is non-empty"))
            ))
        })
}

/// Conservative upper bound on the encoded `BlobToc` size for
/// `entry_count` entries.
pub fn max_toc_encoded_bytes(entry_count: usize) -> usize {
    TOC_OUTER_OVERHEAD_BYTES + entry_count * TOC_ENTRY_MAX_BYTES
}

/// A parsed v4 blob header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobHeader {
    /// Which KEK version wrapped this blob's DEK.
    pub kek_version: u16,
    /// The wrapped DEK bytes (`nonce || ciphertext || tag`).
    pub wrapped_dek: Vec<u8>,
    /// Segment size S in bytes; always [`SEGMENT_SIZE`] for v4.
    pub segment_size: u32,
    /// Segment count K, one of [`LADDER_SEGMENT_COUNTS`].
    pub segment_count: u32,
}

impl BlobHeader {
    /// On-disk size of the full header.
    pub fn header_size(&self) -> usize {
        header_size(self.wrapped_dek.len())
    }

    /// On-disk size of a single segment: plaintext plus tag.
    pub fn on_disk_segment_size(&self) -> usize {
        self.segment_size as usize + TAG_SIZE
    }

    /// On-disk size of all segments combined.
    pub fn segments_size(&self) -> usize {
        self.segment_count as usize * self.on_disk_segment_size()
    }

    /// On-disk size of the whole blob.
    pub fn total_size(&self) -> usize {
        self.header_size() + self.segments_size()
    }

    /// Decrypted payload length `L = K * S`.
    pub fn payload_size(&self) -> usize {
        self.segment_count as usize * self.segment_size as usize
    }

    /// The AEAD associated data shared by every segment of this blob.
    pub fn segment_aad(&self) -> SegmentAad {
        SegmentAad {
            format_version: FORMAT_VERSION_V4,
            segment_size: self.segment_size,
            segment_count: self.segment_count,
        }
    }

    /// Reject a header whose fields are outside the v4 contract.
    pub fn validate(&self) -> Result<()> {
        if self.wrapped_dek.is_empty() {
            return Err(BluError::DecryptionFailed(
                "blob header has an empty wrapped DEK".into(),
            ));
        }
        if self.wrapped_dek.len() > MAX_WRAPPED_DEK_BYTES {
            return Err(BluError::DecryptionFailed(format!(
                "blob header wrapped DEK is {} bytes (limit {})",
                self.wrapped_dek.len(),
                MAX_WRAPPED_DEK_BYTES
            )));
        }
        if self.segment_size != SEGMENT_SIZE {
            return Err(BluError::DecryptionFailed(format!(
                "blob header segment_size is {} (v4 requires {})",
                self.segment_size, SEGMENT_SIZE
            )));
        }
        if !is_valid_ladder_count(self.segment_count) {
            return Err(BluError::DecryptionFailed(format!(
                "blob header segment_count {} is not a ladder rung ({:?})",
                self.segment_count, LADDER_SEGMENT_COUNTS
            )));
        }
        Ok(())
    }
}

/// Read the 2-byte format version from raw file data without parsing the
/// header. Returns `None` when the data is too short or carries neither a
/// `BLUB` nor a `BLUI` magic.
pub fn peek_version(data: &[u8]) -> Option<u16> {
    if data.len() < 6 {
        return None;
    }
    let magic = &data[0..4];
    if magic != MAGIC_BLOB && magic != crate::v2format::MAGIC_INDEX {
        return None;
    }
    Some(u16::from_le_bytes([data[4], data[5]]))
}

/// Parse a v4 header from raw blob bytes.
///
/// Returns the header and the offset where segment 0 begins. Any other
/// format version is refused outright: this build reads v4 only, and a
/// pre-v4 vault needs the legacy binary.
pub fn read_header(data: &[u8]) -> Result<(BlobHeader, usize)> {
    if data.len() < FIXED_HEADER_BYTES {
        return Err(BluError::DecryptionFailed(format!(
            "blob is too short for a header: {} bytes",
            data.len()
        )));
    }

    let magic = &data[0..4];
    if magic != MAGIC_BLOB {
        return Err(BluError::DecryptionFailed(format!(
            "blob has wrong magic: {:02x}{:02x}{:02x}{:02x} (expected BLUB)",
            magic[0], magic[1], magic[2], magic[3]
        )));
    }

    let format_version = u16::from_le_bytes([data[4], data[5]]);
    if format_version != FORMAT_VERSION_V4 {
        let hint = if format_version == 2 || format_version == 3 {
            " this is a pre-v4 blob, which this build does not read; use the legacy binary"
        } else {
            ""
        };
        return Err(BluError::DecryptionFailed(format!(
            "unsupported blob format version {} (expected {}){}",
            format_version, FORMAT_VERSION_V4, hint
        )));
    }

    let kek_version = u16::from_le_bytes([data[6], data[7]]);
    let wrapped_dek_len = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
    if wrapped_dek_len == 0 {
        return Err(BluError::DecryptionFailed(
            "blob header has an empty wrapped DEK".into(),
        ));
    }
    if wrapped_dek_len > MAX_WRAPPED_DEK_BYTES {
        return Err(BluError::DecryptionFailed(format!(
            "blob header wrapped DEK length {} exceeds the {} byte limit",
            wrapped_dek_len, MAX_WRAPPED_DEK_BYTES
        )));
    }

    let header_len = header_size(wrapped_dek_len);
    if data.len() < header_len {
        return Err(BluError::DecryptionFailed(format!(
            "blob is truncated: need {} header bytes, got {}",
            header_len,
            data.len()
        )));
    }

    let wrapped_dek = data[12..12 + wrapped_dek_len].to_vec();
    let tail = &data[12 + wrapped_dek_len..header_len];
    let segment_size = u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]);
    let segment_count = u32::from_le_bytes([tail[4], tail[5], tail[6], tail[7]]);

    let header = BlobHeader {
        kek_version,
        wrapped_dek,
        segment_size,
        segment_count,
    };
    header.validate()?;
    Ok((header, header_len))
}

/// Write a v4 header into `writer`.
///
/// Rejects any segment size or count outside the v4 contract, so a caller
/// cannot emit a blob this build would refuse to read.
pub fn write_header<W: Write>(
    writer: &mut W,
    kek_version: u16,
    wrapped_dek: &[u8],
    segment_size: u32,
    segment_count: u32,
) -> io::Result<()> {
    let header = BlobHeader {
        kek_version,
        wrapped_dek: wrapped_dek.to_vec(),
        segment_size,
        segment_count,
    };
    header
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let wrapped_dek_len = u32::try_from(wrapped_dek.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "wrapped DEK length does not fit a u32",
        )
    })?;

    writer.write_all(&MAGIC_BLOB)?;
    writer.write_all(&FORMAT_VERSION_V4.to_le_bytes())?;
    writer.write_all(&kek_version.to_le_bytes())?;
    writer.write_all(&wrapped_dek_len.to_le_bytes())?;
    writer.write_all(wrapped_dek)?;
    writer.write_all(&segment_size.to_le_bytes())?;
    writer.write_all(&segment_count.to_le_bytes())?;
    Ok(())
}

/// Per-chunk compression codec, as recorded in `TocEntry::codec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkCodec {
    /// Payload is the chunk's plaintext bytes, unchanged.
    Raw = 0x00,
    /// Payload is one complete, independent zstd frame.
    Zstd = 0x01,
}

impl ChunkCodec {
    /// Parse a codec byte, rejecting every value but `0x00` and `0x01`.
    pub fn from_u8(value: u8) -> Result<Self> {
        match value {
            0x00 => Ok(ChunkCodec::Raw),
            0x01 => Ok(ChunkCodec::Zstd),
            other => Err(BluError::DecryptionFailed(format!(
                "unknown chunk codec 0x{:02x}",
                other
            ))),
        }
    }

    /// The codec's on-wire byte.
    pub fn to_u8(self) -> u8 {
        self as u8
    }
}

/// One chunk's location and framing inside a blob payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TocEntry {
    /// Blake3-256 multihash of the chunk's plaintext bytes.
    pub chunk_hash: Hash,
    /// Offset of the stored chunk payload within the decrypted payload.
    pub payload_offset: u32,
    /// Stored payload length: raw bytes, or one zstd frame.
    pub stored_len: u32,
    /// Decompressed plaintext length.
    pub raw_len: u32,
    /// [`ChunkCodec`] byte: `0x00` raw, `0x01` zstd.
    pub codec: u8,
}

/// A blob's tail table of contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobToc {
    /// Schema version; always [`TOC_VERSION`].
    pub version: u16,
    /// Chunk entries, ascending by `payload_offset`.
    pub entries: Vec<TocEntry>,
}

impl BlobToc {
    /// An empty ToC at the current schema version.
    pub fn new(entries: Vec<TocEntry>) -> Self {
        Self {
            version: TOC_VERSION,
            entries,
        }
    }
}

/// A borrowed byte slice that serializes as a CBOR `bstr`.
struct CborBytes<'a>(&'a [u8]);

impl Serialize for CborBytes<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0)
    }
}

/// A decoded CBOR `bstr`, kept separate from `Vec<u8>` so an array of
/// integers can never be accepted as a byte string.
struct CborByteBuf(Vec<u8>);

impl<'de> Deserialize<'de> for CborByteBuf {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserializer.deserialize_byte_buf(CborByteBufVisitor)
    }
}

struct CborByteBufVisitor;

impl<'de> Visitor<'de> for CborByteBufVisitor {
    type Value = CborByteBuf;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a CBOR byte string")
    }

    fn visit_bytes<E: de::Error>(self, value: &[u8]) -> std::result::Result<Self::Value, E> {
        Ok(CborByteBuf(value.to_vec()))
    }

    fn visit_byte_buf<E: de::Error>(self, value: Vec<u8>) -> std::result::Result<Self::Value, E> {
        Ok(CborByteBuf(value))
    }
}

impl Serialize for TocEntry {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let hash_bytes = self.chunk_hash.to_bytes();
        let mut tuple = serializer.serialize_tuple(5)?;
        tuple.serialize_element(&CborBytes(&hash_bytes))?;
        tuple.serialize_element(&self.payload_offset)?;
        tuple.serialize_element(&self.stored_len)?;
        tuple.serialize_element(&self.raw_len)?;
        tuple.serialize_element(&self.codec)?;
        tuple.end()
    }
}

impl<'de> Deserialize<'de> for TocEntry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserializer.deserialize_tuple(5, TocEntryVisitor)
    }
}

struct TocEntryVisitor;

impl<'de> Visitor<'de> for TocEntryVisitor {
    type Value = TocEntry;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a 5-element ToC entry array")
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let missing = || de::Error::invalid_length(0, &"a 5-element ToC entry array");
        let chunk_hash: CborByteBuf = seq.next_element()?.ok_or_else(missing)?;
        let payload_offset: u32 = seq.next_element()?.ok_or_else(missing)?;
        let stored_len: u32 = seq.next_element()?.ok_or_else(missing)?;
        let raw_len: u32 = seq.next_element()?.ok_or_else(missing)?;
        let codec: u8 = seq.next_element()?.ok_or_else(missing)?;
        if seq.next_element::<de::IgnoredAny>()?.is_some() {
            return Err(de::Error::custom(
                "TocEntry array must have exactly 5 elements",
            ));
        }
        Ok(TocEntry {
            chunk_hash: Hash::from(chunk_hash.0),
            payload_offset,
            stored_len,
            raw_len,
            codec,
        })
    }
}

impl Serialize for BlobToc {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut tuple = serializer.serialize_tuple(2)?;
        tuple.serialize_element(&self.version)?;
        tuple.serialize_element(&self.entries)?;
        tuple.end()
    }
}

impl<'de> Deserialize<'de> for BlobToc {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserializer.deserialize_tuple(2, BlobTocVisitor)
    }
}

struct BlobTocVisitor;

impl<'de> Visitor<'de> for BlobTocVisitor {
    type Value = BlobToc;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a 2-element BlobToc array")
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let missing = || de::Error::invalid_length(0, &"a 2-element BlobToc array");
        let version: u16 = seq.next_element()?.ok_or_else(missing)?;
        let entries: Vec<TocEntry> = seq.next_element()?.ok_or_else(missing)?;
        if seq.next_element::<de::IgnoredAny>()?.is_some() {
            return Err(de::Error::custom(
                "BlobToc array must have exactly 2 elements",
            ));
        }
        Ok(BlobToc { version, entries })
    }
}

/// Encode a `BlobToc` as compact CBOR arrays.
pub fn encode_toc(toc: &BlobToc) -> Result<Vec<u8>> {
    encode_toc_entries(&toc.entries, toc.version)
}

/// Encode a ToC straight from an entry slice, without copying the entries.
pub fn encode_toc_entries(entries: &[TocEntry], version: u16) -> Result<Vec<u8>> {
    struct TocRef<'a> {
        version: u16,
        entries: &'a [TocEntry],
    }

    impl Serialize for TocRef<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
            let mut tuple = serializer.serialize_tuple(2)?;
            tuple.serialize_element(&self.version)?;
            tuple.serialize_element(self.entries)?;
            tuple.end()
        }
    }

    let mut out = Vec::with_capacity(max_toc_encoded_bytes(entries.len()));
    ciborium::into_writer(&TocRef { version, entries }, &mut out)
        .map_err(|e| BluError::EncryptionFailed(format!("encoding blob ToC: {}", e)))?;
    Ok(out)
}

/// Decode a `BlobToc` from CBOR, rejecting any trailing bytes.
pub fn decode_toc(data: &[u8]) -> Result<BlobToc> {
    let mut cursor = std::io::Cursor::new(data);
    let toc: BlobToc = ciborium::de::from_reader(&mut cursor)
        .map_err(|e| BluError::DecryptionFailed(format!("decoding blob ToC: {}", e)))?;
    let consumed = cursor.position();
    if consumed != data.len() as u64 {
        return Err(BluError::DecryptionFailed(format!(
            "blob ToC has {} trailing byte(s)",
            data.len() as u64 - consumed
        )));
    }
    Ok(toc)
}

/// Validate the 8-byte footer that closes a payload and return `toc_len`.
///
/// `last_8` is the final footer of the decrypted payload and `payload_len`
/// is `L = K * S`. Both bounds are checked here, before any caller derives
/// where the ToC starts or fetches the segments ahead of the final one.
pub fn parse_toc_footer(last_8: &[u8], payload_len: usize) -> Result<usize> {
    if last_8.len() != TOC_FOOTER_SIZE {
        return Err(BluError::DecryptionFailed(format!(
            "blob ToC footer is {} bytes (expected {})",
            last_8.len(),
            TOC_FOOTER_SIZE
        )));
    }
    if last_8[4..8] != TOC_MAGIC {
        return Err(BluError::DecryptionFailed(
            "blob ToC footer magic mismatch".into(),
        ));
    }
    let toc_len = u32::from_le_bytes([last_8[0], last_8[1], last_8[2], last_8[3]]) as usize;
    if toc_len > MAX_TOC_BYTES {
        return Err(BluError::DecryptionFailed(format!(
            "blob ToC length {} exceeds the {} byte limit",
            toc_len, MAX_TOC_BYTES
        )));
    }
    if toc_len
        .checked_add(TOC_FOOTER_SIZE)
        .is_none_or(|n| n > payload_len)
    {
        return Err(BluError::DecryptionFailed(format!(
            "blob ToC length {} plus footer does not fit a {} byte payload",
            toc_len, payload_len
        )));
    }
    Ok(toc_len)
}

/// Validate one ToC entry against the blob's payload length.
///
/// This is the O(1) check a single-chunk read runs before fetching any
/// segment.
pub fn validate_toc_entry(entry: &TocEntry, payload_len: usize) -> Result<()> {
    let codec = ChunkCodec::from_u8(entry.codec)?;
    if codec == ChunkCodec::Raw && entry.stored_len != entry.raw_len {
        return Err(BluError::DecryptionFailed(format!(
            "raw chunk has stored_len {} but raw_len {}",
            entry.stored_len, entry.raw_len
        )));
    }
    if entry.raw_len == 0 || entry.raw_len as usize > MAX_CHUNK_SIZE {
        return Err(BluError::DecryptionFailed(format!(
            "chunk raw_len {} is outside 1..={}",
            entry.raw_len, MAX_CHUNK_SIZE
        )));
    }
    if entry.stored_len == 0 || entry.stored_len as usize > MAX_STORED_CHUNK_BYTES {
        return Err(BluError::DecryptionFailed(format!(
            "chunk stored_len {} is outside 1..={}",
            entry.stored_len, MAX_STORED_CHUNK_BYTES
        )));
    }
    let hash_bytes = entry.chunk_hash.to_bytes();
    if hash_bytes.len() != MULTIHASH_BYTES
        || multihash::Multihash::<64>::from_bytes(&hash_bytes).is_err()
    {
        return Err(BluError::DecryptionFailed(format!(
            "chunk hash is not a {}-byte multihash",
            MULTIHASH_BYTES
        )));
    }
    let end = (entry.payload_offset as u64)
        .checked_add(entry.stored_len as u64)
        .ok_or_else(|| BluError::DecryptionFailed("chunk payload extent overflows".into()))?;
    if end > payload_len as u64 {
        return Err(BluError::DecryptionFailed(format!(
            "chunk extent {}..{} exceeds the {} byte payload",
            entry.payload_offset, end, payload_len
        )));
    }
    Ok(())
}

/// Validate ToC invariants 1 through 11 and return `data_end`.
///
/// `payload_len` is `L = K * S` and `toc_len` the footer's declared ToC
/// length, so `toc_start = payload_len - 8 - toc_len`. These are exactly
/// the invariants a tail-ToC recovery can check without the rest of the
/// payload; invariant 12 (zero padding) additionally needs the payload
/// bytes and lives in [`validate_padding_zero`].
pub fn validate_toc(toc: &BlobToc, payload_len: usize, toc_len: usize) -> Result<usize> {
    if toc.version != TOC_VERSION {
        return Err(BluError::DecryptionFailed(format!(
            "blob ToC version {} (expected {})",
            toc.version, TOC_VERSION
        )));
    }
    if toc_len > MAX_TOC_BYTES {
        return Err(BluError::DecryptionFailed(format!(
            "blob ToC length {} exceeds the {} byte limit",
            toc_len, MAX_TOC_BYTES
        )));
    }
    let toc_start = toc_len
        .checked_add(TOC_FOOTER_SIZE)
        .and_then(|n| payload_len.checked_sub(n))
        .ok_or_else(|| {
            BluError::DecryptionFailed(format!(
                "blob ToC length {} plus footer does not fit a {} byte payload",
                toc_len, payload_len
            ))
        })?;
    if toc.entries.len() > MAX_CHUNKS_PER_BLOB {
        return Err(BluError::DecryptionFailed(format!(
            "blob ToC has {} entries (limit {})",
            toc.entries.len(),
            MAX_CHUNKS_PER_BLOB
        )));
    }

    let mut data_end = 0usize;
    let mut seen: std::collections::HashSet<&Hash> = std::collections::HashSet::new();
    for entry in &toc.entries {
        validate_toc_entry(entry, payload_len)?;
        let start = entry.payload_offset as usize;
        if start < data_end {
            return Err(BluError::DecryptionFailed(format!(
                "blob ToC entries overlap or are unsorted at offset {}",
                start
            )));
        }
        if !seen.insert(&entry.chunk_hash) {
            return Err(BluError::DecryptionFailed(format!(
                "blob ToC repeats chunk {}",
                entry.chunk_hash.dbg_short(12)
            )));
        }
        data_end = start + entry.stored_len as usize;
    }

    if data_end > toc_start {
        return Err(BluError::DecryptionFailed(format!(
            "blob data ends at {} but the ToC starts at {}",
            data_end, toc_start
        )));
    }
    Ok(data_end)
}

/// Verify invariant 12: the padding between the data extent and the ToC is
/// all zeroes.
///
/// Full-blob verification only. An O(1) chunk read and a tail-ToC-only
/// recovery never touch this gap.
pub fn validate_padding_zero(payload: &[u8], data_end: usize, toc_start: usize) -> Result<()> {
    if data_end > toc_start || toc_start > payload.len() {
        return Err(BluError::DecryptionFailed(format!(
            "padding range {}..{} is outside a {} byte payload",
            data_end,
            toc_start,
            payload.len()
        )));
    }
    if let Some(offset) = payload[data_end..toc_start]
        .iter()
        .position(|byte| *byte != 0)
    {
        return Err(BluError::DecryptionFailed(format!(
            "blob padding byte at {} is non-zero",
            data_end + offset
        )));
    }
    Ok(())
}

/// Compress one chunk, or leave it raw when compression does not pay.
///
/// Returns the stored payload bytes and the codec the ToC must record.
pub fn compress_chunk(raw: &[u8]) -> Result<(Vec<u8>, ChunkCodec)> {
    if raw.is_empty() {
        return Err(BluError::EncryptionFailed(
            "refusing to store an empty chunk".into(),
        ));
    }
    if raw.len() > MAX_CHUNK_SIZE {
        return Err(BluError::EncryptionFailed(format!(
            "chunk is {} bytes (limit {})",
            raw.len(),
            MAX_CHUNK_SIZE
        )));
    }

    let compressed = zstd::bulk::compress(raw, ZSTD_LEVEL).map_err(|e| {
        BluError::EncryptionFailed(format!("compressing a {} byte chunk: {}", raw.len(), e))
    })?;
    if compressed.len() < raw.len() && compressed.len() <= MAX_STORED_CHUNK_BYTES {
        Ok((compressed, ChunkCodec::Zstd))
    } else {
        Ok((raw.to_vec(), ChunkCodec::Raw))
    }
}

/// Decode one stored chunk payload into verified plaintext.
///
/// Dispatches strictly on `entry.codec`, bounds zstd output to `raw_len`,
/// and checks the plaintext multihash before returning anything.
pub fn decode_chunk_payload(entry: &TocEntry, stored: &[u8]) -> Result<Vec<u8>> {
    let raw_len = entry.raw_len as usize;
    if raw_len == 0 || raw_len > MAX_CHUNK_SIZE {
        return Err(BluError::DecryptionFailed(format!(
            "chunk raw_len {} is outside 1..={}",
            entry.raw_len, MAX_CHUNK_SIZE
        )));
    }
    if stored.len() != entry.stored_len as usize {
        return Err(BluError::DecryptionFailed(format!(
            "chunk stored payload is {} bytes but the ToC says {}",
            stored.len(),
            entry.stored_len
        )));
    }

    let plaintext = match ChunkCodec::from_u8(entry.codec)? {
        ChunkCodec::Raw => {
            if entry.stored_len != entry.raw_len {
                return Err(BluError::DecryptionFailed(format!(
                    "raw chunk has stored_len {} but raw_len {}",
                    entry.stored_len, entry.raw_len
                )));
            }
            stored.to_vec()
        }
        ChunkCodec::Zstd => zstd_decode_exact(stored, raw_len)?,
    };

    let actual = Hash::from(hash::multihash(&plaintext).to_bytes());
    if actual != entry.chunk_hash {
        return Err(BluError::DecryptionFailed(format!(
            "chunk hash mismatch: ToC says {}, plaintext hashes to {}",
            entry.chunk_hash.dbg_short(12),
            actual.dbg_short(12)
        )));
    }
    Ok(plaintext)
}

/// Decode exactly one zstd frame into exactly `raw_len` bytes.
///
/// The output buffer is a fixed-capacity `Vec` that is never grown, so a
/// frame that wants to emit more than `raw_len` bytes fails on the first
/// decode step instead of allocating. Truncated frames, trailing bytes,
/// and a second concatenated frame are all rejected.
fn zstd_decode_exact(stored: &[u8], raw_len: usize) -> Result<Vec<u8>> {
    use zstd::stream::raw::{DParameter, Decoder, InBuffer, Operation, OutBuffer};

    let map_err =
        |e: io::Error| BluError::DecryptionFailed(format!("zstd decode of a stored chunk: {}", e));

    let mut decoder = Decoder::new().map_err(map_err)?;
    decoder
        .set_parameter(DParameter::WindowLogMax(ZSTD_WINDOW_LOG_MAX))
        .map_err(map_err)?;

    let mut input = InBuffer::around(stored);
    let mut out: Vec<u8> = Vec::with_capacity(raw_len + 1);

    loop {
        let written = out.len();
        let remaining = {
            let mut output = OutBuffer::around_pos(&mut out, written);
            decoder.run(&mut input, &mut output).map_err(map_err)?
        };

        if out.len() > raw_len {
            return Err(BluError::DecryptionFailed(format!(
                "zstd frame emits more than the declared {} bytes",
                raw_len
            )));
        }

        if remaining == 0 {
            if input.pos() != stored.len() {
                return Err(BluError::DecryptionFailed(format!(
                    "zstd frame ends with {} unconsumed trailing byte(s)",
                    stored.len() - input.pos()
                )));
            }
            break;
        }
        if input.pos() == stored.len() {
            return Err(BluError::DecryptionFailed(format!(
                "zstd frame is truncated: it wants {} more byte(s) after {} output bytes",
                remaining,
                out.len()
            )));
        }
    }

    if out.len() != raw_len {
        return Err(BluError::DecryptionFailed(format!(
            "zstd frame decoded {} bytes but the ToC says {}",
            out.len(),
            raw_len
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod test {
    use super::*;

    fn h(label: &str) -> Hash {
        Hash::from(hash::multihash(label.as_bytes()).to_bytes())
    }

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

    fn fake_wrapped_dek() -> Vec<u8> {
        vec![0xAA; 60]
    }

    /// An entry whose three integers all need a 4-byte CBOR payload, so it
    /// is the exact worst case for encoded size.
    fn worst_case_entry() -> TocEntry {
        TocEntry {
            chunk_hash: h("worst-case-chunk"),
            payload_offset: 0x0010_0000,
            stored_len: 0x0010_0001,
            raw_len: 0x0010_0002,
            codec: ChunkCodec::Zstd.to_u8(),
        }
    }

    fn valid_entry(offset: u32, len: u32, label: &str) -> TocEntry {
        TocEntry {
            chunk_hash: h(label),
            payload_offset: offset,
            stored_len: len,
            raw_len: len,
            codec: ChunkCodec::Raw.to_u8(),
        }
    }

    #[test]
    fn worst_case_entry_encodes_to_53_bytes() {
        let entry = worst_case_entry();
        let mut encoded = Vec::new();
        ciborium::into_writer(&entry, &mut encoded).unwrap();

        assert_eq!(encoded.len(), TOC_ENTRY_MAX_BYTES);
        assert_eq!(encoded.len(), 53);
        // 5-element array, then a 34-byte bstr: 0x58 0x22.
        assert_eq!(encoded[0], 0x85);
        assert_eq!(&encoded[1..3], &[0x58, 0x22]);

        // Inside a one-entry ToC the outer overhead is 3 bytes.
        let toc = BlobToc::new(vec![entry]);
        let encoded = encode_toc(&toc).unwrap();
        assert_eq!(encoded.len(), 3 + TOC_ENTRY_MAX_BYTES);
        assert_eq!(encoded[0], 0x82);
        assert_eq!(encoded[1], 0x01);
        assert_eq!(encoded[2], 0x81);
    }

    #[test]
    fn max_entries_encode_to_868_357_bytes() {
        let entries: Vec<TocEntry> = (0..MAX_CHUNKS_PER_BLOB)
            .map(|_| worst_case_entry())
            .collect();
        let toc = BlobToc::new(entries);
        let encoded = encode_toc(&toc).unwrap();

        assert_eq!(max_toc_encoded_bytes(MAX_CHUNKS_PER_BLOB), 868_357);
        assert_eq!(encoded.len(), 868_357);
        assert!(
            encoded.len() <= MAX_TOC_BYTES,
            "a legal ToC can never exceed the 1 MiB bound"
        );
    }

    #[test]
    fn toc_round_trips_through_cbor() {
        let toc = BlobToc::new(vec![
            valid_entry(0, 100, "a"),
            valid_entry(100, 200, "b"),
            worst_case_entry(),
        ]);
        let encoded = encode_toc(&toc).unwrap();
        let decoded = decode_toc(&encoded).unwrap();
        assert_eq!(decoded, toc);
    }

    #[test]
    fn decode_toc_rejects_trailing_bytes() {
        let mut encoded = encode_toc(&BlobToc::new(vec![valid_entry(0, 10, "a")])).unwrap();
        encoded.push(0x00);
        let err = decode_toc(&encoded).unwrap_err();
        assert!(
            err.to_string().contains("trailing"),
            "expected a trailing-bytes error, got: {err}"
        );
    }

    #[test]
    fn decode_toc_rejects_chunk_hash_as_integer_array() {
        // A chunk_hash encoded as a 34-element array of integers must be
        // refused: the wire form is a bstr, not a seq.
        let ints: Vec<ciborium::Value> = (0..MULTIHASH_BYTES as u64)
            .map(|i| ciborium::Value::Integer(i.into()))
            .collect();
        let entry = ciborium_array(vec![
            ciborium::Value::Array(ints),
            ciborium::Value::Integer(0u64.into()),
            ciborium::Value::Integer(10u64.into()),
            ciborium::Value::Integer(10u64.into()),
            ciborium::Value::Integer(0u64.into()),
        ]);
        let toc = ciborium_array(vec![
            ciborium::Value::Integer(1u64.into()),
            ciborium::Value::Array(vec![entry]),
        ]);
        let mut encoded = Vec::new();
        ciborium::into_writer(&toc, &mut encoded).unwrap();
        assert!(decode_toc(&encoded).is_err());
    }

    fn ciborium_array(values: Vec<ciborium::Value>) -> ciborium::Value {
        ciborium::Value::Array(values)
    }

    #[test]
    fn decode_toc_rejects_a_six_element_entry_array() {
        // A fifth-and-a-bit entry: the 6th element is a nested 5-element
        // array, so nothing about the first five fields looks wrong.
        let entry = ciborium_array(vec![
            ciborium::Value::Bytes(h("six-element-entry").to_bytes()),
            ciborium::Value::Integer(0u64.into()),
            ciborium::Value::Integer(10u64.into()),
            ciborium::Value::Integer(10u64.into()),
            ciborium::Value::Integer(0u64.into()),
            ciborium_array(vec![
                ciborium::Value::Integer(1u64.into()),
                ciborium::Value::Integer(2u64.into()),
                ciborium::Value::Integer(3u64.into()),
                ciborium::Value::Integer(4u64.into()),
                ciborium::Value::Integer(5u64.into()),
            ]),
        ]);
        let toc = ciborium_array(vec![
            ciborium::Value::Integer(1u64.into()),
            ciborium_array(vec![entry]),
        ]);
        let mut encoded = Vec::new();
        ciborium::into_writer(&toc, &mut encoded).unwrap();

        let err = decode_toc(&encoded).unwrap_err().to_string();
        assert!(
            err.contains("exactly 5 elements"),
            "expected a six-element refusal, got: {err}"
        );
    }

    #[test]
    fn decode_toc_rejects_a_three_element_toc_array() {
        let toc = ciborium_array(vec![
            ciborium::Value::Integer(1u64.into()),
            ciborium_array(Vec::new()),
            ciborium::Value::Integer(0u64.into()),
        ]);
        let mut encoded = Vec::new();
        ciborium::into_writer(&toc, &mut encoded).unwrap();

        let err = decode_toc(&encoded).unwrap_err().to_string();
        assert!(
            err.contains("exactly 2 elements"),
            "expected a three-element refusal, got: {err}"
        );
    }

    fn footer(toc_len: usize) -> [u8; TOC_FOOTER_SIZE] {
        let mut footer = [0u8; TOC_FOOTER_SIZE];
        footer[0..4].copy_from_slice(&(toc_len as u32).to_le_bytes());
        footer[4..8].copy_from_slice(&TOC_MAGIC);
        footer
    }

    #[test]
    fn parse_toc_footer_accepts_a_bounded_length() {
        let payload_len = payload_size(16);
        assert_eq!(parse_toc_footer(&footer(100), payload_len).unwrap(), 100);
        assert_eq!(parse_toc_footer(&footer(0), payload_len).unwrap(), 0);
        let max = payload_len - TOC_FOOTER_SIZE;
        assert_eq!(parse_toc_footer(&footer(max), payload_len).unwrap(), max);
    }

    #[test]
    fn parse_toc_footer_rejects_bad_magic() {
        let mut bytes = footer(10);
        bytes[4] = b'X';
        assert!(parse_toc_footer(&bytes, payload_size(16)).is_err());
    }

    #[test]
    fn parse_toc_footer_rejects_oversized_toc_len() {
        let payload_len = payload_size(256);
        let err = parse_toc_footer(&footer(MAX_TOC_BYTES + 1), payload_len).unwrap_err();
        assert!(
            err.to_string().contains("exceeds"),
            "expected the ToC length bound to fire, got: {err}"
        );
    }

    #[test]
    fn parse_toc_footer_rejects_toc_longer_than_payload() {
        // 1 MiB payload with a ToC that would start before byte 0.
        let payload_len = payload_size(16);
        let err = parse_toc_footer(&footer(payload_len), payload_len).unwrap_err();
        assert!(
            err.to_string().contains("does not fit"),
            "expected the payload bound to fire, got: {err}"
        );
    }

    #[test]
    fn validate_toc_accepts_a_dense_blob() {
        let payload_len = payload_size(16);
        let toc_len = 200;
        let toc = BlobToc::new(vec![
            valid_entry(0, 1000, "a"),
            valid_entry(1000, 2000, "b"),
        ]);
        let data_end = validate_toc(&toc, payload_len, toc_len).unwrap();
        assert_eq!(data_end, 3000);
    }

    #[test]
    fn validate_toc_rejects_wrong_version() {
        let mut toc = BlobToc::new(vec![valid_entry(0, 10, "a")]);
        toc.version = 2;
        assert!(validate_toc(&toc, payload_size(16), 100).is_err());
    }

    #[test]
    fn validate_toc_rejects_too_many_entries() {
        let entries = (0..=MAX_CHUNKS_PER_BLOB)
            .map(|i| valid_entry((i * 10) as u32, 10, &format!("chunk-{i}")))
            .collect();
        let toc = BlobToc::new(entries);
        let payload_len = payload_size(256);
        let toc_len = MAX_TOC_BYTES;
        assert!(validate_toc(&toc, payload_len, toc_len).is_err());
    }

    #[test]
    fn validate_toc_rejects_overlapping_entries() {
        let toc = BlobToc::new(vec![valid_entry(0, 1000, "a"), valid_entry(500, 100, "b")]);
        let err = validate_toc(&toc, payload_size(16), 100).unwrap_err();
        assert!(
            err.to_string().contains("overlap"),
            "expected an overlap error, got: {err}"
        );
    }

    #[test]
    fn validate_toc_rejects_duplicate_chunk_hash() {
        let toc = BlobToc::new(vec![
            valid_entry(0, 100, "same"),
            valid_entry(100, 100, "same"),
        ]);
        let err = validate_toc(&toc, payload_size(16), 100).unwrap_err();
        assert!(
            err.to_string().contains("repeats"),
            "expected a duplicate error, got: {err}"
        );
    }

    #[test]
    fn validate_toc_rejects_data_running_into_the_toc() {
        let payload_len = payload_size(16);
        let toc_len = payload_len / 2;
        let toc = BlobToc::new(vec![valid_entry(0, payload_len as u32, "a")]);
        let err = validate_toc(&toc, payload_len, toc_len).unwrap_err();
        assert!(
            err.to_string().contains("ToC starts at"),
            "expected a data-extent error, got: {err}"
        );
    }

    #[test]
    fn validate_toc_entry_rejects_bad_codec() {
        let mut entry = valid_entry(0, 100, "a");
        entry.codec = 0x02;
        assert!(validate_toc_entry(&entry, payload_size(16)).is_err());
    }

    #[test]
    fn validate_toc_entry_rejects_raw_length_mismatch() {
        let mut entry = valid_entry(0, 100, "a");
        entry.raw_len = 99;
        assert!(validate_toc_entry(&entry, payload_size(16)).is_err());
    }

    #[test]
    fn validate_toc_entry_rejects_zero_and_oversized_lengths() {
        let mut entry = valid_entry(0, 0, "a");
        assert!(validate_toc_entry(&entry, payload_size(16)).is_err());

        entry = valid_entry(0, 100, "b");
        entry.raw_len = 0;
        assert!(validate_toc_entry(&entry, payload_size(16)).is_err());

        entry = valid_entry(0, 100, "c");
        entry.raw_len = MAX_CHUNK_SIZE as u32 + 1;
        entry.codec = ChunkCodec::Zstd.to_u8();
        assert!(validate_toc_entry(&entry, payload_size(16)).is_err());

        entry = valid_entry(0, MAX_STORED_CHUNK_BYTES as u32, "d");
        assert!(validate_toc_entry(&entry, payload_size(16)).is_err());

        entry = valid_entry(0, MAX_STORED_CHUNK_BYTES as u32 + 1, "e");
        assert!(validate_toc_entry(&entry, payload_size(16)).is_err());
    }

    #[test]
    fn validate_toc_entry_rejects_short_chunk_hash() {
        let mut entry = valid_entry(0, 100, "a");
        entry.chunk_hash = Hash::from(vec![0x1e; 33]);
        assert!(validate_toc_entry(&entry, payload_size(16)).is_err());
    }

    #[test]
    fn validate_toc_entry_rejects_extent_past_payload() {
        let payload_len = payload_size(16);
        let entry = valid_entry(payload_len as u32 - 10, 100, "a");
        assert!(validate_toc_entry(&entry, payload_len).is_err());
    }

    #[test]
    fn validate_padding_zero_accepts_zero_padding() {
        let payload = vec![0u8; 1000];
        validate_padding_zero(&payload, 400, 900).unwrap();
        validate_padding_zero(&payload, 900, 900).unwrap();
    }

    #[test]
    fn validate_padding_zero_rejects_a_nonzero_padding_byte() {
        let mut payload = vec![0u8; 1000];
        payload[700] = 0x01;
        let err = validate_padding_zero(&payload, 400, 900).unwrap_err();
        assert!(
            err.to_string().contains("non-zero"),
            "expected a padding error, got: {err}"
        );
    }

    #[test]
    fn header_round_trips() {
        let wrapped_dek = fake_wrapped_dek();
        let mut buf = Vec::new();
        write_header(&mut buf, 7, &wrapped_dek, SEGMENT_SIZE, 16).unwrap();
        assert_eq!(buf.len(), header_size(wrapped_dek.len()));
        assert_eq!(peek_version(&buf), Some(FORMAT_VERSION_V4));

        let (header, offset) = read_header(&buf).unwrap();
        assert_eq!(offset, header_size(wrapped_dek.len()));
        assert_eq!(header.kek_version, 7);
        assert_eq!(header.wrapped_dek, wrapped_dek);
        assert_eq!(header.segment_size, SEGMENT_SIZE);
        assert_eq!(header.segment_count, 16);
        assert_eq!(header.header_size(), offset);
        header.validate().unwrap();
        assert_eq!(
            header.segment_aad(),
            SegmentAad {
                format_version: FORMAT_VERSION_V4,
                segment_size: SEGMENT_SIZE,
                segment_count: 16,
            }
        );
    }

    #[test]
    fn read_header_refuses_pre_v4_blobs() {
        for version in [2u16, 3] {
            let mut data = Vec::new();
            data.extend_from_slice(&MAGIC_BLOB);
            data.extend_from_slice(&version.to_le_bytes());
            data.extend_from_slice(&[0u8; 40]);
            let err = read_header(&data).unwrap_err().to_string();
            assert!(
                err.contains("pre-v4"),
                "expected a pre-v4 refusal, got: {err}"
            );
        }
    }

    #[test]
    fn read_header_rejects_wrong_magic() {
        let mut data = Vec::new();
        data.extend_from_slice(&crate::v2format::MAGIC_INDEX);
        data.extend_from_slice(&FORMAT_VERSION_V4.to_le_bytes());
        data.extend_from_slice(&[0u8; 40]);
        assert!(read_header(&data).is_err());
    }

    #[test]
    fn read_header_rejects_short_and_truncated_input() {
        assert!(read_header(&[0u8; 8]).is_err());

        let mut data = Vec::new();
        data.extend_from_slice(&MAGIC_BLOB);
        data.extend_from_slice(&FORMAT_VERSION_V4.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&60u32.to_le_bytes());
        data.extend_from_slice(&[0u8; 10]);
        assert!(read_header(&data).is_err());
    }

    #[test]
    fn write_header_rejects_out_of_contract_geometry() {
        let wrapped_dek = fake_wrapped_dek();
        let mut buf = Vec::new();
        assert!(write_header(&mut buf, 0, &wrapped_dek, 65_536, 8).is_err());
        assert!(write_header(&mut buf, 0, &wrapped_dek, 32_768, 16).is_err());
        assert!(buf.is_empty(), "a rejected header writes no bytes");
    }

    #[test]
    fn read_header_rejects_oversized_wrapped_dek() {
        let mut data = Vec::new();
        data.extend_from_slice(&MAGIC_BLOB);
        data.extend_from_slice(&FORMAT_VERSION_V4.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&(MAX_WRAPPED_DEK_BYTES as u32 + 1).to_le_bytes());
        data.extend_from_slice(&vec![0u8; MAX_WRAPPED_DEK_BYTES + 1]);
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        assert!(read_header(&data).is_err());
    }

    #[test]
    fn size_math_matches_the_ladder_table() {
        assert_eq!(header_size(60), 80);
        assert_eq!(ON_DISK_SEGMENT_SIZE, 65_552);
        assert_eq!(segments_size(16), 16 * 65_552);
        assert_eq!(payload_size(256), 16_777_216);
        assert_eq!(total_size(60, 16), 1_048_912);
        assert_eq!(total_size(60, 32), 2_097_744);
        assert_eq!(total_size(60, 64), 4_195_408);
        assert_eq!(total_size(60, 128), 8_390_736);
        assert_eq!(total_size(60, 256), 16_781_392);
    }

    #[test]
    fn select_rung_picks_the_smallest_fitting_rung() {
        assert_eq!(select_rung(0).unwrap(), 16);
        assert_eq!(select_rung(1).unwrap(), 16);
        assert_eq!(select_rung(payload_size(16)).unwrap(), 16);
        assert_eq!(select_rung(payload_size(16) + 1).unwrap(), 32);
        assert_eq!(select_rung(payload_size(64) + 1).unwrap(), 128);
        assert_eq!(select_rung(payload_size(256)).unwrap(), 256);
        assert!(select_rung(payload_size(256) + 1).is_err());
    }

    #[test]
    fn ladder_membership_is_exact() {
        for count in LADDER_SEGMENT_COUNTS {
            assert!(is_valid_ladder_count(count));
        }
        for count in [0u32, 1, 8, 15, 17, 192, 255, 257, 512] {
            assert!(!is_valid_ladder_count(count), "{count} must not be legal");
        }
    }

    #[test]
    fn peek_version_reads_blob_and_index_magics() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&MAGIC_BLOB);
        blob.extend_from_slice(&FORMAT_VERSION_V4.to_le_bytes());
        assert_eq!(peek_version(&blob), Some(FORMAT_VERSION_V4));

        let mut index = Vec::new();
        index.extend_from_slice(&crate::v2format::MAGIC_INDEX);
        index.extend_from_slice(&2u16.to_le_bytes());
        assert_eq!(peek_version(&index), Some(2));

        assert_eq!(peek_version(&[0x42, 0x4C]), None);
        assert_eq!(peek_version(b"XXXX\x04\x00"), None);
    }

    #[test]
    fn compress_chunk_picks_zstd_only_when_it_pays() {
        let compressible = vec![b'a'; SEGMENT_SIZE_USIZE];
        let (stored, codec) = compress_chunk(&compressible).unwrap();
        assert_eq!(codec, ChunkCodec::Zstd);
        assert!(stored.len() < compressible.len());
        assert!(stored.len() <= MAX_STORED_CHUNK_BYTES);

        let incompressible = pseudo_random(0x51ee, SEGMENT_SIZE_USIZE);
        let (stored, codec) = compress_chunk(&incompressible).unwrap();
        assert_eq!(codec, ChunkCodec::Raw);
        assert_eq!(stored, incompressible);
    }

    #[test]
    fn compress_chunk_rejects_empty_and_oversized_input() {
        assert!(compress_chunk(&[]).is_err());
        assert!(compress_chunk(&vec![0u8; MAX_CHUNK_SIZE + 1]).is_err());
    }

    #[test]
    fn decode_chunk_payload_round_trips_both_codecs() {
        for raw in [vec![b'z'; 40_000], pseudo_random(0x9e37, 40_000)] {
            let (stored, codec) = compress_chunk(&raw).unwrap();
            let entry = TocEntry {
                chunk_hash: Hash::from(hash::multihash(&raw).to_bytes()),
                payload_offset: 0,
                stored_len: stored.len() as u32,
                raw_len: raw.len() as u32,
                codec: codec.to_u8(),
            };
            let decoded = decode_chunk_payload(&entry, &stored).unwrap();
            assert_eq!(decoded, raw);
        }
    }

    #[test]
    fn decode_chunk_payload_rejects_a_zip_bomb_without_growing() {
        // A frame that expands to 8 MiB while the ToC claims 1 KiB.
        let bomb = vec![0u8; 8 * 1024 * 1024];
        let stored = zstd::bulk::compress(&bomb, ZSTD_LEVEL).unwrap();
        let entry = TocEntry {
            chunk_hash: h("bomb"),
            payload_offset: 0,
            stored_len: stored.len() as u32,
            raw_len: 1024,
            codec: ChunkCodec::Zstd.to_u8(),
        };

        let (result, stats) =
            crate::alloc_stats::count_allocations(|| decode_chunk_payload(&entry, &stored));
        let err = result.unwrap_err();
        assert!(
            err.to_string().contains("more than the declared"),
            "expected the output bound to fire, got: {err}"
        );
        assert!(
            stats.bytes_allocated < 4 * 1024 * 1024,
            "decoding a bomb must not allocate the expanded size ({} bytes in {} calls)",
            stats.bytes_allocated,
            stats.alloc_count
        );
    }

    #[test]
    fn decode_chunk_payload_rejects_a_truncated_frame() {
        let raw = pseudo_random(0x1234, 20_000);
        let stored = zstd::bulk::compress(&raw, ZSTD_LEVEL).unwrap();
        let truncated = stored[..stored.len() - 4].to_vec();
        let entry = TocEntry {
            chunk_hash: Hash::from(hash::multihash(&raw).to_bytes()),
            payload_offset: 0,
            stored_len: truncated.len() as u32,
            raw_len: raw.len() as u32,
            codec: ChunkCodec::Zstd.to_u8(),
        };
        assert!(decode_chunk_payload(&entry, &truncated).is_err());
    }

    #[test]
    fn decode_chunk_payload_rejects_a_second_concatenated_frame() {
        let raw = pseudo_random(0x5678, 8_000);
        let stored = zstd::bulk::compress(&raw, ZSTD_LEVEL).unwrap();
        let mut doubled = stored.clone();
        doubled.extend_from_slice(&stored);
        let entry = TocEntry {
            chunk_hash: Hash::from(hash::multihash(&raw).to_bytes()),
            payload_offset: 0,
            stored_len: doubled.len() as u32,
            raw_len: raw.len() as u32,
            codec: ChunkCodec::Zstd.to_u8(),
        };
        let err = decode_chunk_payload(&entry, &doubled).unwrap_err();
        assert!(
            err.to_string().contains("trailing"),
            "expected a trailing-bytes error, got: {err}"
        );
    }

    #[test]
    fn decode_chunk_payload_rejects_mismatched_metadata() {
        let raw = pseudo_random(0xabcd, 4_000);
        let stored = zstd::bulk::compress(&raw, ZSTD_LEVEL).unwrap();
        let entry = TocEntry {
            chunk_hash: Hash::from(hash::multihash(&raw).to_bytes()),
            payload_offset: 0,
            stored_len: stored.len() as u32,
            raw_len: raw.len() as u32,
            codec: ChunkCodec::Zstd.to_u8(),
        };
        decode_chunk_payload(&entry, &stored).unwrap();

        // Wrong raw_len.
        let mut wrong = entry.clone();
        wrong.raw_len = raw.len() as u32 - 1;
        assert!(decode_chunk_payload(&wrong, &stored).is_err());

        // Wrong stored_len.
        let mut wrong = entry.clone();
        wrong.stored_len = stored.len() as u32 + 1;
        assert!(decode_chunk_payload(&wrong, &stored).is_err());

        // Wrong codec.
        let mut wrong = entry.clone();
        wrong.codec = ChunkCodec::Raw.to_u8();
        assert!(decode_chunk_payload(&wrong, &stored).is_err());
        wrong.codec = 0x02;
        assert!(decode_chunk_payload(&wrong, &stored).is_err());

        // Wrong chunk hash.
        let mut wrong = entry;
        wrong.chunk_hash = h("some-other-chunk");
        let err = decode_chunk_payload(&wrong, &stored).unwrap_err();
        assert!(
            err.to_string().contains("hash mismatch"),
            "expected a hash mismatch, got: {err}"
        );
    }

    #[test]
    fn decode_chunk_payload_rejects_zero_raw_len() {
        let stored = vec![0u8; 10];
        let entry = TocEntry {
            chunk_hash: h("zero"),
            payload_offset: 0,
            stored_len: 10,
            raw_len: 0,
            codec: ChunkCodec::Zstd.to_u8(),
        };
        assert!(decode_chunk_payload(&entry, &stored).is_err());
    }
}
