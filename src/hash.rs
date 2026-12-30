use multihash::Multihash;
use serde::{Deserialize, Serialize};

// See:
// https://github.com/multiformats/multicodec/blob/master/table.csv
pub(crate) const BLAKE3_256: u64 = 0x1e;

/// Returns a Blake3-256 multihash of the given data.
///
/// Content addressing uses Blake3-256 by design; the algorithm is fixed
/// and not configurable.
pub fn multihash(data: &[u8]) -> Multihash<64> {
    let digest = blake3::hash(data);

    Multihash::wrap(BLAKE3_256, digest.as_bytes()).unwrap()
}

/// Hash is a Vec<u8> type alias with syntactic sugar to allow easier debugging
/// as a hex string.
#[derive(Serialize, Deserialize, PartialEq, Clone, Hash, Eq, Ord, PartialOrd)]
pub struct Hash(Vec<u8>);
impl std::fmt::Debug for Hash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // use multihash lib to properly separate multihash header code and size
        // (do not make assumptions about removing X number of bytes)
        //
        // TODO: re-implement how we store the multihash in the Hash type, or
        // just alias to MultiHash w/some syntactic sugar methods
        match Multihash::<64>::from_bytes(&self.0) {
            Ok(mh) => write!(
                f,
                "Hash {{ code: {}, digest: {} }}",
                mh.code(),
                hex::encode(mh.digest())
            ),
            Err(_) => write!(f, "Hash {{ raw: {} }}", hex::encode(&self.0)),
        }
    }
}

impl std::fmt::Display for Hash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let _ = write!(f, "{}", hex::encode(&self.0));
        Ok(())
    }
}

impl From<Vec<u8>> for Hash {
    fn from(vec: Vec<u8>) -> Self {
        Self(vec)
    }
}

impl From<&[u8]> for Hash {
    fn from(slice: &[u8]) -> Self {
        Self(slice.to_owned())
    }
}

impl From<&str> for Hash {
    fn from(str_ref: &str) -> Self {
        Self(hex::decode(str_ref).unwrap())
    }
}

impl Hash {
    /// Returns the bytes which constitute the multihash.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    /// Borrows the raw multihash bytes without copying.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Whether this value is exactly one Blake3-256 multihash.
    ///
    /// The catalog wire format accepts only 34-byte Blake3-256
    /// multihashes, so every decoded hash is checked with this before it
    /// can become catalog state.
    pub fn is_blake3_256(&self) -> bool {
        self.0.len() == 34
            && self.0[0] == BLAKE3_256 as u8
            && self.0[1] == 0x20
            && Multihash::<64>::from_bytes(&self.0).is_ok()
    }

    /// Return a short version of hash in hex
    pub fn dbg_short(&self, len: usize) -> String {
        match Multihash::<64>::from_bytes(&self.0) {
            Ok(mh) => hex::encode(mh.digest())
                .chars()
                .take(len)
                .collect::<String>(),
            Err(_) => hex::encode(&self.0).chars().take(len).collect::<String>(),
        }
    }
}

/// Incremental Blake3-256 multihash for streaming data that does not
/// fit comfortably in memory.
///
/// Feed data via [`StreamingHash::update`] as it arrives (over HTTP,
/// from a temp file, etc.), then call [`StreamingHash::finalize`] to
/// obtain the same `Hash` that [`multihash`] would produce for the
/// concatenated bytes. Used by the `blu serve` streaming PUT path so
/// the whole-file hash is computed without buffering the entire body.
pub struct StreamingHash {
    hasher: blake3::Hasher,
}

impl StreamingHash {
    /// Create a new empty incremental hasher.
    pub fn new() -> Self {
        Self {
            hasher: blake3::Hasher::new(),
        }
    }

    /// Feed a chunk of data into the running hash.
    pub fn update(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    /// Finalize the hash and return the multihash-encoded `Hash`,
    /// matching what [`multihash`] would return for the full
    /// concatenated input.
    pub fn finalize(self) -> Hash {
        let digest = self.hasher.finalize();
        let mh: Multihash<64> = Multihash::wrap(BLAKE3_256, digest.as_bytes()).unwrap();
        Hash::from(mh.to_bytes())
    }

    /// Finalize the hash and return the raw 32-byte Blake3-256 digest
    /// without the multihash envelope. Used where the caller needs the
    /// raw digest (e.g., part ETags in multipart upload).
    pub fn finalize_raw(self) -> Vec<u8> {
        self.hasher.finalize().as_bytes().to_vec()
    }
}

impl Default for StreamingHash {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn as_bytes_matches_to_bytes() {
        let hash = Hash::from(multihash(b"catalog fact").to_bytes());
        assert_eq!(hash.as_bytes(), hash.to_bytes().as_slice());
        assert_eq!(hash.as_bytes().len(), 34);
    }

    #[test]
    fn is_blake3_256_accepts_a_blake3_256_multihash() {
        assert!(Hash::from(multihash(b"payload").to_bytes()).is_blake3_256());
        assert!(StreamingHash::new().finalize().is_blake3_256());
    }

    #[test]
    fn is_blake3_256_rejects_wrong_length() {
        assert!(!Hash::from(vec![BLAKE3_256 as u8, 0x1e]).is_blake3_256());
        assert!(!Hash::from(vec![0u8; 33]).is_blake3_256());
        assert!(!Hash::from(vec![0u8; 35]).is_blake3_256());
        assert!(!Hash::from(Vec::new()).is_blake3_256());
    }

    #[test]
    fn is_blake3_256_rejects_wrong_code() {
        let sha2_256 = Multihash::<64>::wrap(0x12, &[0xAB; 32]).unwrap();
        assert!(!Hash::from(sha2_256.to_bytes()).is_blake3_256());
    }

    #[test]
    fn is_blake3_256_rejects_wrong_digest_length() {
        let short = Multihash::<64>::wrap(BLAKE3_256, &[0xCD; 31]).unwrap();
        assert!(!Hash::from(short.to_bytes()).is_blake3_256());
    }
}
