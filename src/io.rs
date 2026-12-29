use crate::dek_provider::DekProvider;
use crate::error::BluError;
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use tempfile::Builder;

/// Write `data` to `path` atomically.
///
/// Parent directories are created when missing. The bytes go to a
/// `.blu-tmp-*` temporary file in the destination directory, are flushed
/// to disk with `sync_all`, and then renamed onto `path`. A reader either
/// sees the old file or the complete new one, never a partial write, and
/// a hard power-off leaves the original file intact. The temporary file
/// is removed automatically on any failure before the rename.
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<(), BluError> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent)?;

    let mut file = Builder::new().prefix(".blu-tmp-").tempfile_in(parent)?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| BluError::Io(e.error))?;
    Ok(())
}

/// Async wrapper around [`atomic_write`].
///
/// The rename and fsync are blocking syscalls, so the work runs on
/// `tokio`'s blocking pool instead of a runtime worker thread.
pub async fn atomic_write_async(path: PathBuf, data: Vec<u8>) -> Result<(), BluError> {
    tokio::task::spawn_blocking(move || atomic_write(&path, &data))
        .await
        .map_err(|e| BluError::Internal(format!("atomic write task failed: {}", e)))?
}

/// Trait for types that can be serialized, compressed, encrypted, and
/// written to a stream (and the reverse for reading).
pub trait EncryptedSerializable {
    /// Serialize, compress, encrypt, and write to the given stream.
    fn write<W: io::Write>(&self, stream: W, keys: &DekProvider) -> Result<(), BluError>;
    /// Read, decrypt, decompress, and deserialize from the given stream.
    fn read<R: io::Read>(stream: R, keys: &DekProvider) -> Result<Self, BluError>
    where
        Self: Sized;
    /// Deserialize from raw (unencrypted, uncompressed) bytes.
    fn deserialize_bytes(data: &[u8]) -> Result<Self, BluError>
    where
        Self: Sized;
    /// Serialize to raw (unencrypted, uncompressed) bytes.
    fn serialize_bytes(&self) -> Result<Vec<u8>, BluError>;
}

/// Macro to generate the standard `EncryptedSerializable` implementation
/// for a type that derives `Serialize` and `Deserialize`.
macro_rules! gen_std_enc_serde {
    ($struct_name:ident) => {
        impl crate::io::EncryptedSerializable for $struct_name {
            fn write<W: io::Write>(
                &self,
                mut stream: W,
                keys: &crate::dek_provider::DekProvider,
            ) -> Result<(), crate::error::BluError> {
                let serialized = self.serialize_bytes()?;
                let compressed = compress(&serialized)?;
                let encrypted = crate::dek_provider::encrypt_envelope(
                    &compressed,
                    crate::v2format::FileType::Index,
                    keys,
                )?;
                let _ = stream.write_all(&encrypted);
                Ok(())
            }

            fn deserialize_bytes(data: &[u8]) -> Result<Self, crate::error::BluError> {
                let decoded: Self = ciborium::from_reader(data)
                    .map_err(|e| crate::error::BluError::DeserializationError(e.to_string()))?;
                Ok(decoded)
            }

            fn serialize_bytes(&self) -> Result<Vec<u8>, crate::error::BluError> {
                let mut buf = Vec::new();
                ciborium::into_writer(&self, &mut buf)
                    .map_err(|e| crate::error::BluError::SerializationError(e.to_string()))?;
                Ok(buf)
            }

            fn read<R: io::Read>(
                mut stream: R,
                keys: &crate::dek_provider::DekProvider,
            ) -> Result<Self, crate::error::BluError> {
                let mut encrypted = Vec::new();
                let _ = stream.read_to_end(&mut encrypted)?;
                let compressed = crate::dek_provider::decrypt_envelope(&encrypted, keys)?;
                let serialized = decompress(&compressed)?;
                Self::deserialize_bytes(&serialized)
            }
        }
    };
}

pub(crate) use gen_std_enc_serde;

/// Position is the offset and size of a chunk of data within a bigger data
/// block.
#[derive(Debug, PartialEq, Serialize, Deserialize, Clone, Eq)]
pub struct Position {
    /// Offset is where to start reading
    pub offset: usize,
    /// Size is how many bytes to read
    pub size: usize,
}

#[cfg(test)]
mod test {
    use super::{atomic_write, atomic_write_async};
    use std::path::Path;
    use tempfile::tempdir;

    /// Panic if any atomic-write temp file survived in `dir`.
    fn assert_no_temp_files(dir: &Path) {
        let leftovers: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".blu-tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left in {}: {:?}",
            dir.display(),
            leftovers
        );
    }

    #[test]
    fn atomic_write_creates_parent_dirs_and_writes_bytes() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nested/deeper/index.bin");

        atomic_write(&path, b"first bytes").unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"first bytes");
        assert_no_temp_files(path.parent().unwrap());
    }

    #[test]
    fn atomic_write_overwrites_existing_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("index.bin");
        std::fs::write(&path, b"stale content that is longer").unwrap();

        atomic_write(&path, b"fresh").unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"fresh");
        assert_no_temp_files(dir.path());
    }

    #[tokio::test]
    async fn atomic_write_async_creates_parent_dirs_and_writes_bytes() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nested/index.bin");

        atomic_write_async(path.clone(), b"async bytes".to_vec())
            .await
            .unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"async bytes");
        assert_no_temp_files(path.parent().unwrap());
    }

    #[tokio::test]
    async fn atomic_write_async_overwrites_existing_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("index.bin");
        std::fs::write(&path, b"stale").unwrap();

        atomic_write_async(path.clone(), b"fresh async".to_vec())
            .await
            .unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"fresh async");
        assert_no_temp_files(dir.path());
    }
}
