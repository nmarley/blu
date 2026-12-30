//! Local filesystem storage backend implementation.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};

use super::transport::Transport;
use crate::error::BluError;
use crate::hash::Hash;

/// Local storage backend for managing data on a local filesystem.
///
/// Tracks a cumulative count of read requests and the bytes they returned,
/// plus a count of metadata probes, as observability hooks. All counters
/// are shared across clones (they live behind `Arc`s), so a cloned backend
/// handed to a reader still reports through the original. They default to
/// zero and cost a single relaxed atomic add per operation.
///
/// Filesystem I/O methods run through the shared [`Transport`], so the
/// process-wide concurrency budget applies to local disk exactly as it does
/// to S3. Local failures are `Io` / `StorageFileNotFound`, which the
/// transport treats as non-retryable, so this adds no spurious retries.
/// The no-op archive methods ([`Local::restore_object`] and
/// [`Local::intelligent_tiering_summary`]) return without touching I/O or
/// the transport.
#[derive(Default, Debug, Clone)]
pub struct Local {
    datadir: PathBuf,
    bytes_read: Arc<AtomicU64>,
    read_calls: Arc<AtomicU64>,
    stat_calls: Arc<AtomicU64>,
    transport: Transport,
}

impl Local {
    /// Create a new Local storage backend with the given datadir and the
    /// default transport policy.
    pub fn new<P: AsRef<Path>>(datadir: P) -> Self {
        Self::with_transport(datadir, super::TransportConfig::default())
    }

    /// Create a Local storage backend with an explicit transport policy.
    pub fn with_transport<P: AsRef<Path>>(datadir: P, transport: super::TransportConfig) -> Self {
        Self {
            datadir: datadir.as_ref().to_path_buf(),
            bytes_read: Arc::new(AtomicU64::new(0)),
            read_calls: Arc::new(AtomicU64::new(0)),
            stat_calls: Arc::new(AtomicU64::new(0)),
            transport: Transport::new(transport),
        }
    }

    /// Transport policy (concurrency budget and retry settings) this
    /// backend applies to every operation.
    pub fn transport(&self) -> &Transport {
        &self.transport
    }

    /// Total bytes returned by `read_data`, `read_range`, and
    /// `read_from_path` on this backend (and its clones) since creation.
    /// Used to measure the v3 prefix-fetch win against a v2 whole-blob
    /// read.
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::Relaxed)
    }

    /// Number of `read_data` / `read_range` / `read_from_path` calls served
    /// on this backend (and its clones) since creation. Paired with
    /// [`Local::bytes_read`], this pins both the request count and the
    /// exact byte range of a read path under test.
    pub fn read_calls(&self) -> u64 {
        self.read_calls.load(Ordering::Relaxed)
    }

    /// Metadata probes (`exists` plus `stat_object`) on this backend
    /// (and its clones) since creation.
    pub fn stat_calls(&self) -> u64 {
        self.stat_calls.load(Ordering::Relaxed)
    }

    /// Absolute path of the on-disk data directory. Exposed so tests
    /// can resolve content-addressed blob paths and assert on
    /// filesystem metadata (e.g., that an overwrite did not
    /// delete-and-recreate an identical blob).
    pub fn datadir(&self) -> &Path {
        &self.datadir
    }

    /// Read the data blob at the given relative path from local disk.
    ///
    /// The path should be a relative content-addressed path (e.g.,
    /// `blobs/d/dd4/dd4ce/dd4ce38e...`). The backend prepends
    /// `self.datadir` to resolve the full filesystem path.
    pub async fn read_data(&self, path: &Path) -> Result<Vec<u8>, BluError> {
        self.transport
            .execute_bulk(|| self.read_data_once(path))
            .await
    }

    /// Read the data blob at `path`, reporting each retry first.
    pub async fn read_data_observed<H, HFut>(
        &self,
        path: &Path,
        mut on_retry: H,
    ) -> Result<Vec<u8>, BluError>
    where
        H: FnMut(usize, usize) -> HFut,
        HFut: std::future::Future<Output = ()>,
    {
        self.transport
            .execute_bulk_observed(
                || self.read_data_once(path),
                move |attempt, max_attempts, _err| on_retry(attempt, max_attempts),
            )
            .await
    }

    /// Read the byte range `[start, end)` (end exclusive) of the file
    /// at the given relative path.
    ///
    /// Seeks to `start` and reads up to `end - start` bytes. `end` is
    /// clamped to EOF by the underlying reader, so a window past the
    /// file length returns the available tail. A `start` past EOF
    /// yields an empty vector.
    pub async fn read_range(&self, path: &Path, start: u64, end: u64) -> Result<Vec<u8>, BluError> {
        if end <= start {
            return Ok(Vec::new());
        }
        self.transport
            .execute_bulk(|| self.read_range_once(path, start, end))
            .await
    }

    /// Read the byte range `[start, end)`, reporting each retry first.
    pub async fn read_range_observed<H, HFut>(
        &self,
        path: &Path,
        start: u64,
        end: u64,
        mut on_retry: H,
    ) -> Result<Vec<u8>, BluError>
    where
        H: FnMut(usize, usize) -> HFut,
        HFut: std::future::Future<Output = ()>,
    {
        if end <= start {
            return Ok(Vec::new());
        }
        self.transport
            .execute_bulk_observed(
                || self.read_range_once(path, start, end),
                move |attempt, max_attempts, _err| on_retry(attempt, max_attempts),
            )
            .await
    }

    /// Write data to a content-addressed path derived from the hash.
    ///
    /// Returns the relative content-addressed path (e.g.,
    /// `blobs/d/dd4/dd4ce/dd4ce38e...`), consistent with
    /// `AmazonS3::write_data`.
    ///
    /// Takes ownership of `data` and moves it straight into the writer, so
    /// a large blob is never copied. Local write failures are `Io` errors,
    /// which never heal on a retry, so the write is a single attempt that
    /// still counts against the shared concurrency budget.
    ///
    /// The write is atomic: a crash or power loss either leaves the
    /// previous blob (usually absent) or the complete new one.
    pub async fn write_data(&self, hash: &Hash, data: Vec<u8>) -> Result<PathBuf, BluError> {
        let hash_path = super::path_for(hash)?;
        let full_path = self.datadir.join(&hash_path);
        self.transport
            .execute_once(crate::io::atomic_write_async(full_path, data))
            .await?;
        Ok(hash_path)
    }

    /// Check if a blob exists at the given relative path.
    ///
    /// The path should be a relative content-addressed path. The backend
    /// prepends `self.datadir` to resolve the full filesystem path.
    pub async fn exists(&self, path: &Path) -> Result<bool, BluError> {
        self.transport
            .execute_metadata(|| self.exists_once(path))
            .await
    }

    /// Delete a blob at the given relative path.
    ///
    /// The path should be a relative content-addressed path. The backend
    /// prepends `self.datadir` to resolve the full filesystem path.
    pub async fn delete(&self, path: &Path) -> Result<(), BluError> {
        self.transport
            .execute_metadata(|| self.delete_once(path))
            .await
    }

    /// Write data to a known path in the backend (not hash-derived).
    ///
    /// The caller's slice is copied exactly once, because the atomic writer
    /// needs an owned buffer. Parent directories are created when missing,
    /// and the write is atomic: an interrupted write never leaves a
    /// truncated file at `path`.
    pub async fn write_to_path(&self, path: &Path, data: &[u8]) -> Result<(), BluError> {
        let full_path = self.datadir.join(path);
        self.transport
            .execute_once(crate::io::atomic_write_async(full_path, data.to_vec()))
            .await
    }

    /// Read data from a known path in the backend (not hash-derived).
    ///
    /// Counts against [`Local::read_calls`] and [`Local::bytes_read`]
    /// exactly like a blob read, so a catalog read is visible in the same
    /// observability counters. A missing file maps to
    /// [`BluError::StorageFileNotFound`] rather than a raw `Io` error.
    pub async fn read_from_path(&self, path: &Path) -> Result<Vec<u8>, BluError> {
        self.transport
            .execute_bulk(|| self.read_from_path_once(path))
            .await
    }

    /// List relative paths of content-addressed blob files under datadir.
    ///
    /// Walks only the `blobs/` subtree, so catalog material (`indexes/`,
    /// `keys/`) is never listed. Missing datadir or `blobs/` dir yields
    /// an empty list (not an error). Dot-prefixed entries are skipped so
    /// a `.blu-tmp-*` file left behind by a hard power-off is not
    /// mistaken for a blob.
    ///
    /// A directory walk of a large datadir is allowed to take as long as
    /// it needs, so this uses the uncapped bulk path rather than the
    /// metadata wall clock.
    pub async fn list_blob_paths(&self) -> Result<Vec<PathBuf>, BluError> {
        self.list_prefix(super::BLOB_PREFIX).await
    }

    /// List relative paths of files under `<prefix>/` in the datadir.
    ///
    /// Returned paths keep the `<prefix>/` component and are sorted
    /// ascending. A missing prefix yields an empty vector rather than an
    /// error, and dot-prefixed entries (such as `.blu-tmp-*` atomic-write
    /// leftovers) are skipped. The prefix is trimmed of leading and
    /// trailing `/`; an empty prefix or one containing `..` is rejected.
    ///
    /// Like [`Local::list_blob_paths`], the walk is allowed to take as
    /// long as it needs, so it uses the uncapped bulk path.
    pub async fn list_prefix(&self, prefix: &str) -> Result<Vec<PathBuf>, BluError> {
        self.transport
            .execute_bulk(|| self.list_prefix_once(prefix))
            .await
    }

    /// Delete the file at `path` when it exists.
    ///
    /// A missing file is success, which makes crash-resumed sweeps safe to
    /// rerun.
    pub async fn delete_if_exists(&self, path: &Path) -> Result<(), BluError> {
        self.transport
            .execute_metadata(|| self.delete_if_exists_once(path))
            .await
    }

    /// Local files are always immediately available.
    pub async fn stat_object(&self, path: &Path) -> Result<super::ObjectStat, BluError> {
        self.transport
            .execute_metadata(|| self.stat_object_once(path))
            .await
    }

    /// No-op: local objects are never archived.
    pub async fn restore_object(
        &self,
        _path: &Path,
        _prior: Option<&super::ObjectStat>,
        _opts: &super::RestoreOptions,
    ) -> Result<(), BluError> {
        Ok(())
    }

    /// No bucket configuration exists for local backends.
    pub async fn intelligent_tiering_summary(
        &self,
    ) -> Result<Option<super::ItConfigSummary>, BluError> {
        Ok(None)
    }

    async fn read_data_once(&self, path: &Path) -> Result<Vec<u8>, BluError> {
        let full_path = self.datadir.join(path);
        let data = tokio::fs::read(&full_path).await?;
        self.read_calls.fetch_add(1, Ordering::Relaxed);
        self.bytes_read
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        Ok(data)
    }

    async fn read_range_once(
        &self,
        path: &Path,
        start: u64,
        end: u64,
    ) -> Result<Vec<u8>, BluError> {
        let full_path = self.datadir.join(path);
        let mut file = tokio::fs::File::open(&full_path).await?;
        file.seek(SeekFrom::Start(start)).await?;

        let len = end.saturating_sub(start);
        let mut buf = Vec::new();
        file.take(len).read_to_end(&mut buf).await?;
        self.read_calls.fetch_add(1, Ordering::Relaxed);
        self.bytes_read
            .fetch_add(buf.len() as u64, Ordering::Relaxed);
        Ok(buf)
    }

    async fn exists_once(&self, path: &Path) -> Result<bool, BluError> {
        self.stat_calls.fetch_add(1, Ordering::Relaxed);
        let full_path = self.datadir.join(path);
        Ok(tokio::fs::try_exists(&full_path).await?)
    }

    async fn delete_once(&self, path: &Path) -> Result<(), BluError> {
        let full_path = self.datadir.join(path);
        tokio::fs::remove_file(&full_path).await?;
        Ok(())
    }

    async fn delete_if_exists_once(&self, path: &Path) -> Result<(), BluError> {
        let full_path = self.datadir.join(path);
        match tokio::fs::remove_file(&full_path).await {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(BluError::Io(err)),
        }
    }

    async fn read_from_path_once(&self, path: &Path) -> Result<Vec<u8>, BluError> {
        let full_path = self.datadir.join(path);
        let data = tokio::fs::read(&full_path).await.map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                BluError::StorageFileNotFound {
                    path: path.to_path_buf(),
                }
            } else {
                BluError::Io(err)
            }
        })?;
        self.read_calls.fetch_add(1, Ordering::Relaxed);
        self.bytes_read
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        Ok(data)
    }

    async fn list_prefix_once(&self, prefix: &str) -> Result<Vec<PathBuf>, BluError> {
        let datadir = self.datadir.clone();
        let prefix = prefix.to_string();
        tokio::task::spawn_blocking(move || list_prefix_sync(&datadir, &prefix))
            .await
            .map_err(|e| BluError::Internal(format!("list_prefix join: {}", e)))?
    }

    async fn stat_object_once(&self, path: &Path) -> Result<super::ObjectStat, BluError> {
        self.stat_calls.fetch_add(1, Ordering::Relaxed);
        let full_path = self.datadir.join(path);
        let meta = tokio::fs::metadata(&full_path).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                BluError::StorageFileNotFound {
                    path: path.to_path_buf(),
                }
            } else {
                BluError::Io(e)
            }
        })?;
        let last_modified_ms = meta
            .modified()
            .ok()
            .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok());
        Ok(super::ObjectStat {
            path: path.to_path_buf(),
            storage_class: None,
            archive_status: None,
            availability: super::ObjectAvailability::Available,
            restore_header: None,
            content_length: Some(meta.len()),
            last_modified_ms,
        })
    }
}

fn list_prefix_sync(datadir: &Path, prefix: &str) -> Result<Vec<PathBuf>, BluError> {
    let clean_prefix = super::clean_list_prefix(prefix)?;
    let root = datadir.join(&clean_prefix);
    if !root.exists() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|e| BluError::Internal(format!("read_dir {}: {}", dir.display(), e)))?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                BluError::Internal(format!("read_dir entry under {}: {}", dir.display(), e))
            })?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .map_err(|e| BluError::Internal(format!("file_type {}: {}", path.display(), e)))?;

            // Skip hidden entries (notably `.blu-tmp-*` atomic-write
            // leftovers from a hard power-off); they are never objects.
            if entry.file_name().to_string_lossy().starts_with('.') {
                continue;
            }

            if file_type.is_dir() {
                stack.push(path);
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            // Strip datadir (not the prefix root) so relative paths keep
            // their top-level component and match `path_for` output.
            let rel = path.strip_prefix(datadir).map_err(|e| {
                BluError::Internal(format!(
                    "strip_prefix {} from {}: {}",
                    datadir.display(),
                    path.display(),
                    e
                ))
            })?;
            out.push(rel.to_path_buf());
        }
    }
    out.sort();
    Ok(out)
}

#[cfg(test)]
mod test {
    use super::Local;
    use crate::error::BluError;
    use crate::hash::{multihash, Hash};
    use crate::storage::{BackendKind, TransportConfig};
    use std::path::{Path, PathBuf};
    use std::time::Duration;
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

    #[tokio::test]
    async fn write_data_overwrites_existing_blob_cleanly() {
        let dir = tempdir().unwrap();
        let backend = Local::new(dir.path());
        let hash = Hash::from(multihash(b"original").to_bytes());

        let rel = backend
            .write_data(&hash, b"original".to_vec())
            .await
            .unwrap();
        backend
            .write_data(&hash, b"replacement bytes".to_vec())
            .await
            .unwrap();

        assert_eq!(backend.read_data(&rel).await.unwrap(), b"replacement bytes");
        assert_no_temp_files(dir.path().join(&rel).parent().unwrap());
    }

    #[tokio::test]
    async fn write_to_path_overwrites_existing_file_cleanly() {
        let dir = tempdir().unwrap();
        let backend = Local::new(dir.path());
        let rel = Path::new("indexes/index.dat");

        backend.write_to_path(rel, b"stale").await.unwrap();
        backend
            .write_to_path(rel, b"fresh catalog bytes")
            .await
            .unwrap();

        assert_eq!(
            backend.read_from_path(rel).await.unwrap(),
            b"fresh catalog bytes"
        );
        assert_no_temp_files(&dir.path().join("indexes"));
    }

    #[tokio::test]
    async fn list_blob_paths_skips_leftover_temp_files() {
        let dir = tempdir().unwrap();
        let backend = Local::new(dir.path());
        let hash = Hash::from(multihash(b"blob").to_bytes());
        let rel = backend.write_data(&hash, b"blob".to_vec()).await.unwrap();

        let shard = dir.path().join(&rel).parent().unwrap().to_path_buf();
        std::fs::write(shard.join(".blu-tmp-leftover"), b"partial").unwrap();

        assert_eq!(backend.list_blob_paths().await.unwrap(), vec![rel]);
    }

    /// `exists` and `stat_object` each bump the shared probe counter,
    /// including through a clone.
    #[tokio::test]
    async fn stat_calls_counts_exists_and_stat_object() {
        let dir = tempdir().unwrap();
        let backend = Local::new(dir.path());
        let hash = Hash::from(multihash(b"counted").to_bytes());
        let rel = backend
            .write_data(&hash, b"counted".to_vec())
            .await
            .unwrap();
        assert_eq!(backend.stat_calls(), 0);

        let clone = backend.clone();
        assert!(clone.exists(&rel).await.unwrap());
        let _ = backend.stat_object(&rel).await.unwrap();
        assert_eq!(backend.stat_calls(), 2);
        assert_eq!(clone.stat_calls(), 2);
    }

    /// A configured concurrency budget must reach the backend and a
    /// missing local file must fail on the first attempt (no retries).
    #[tokio::test]
    async fn with_transport_applies_budget_and_does_not_retry_io() {
        let dir = tempdir().unwrap();
        let mut config = TransportConfig::default().with_concurrency(2);
        config.retry_base_delay = Duration::ZERO;
        // Generous attempt budget: the point is that local faults stop on
        // the first try regardless.
        config.max_attempts = 5;
        let local = Local::with_transport(dir.path(), config);
        let backend = BackendKind::Local(local.clone());

        assert_eq!(backend.concurrency(), 2);

        let err = backend
            .read_data(Path::new("blobs/no/such/blob"))
            .await
            .unwrap_err();
        assert!(matches!(err, crate::error::BluError::Io(_)), "{err:?}");
        // A read is not a metadata probe.
        assert_eq!(local.stat_calls(), 0);

        // A missing probe is `StorageFileNotFound`, so one attempt is all
        // that happened even though five were allowed.
        let err = backend
            .stat_object(Path::new("blobs/no/such/blob"))
            .await
            .unwrap_err();
        assert!(
            matches!(err, crate::error::BluError::StorageFileNotFound { .. }),
            "{err:?}"
        );
        assert_eq!(
            local.stat_calls(),
            1,
            "a missing local probe must not be retried"
        );

        assert!(!backend
            .exists(Path::new("blobs/no/such/blob"))
            .await
            .unwrap());
        assert_eq!(local.stat_calls(), 2);
    }

    #[tokio::test]
    async fn list_prefix_missing_directory_is_empty() {
        let dir = tempdir().unwrap();
        let backend = Local::new(dir.path());
        assert!(backend.list_prefix("indexes").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn list_prefix_lists_only_the_requested_tree() {
        let dir = tempdir().unwrap();
        let backend = Local::new(dir.path());
        for name in ["indexes/t000-aaaa.pack", "indexes/t001-bbbb.pack"] {
            backend
                .write_to_path(Path::new(name), b"pack")
                .await
                .unwrap();
        }
        backend
            .write_to_path(Path::new("indexes/sub/t000-cccc.pack"), b"pack")
            .await
            .unwrap();
        backend
            .write_to_path(Path::new("indexes/.blu-tmp-leftover"), b"partial")
            .await
            .unwrap();
        let hash = Hash::from(multihash(b"blob").to_bytes());
        backend.write_data(&hash, b"blob".to_vec()).await.unwrap();

        let expected = vec![
            PathBuf::from("indexes/sub/t000-cccc.pack"),
            PathBuf::from("indexes/t000-aaaa.pack"),
            PathBuf::from("indexes/t001-bbbb.pack"),
        ];
        assert_eq!(backend.list_prefix("indexes").await.unwrap(), expected);
        // Leading and trailing slashes are trimmed before walking.
        assert_eq!(backend.list_prefix("/indexes/").await.unwrap(), expected);
    }

    #[tokio::test]
    async fn list_prefix_rejects_empty_and_parent_components() {
        let dir = tempdir().unwrap();
        let backend = Local::new(dir.path());

        for prefix in ["", "/", "..", "indexes/../../keys"] {
            let err = backend.list_prefix(prefix).await.unwrap_err();
            assert!(
                matches!(err, BluError::StorageError(_)),
                "prefix {prefix:?} must be rejected, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn delete_if_exists_tolerates_missing_and_removes_present() {
        let dir = tempdir().unwrap();
        let backend = Local::new(dir.path());
        let rel = Path::new("indexes/t000-aaaa.pack");

        // Missing is success, so a resumed sweep can rerun.
        backend.delete_if_exists(rel).await.unwrap();
        assert!(!dir.path().join(rel).exists());

        backend.write_to_path(rel, b"pack").await.unwrap();
        assert!(dir.path().join(rel).exists());

        backend.delete_if_exists(rel).await.unwrap();
        assert!(!dir.path().join(rel).exists());
    }

    #[tokio::test]
    async fn read_from_path_counts_bytes_and_maps_not_found() {
        let dir = tempdir().unwrap();
        let backend = Local::new(dir.path());
        let rel = Path::new("indexes/t000-aaaa.pack");
        let payload = b"catalog pack bytes";
        backend.write_to_path(rel, payload).await.unwrap();

        let clone = backend.clone();
        assert_eq!(clone.read_from_path(rel).await.unwrap(), payload);
        assert_eq!(backend.read_calls(), 1);
        assert_eq!(backend.bytes_read(), payload.len() as u64);

        let err = backend
            .read_from_path(Path::new("indexes/missing.pack"))
            .await
            .unwrap_err();
        assert!(
            matches!(err, BluError::StorageFileNotFound { .. }),
            "expected StorageFileNotFound, got {err:?}"
        );
        assert_eq!(backend.read_calls(), 1, "a failed read must not count");
    }

    #[tokio::test]
    async fn stat_object_reports_last_modified_ms() {
        let dir = tempdir().unwrap();
        let backend = Local::new(dir.path());
        let rel = Path::new("indexes/t000-aaaa.pack");
        backend.write_to_path(rel, b"pack").await.unwrap();

        let expected_ms = std::fs::metadata(dir.path().join(rel))
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let expected_ms = u64::try_from(expected_ms).unwrap();

        let stat = backend.stat_object(rel).await.unwrap();
        assert_eq!(stat.last_modified_ms, Some(expected_ms));
    }

    #[tokio::test]
    async fn verify_object_size_checks_probed_length() {
        let dir = tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(dir.path()));

        let pack = Path::new("indexes/t000-aaaa.pack");
        backend.write_to_path(pack, b"12345").await.unwrap();

        backend.verify_object_size(pack, 5).await.unwrap();

        let err = backend.verify_object_size(pack, 4).await.unwrap_err();
        assert!(
            matches!(err, BluError::StorageError(_)),
            "expected StorageError, got {err:?}"
        );

        let err = backend
            .verify_object_size(Path::new("indexes/missing.pack"), 5)
            .await
            .unwrap_err();
        assert!(
            matches!(err, BluError::StorageFileNotFound { .. }),
            "expected StorageFileNotFound, got {err:?}"
        );
    }
}
