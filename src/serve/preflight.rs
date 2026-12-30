//! Cached read preflight for `blu serve`.
//!
//! Every GET has to prove its blobs are readable before streaming, but a
//! HEAD pass over a whole multi-blob file on every request is pure
//! overhead. This module classifies only the blobs a request actually
//! needs, remembers the verdict per blob path for a short TTL, and never
//! holds a lock across an await.

use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use lru::LruCache;

use crate::block::FileRef;
use crate::catalog::store::RedbStore;
use crate::error::BluError;
use crate::storage::BackendKind;
use crate::thaw::{self, ColdPlan};

/// Blob paths a [`PreflightCache`] remembers by default.
pub const DEFAULT_PREFLIGHT_CACHE_CAPACITY: usize = 4096;

/// How long a readable blob verdict stays cached.
pub const DEFAULT_READABLE_TTL: Duration = Duration::from_secs(300);

/// How long a blocked blob verdict stays cached.
///
/// Short, because a restore job can flip a blob to readable at any time.
pub const DEFAULT_BLOCKED_TTL: Duration = Duration::from_secs(30);

/// One cached preflight verdict for a blob path.
#[derive(Debug, Clone)]
enum CachedEntry {
    /// The blob answered readable when probed.
    Readable {
        /// When the verdict stops being trusted.
        expires: Instant,
    },
    /// The blob needs a restore before a GET can succeed.
    Blocked {
        /// Storage class reported by the probe, echoed in the error.
        storage_class: Option<String>,
        /// Archive access tier reported by the probe, echoed in the error.
        access_tier: Option<String>,
        /// When the verdict stops being trusted.
        expires: Instant,
    },
}

impl CachedEntry {
    /// Instant at which this verdict expires.
    fn expires(&self) -> Instant {
        match self {
            CachedEntry::Readable { expires } => *expires,
            CachedEntry::Blocked { expires, .. } => *expires,
        }
    }

    /// True once `now` has reached the verdict's expiry.
    fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires()
    }
}

/// Per-blob-path preflight verdict cache for the read path.
///
/// The internal `std::sync::Mutex` guards only O(1) lookups, inserts, and
/// invalidations; it is always released before awaiting a backend probe, so
/// the cache can never wedge the async runtime. Missing and errored blobs
/// are never cached: they need a fresh answer on the next request.
pub struct PreflightCache {
    /// Path to verdict map, bounded by LRU eviction.
    entries: Mutex<LruCache<PathBuf, CachedEntry>>,
    /// Lifetime of a readable verdict.
    readable_ttl: Duration,
    /// Lifetime of a blocked verdict.
    blocked_ttl: Duration,
}

impl PreflightCache {
    /// Create a cache with the default capacity and TTLs.
    pub fn new() -> Self {
        Self::with_config(
            DEFAULT_PREFLIGHT_CACHE_CAPACITY,
            DEFAULT_READABLE_TTL,
            DEFAULT_BLOCKED_TTL,
        )
    }

    /// Create a cache with an explicit capacity and per-verdict TTLs.
    pub fn with_config(capacity: usize, readable_ttl: Duration, blocked_ttl: Duration) -> Self {
        let capacity = NonZeroUsize::new(capacity.max(1)).expect("max(1) guarantees nonzero");
        Self {
            entries: Mutex::new(LruCache::new(capacity)),
            readable_ttl,
            blocked_ttl,
        }
    }

    /// Ensure every path in `paths` can be read with GET right now.
    ///
    /// Cached readable verdicts cost nothing and a cached blocked verdict
    /// fails immediately, both without touching the backend. Only the
    /// uncached or expired paths are classified, in one bounded concurrent
    /// pass. Stat errors and missing blobs are reported but never cached.
    pub async fn ensure_readable(
        &self,
        backend: &BackendKind,
        paths: &[PathBuf],
    ) -> Result<(), BluError> {
        if paths.is_empty() {
            return Ok(());
        }

        let now = Instant::now();
        let mut misses: Vec<PathBuf> = Vec::new();
        {
            let mut entries = self.entries.lock().expect("preflight cache mutex");
            for path in paths {
                let verdict = entries
                    .get(path)
                    .filter(|entry| !entry.is_expired(now))
                    .cloned();
                match verdict {
                    Some(CachedEntry::Readable { .. }) => {}
                    Some(CachedEntry::Blocked {
                        storage_class,
                        access_tier,
                        ..
                    }) => {
                        return Err(BluError::ObjectArchived {
                            path: path.clone(),
                            storage_class,
                            access_tier,
                        });
                    }
                    None => {
                        entries.pop(path);
                        misses.push(path.clone());
                    }
                }
            }
        }

        if misses.is_empty() {
            return Ok(());
        }

        let plan = thaw::classify_blobs(backend, &misses).await?;

        let now = Instant::now();
        let readable_expires = now + self.readable_ttl;
        let blocked_expires = now + self.blocked_ttl;
        {
            let mut entries = self.entries.lock().expect("preflight cache mutex");
            for path in plan
                .available
                .iter()
                .chain(plan.restored.iter().map(|c| &c.path))
            {
                entries.put(
                    path.clone(),
                    CachedEntry::Readable {
                        expires: readable_expires,
                    },
                );
            }
            for cold in plan.archived.iter().chain(plan.restoring.iter()) {
                entries.put(
                    cold.path.clone(),
                    CachedEntry::Blocked {
                        storage_class: cold.stat.storage_class.clone(),
                        access_tier: cold.stat.archive_status.clone(),
                        expires: blocked_expires,
                    },
                );
            }
        }

        match preflight_error(&plan) {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Drop any cached verdict for `path`, forcing the next probe.
    pub fn invalidate(&self, path: &Path) {
        self.entries
            .lock()
            .expect("preflight cache mutex")
            .pop(path);
    }
}

impl Default for PreflightCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Map a preflight classification to the error a GET would hit.
///
/// Backend and inventory problems beat cold-state: `blu thaw` cannot fix a
/// stat failure or a missing blob. Returns `None` when every blob is
/// readable.
pub fn preflight_error(plan: &ColdPlan) -> Option<BluError> {
    if let Some((path, msg)) = plan.errors.first() {
        return Some(BluError::StorageError(format!(
            "stat {} failed: {msg}",
            path.display()
        )));
    }
    if let Some(path) = plan.missing.first() {
        return Some(BluError::StorageFileNotFound { path: path.clone() });
    }
    plan.needs_thaw()
        .next()
        .map(|cold| BluError::ObjectArchived {
            path: cold.path.clone(),
            storage_class: cold.stat.storage_class.clone(),
            access_tier: cold.stat.archive_status.clone(),
        })
}

/// Unique blob paths a file read needs, optionally limited to a byte range.
///
/// With `range` set to `(start, end)` (0-indexed, end exclusive), only
/// chunks overlapping that window contribute paths, so a range GET never
/// preflights blobs it will not read.
pub fn unique_blob_paths_for_range(
    redb: &RedbStore,
    fileref: &FileRef,
    range: Option<(u64, u64)>,
) -> Result<Vec<PathBuf>, BluError> {
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut paths = Vec::new();
    let mut offset: u64 = 0;
    for chunkmeta in &fileref.chunkmetas {
        let chunk_start = offset;
        let chunk_end = offset + chunkmeta.size as u64;
        offset = chunk_end;

        if let Some((start, end)) = range {
            if chunk_end <= start {
                continue;
            }
            if chunk_start >= end {
                break;
            }
        }

        let location =
            redb.get_blob_location(&chunkmeta.hash)?
                .ok_or_else(|| BluError::BlockNotFound {
                    hash: chunkmeta.hash.to_string(),
                })?;
        let path = location.blob_path().clone();
        if seen.insert(path.clone()) {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::block::{ChunkMeta, PlainIndex};
    use crate::catalog::store::RedbStore;
    use crate::catalog::{BlobBlockLocation, BlobIndex};
    use crate::hash::{self, Hash};
    use crate::storage::{Local, ObjectAvailability, ObjectStat};
    use crate::tag::TagIndex;
    use tempfile::tempdir;

    fn chunk_hash(label: &str) -> Hash {
        Hash::from(hash::multihash(label.as_bytes()).to_bytes())
    }

    fn backend_with(paths: &[PathBuf]) -> (BackendKind, Local) {
        let datadir = tempdir().unwrap();
        let local = Local::new(datadir.path());
        let backend = BackendKind::Local(local.clone());
        // Leak the tempdir so the backend files outlive the helper.
        std::mem::forget(datadir);
        for path in paths {
            let full = local.datadir().join(path);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, b"payload").unwrap();
        }
        (backend, local)
    }

    /// A redb store holding one file whose chunks map to `blobs`, one
    /// chunk per blob, each `chunk_size` bytes.
    fn store_with_file(blobs: &[PathBuf], chunk_size: usize) -> (RedbStore, FileRef) {
        let tmp = tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("test.redb")).unwrap();
        let mut plain = PlainIndex::new_empty();
        let mut blob_index = BlobIndex::new();
        let mut chunkmetas = Vec::new();
        let mut offset = 0usize;
        for (i, path) in blobs.iter().enumerate() {
            let hash = chunk_hash(&format!("chunk-{i}"));
            let location = BlobBlockLocation::new(
                path.clone(),
                &crate::blob::TocEntry {
                    chunk_hash: hash.clone(),
                    payload_offset: offset as u32,
                    stored_len: chunk_size as u32,
                    raw_len: chunk_size as u32,
                    codec: 0,
                },
            );
            blob_index.add_chunk_location(&hash, &location);
            chunkmetas.push(ChunkMeta {
                hash,
                size: chunk_size,
            });
            offset += chunk_size;
        }
        let fileref = FileRef::new(chunkmetas);
        let file_hash = chunk_hash("file");
        plain.files.insert(file_hash, fileref.clone());
        store
            .populate_from_indexes(&plain, &blob_index, &TagIndex::new())
            .unwrap();
        // Leak the tempdir so the redb file outlives this helper.
        std::mem::forget(tmp);
        (store, fileref)
    }

    fn blob_paths(labels: &[&str]) -> Vec<PathBuf> {
        labels
            .iter()
            .map(|label| {
                crate::storage::path_for(&chunk_hash(label)).expect("hash-derived blob path")
            })
            .collect()
    }

    #[test]
    fn unique_blob_paths_for_range_covers_only_overlapping_chunks() {
        let paths = blob_paths(&["a", "b", "c"]);
        let (store, fileref) = store_with_file(&paths, 1000);

        let mut all = paths.clone();
        all.sort();
        assert_eq!(
            unique_blob_paths_for_range(&store, &fileref, None).unwrap(),
            all
        );

        // Inside the first chunk.
        assert_eq!(
            unique_blob_paths_for_range(&store, &fileref, Some((0, 10))).unwrap(),
            vec![paths[0].clone()]
        );

        // Straddling the first and second chunk.
        let mut first_two = vec![paths[0].clone(), paths[1].clone()];
        first_two.sort();
        assert_eq!(
            unique_blob_paths_for_range(&store, &fileref, Some((999, 1001))).unwrap(),
            first_two
        );

        // Inside the last chunk only.
        assert_eq!(
            unique_blob_paths_for_range(&store, &fileref, Some((2000, 2100))).unwrap(),
            vec![paths[2].clone()]
        );
    }

    #[test]
    fn unique_blob_paths_for_range_dedups_shared_blob() {
        let shared = blob_paths(&["shared"]).remove(0);
        let (store, fileref) = store_with_file(&[shared.clone(), shared.clone()], 100);
        assert_eq!(
            unique_blob_paths_for_range(&store, &fileref, None).unwrap(),
            vec![shared]
        );
    }

    #[test]
    fn unique_blob_paths_for_range_handles_boundaries_and_gaps() {
        let paths = blob_paths(&["a", "b", "c"]);
        let (store, fileref) = store_with_file(&paths, 1000);

        // A chunk that ends exactly at `start` is skipped.
        assert_eq!(
            unique_blob_paths_for_range(&store, &fileref, Some((1000, 2000))).unwrap(),
            vec![paths[1].clone()]
        );
        // A chunk that starts exactly at `end` is not visited.
        assert_eq!(
            unique_blob_paths_for_range(&store, &fileref, Some((0, 1000))).unwrap(),
            vec![paths[0].clone()]
        );

        // A zero-length file needs no blob at all.
        let (empty_store, empty_ref) = store_with_file(&[], 0);
        assert!(unique_blob_paths_for_range(&empty_store, &empty_ref, None)
            .unwrap()
            .is_empty());
        assert!(
            unique_blob_paths_for_range(&empty_store, &empty_ref, Some((0, 0)))
                .unwrap()
                .is_empty()
        );

        // A chunk with no blob location is a hard error, not a skipped path.
        let orphan_ref = FileRef::new(vec![ChunkMeta {
            hash: chunk_hash("absent-chunk"),
            size: 10,
        }]);
        let err = unique_blob_paths_for_range(&empty_store, &orphan_ref, None).unwrap_err();
        assert!(
            matches!(err, BluError::BlockNotFound { .. }),
            "expected BlockNotFound, got {err:?}"
        );
    }

    #[tokio::test]
    async fn missing_blobs_are_not_cached() {
        let path = blob_paths(&["missing-blob"]).remove(0);
        let (backend, local) = backend_with(&[]);
        let cache = PreflightCache::new();

        let err = cache
            .ensure_readable(&backend, std::slice::from_ref(&path))
            .await
            .unwrap_err();
        assert!(
            matches!(err, BluError::StorageFileNotFound { .. }),
            "expected StorageFileNotFound, got {err:?}"
        );
        assert_eq!(local.stat_calls(), 1);

        // Create the blob: a cached miss would keep failing.
        let full = local.datadir().join(&path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(&full, b"payload").unwrap();

        cache.ensure_readable(&backend, &[path]).await.unwrap();
        assert_eq!(
            local.stat_calls(),
            2,
            "a missing blob must be probed again, never cached"
        );
    }

    #[tokio::test]
    async fn cached_blocker_short_circuits_mixed_paths_without_probes() {
        let datadir = tempdir().unwrap();
        let local = Local::new(datadir.path());
        let backend = BackendKind::Local(local.clone());
        let uncached = PathBuf::from("blobs/b/bbb/bbbbb/uncached");
        let blocked = PathBuf::from("blobs/c/ccc/ccccc/blocked");

        let cache = PreflightCache::new();
        cache.entries.lock().unwrap().put(
            blocked.clone(),
            CachedEntry::Blocked {
                storage_class: Some("GLACIER".into()),
                access_tier: Some("DEEP_ARCHIVE_ACCESS".into()),
                expires: Instant::now() + DEFAULT_BLOCKED_TTL,
            },
        );

        let err = cache
            .ensure_readable(&backend, &[uncached, blocked.clone()])
            .await
            .unwrap_err();
        match err {
            BluError::ObjectArchived { path, .. } => assert_eq!(path, blocked),
            other => panic!("expected ObjectArchived, got {other:?}"),
        }
        assert_eq!(
            local.stat_calls(),
            0,
            "the cached blocker must short-circuit before any probe"
        );
    }

    #[tokio::test]
    async fn readable_verdicts_are_cached_and_invalidated() {
        let paths = blob_paths(&["cached-blob"]);
        let (backend, local) = backend_with(&paths);
        let cache = PreflightCache::new();

        cache.ensure_readable(&backend, &paths).await.unwrap();
        assert_eq!(local.stat_calls(), 1);

        cache.ensure_readable(&backend, &paths).await.unwrap();
        assert_eq!(local.stat_calls(), 1, "a cached verdict costs no HEAD");

        cache.invalidate(&paths[0]);
        cache.ensure_readable(&backend, &paths).await.unwrap();
        assert_eq!(local.stat_calls(), 2, "invalidate must force a re-probe");
    }

    #[tokio::test]
    async fn expired_verdicts_are_reprobed() {
        let paths = blob_paths(&["expiring-blob"]);
        let (backend, local) = backend_with(&paths);
        let cache = PreflightCache::with_config(8, Duration::ZERO, Duration::ZERO);

        cache.ensure_readable(&backend, &paths).await.unwrap();
        assert_eq!(local.stat_calls(), 1);
        cache.ensure_readable(&backend, &paths).await.unwrap();
        assert_eq!(local.stat_calls(), 2, "an expired verdict must re-probe");
    }

    #[tokio::test]
    async fn empty_paths_never_touch_the_backend() {
        let (backend, local) = backend_with(&[]);
        let cache = PreflightCache::new();
        cache.ensure_readable(&backend, &[]).await.unwrap();
        assert_eq!(local.stat_calls(), 0);
    }

    #[tokio::test]
    async fn cached_blocked_verdict_errors_without_a_head() {
        let datadir = tempdir().unwrap();
        let local = Local::new(datadir.path());
        let backend = BackendKind::Local(local.clone());
        let path = PathBuf::from("blobs/a/aaa/aaabb/archived");

        // Seed the verdict directly: a Local backend can never report a
        // blob as archived, and the point here is the cache hit.
        let cache = PreflightCache::new();
        cache.entries.lock().unwrap().put(
            path.clone(),
            CachedEntry::Blocked {
                storage_class: Some("GLACIER".into()),
                access_tier: Some("DEEP_ARCHIVE_ACCESS".into()),
                expires: Instant::now() + DEFAULT_BLOCKED_TTL,
            },
        );

        let err = cache
            .ensure_readable(&backend, std::slice::from_ref(&path))
            .await
            .unwrap_err();
        match err {
            BluError::ObjectArchived {
                storage_class,
                access_tier,
                ..
            } => {
                assert_eq!(storage_class.as_deref(), Some("GLACIER"));
                assert_eq!(access_tier.as_deref(), Some("DEEP_ARCHIVE_ACCESS"));
            }
            other => panic!("expected ObjectArchived, got {other:?}"),
        }

        assert!(cache
            .ensure_readable(&backend, std::slice::from_ref(&path))
            .await
            .is_err());
        assert_eq!(local.stat_calls(), 0, "cached blockers cost no HEAD");
    }

    fn cold_blob(path: &str, availability: ObjectAvailability) -> thaw::ColdBlob {
        thaw::ColdBlob {
            path: PathBuf::from(path),
            stat: ObjectStat {
                path: PathBuf::from(path),
                storage_class: Some("INTELLIGENT_TIERING".into()),
                archive_status: Some("DEEP_ARCHIVE_ACCESS".into()),
                availability,
                restore_header: None,
                content_length: None,
                last_modified_ms: None,
            },
        }
    }

    #[test]
    fn preflight_error_none_when_all_readable() {
        let plan = ColdPlan {
            available: vec![PathBuf::from("blobs/a")],
            ..ColdPlan::default()
        };
        assert!(preflight_error(&plan).is_none());
    }

    #[test]
    fn preflight_error_maps_first_blocked_blob() {
        let plan = ColdPlan {
            archived: vec![cold_blob("blobs/b", ObjectAvailability::Archived)],
            restoring: vec![cold_blob("blobs/c", ObjectAvailability::Restoring)],
            ..ColdPlan::default()
        };
        match preflight_error(&plan) {
            Some(BluError::ObjectArchived {
                path,
                storage_class,
                access_tier,
            }) => {
                assert_eq!(path, PathBuf::from("blobs/b"));
                assert_eq!(storage_class.as_deref(), Some("INTELLIGENT_TIERING"));
                assert_eq!(access_tier.as_deref(), Some("DEEP_ARCHIVE_ACCESS"));
            }
            other => panic!("expected ObjectArchived, got {other:?}"),
        }
    }

    #[test]
    fn preflight_error_prioritizes_errors_over_cold_state() {
        let plan = ColdPlan {
            archived: vec![cold_blob("blobs/a", ObjectAvailability::Archived)],
            missing: vec![PathBuf::from("blobs/gone")],
            errors: vec![(PathBuf::from("blobs/z"), "access denied".into())],
            ..ColdPlan::default()
        };
        match preflight_error(&plan) {
            Some(BluError::StorageError(msg)) => assert!(msg.contains("access denied"), "{msg}"),
            other => panic!("expected StorageError, got {other:?}"),
        }

        let plan = ColdPlan {
            archived: vec![cold_blob("blobs/a", ObjectAvailability::Archived)],
            missing: vec![PathBuf::from("blobs/gone")],
            ..ColdPlan::default()
        };
        match preflight_error(&plan) {
            Some(BluError::StorageFileNotFound { path }) => {
                assert_eq!(path, PathBuf::from("blobs/gone"));
            }
            other => panic!("expected StorageFileNotFound, got {other:?}"),
        }
    }
}
