//! Unit and integration tests for the restore engine.
//!
//! Integration tests run against a real `Local` backend and real encrypted
//! `BLUB` v4 blobs, so byte-for-byte, inode, and fetch-volume assertions
//! cover the whole path.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use tempfile::{tempdir, TempDir};

use super::plan::merge_segment_spans;
use super::writer::verify_chunk_bytes;
use super::{
    execute_restore, part_path_for, plan_restore, ChunkWriteTarget, RestoreConfig, RestoreEvent,
};
use crate::blob::format::{self, BlobHeader, ChunkCodec, TocEntry, SEGMENT_SIZE};
use crate::blob::seal_blob_v4;
use crate::block::{ChunkMeta, FileRef, PlainIndex};
use crate::catalog::{BlobBlockLocation, BlobIndex};
use crate::dek_provider::DekProvider;
use crate::error::BluError;
use crate::hash::{self, Hash, StreamingHash};
use crate::keys::kek::Kek;
use crate::storage;

fn local_keys() -> DekProvider {
    DekProvider::Local {
        kek: Kek::generate(),
        kek_version: 0,
    }
}

/// Two blobs in flight is enough to exercise the ordering logic.
fn test_config() -> RestoreConfig {
    RestoreConfig {
        max_inflight_blobs: 2,
    }
}

/// Deterministic low-compressibility bytes, so a chunk spans real segments
/// and incompressible chunks stay raw.
fn pseudo_random(seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 8);
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn concat(chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in chunks {
        out.extend_from_slice(chunk);
    }
    out
}

/// A real local backend plus a real encrypted catalog.
struct Fixture {
    _dir: TempDir,
    backend: storage::BackendKind,
    keys: DekProvider,
    plain: PlainIndex,
    blob: BlobIndex,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempdir().unwrap();
        let backend = storage::BackendKind::Local(storage::Local::new(dir.path()));
        Self {
            _dir: dir,
            backend,
            keys: local_keys(),
            plain: PlainIndex::new_empty(),
            blob: BlobIndex::new(),
        }
    }

    fn datadir(&self) -> &Path {
        match &self.backend {
            storage::BackendKind::Local(local) => local.datadir(),
            _ => panic!("fixture backend is local"),
        }
    }

    fn bytes_read(&self) -> u64 {
        match &self.backend {
            storage::BackendKind::Local(local) => local.bytes_read(),
            _ => 0,
        }
    }

    /// On-disk size of a stored blob, without going through the backend
    /// (which would itself count as a read).
    fn blob_len(&self, path: &Path) -> u64 {
        std::fs::metadata(self.datadir().join(path)).unwrap().len()
    }

    /// Pack `chunks` into one v4 blob, store it, and index it.
    ///
    /// A repeated chunk reuses its first entry, so the ToC never repeats a
    /// chunk hash even when a file references the same bytes twice.
    async fn store(&mut self, chunks: &[Vec<u8>]) -> PathBuf {
        let mut data = Vec::new();
        let mut entries: Vec<TocEntry> = Vec::new();
        for chunk in chunks {
            let chunk_hash = Hash::from(hash::multihash(chunk).to_bytes());
            if entries.iter().any(|entry| entry.chunk_hash == chunk_hash) {
                continue;
            }
            let (stored, codec) = format::compress_chunk(chunk).unwrap();
            entries.push(TocEntry {
                chunk_hash,
                payload_offset: data.len() as u32,
                stored_len: stored.len() as u32,
                raw_len: chunk.len() as u32,
                codec: codec.to_u8(),
            });
            data.extend_from_slice(&stored);
        }

        let sealed = seal_blob_v4(data, entries.clone(), &self.keys).unwrap();
        let path = self
            .backend
            .write_data(&sealed.blob_hash, sealed.encrypted_bytes)
            .await
            .unwrap();
        self.blob
            .set_blob_header(path.clone(), sealed.header.clone());
        for entry in &entries {
            self.blob.add_chunk_location(
                &entry.chunk_hash,
                &BlobBlockLocation::new(path.clone(), entry),
            );
        }
        path
    }

    /// Store raw bytes verbatim, for pre-v4 refusal fixtures.
    async fn store_raw(&self, bytes: Vec<u8>) -> PathBuf {
        let hash = Hash::from(hash::multihash(&bytes).to_bytes());
        self.backend.write_data(&hash, bytes).await.unwrap()
    }

    /// Register a catalog file made of `chunks` at the given paths.
    fn add_file(&mut self, chunks: &[Vec<u8>], paths: &[&str]) -> Hash {
        let metas: Vec<ChunkMeta> = chunks.iter().map(|c| ChunkMeta::new(c)).collect();
        let mut hasher = StreamingHash::new();
        for chunk in chunks {
            hasher.update(chunk);
        }
        let file_hash = hasher.finalize();

        let mut fileref = FileRef::new(metas);
        for path in paths {
            fileref.paths.insert(PathBuf::from(path));
        }
        self.plain.files.insert(file_hash.clone(), fileref);
        file_hash
    }
}

/// Every `.blu.part` file still present under `root`.
fn leftover_parts(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path
                .file_name()
                .map(|name| name.to_string_lossy().ends_with(".blu.part"))
                .unwrap_or(false)
            {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

fn part_path(restore_path: &Path) -> PathBuf {
    part_path_for(restore_path).unwrap()
}

#[test]
fn part_path_for_places_partial_beside_target() {
    assert_eq!(
        part_path_for(Path::new("/dest/dir/file.bin")).unwrap(),
        PathBuf::from("/dest/dir/.file.bin.blu.part")
    );
    assert_eq!(
        part_path_for(Path::new("file.bin")).unwrap(),
        PathBuf::from(".file.bin.blu.part")
    );
    assert!(part_path_for(Path::new("")).is_err());
}

#[test]
fn verify_chunk_bytes_accepts_matching_data() {
    let data = b"chunk body";
    let cm = ChunkMeta::new(data);
    verify_chunk_bytes(data, &cm).unwrap();
}

#[test]
fn verify_chunk_bytes_rejects_size_and_hash_mismatch() {
    let cm = ChunkMeta::new(b"expected");
    let size_err = verify_chunk_bytes(b"short", &cm).unwrap_err();
    assert!(
        size_err.to_string().contains("chunk size mismatch"),
        "{size_err}"
    );

    let hash_err = verify_chunk_bytes(
        b"expected!",
        &ChunkMeta {
            hash: cm.hash.clone(),
            size: 9,
        },
    )
    .unwrap_err();
    assert!(
        hash_err.to_string().contains("block hash mismatch"),
        "{hash_err}"
    );
}

/// Restore fetches retry exactly what the storage transport retries, so
/// the predicate under test is the transport's own.
#[test]
fn fetch_retry_predicate_allows_only_retryable_errors() {
    let retryable = crate::retry::is_retryable_storage_error;
    assert!(retryable(&BluError::S3Error("stalled stream".to_string())));
    assert!(!retryable(&BluError::S3Error(
        "code=AccessDenied: Access Denied".to_string()
    )));
    assert!(!retryable(&BluError::StorageError(
        "missing blob".to_string()
    )));
    assert!(!retryable(&BluError::StorageFileNotFound {
        path: PathBuf::from("blobs/6/example"),
    }));
    assert!(!retryable(&BluError::ObjectArchived {
        path: PathBuf::from("blobs/6/example"),
        storage_class: Some("INTELLIGENT_TIERING".to_string()),
        access_tier: Some("ARCHIVE_ACCESS".to_string()),
    }));
    assert!(!retryable(&BluError::Io(std::io::Error::other(
        "disk read"
    ))));
    assert!(!retryable(&BluError::DecryptionFailed(
        "bad key".to_string()
    )));
}

fn target_for(file_idx: usize, offset: u32, len: u32) -> ChunkWriteTarget {
    ChunkWriteTarget {
        file_idx,
        file_offset: 0,
        toc_entry: TocEntry {
            chunk_hash: Hash::from(hash::multihash(&offset.to_le_bytes()).to_bytes()),
            payload_offset: offset,
            stored_len: len,
            raw_len: len,
            codec: ChunkCodec::Raw.to_u8(),
        },
        chunk_meta: ChunkMeta {
            hash: Hash::from(hash::multihash(&offset.to_le_bytes()).to_bytes()),
            size: len as usize,
        },
    }
}

#[test]
fn spans_split_only_on_gaps_bigger_than_one_segment() {
    let segment = SEGMENT_SIZE;

    // Two chunks in adjacent segments: one span.
    let adjacent = vec![target_for(0, 0, segment), target_for(0, segment, segment)];
    assert_eq!(
        merge_segment_spans(&adjacent).unwrap(),
        vec![(0, 1)],
        "adjacent segments must merge"
    );

    // A one-segment gap still merges: the intervening segment is cheap.
    let one_gap = vec![
        target_for(0, 0, segment),
        target_for(0, 2 * segment, segment),
    ];
    assert_eq!(
        merge_segment_spans(&one_gap).unwrap(),
        vec![(0, 2)],
        "a one-segment gap must not split a span"
    );

    // A two-segment gap splits into two spans.
    let big_gap = vec![
        target_for(0, 0, segment),
        target_for(0, 4 * segment, segment),
    ];
    assert_eq!(
        merge_segment_spans(&big_gap).unwrap(),
        vec![(0, 0), (4, 4)],
        "a multi-segment gap must split the read"
    );

    // A chunk straddling a boundary covers both segments.
    let straddling = vec![target_for(0, segment - 1, 2)];
    assert_eq!(merge_segment_spans(&straddling).unwrap(), vec![(0, 1)]);
}

#[tokio::test]
async fn restore_multi_file_with_hard_links_and_empty_file() {
    let mut fixture = Fixture::new();
    let a = pseudo_random(0x1111, 3000);
    let b = pseudo_random(0x2222, 2500);
    let c = pseudo_random(0x3333, 1000);
    let d = pseudo_random(0x4444, 700);

    // Chunk `a` appears twice inside file one and `b` is shared between
    // two blobs.
    fixture.store(&[a.clone(), b.clone(), a.clone()]).await;
    fixture.store(&[c.clone(), b.clone()]).await;
    fixture.store(std::slice::from_ref(&d)).await;

    let one = fixture.add_file(&[a.clone(), b.clone(), a.clone()], &["docs/one.bin"]);
    let two = fixture.add_file(&[c.clone(), b.clone()], &["docs/two.bin"]);
    let empty = fixture.add_file(&[], &["empty.bin"]);
    let linked = fixture.add_file(
        std::slice::from_ref(&d),
        &["links/primary.bin", "links/secondary.bin"],
    );

    let dest = tempdir().unwrap();
    let hashes = vec![one, two, empty, linked];
    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        &hashes,
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();

    // The zero-byte file needs no blobs, so it is finished in planning.
    assert_eq!(plan.pending_files_count(), 3);
    assert_eq!(plan.initial_summary().files_matched, 4);
    assert_eq!(plan.initial_summary().files_restored, 1);

    let mut events = Vec::new();
    let summary = execute_restore(
        plan,
        &fixture.backend,
        &fixture.keys,
        test_config(),
        |event| events.push(event),
    )
    .await
    .unwrap();

    assert_eq!(summary.files_matched, 4);
    assert_eq!(summary.files_restored, 4);
    assert_eq!(summary.files_skipped, 0);
    assert_eq!(summary.files_conflicted, 0);
    assert_eq!(summary.files_unavailable, 0);
    assert_eq!(summary.bytes_written, 8500 + 3500 + 700);
    assert!(summary.blobs_fetched >= 2);

    assert_eq!(
        std::fs::read(dest.path().join("docs/one.bin")).unwrap(),
        concat(&[a, b.clone(), pseudo_random(0x1111, 3000)])
    );
    assert_eq!(
        std::fs::read(dest.path().join("docs/two.bin")).unwrap(),
        concat(&[c, b])
    );
    assert_eq!(std::fs::read(dest.path().join("empty.bin")).unwrap(), b"");
    assert_eq!(
        std::fs::read(dest.path().join("links/primary.bin")).unwrap(),
        d
    );
    assert_eq!(
        std::fs::read(dest.path().join("links/secondary.bin")).unwrap(),
        d
    );

    let primary = std::fs::metadata(dest.path().join("links/primary.bin")).unwrap();
    let secondary = std::fs::metadata(dest.path().join("links/secondary.bin")).unwrap();
    assert_eq!(
        primary.ino(),
        secondary.ino(),
        "secondary path must be a hard link to the primary"
    );

    assert_eq!(leftover_parts(dest.path()), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn restore_skips_completed_files_before_fetching_any_bytes() {
    let mut fixture = Fixture::new();
    let a = pseudo_random(0x5151, 2000);
    let b = pseudo_random(0x5252, 2000);
    fixture.store(std::slice::from_ref(&a)).await;
    fixture.store(std::slice::from_ref(&b)).await;

    let one = fixture.add_file(std::slice::from_ref(&a), &["one.bin"]);
    let two = fixture.add_file(std::slice::from_ref(&b), &["two.bin"]);
    let hashes = vec![one, two];
    let dest = tempdir().unwrap();

    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        &hashes,
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();
    let summary = execute_restore(plan, &fixture.backend, &fixture.keys, test_config(), |_| {})
        .await
        .unwrap();
    assert_eq!(summary.files_restored, 2);
    let first_run_read = fixture.bytes_read();
    assert!(first_run_read > 0);

    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        &hashes,
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();
    assert!(
        plan.needed_blob_paths().is_empty(),
        "completed files must need no blobs"
    );
    assert_eq!(plan.pending_files_count(), 0);
    assert_eq!(plan.initial_summary().files_skipped, 2);

    let summary = execute_restore(plan, &fixture.backend, &fixture.keys, test_config(), |_| {})
        .await
        .unwrap();

    assert_eq!(summary.files_skipped, 2);
    assert_eq!(summary.files_restored, 0);
    assert_eq!(summary.blobs_fetched, 0);
    assert_eq!(fixture.bytes_read() - first_run_read, 0);
}

#[tokio::test]
async fn restore_resumes_after_partial_completion_and_partial_part_file() {
    let mut fixture = Fixture::new();
    let a = pseudo_random(0xa1a1, 1500);
    let b_chunks = vec![
        pseudo_random(0xb1b1, 900),
        pseudo_random(0xb2b2, 900),
        pseudo_random(0xb3b3, 900),
        pseudo_random(0xb4b4, 900),
    ];
    let c_chunks = vec![pseudo_random(0xc1c1, 800), pseudo_random(0xc2c2, 700)];

    let blob_a = fixture.store(std::slice::from_ref(&a)).await;
    let mut blob_b = Vec::new();
    for chunk in &b_chunks {
        // One blob per chunk keeps already-valid chunks cheap.
        blob_b.push(fixture.store(std::slice::from_ref(chunk)).await);
    }
    let blob_c = fixture.store(&c_chunks).await;

    let hash_a = fixture.add_file(std::slice::from_ref(&a), &["a.bin"]);
    let hash_b = fixture.add_file(&b_chunks, &["b.bin"]);
    let hash_c = fixture.add_file(&c_chunks, &["c.bin"]);
    let all = vec![hash_a.clone(), hash_b, hash_c];
    let dest = tempdir().unwrap();

    // Run one: file A completes, as if the process died right after.
    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        std::slice::from_ref(&hash_a),
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();
    execute_restore(plan, &fixture.backend, &fixture.keys, test_config(), |_| {})
        .await
        .unwrap();
    assert_eq!(std::fs::read(dest.path().join("a.bin")).unwrap(), a);

    // File B: exact-length partial file holding the first half validly.
    let b_bytes = concat(&b_chunks);
    let b_path = dest.path().join("b.bin");
    let b_part = part_path(&b_path);
    let first_half = b_chunks[0].len() + b_chunks[1].len();
    let mut partial = vec![0u8; b_bytes.len()];
    partial[..first_half].copy_from_slice(&b_bytes[..first_half]);
    std::fs::write(&b_part, &partial).unwrap();

    let before = fixture.bytes_read();
    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        &all,
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();

    assert_eq!(plan.pending_files_count(), 2);
    assert_eq!(plan.initial_summary().files_skipped, 1);
    assert!(plan.initial_summary().bytes_reused_from_part > 0);

    let needed = plan.needed_blob_paths();
    assert!(
        !needed.contains(&blob_a),
        "completed file A must not be fetched"
    );
    assert!(
        !needed.contains(&blob_b[0]) && !needed.contains(&blob_b[1]),
        "valid chunks of file B must not be fetched"
    );
    assert!(needed.contains(&blob_b[2]) && needed.contains(&blob_b[3]));
    assert!(needed.contains(&blob_c));

    let summary = execute_restore(plan, &fixture.backend, &fixture.keys, test_config(), |_| {})
        .await
        .unwrap();

    // Each needed chunk fits in one segment, so each blob costs exactly one
    // on-disk segment: a restore never reads padding or an unrequested tail.
    let expected_delta = 3 * format::ON_DISK_SEGMENT_SIZE as u64;
    assert_eq!(fixture.bytes_read() - before, expected_delta);
    assert!(summary.bytes_reused_from_part > 0);
    assert_eq!(summary.files_restored, 2);
    assert_eq!(summary.files_skipped, 1);

    assert_eq!(std::fs::read(&b_path).unwrap(), b_bytes);
    assert_eq!(
        std::fs::read(dest.path().join("c.bin")).unwrap(),
        concat(&c_chunks)
    );
    assert_eq!(leftover_parts(dest.path()), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn restore_resumes_after_an_interrupted_run() {
    // A run killed mid-blob leaves exactly one `.part` file and no
    // destination. The rerun reuses the valid prefix and finishes.
    let mut fixture = Fixture::new();
    let chunks: Vec<Vec<u8>> = (0..6u64).map(|i| pseudo_random(0xd000 + i, 2000)).collect();
    fixture.store(&chunks).await;
    let file_hash = fixture.add_file(&chunks, &["interrupted.bin"]);

    let dest = tempdir().unwrap();
    let target = dest.path().join("interrupted.bin");
    let partial = part_path(&target);
    let whole = concat(&chunks);

    // As if the process died after writing the first two chunks.
    let mut killed = vec![0u8; whole.len()];
    killed[..4000].copy_from_slice(&whole[..4000]);
    std::fs::write(&partial, &killed).unwrap();
    assert!(!target.exists());

    let mut events = Vec::new();
    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        std::slice::from_ref(&file_hash),
        Some(dest.path()),
        &mut |event| events.push(event),
    )
    .unwrap();
    assert_eq!(plan.pending_files_count(), 1);
    assert!(
        events.iter().any(|event| matches!(
            event,
            RestoreEvent::PartResumed {
                remaining_bytes,
                ..
            } if *remaining_bytes > 0
        )),
        "the rerun must report the resumable prefix"
    );

    let summary = execute_restore(plan, &fixture.backend, &fixture.keys, test_config(), |_| {})
        .await
        .unwrap();
    assert_eq!(summary.files_restored, 1);
    assert_eq!(std::fs::read(&target).unwrap(), whole);
    assert_eq!(leftover_parts(dest.path()), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn restore_repairs_corrupt_or_wrong_size_part_file() {
    let mut fixture = Fixture::new();
    let x_chunks = vec![pseudo_random(0xd1d1, 1200), pseudo_random(0xd2d2, 1100)];
    let y_chunks = vec![pseudo_random(0xe1e1, 1000), pseudo_random(0xe2e2, 1300)];
    fixture.store(&x_chunks).await;
    fixture.store(&y_chunks).await;

    let hash_x = fixture.add_file(&x_chunks, &["x.bin"]);
    let hash_y = fixture.add_file(&y_chunks, &["y.bin"]);
    let dest = tempdir().unwrap();

    // Wrong size: not a resume candidate at all.
    std::fs::write(part_path(&dest.path().join("x.bin")), b"short").unwrap();
    // Right size, first chunk valid, second chunk corrupt.
    let y_bytes = concat(&y_chunks);
    let mut corrupted = y_bytes.clone();
    corrupted[y_chunks[0].len()..].fill(0x5a);
    std::fs::write(part_path(&dest.path().join("y.bin")), &corrupted).unwrap();

    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        &[hash_x, hash_y],
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(plan.pending_files_count(), 2);

    let summary = execute_restore(plan, &fixture.backend, &fixture.keys, test_config(), |_| {})
        .await
        .unwrap();

    assert_eq!(summary.files_restored, 2);
    assert_eq!(
        std::fs::read(dest.path().join("x.bin")).unwrap(),
        concat(&x_chunks)
    );
    assert_eq!(std::fs::read(dest.path().join("y.bin")).unwrap(), y_bytes);
    assert_eq!(leftover_parts(dest.path()), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn restore_corrupt_blob_removes_part_and_never_creates_dest() {
    // Case 1: tampered ciphertext, so the blob never decrypts.
    let mut fixture = Fixture::new();
    let good = pseudo_random(0xf1f1, 1200);
    let blob_path = fixture.store(std::slice::from_ref(&good)).await;
    let file_hash = fixture.add_file(std::slice::from_ref(&good), &["corrupt.bin"]);
    let dest = tempdir().unwrap();

    // Flip a byte inside the first segment's ciphertext, which is inside
    // the span the restore will read.
    let full_path = fixture.datadir().join(&blob_path);
    let mut tampered = std::fs::read(&full_path).unwrap();
    tampered[100] ^= 0xff;
    std::fs::write(&full_path, &tampered).unwrap();

    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        std::slice::from_ref(&file_hash),
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();
    let err = execute_restore(plan, &fixture.backend, &fixture.keys, test_config(), |_| {})
        .await
        .unwrap_err();
    assert!(
        matches!(err, BluError::DecryptionFailed(_)),
        "expected a decryption error, got {err:?}"
    );
    assert!(!dest.path().join("corrupt.bin").exists());
    assert_eq!(leftover_parts(dest.path()), Vec::<PathBuf>::new());

    // Case 2: the catalog claims content the blob does not hold, so the
    // chunk hash check fails after the bytes were decrypted.
    let mut fixture = Fixture::new();
    let stored = pseudo_random(0xf2f2, 900);
    let blob_path = fixture.store(std::slice::from_ref(&stored)).await;
    let wrong = pseudo_random(0xf3f3, stored.len());
    let wrong_hash = Hash::from(hash::multihash(&wrong).to_bytes());
    let location = fixture
        .blob
        .map
        .get(&Hash::from(hash::multihash(&stored).to_bytes()))
        .unwrap()
        .clone();
    assert_eq!(location.blob_path(), &blob_path);
    fixture.blob.add_chunk_location(&wrong_hash, &location);

    let mut fileref = FileRef::new(vec![ChunkMeta::new(&wrong)]);
    fileref.paths.insert(PathBuf::from("mismatch.bin"));
    let mut hasher = StreamingHash::new();
    hasher.update(&wrong);
    let file_hash = hasher.finalize();
    fixture.plain.files.insert(file_hash.clone(), fileref);

    let dest = tempdir().unwrap();
    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        std::slice::from_ref(&file_hash),
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();
    let err = execute_restore(plan, &fixture.backend, &fixture.keys, test_config(), |_| {})
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("hash mismatch"),
        "expected a chunk hash mismatch, got {err}"
    );
    assert!(!dest.path().join("mismatch.bin").exists());
    assert_eq!(leftover_parts(dest.path()), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn restore_rejects_same_size_different_content_destination() {
    let mut fixture = Fixture::new();
    let data = pseudo_random(0x4242, 1500);
    fixture.store(std::slice::from_ref(&data)).await;
    let file_hash = fixture.add_file(std::slice::from_ref(&data), &["samesize.bin"]);
    let dest = tempdir().unwrap();

    // Same byte count, different bytes: length alone must never read as
    // "already restored".
    let mut imposter = data.clone();
    imposter[0] ^= 0xff;
    imposter[data.len() - 1] ^= 0xff;
    assert_eq!(imposter.len(), data.len());
    let target = dest.path().join("samesize.bin");
    std::fs::write(&target, &imposter).unwrap();

    let before = fixture.bytes_read();
    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        std::slice::from_ref(&file_hash),
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();

    assert_eq!(plan.initial_summary().files_conflicted, 1);
    assert_eq!(plan.initial_summary().files_skipped, 0);
    assert!(plan.needed_blob_paths().is_empty());

    let summary = execute_restore(plan, &fixture.backend, &fixture.keys, test_config(), |_| {})
        .await
        .unwrap();

    assert_eq!(summary.files_conflicted, 1);
    assert_eq!(summary.files_skipped, 0);
    assert_eq!(summary.files_restored, 0);
    assert_eq!(fixture.bytes_read() - before, 0);
    assert_eq!(std::fs::read(&target).unwrap(), imposter);
    assert_eq!(leftover_parts(dest.path()), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn restore_never_overwrites_existing_different_file() {
    let mut fixture = Fixture::new();
    let data = pseudo_random(0x4141, 1400);
    fixture.store(std::slice::from_ref(&data)).await;
    let file_hash = fixture.add_file(std::slice::from_ref(&data), &["taken.bin"]);
    let dest = tempdir().unwrap();

    let target = dest.path().join("taken.bin");
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::write(&target, b"unrelated content").unwrap();

    let before = fixture.bytes_read();
    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        std::slice::from_ref(&file_hash),
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(plan.initial_summary().files_conflicted, 1);
    assert!(plan.needed_blob_paths().is_empty());

    let summary = execute_restore(plan, &fixture.backend, &fixture.keys, test_config(), |_| {})
        .await
        .unwrap();

    assert_eq!(summary.files_conflicted, 1);
    assert_eq!(summary.files_restored, 0);
    assert_eq!(fixture.bytes_read() - before, 0);
    assert_eq!(std::fs::read(&target).unwrap(), b"unrelated content");
}

#[tokio::test]
async fn restore_relinks_missing_hard_link_when_primary_already_matches() {
    let mut fixture = Fixture::new();
    let data = pseudo_random(0x6161, 1600);
    fixture.store(std::slice::from_ref(&data)).await;
    let file_hash = fixture.add_file(std::slice::from_ref(&data), &["aaa.existing"]);
    let dest = tempdir().unwrap();

    // First restore creates the primary path.
    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        std::slice::from_ref(&file_hash),
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();
    execute_restore(plan, &fixture.backend, &fixture.keys, test_config(), |_| {})
        .await
        .unwrap();
    let primary = dest.path().join("aaa.existing");
    assert_eq!(std::fs::read(&primary).unwrap(), data);

    // Second restore with an additional link that does not exist yet.
    // The primary sorts first, so it stays the file that carries data.
    fixture.plain.files.clear();
    let mut fileref = FileRef::new(vec![ChunkMeta::new(&data)]);
    fileref.paths.insert(PathBuf::from("aaa.existing"));
    fileref.paths.insert(PathBuf::from("zzz.missing-link"));
    fixture.plain.files.insert(file_hash.clone(), fileref);

    let before = fixture.bytes_read();
    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        std::slice::from_ref(&file_hash),
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();
    assert!(plan.needed_blob_paths().is_empty());
    assert_eq!(plan.initial_summary().files_skipped, 1);

    let summary = execute_restore(plan, &fixture.backend, &fixture.keys, test_config(), |_| {})
        .await
        .unwrap();

    assert_eq!(summary.files_skipped, 1);
    assert_eq!(fixture.bytes_read() - before, 0);
    let link = dest.path().join("zzz.missing-link");
    assert_eq!(std::fs::read(&link).unwrap(), data);
    assert_eq!(
        std::fs::metadata(&link).unwrap().ino(),
        std::fs::metadata(&primary).unwrap().ino()
    );
}

#[tokio::test]
async fn restore_selective_front_chunk_reads_one_span_only() {
    let mut fixture = Fixture::new();
    let chunks: Vec<Vec<u8>> = (0..4)
        .map(|idx| pseudo_random(0x7000 + idx, 4000))
        .collect();
    let blob_path = fixture.store(&chunks).await;

    // Two catalog files over one blob: the front chunk, and the last one.
    let front = fixture.add_file(&[chunks[0].clone()], &["front.bin"]);
    let _back = fixture.add_file(&[chunks[3].clone()], &["back.bin"]);
    let dest = tempdir().unwrap();

    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        std::slice::from_ref(&front),
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(plan.needed_blob_paths(), vec![blob_path.clone()]);

    let summary = execute_restore(plan, &fixture.backend, &fixture.keys, test_config(), |_| {})
        .await
        .unwrap();

    assert_eq!(summary.files_restored, 1);
    assert_eq!(
        std::fs::read(dest.path().join("front.bin")).unwrap(),
        chunks[0]
    );

    // The front chunk lives in segment 0, so exactly one on-disk segment
    // is fetched: no whole-blob GET and no padding.
    let whole_blob_len = fixture.blob_len(&blob_path);
    assert_eq!(
        fixture.bytes_read(),
        format::ON_DISK_SEGMENT_SIZE as u64,
        "expected a single-segment span read"
    );
    assert!(fixture.bytes_read() < whole_blob_len);
    assert_eq!(leftover_parts(dest.path()), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn restore_finalizes_complete_part_file_without_fetching() {
    let mut fixture = Fixture::new();
    let data = pseudo_random(0x9191, 2100);
    fixture.store(std::slice::from_ref(&data)).await;
    let file_hash = fixture.add_file(std::slice::from_ref(&data), &["complete.bin"]);
    let dest = tempdir().unwrap();

    // A `.part` file holding every byte, as if the process died right
    // before the atomic rename.
    let target = dest.path().join("complete.bin");
    let partial = part_path(&target);
    std::fs::write(&partial, &data).unwrap();

    let mut events = Vec::new();
    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        std::slice::from_ref(&file_hash),
        Some(dest.path()),
        &mut |event| events.push(event),
    )
    .unwrap();

    assert_eq!(plan.pending_files_count(), 0);
    assert!(plan.needed_blob_paths().is_empty());
    assert_eq!(plan.initial_summary().files_restored, 1);
    assert_eq!(
        plan.initial_summary().bytes_reused_from_part,
        data.len() as u64
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            RestoreEvent::PartResumed {
                remaining_bytes: 0,
                ..
            }
        )),
        "expected a zero-remaining PartResumed event"
    );

    assert_eq!(std::fs::read(&target).unwrap(), data);
    assert!(!partial.exists());
    assert_eq!(fixture.bytes_read(), 0);
}

#[tokio::test]
async fn restore_refuses_a_blob_without_a_catalog_header() {
    // A pre-v4 object indexed by an older catalog carries no v4 geometry,
    // so planning must refuse it outright instead of reading bytes.
    let mut fixture = Fixture::new();
    let mut v3 = Vec::new();
    v3.extend_from_slice(&format::MAGIC_BLOB);
    v3.extend_from_slice(&3u16.to_le_bytes());
    v3.extend_from_slice(&[0u8; 400]);
    let path = fixture.store_raw(v3).await;

    let chunk = pseudo_random(0x1111, 100);
    let chunk_hash = Hash::from(hash::multihash(&chunk).to_bytes());
    // A v3-era location: offset 0, size 100, no v4 framing.
    let location = BlobBlockLocation {
        path: path.clone(),
        payload_offset: 0,
        stored_len: 100,
        raw_len: 100,
        codec: 0,
    };
    fixture.blob.add_chunk_location(&chunk_hash, &location);
    let file_hash = fixture.add_file(std::slice::from_ref(&chunk), &["legacy.bin"]);

    let dest = tempdir().unwrap();
    let err = plan_restore(
        &fixture.plain,
        &fixture.blob,
        std::slice::from_ref(&file_hash),
        Some(dest.path()),
        &mut |_| {},
    )
    .expect_err("a blob with no catalog geometry cannot be planned");
    assert!(
        err.to_string().contains("no catalog header"),
        "expected a missing-header refusal, got: {err}"
    );
    assert_eq!(leftover_parts(dest.path()), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn restore_never_writes_plaintext_from_a_pre_v4_object() {
    // A pre-v4 object paired with a fabricated v4 header must fail
    // authentication, never produce bytes.
    let mut fixture = Fixture::new();
    let mut v2 = Vec::new();
    v2.extend_from_slice(&format::MAGIC_BLOB);
    v2.extend_from_slice(&2u16.to_le_bytes());
    v2.extend_from_slice(&[0x5A; 4_000]);
    let path = fixture.store_raw(v2).await;

    let chunk = pseudo_random(0x2222, 100);
    let chunk_hash = Hash::from(hash::multihash(&chunk).to_bytes());
    fixture.blob.add_chunk_location(
        &chunk_hash,
        &BlobBlockLocation {
            path: path.clone(),
            payload_offset: 0,
            stored_len: 100,
            raw_len: 100,
            codec: 0,
        },
    );
    fixture.blob.set_blob_header(
        path,
        BlobHeader {
            kek_version: 0,
            wrapped_dek: vec![0x11; 60],
            segment_size: SEGMENT_SIZE,
            segment_count: 16,
        },
    );
    let file_hash = fixture.add_file(std::slice::from_ref(&chunk), &["legacy.bin"]);

    let dest = tempdir().unwrap();
    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        std::slice::from_ref(&file_hash),
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();
    let err = execute_restore(plan, &fixture.backend, &fixture.keys, test_config(), |_| {})
        .await
        .expect_err("a pre-v4 object must not decrypt under a v4 header");
    assert!(
        matches!(err, BluError::DecryptionFailed(_)),
        "expected a decryption failure, got {err:?}"
    );
    assert!(!dest.path().join("legacy.bin").exists());
    assert_eq!(leftover_parts(dest.path()), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn restore_bulk_reads_the_whole_blob_in_one_get() {
    let mut fixture = Fixture::new();
    let chunks: Vec<Vec<u8>> = (0..8u64)
        .map(|i| pseudo_random(0x8100 + i, 40_000))
        .collect();
    let blob_path = fixture.store(&chunks).await;
    let file_hash = fixture.add_file(&chunks, &["bulk.bin"]);
    let dest = tempdir().unwrap();

    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        std::slice::from_ref(&file_hash),
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();
    let before_calls = match &fixture.backend {
        storage::BackendKind::Local(local) => local.read_calls(),
        _ => 0,
    };
    let summary = execute_restore(plan, &fixture.backend, &fixture.keys, test_config(), |_| {})
        .await
        .unwrap();
    assert_eq!(summary.files_restored, 1);
    assert_eq!(
        std::fs::read(dest.path().join("bulk.bin")).unwrap(),
        concat(&chunks)
    );

    let calls = match &fixture.backend {
        storage::BackendKind::Local(local) => local.read_calls() - before_calls,
        _ => 0,
    };
    assert_eq!(calls, 1, "a bulk restore reads its blob in one GET");

    // The one span read covers exactly the segments the chunks occupy and
    // stops before the padding.
    let used_segments = fixture
        .blob
        .map
        .values()
        .map(|loc| (loc.payload_offset + loc.stored_len - 1) / SEGMENT_SIZE + 1)
        .max()
        .unwrap();
    assert_eq!(
        fixture.bytes_read(),
        used_segments as u64 * format::ON_DISK_SEGMENT_SIZE as u64
    );
    assert!(fixture.bytes_read() < fixture.blob_len(&blob_path));
}

#[tokio::test]
async fn restore_full_cover_reads_the_whole_object_once() {
    // A blob whose chunk data reaches the final segment plans a single
    // `(0, K - 1)` span, so the fetch is one whole-object GET. The header
    // must be skipped before segment 0 is decrypted.
    let mut fixture = Fixture::new();
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let mut total = 0usize;
    let mut seed = 0x8300u64;
    loop {
        let chunk = pseudo_random(seed, 4000);
        let (stored, _) = format::compress_chunk(&chunk).unwrap();
        let entries_after = chunks.len() + 1;
        let footprint = total
            + stored.len()
            + format::max_toc_encoded_bytes(entries_after)
            + format::TOC_FOOTER_SIZE;
        if footprint + 200 > format::payload_size(16) {
            break;
        }
        total += stored.len();
        seed += 1;
        chunks.push(chunk);
    }
    let blob_path = fixture.store(&chunks).await;
    let file_hash = fixture.add_file(&chunks, &["whole.bin"]);
    let dest = tempdir().unwrap();

    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        std::slice::from_ref(&file_hash),
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();

    let before_calls = match &fixture.backend {
        storage::BackendKind::Local(local) => local.read_calls(),
        _ => 0,
    };
    let summary = execute_restore(plan, &fixture.backend, &fixture.keys, test_config(), |_| {})
        .await
        .unwrap();

    assert_eq!(summary.files_restored, 1);
    assert_eq!(
        std::fs::read(dest.path().join("whole.bin")).unwrap(),
        concat(&chunks)
    );

    let calls = match &fixture.backend {
        storage::BackendKind::Local(local) => local.read_calls() - before_calls,
        _ => 0,
    };
    assert_eq!(calls, 1, "a full-cover plan reads the object once");
    assert_eq!(
        fixture.bytes_read(),
        fixture.blob_len(&blob_path),
        "a full-cover plan transfers the whole object, header included"
    );
}

/// One blob payload at the 1 MiB rung, used by the whole-object tests.
const FULL_COVER_BYTES: usize = SEGMENT_SIZE as usize * 16;

/// Encrypt an exact-geometry payload with a fresh DEK.
///
/// Gives the tests a valid v4 object and its header without going through
/// the writer's packing rules.
fn seal_raw_payload(
    keys: &DekProvider,
    payload: Vec<u8>,
    segment_count: u32,
) -> (Vec<u8>, BlobHeader) {
    assert_eq!(
        payload.len(),
        segment_count as usize * SEGMENT_SIZE as usize
    );
    let (dek, wrapped_dek, kek_version) = keys.wrap_dek().unwrap();
    let header = BlobHeader {
        kek_version,
        wrapped_dek,
        segment_size: SEGMENT_SIZE,
        segment_count,
    };
    let mut object = Vec::with_capacity(header.total_size());
    format::write_header(
        &mut object,
        header.kek_version,
        &header.wrapped_dek,
        header.segment_size,
        header.segment_count,
    )
    .unwrap();
    dek.encrypt_segments_into(&payload, &header.segment_aad(), &mut object)
        .unwrap();
    (object, header)
}

/// A ToC entry that spans every segment of a 1 MiB rung blob.
fn full_cover_entry(chunk: &[u8]) -> TocEntry {
    TocEntry {
        chunk_hash: Hash::from(hash::multihash(chunk).to_bytes()),
        payload_offset: 0,
        stored_len: FULL_COVER_BYTES as u32,
        raw_len: FULL_COVER_BYTES as u32,
        codec: ChunkCodec::Raw.to_u8(),
    }
}

/// Index one full-cover chunk against `path` with `header` and return the
/// file hash that selects it.
fn index_full_cover(
    fixture: &mut Fixture,
    path: PathBuf,
    header: BlobHeader,
    chunk: &[u8],
) -> Hash {
    let entry = full_cover_entry(chunk);
    fixture.blob.set_blob_header(path.clone(), header);
    fixture
        .blob
        .add_chunk_location(&entry.chunk_hash, &BlobBlockLocation::new(path, &entry));
    fixture.add_file(std::slice::from_ref(&chunk.to_vec()), &["cover.bin"])
}

/// Plan and run a full-cover restore of one synthetic object, asserting that
/// nothing reached disk, and return the error.
///
/// `build` seals the object with the fixture's own KEK, so the only thing a
/// mutation can break is the catalog copy it touches.
async fn full_cover_failure(
    build: impl FnOnce(&DekProvider) -> (Vec<u8>, BlobHeader),
    mutate: impl FnOnce(&mut BlobHeader),
) -> BluError {
    let mut fixture = Fixture::new();
    let chunk = vec![0u8; FULL_COVER_BYTES];
    let (object, header) = build(&fixture.keys);
    let path = fixture.store_raw(object).await;

    let mut catalog_header = header;
    mutate(&mut catalog_header);
    let file_hash = index_full_cover(&mut fixture, path, catalog_header, &chunk);

    let dest = tempdir().unwrap();
    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        std::slice::from_ref(&file_hash),
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();

    let err = execute_restore(plan, &fixture.backend, &fixture.keys, test_config(), |_| {})
        .await
        .expect_err("the object must not restore");
    assert!(
        !dest.path().join("cover.bin").exists(),
        "a refused object must never create its destination"
    );
    assert_eq!(
        leftover_parts(dest.path()),
        Vec::<PathBuf>::new(),
        "a refused object must not leave a partial file"
    );
    err
}

#[tokio::test]
async fn restore_refuses_a_pre_v4_blob_on_the_whole_object_path() {
    // A v3-shaped object with a plausible v4 catalog header: the whole-object
    // read must refuse it at the header check, not as an opaque AEAD error.
    let err = full_cover_failure(
        |keys| {
            let (_, header) = seal_raw_payload(keys, vec![0u8; FULL_COVER_BYTES], 16);
            let mut legacy = Vec::new();
            legacy.extend_from_slice(&format::MAGIC_BLOB);
            legacy.extend_from_slice(&3u16.to_le_bytes());
            legacy.extend_from_slice(&[0x44; 4_000]);
            (legacy, header)
        },
        |_| {},
    )
    .await;
    assert!(
        err.to_string().contains("pre-v4"),
        "expected a pre-v4 refusal, got: {err}"
    );
}

#[tokio::test]
async fn restore_refuses_a_v2_blob_on_the_whole_object_path() {
    let err = full_cover_failure(
        |keys| {
            let (_, header) = seal_raw_payload(keys, vec![0u8; FULL_COVER_BYTES], 16);
            let mut legacy = Vec::new();
            legacy.extend_from_slice(&format::MAGIC_BLOB);
            legacy.extend_from_slice(&2u16.to_le_bytes());
            legacy.extend_from_slice(&[0x55; 4_000]);
            (legacy, header)
        },
        |_| {},
    )
    .await;
    assert!(
        err.to_string().contains("pre-v4"),
        "expected a pre-v4 refusal, got: {err}"
    );
}

#[tokio::test]
async fn restore_refuses_a_whole_object_with_trailing_garbage() {
    let err = full_cover_failure(
        |keys| {
            let (mut object, header) = seal_raw_payload(keys, vec![0u8; FULL_COVER_BYTES], 16);
            object.extend_from_slice(b"trailing garbage that no header describes");
            (object, header)
        },
        |_| {},
    )
    .await;
    assert!(
        err.to_string().contains("truncated or oversized object"),
        "expected an exact-size refusal, got: {err}"
    );
}

#[tokio::test]
async fn restore_refuses_a_catalog_header_that_disagrees_with_the_object() {
    // Rotated KEK version in the catalog copy only.
    let err = full_cover_failure(
        |keys| seal_raw_payload(keys, vec![0u8; FULL_COVER_BYTES], 16),
        |catalog| catalog.kek_version = catalog.kek_version.wrapping_add(1),
    )
    .await;
    assert!(
        err.to_string().contains("kek_version mismatch"),
        "expected a kek_version refusal, got: {err}"
    );

    // Different wrapped DEK bytes in the catalog copy only.
    let err = full_cover_failure(
        |keys| seal_raw_payload(keys, vec![1u8; FULL_COVER_BYTES], 16),
        |catalog| catalog.wrapped_dek[0] ^= 0xFF,
    )
    .await;
    assert!(
        err.to_string().contains("wrapped DEK mismatch"),
        "expected a wrapped-DEK refusal, got: {err}"
    );
}

#[tokio::test]
async fn restore_holds_only_the_decrypted_span_not_the_chunk_total() {
    // Twenty distinct, highly compressible 1 MiB chunks: 20 MiB of plaintext
    // packed into a single 1 MiB rung blob. The restore must hold the span
    // buffer, not the decompressed chunk total.
    let mut fixture = Fixture::new();
    // Each chunk is 1 MiB: a 40 KiB incompressible head plus a zero tail, so
    // it stores at about 41 KiB and twenty of them fill most of a 1 MiB rung.
    let chunks: Vec<Vec<u8>> = (0..20u64)
        .map(|i| {
            let mut chunk = vec![0u8; 1024 * 1024];
            let head = pseudo_random(0x9300 + i, 40 * 1024);
            chunk[..head.len()].copy_from_slice(&head);
            chunk
        })
        .collect();
    let total_raw: usize = chunks.iter().map(Vec::len).sum();
    assert_eq!(total_raw, 20 * 1024 * 1024);

    fixture.store(&chunks).await;
    let file_hash = fixture.add_file(&chunks, &["dense.bin"]);
    let dest = tempdir().unwrap();
    let plan = plan_restore(
        &fixture.plain,
        &fixture.blob,
        std::slice::from_ref(&file_hash),
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(plan.total_blobs(), 1);

    // Fetch the blob through the real producer seam and measure what it
    // hands to the writer. Everything needed later is cloned out of the plan
    // so the plan itself can move into `execute_restore`.
    let (job, payload_bound, total_size, blob_path) = {
        let work = plan.blob_order.first().expect("one blob group");
        let job = super::fetch::BlobFetchJob {
            blob_idx: 0,
            blob_path: work.blob_path.clone(),
            header: work.header.clone(),
            spans: work.spans.clone(),
            entries: work
                .targets
                .iter()
                .map(|target| target.toc_entry.clone())
                .collect(),
        };
        (
            job,
            format::payload_size(work.header.segment_count),
            work.header.total_size(),
            work.blob_path.clone(),
        )
    };
    assert_eq!(
        payload_bound,
        1024 * 1024,
        "test needs the blob to land on the 1 MiB rung"
    );
    let (tx, _rx) = tokio::sync::mpsc::channel(1);
    let decrypt_sem = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    let (spans, fetched) =
        super::fetch::fetch_blob_chunks(&job, &fixture.backend, &fixture.keys, &decrypt_sem, &tx)
            .await
            .unwrap();

    assert!(fetched > 0);
    assert_eq!(spans.span_count(), job.spans.len());
    assert!(
        spans.decrypted_bytes() <= payload_bound,
        "the seam holds {} decrypted bytes, over the {} byte blob payload",
        spans.decrypted_bytes(),
        payload_bound
    );
    assert!(
        spans.decrypted_bytes() < total_raw / 4,
        "the seam holds {} decrypted bytes for {} bytes of chunk plaintext",
        spans.decrypted_bytes(),
        total_raw
    );
    assert!(
        spans.decrypted_bytes() >= 512 * 1024,
        "the test needs a span that fills most of the rung, got {} bytes",
        spans.decrypted_bytes()
    );

    // Decoding every chunk out of those spans reproduces the input, and the
    // full pipeline restores the file byte for byte.
    for (entry, expected) in job.entries.iter().zip(chunks.iter()) {
        let stored = spans.stored(entry).unwrap();
        let decoded = format::decode_chunk_payload(entry, stored).unwrap();
        assert_eq!(&decoded, expected);
    }

    let summary = execute_restore(plan, &fixture.backend, &fixture.keys, test_config(), |_| {})
        .await
        .unwrap();
    assert_eq!(summary.files_restored, 1);
    assert_eq!(
        std::fs::read(dest.path().join("dense.bin")).unwrap(),
        concat(&chunks)
    );
    assert_eq!(leftover_parts(dest.path()), Vec::<PathBuf>::new());
    assert_eq!(
        fixture.blob_len(&blob_path),
        total_size as u64,
        "the stored object is exactly the rung the header describes"
    );
}
