//! Unit and integration tests for the restore engine.
//!
//! Integration tests run against a real `Local` backend and real encrypted
//! v2 and v3 blobs, so byte-for-byte, inode, and fetch-volume assertions
//! cover the whole path.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use tempfile::{tempdir, TempDir};

use super::fetch::decrypt_blob_to_plaintext;
use super::writer::verify_chunk_bytes;
use super::{execute_restore, part_path_for, plan_restore, RestoreConfig, RestoreEvent};
use crate::blob::{BlobBlockLocation, BlobIndex};
use crate::block::{ChunkMeta, FileRef, PlainIndex};
use crate::compression::{compress, compress_with_progress};
use crate::dek_provider::{encrypt_envelope, encrypt_envelope_segmented, DekProvider};
use crate::error::BluError;
use crate::hash::{self, Hash, StreamingHash};
use crate::io::Position;
use crate::keys::kek::Kek;
use crate::storage;
use crate::v2format::FileType;
use crate::v3format;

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

/// Deterministic low-compressibility bytes, so blobs span real
/// segments and a chunk boundary is a real gzip flush point.
fn pseudo_random(seed: u64, len: usize) -> Vec<u8> {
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

    async fn store_v3(&mut self, chunks: &[Vec<u8>], segment_size: usize) -> PathBuf {
        let data = concat(chunks);
        let mut endpoints = Vec::with_capacity(chunks.len());
        let mut total = 0usize;
        for chunk in chunks {
            total += chunk.len();
            endpoints.push(total);
        }
        let (compressed, compressed_ends) = compress_with_progress(&data, &endpoints).unwrap();
        let encrypted = encrypt_envelope_segmented(&compressed, segment_size, &self.keys).unwrap();
        self.store(&encrypted, chunks, Some(&compressed_ends)).await
    }

    async fn store_v2(&mut self, chunks: &[Vec<u8>]) -> PathBuf {
        let data = concat(chunks);
        let compressed = compress(&data).unwrap();
        let encrypted = encrypt_envelope(&compressed, FileType::Blob, &self.keys).unwrap();
        self.store(&encrypted, chunks, None).await
    }

    async fn store(
        &mut self,
        encrypted: &[u8],
        chunks: &[Vec<u8>],
        compressed_ends: Option<&[u64]>,
    ) -> PathBuf {
        let blob_hash = Hash::from(hash::multihash(encrypted).to_bytes());
        let path = self
            .backend
            .write_data(&blob_hash, encrypted.to_vec())
            .await
            .unwrap();

        let mut offset = 0usize;
        for (idx, chunk) in chunks.iter().enumerate() {
            let chunk_hash = Hash::from(hash::multihash(chunk).to_bytes());
            let position = Position {
                offset,
                size: chunk.len(),
            };
            let location = match compressed_ends {
                Some(ends) => BlobBlockLocation::new_v3(path.clone(), position, ends[idx]),
                None => BlobBlockLocation::new(path.clone(), position),
            };
            self.blob.add_chunk_location(&chunk_hash, &location);
            offset += chunk.len();
        }
        path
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
fn decrypt_blob_to_plaintext_v2() {
    let keys = local_keys();
    let plain = b"hello v2 restore path";
    let compressed = compress(plain).unwrap();
    let raw = encrypt_envelope(&compressed, FileType::Blob, &keys).unwrap();
    assert_eq!(v3format::peek_version(&raw), Some(2));

    let out = decrypt_blob_to_plaintext(&raw, &keys).unwrap();
    assert_eq!(out, plain);
}

#[test]
fn decrypt_blob_to_plaintext_v3() {
    let keys = local_keys();
    let plain = b"hello v3 restore path that is a bit longer for segments";
    let compressed = compress(plain).unwrap();
    let raw = encrypt_envelope_segmented(&compressed, 64, &keys).unwrap();
    assert_eq!(
        v3format::peek_version(&raw),
        Some(v3format::FORMAT_VERSION_V3)
    );

    let out = decrypt_blob_to_plaintext(&raw, &keys).unwrap();
    assert_eq!(out, plain);
}

#[test]
fn decrypt_blob_to_plaintext_v3_rejects_wrong_kek() {
    let keys_write = local_keys();
    let keys_read = local_keys();
    let compressed = compress(b"secret").unwrap();
    let raw = encrypt_envelope_segmented(&compressed, 64, &keys_write).unwrap();

    let err = decrypt_blob_to_plaintext(&raw, &keys_read).unwrap_err();
    assert!(
        err.to_string().to_lowercase().contains("decrypt")
            || err.to_string().to_lowercase().contains("fail"),
        "unexpected error: {err}"
    );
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

#[tokio::test]
async fn restore_multi_file_v3_and_v2_with_hard_links_and_empty_file() {
    let mut fixture = Fixture::new();
    let a = pseudo_random(0x1111, 3000);
    let b = pseudo_random(0x2222, 2500);
    let c = pseudo_random(0x3333, 1000);
    let d = pseudo_random(0x4444, 700);

    // Chunk `a` appears twice inside file one, `b` is shared between a
    // v3 blob and a v2 blob, and `d` lives in its own v3 blob.
    fixture
        .store_v3(&[a.clone(), b.clone(), a.clone()], 1024)
        .await;
    fixture.store_v2(&[c.clone(), b.clone()]).await;
    fixture.store_v3(std::slice::from_ref(&d), 1024).await;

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
    fixture.store_v3(std::slice::from_ref(&a), 1024).await;
    fixture.store_v2(std::slice::from_ref(&b)).await;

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

    let blob_a = fixture.store_v3(std::slice::from_ref(&a), 1024).await;
    let mut blob_b = Vec::new();
    for chunk in &b_chunks {
        // One blob per chunk keeps already-valid chunks cheap.
        blob_b.push(fixture.store_v3(std::slice::from_ref(chunk), 1024).await);
    }
    let blob_c = fixture.store_v2(&c_chunks).await;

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

    let expected_delta =
        fixture.blob_len(&blob_b[2]) + fixture.blob_len(&blob_b[3]) + fixture.blob_len(&blob_c);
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
async fn restore_repairs_corrupt_or_wrong_size_part_file() {
    let mut fixture = Fixture::new();
    let x_chunks = vec![pseudo_random(0xd1d1, 1200), pseudo_random(0xd2d2, 1100)];
    let y_chunks = vec![pseudo_random(0xe1e1, 1000), pseudo_random(0xe2e2, 1300)];
    fixture.store_v3(&x_chunks, 1024).await;
    fixture.store_v2(&y_chunks).await;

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
    let blob_path = fixture.store_v3(std::slice::from_ref(&good), 1024).await;
    let file_hash = fixture.add_file(std::slice::from_ref(&good), &["corrupt.bin"]);
    let dest = tempdir().unwrap();

    let full_path = fixture.datadir().join(&blob_path);
    let mut tampered = std::fs::read(&full_path).unwrap();
    let last = tampered.len() - 4;
    tampered[last] ^= 0xff;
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

    // Case 2: the catalog claims content the blob does not hold, so
    // chunk verification fails after the bytes were decrypted.
    let mut fixture = Fixture::new();
    let stored = pseudo_random(0xf2f2, 900);
    let blob_path = fixture.store_v3(std::slice::from_ref(&stored), 1024).await;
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
        err.to_string().contains("block hash mismatch"),
        "expected a chunk hash mismatch, got {err}"
    );
    assert!(!dest.path().join("mismatch.bin").exists());
    assert_eq!(leftover_parts(dest.path()), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn restore_rejects_same_size_different_content_destination() {
    let mut fixture = Fixture::new();
    let data = pseudo_random(0x4242, 1500);
    fixture.store_v3(std::slice::from_ref(&data), 1024).await;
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
    fixture.store_v3(std::slice::from_ref(&data), 1024).await;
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
    fixture.store_v3(std::slice::from_ref(&data), 1024).await;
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
async fn restore_selective_front_chunk_fetches_v3_prefix_only() {
    let mut fixture = Fixture::new();
    let chunks: Vec<Vec<u8>> = (0..4)
        .map(|idx| pseudo_random(0x7000 + idx, 4000))
        .collect();
    let blob_path = fixture.store_v3(&chunks, 1024).await;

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

    let whole_blob_len = fixture.blob_len(&blob_path);
    assert!(
        fixture.bytes_read() < whole_blob_len,
        "prefix fetch read {} of {} bytes",
        fixture.bytes_read(),
        whole_blob_len
    );
    assert_eq!(leftover_parts(dest.path()), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn restore_finalizes_complete_part_file_without_fetching() {
    let mut fixture = Fixture::new();
    let data = pseudo_random(0x9191, 2100);
    fixture.store_v3(std::slice::from_ref(&data), 1024).await;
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
