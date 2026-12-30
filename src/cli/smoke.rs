//! End-to-end smoke tests for the main vault data pipeline.
//!
//! Exercises library APIs that back the CLI (init → backup → list/status →
//! restore → delete → doctor) without requiring the agent daemon.
//!
//! Multi-device smokes (shared local backend, two vault dirs) lock the
//! git-like multi-writer acceptance criteria.

#![cfg(test)]

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use age::Identity;
use tempfile::tempdir;

use crate::blob::{BlobBuffer, EncBlobReader};
use crate::block::{chunk_bytes, PlainIndex, MIN_CHUNK_SIZE};
use crate::catalog::BlobIndex;
use crate::cli::doctor::{diagnose, CheckStatus};
use crate::cli::{init_vault, open_vault, InitVaultParams, OpenVaultParams};
use crate::config::{self, backend::BackendConfig, Config};
use crate::dek_provider::DekProvider;
use crate::hash::Hash;
use crate::keys::kek::KekStore;
use crate::keys::mnemonic;
use crate::storage::BackendKind;

/// Deterministic pseudo-random bytes for chunking fixtures.
fn deterministic_bytes(len: usize) -> Vec<u8> {
    use blake3::Hasher;
    let mut hasher = Hasher::new();
    hasher.update(b"blu smoke fastcdc fixture");
    let mut out = vec![0u8; len];
    hasher.finalize_xof().fill(&mut out);
    out
}

fn test_pq_recipient() -> String {
    let m = mnemonic::parse_mnemonic(mnemonic::TEST_MNEMONIC).unwrap();
    let seed = mnemonic::mnemonic_to_seed(&m, "");
    mnemonic::derive_pq_recipient(&seed).unwrap().to_string()
}

fn local_keys(cfg: &Config) -> DekProvider {
    let store = KekStore::new(&cfg.bludir());
    let m = mnemonic::parse_mnemonic(mnemonic::TEST_MNEMONIC).unwrap();
    let seed = mnemonic::mnemonic_to_seed(&m, "");
    let pq_identity = mnemonic::derive_pq_identity(&seed).unwrap();
    let (kek, version) = store
        .unwrap_current_kek_with(&[&pq_identity as &dyn Identity])
        .unwrap();
    DekProvider::Local {
        kek,
        kek_version: version,
    }
}

fn setup_vault() -> (tempfile::TempDir, Config, DekProvider) {
    let tmp = tempdir().unwrap();
    init_vault(
        tmp.path(),
        InitVaultParams {
            pq_recipient: test_pq_recipient(),
        },
    )
    .unwrap();

    let mut cfg = config::read_config(tmp.path()).unwrap();
    let data_path = tmp.path().join(".blu/data");
    fs::create_dir_all(&data_path).unwrap();
    let default_name = cfg.default_backend.clone();
    if let Some(config::backend::BackendConfig::Local(ref mut local)) =
        cfg.backends.get_mut(&default_name)
    {
        local.path = data_path;
    }
    cfg.save().unwrap();
    let cfg = config::read_config(tmp.path()).unwrap();
    let keys = local_keys(&cfg);
    (tmp, cfg, keys)
}

async fn backup_tree(
    cfg: &Config,
    keys: &DekProvider,
    paths: &[PathBuf],
) -> (PlainIndex, BlobIndex) {
    let mut plain = cfg.load_plain_index_or_default(keys);
    for p in paths {
        plain.add(p).unwrap();
    }
    cfg.write_plain_index(&plain, keys).unwrap();

    let mut blob = cfg.load_blob_index_or_default(keys);
    let backend = cfg.init_storage_backend().await.unwrap();
    let mut blob_buf = BlobBuffer::new(&backend, keys.clone());

    let file_hashes: Vec<Hash> = plain.files_map_ref().keys().cloned().collect();
    let mut chunks_encrypted = 0usize;
    for file_hash in &file_hashes {
        let file_ref = plain.get_fileref_ref(file_hash).unwrap();
        for cm in &file_ref.chunkmetas {
            if blob.has_chunk(&cm.hash) {
                continue;
            }
            let block_ref = plain.blocks_map_ref().get(&cm.hash).unwrap();
            let data = plain.read_block_bytes(block_ref).unwrap();
            blob_buf.add_chunk(&data, &mut blob).await.unwrap();
            chunks_encrypted += 1;
        }
    }
    if chunks_encrypted > 0 {
        blob_buf.finalize(&mut blob).await.unwrap();
        cfg.write_blob_index(&blob, keys).unwrap();
    }
    (plain, blob)
}

/// Back up local paths then merge-remote + push indexes (CLI `blu backup` shape).
async fn backup_tree_and_push(
    cfg: &Config,
    keys: &DekProvider,
    paths: &[PathBuf],
) -> (PlainIndex, BlobIndex) {
    let (_plain, _blob) = backup_tree(cfg, keys, paths).await;
    let backend = cfg.init_storage_backend().await.unwrap();
    cfg.merge_remote_indexes(&backend, keys).await.unwrap();
    // Re-load after merge so callers see the merged plain index.
    let plain = cfg.load_plain_index_or_default(keys);
    let blob = cfg.load_blob_index_or_default(keys);
    cfg.push_indexes(&backend).await.unwrap();
    (plain, blob)
}

fn point_at_shared_backend(vault_dir: &Path, backend_dir: &Path) -> Config {
    let mut cfg = config::read_config(vault_dir).unwrap();
    fs::create_dir_all(backend_dir).unwrap();
    cfg.backends.clear();
    cfg.backends.insert(
        "remote".into(),
        BackendConfig::Local(config::backend::LocalConfig {
            path: backend_dir.to_path_buf(),
        }),
    );
    cfg.default_backend = "remote".into();
    cfg.save().unwrap();
    config::read_config(vault_dir).unwrap()
}

/// Vault A owns the KEK; shared backend holds blobs + indexes.
async fn setup_primary_vault(vault_dir: &Path, backend_dir: &Path) -> (Config, DekProvider) {
    fs::create_dir_all(vault_dir).unwrap();
    init_vault(
        vault_dir,
        InitVaultParams {
            pq_recipient: test_pq_recipient(),
        },
    )
    .unwrap();
    let cfg = point_at_shared_backend(vault_dir, backend_dir);
    let keys = local_keys(&cfg);
    let backend = cfg.init_storage_backend().await.unwrap();
    cfg.push_indexes(&backend).await.unwrap();
    (cfg, keys)
}

/// Second machine: open existing vault from the shared backend.
async fn setup_secondary_vault(vault_dir: &Path, backend_dir: &Path) -> (Config, DekProvider) {
    open_vault(OpenVaultParams {
        dir: vault_dir.to_path_buf(),
        pq_recipient: test_pq_recipient(),
        backend_name: "remote".into(),
        backend: BackendConfig::Local(config::backend::LocalConfig {
            path: backend_dir.to_path_buf(),
        }),
    })
    .await
    .unwrap();
    let cfg = config::read_config(vault_dir).unwrap();
    let keys = local_keys(&cfg);
    (cfg, keys)
}

async fn pull_indexes(cfg: &Config, keys: &DekProvider) {
    let backend = cfg.init_storage_backend().await.unwrap();
    cfg.pull_indexes_merged(&backend, keys).await.unwrap();
}

fn basenames(plain: &PlainIndex) -> HashSet<String> {
    list_paths(plain)
        .into_iter()
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .collect()
}

async fn restore_file_bytes(
    plain: &PlainIndex,
    blob: &BlobIndex,
    keys: &DekProvider,
    backend: &BackendKind,
    file_hash: &Hash,
) -> Vec<u8> {
    let fileref = plain.get_fileref_ref(file_hash).unwrap();
    let reader = EncBlobReader::new(keys.clone(), backend.clone());
    let mut out = Vec::with_capacity(fileref.total_size() as usize);
    for cm in &fileref.chunkmetas {
        let location = blob.get_block_location_ref(&cm.hash).unwrap();
        let header = blob
            .get_blob_header(location.blob_path())
            .expect("every live blob must have a catalog header")
            .clone();
        let entry = location.to_toc_entry(cm.hash.clone());
        let chunk = reader
            .read_chunk_windowed(location.blob_path(), &header, &entry)
            .await
            .unwrap();
        assert_eq!(chunk.len(), cm.size);
        let actual = crate::hash::Hash::from(crate::hash::multihash(&chunk).to_bytes());
        assert_eq!(actual, cm.hash, "restored chunk hash mismatch");
        out.extend_from_slice(&chunk);
    }
    let whole = crate::hash::Hash::from(crate::hash::multihash(&out).to_bytes());
    // Whole-file hash is incremental Blake3-256 over chunks (same as multihash
    // of full bytes when the file is the concatenation of its chunks).
    assert_eq!(&whole, file_hash, "restored file hash mismatch");
    out
}

/// Tombstone every file and cascade their now-unreferenced chunks out of
/// the blob index, mirroring the `blu rm --all` sequence.
///
/// Nothing is deleted from the storage backend: the caller publishes the
/// indexes first and only then reclaims the blobs the merged catalog
/// still retires. Deleting earlier would pull ciphertext out from under
/// a catalog that still references it.
async fn delete_all_files(cfg: &Config, keys: &DekProvider) -> (PlainIndex, BlobIndex) {
    let mut plain = cfg.load_plain_index(keys).unwrap();
    let mut blob = cfg.load_blob_index_or_default(keys);
    let mut tags = cfg.load_tag_index_or_default(keys);

    let hashes: Vec<Hash> = plain.files_map_ref().keys().cloned().collect();
    for file_hash in &hashes {
        let chunk_hashes: Vec<Hash> = plain
            .get_fileref_ref(file_hash)
            .map(|fr| fr.chunkmetas.iter().map(|cm| cm.hash.clone()).collect())
            .unwrap_or_default();

        plain.tombstone_file(file_hash);
        for chunk_hash in &chunk_hashes {
            if plain.blocks_map_ref().contains_key(chunk_hash) {
                continue;
            }
            if blob.has_chunk(chunk_hash) {
                blob.delete_chunk(chunk_hash).unwrap();
            }
        }
        tags.drop_all_tags(file_hash);
    }

    // The dead blob paths are drained so `paths_to_delete` stays clean
    // for `blu doctor`; `retired_blobs` carries the retirement.
    blob.drain_paths_to_delete();

    cfg.write_plain_index(&plain, keys).unwrap();
    cfg.write_blob_index(&blob, keys).unwrap();
    cfg.write_tag_index(&tags, keys).unwrap();
    (plain, blob)
}

/// Tombstone specific files and cascade their unreferenced chunks out of
/// the blob index, mirroring the first half of `blu rm`.
///
/// Writes the local indexes and returns the fully-dead blob paths that
/// were drained. Nothing is deleted from the backend and nothing is
/// published here.
fn cascade_delete(cfg: &Config, keys: &DekProvider, file_hashes: &[Hash]) -> HashSet<PathBuf> {
    let mut plain = cfg.load_plain_index(keys).unwrap();
    let mut blob = cfg.load_blob_index_or_default(keys);
    let mut tags = cfg.load_tag_index_or_default(keys);

    for file_hash in file_hashes {
        let chunk_hashes: Vec<Hash> = plain
            .get_fileref_ref(file_hash)
            .map(|fr| fr.chunkmetas.iter().map(|cm| cm.hash.clone()).collect())
            .unwrap_or_default();

        plain.tombstone_file(file_hash);
        for chunk_hash in &chunk_hashes {
            if plain.blocks_map_ref().contains_key(chunk_hash) {
                continue;
            }
            if blob.has_chunk(chunk_hash) {
                blob.delete_chunk(chunk_hash).unwrap();
            }
        }
        tags.drop_all_tags(file_hash);
    }

    let dead = blob.drain_paths_to_delete();
    cfg.write_plain_index(&plain, keys).unwrap();
    cfg.write_blob_index(&blob, keys).unwrap();
    cfg.write_tag_index(&tags, keys).unwrap();
    dead
}

/// Publish the local indexes (merge + push) and then delete the dead blob
/// paths the merged catalog still retires, mirroring the second half of
/// `blu rm`.
///
/// Returns the merged indexes, the paths actually deleted, and leaves the
/// backend as the CLI would.
async fn publish_and_reclaim(
    cfg: &Config,
    keys: &DekProvider,
    dead: HashSet<PathBuf>,
) -> (PlainIndex, BlobIndex, Vec<PathBuf>) {
    let backend = cfg.init_storage_backend().await.unwrap();
    cfg.merge_remote_indexes(&backend, keys).await.unwrap();
    cfg.push_indexes(&backend).await.unwrap();

    let merged_blob = cfg.load_blob_index_or_default(keys);
    let merged_plain = cfg.load_plain_index(keys).unwrap();

    let mut deleted = Vec::new();
    for path in dead {
        if merged_blob.retired_blobs.contains(&path) && !merged_blob.path_index.contains_key(&path)
        {
            backend.delete(&path).await.unwrap();
            deleted.push(path);
        }
    }
    deleted.sort();
    (merged_plain, merged_blob, deleted)
}

/// Assert every live chunk's blob exists on the backend and that no live
/// chunk lives in a retired blob.
async fn assert_catalog_ciphertext_present(backend: &BackendKind, blob: &BlobIndex) {
    for (chunk_hash, location) in &blob.map {
        assert!(
            !blob.retired_blobs.contains(location.blob_path()),
            "live chunk {} lives in retired blob {}",
            chunk_hash.dbg_short(12),
            location.blob_path().display()
        );
        assert!(
            backend.exists(location.blob_path()).await.unwrap(),
            "live chunk {} references missing blob {}",
            chunk_hash.dbg_short(12),
            location.blob_path().display()
        );
    }
}

/// Load the catalog as a peer would see it, from a throwaway directory.
async fn peer_catalog(
    backend: &BackendKind,
    keys: &DekProvider,
    scratch: PathBuf,
) -> (PlainIndex, BlobIndex) {
    let mut probe = Config::default();
    probe.set_basedir(scratch);
    probe.pull_indexes(backend).await.unwrap();
    (
        probe.load_plain_index(keys).unwrap(),
        probe.load_blob_index_or_default(keys),
    )
}

fn file_hash_for_path(plain: &PlainIndex, name: &str) -> Hash {
    plain
        .files_map_ref()
        .iter()
        .find(|(_, fr)| fr.paths.iter().any(|p| p.ends_with(name)))
        .map(|(hash, _)| hash.clone())
        .unwrap_or_else(|| panic!("no file entry for {name}"))
}

fn list_paths(plain: &PlainIndex) -> HashSet<PathBuf> {
    plain
        .files_map_ref()
        .values()
        .flat_map(|fr| fr.paths.iter().cloned())
        .collect()
}

#[tokio::test]
async fn vault_pipeline_happy_path() {
    let (tmp, cfg, keys) = setup_vault();

    // Small tree to back up
    let docs = tmp.path().join("docs");
    fs::create_dir_all(&docs).unwrap();
    let a = docs.join("a.txt");
    let b = docs.join("b.txt");
    fs::write(&a, b"alpha content for smoke").unwrap();
    fs::write(&b, b"bravo content for smoke test").unwrap();

    // backup
    let (plain, blob) = backup_tree(&cfg, &keys, std::slice::from_ref(&docs)).await;
    assert_eq!(plain.files_map_ref().len(), 2);
    assert!(blob.count_blob_files() >= 1);
    assert_eq!(
        plain.count_blocks(),
        plain
            .blocks_map_ref()
            .keys()
            .filter(|h| blob.has_chunk(h))
            .count(),
        "all chunks should be encrypted after backup"
    );

    // list
    let paths = list_paths(&plain);
    assert!(paths.iter().any(|p| p.ends_with("a.txt")));
    assert!(paths.iter().any(|p| p.ends_with("b.txt")));

    // status-like summary: encryption coverage + doctor
    let report = diagnose(&cfg, &keys).await.unwrap();
    assert!(
        !report.has_failures(),
        "doctor should be clean after backup: {:?}",
        report.checks
    );
    assert!(report
        .checks
        .iter()
        .any(|c| { c.name == "encryption-coverage" && c.status == CheckStatus::Pass }));

    // restore both files and compare bytes
    let backend = cfg.init_storage_backend().await.unwrap();
    for (file_hash, fileref) in plain.files_map_ref() {
        let restored = restore_file_bytes(&plain, &blob, &keys, &backend, file_hash).await;
        let src_path = fileref.paths.iter().next().unwrap();
        let original = fs::read(src_path).unwrap();
        assert_eq!(restored, original, "restore mismatch for {:?}", src_path);
    }

    // delete all → empty indexes, doctor still clean (empty vault)
    let (plain_after, blob_after) = delete_all_files(&cfg, &keys).await;
    assert!(plain_after.files_map_ref().is_empty());
    assert!(plain_after.blocks_map_ref().is_empty());
    assert_eq!(blob_after.count_chunks_indexed(), 0);

    let report_after = diagnose(&cfg, &keys).await.unwrap();
    assert!(
        !report_after.has_failures(),
        "doctor should be clean after delete: {:?}",
        report_after.checks
    );
}

#[tokio::test]
async fn doctor_fails_on_missing_blob_after_backup() {
    let (tmp, cfg, keys) = setup_vault();

    let f = tmp.path().join("solo.txt");
    fs::write(&f, b"will lose its blob").unwrap();
    let (_plain, blob) = backup_tree(&cfg, &keys, &[f]).await;
    assert!(blob.count_blob_files() >= 1);

    // Delete every blob object from the backend while leaving the index.
    let backend = cfg.init_storage_backend().await.unwrap();
    for path in blob.path_index.keys() {
        backend.delete(path).await.unwrap();
    }

    let report = diagnose(&cfg, &keys).await.unwrap();
    assert!(report.has_failures());
    let presence = report
        .checks
        .iter()
        .find(|c| c.name == "blob-presence")
        .expect("blob-presence check");
    assert_eq!(presence.status, CheckStatus::Fail);
}

#[tokio::test]
async fn bluignore_respected_during_backup_walk() {
    let (tmp, cfg, keys) = setup_vault();

    fs::write(tmp.path().join(".bluignore"), "*.log\n").unwrap();
    fs::write(tmp.path().join("keep.txt"), b"keep me").unwrap();
    fs::write(tmp.path().join("noise.log"), b"ignore me").unwrap();

    let (plain, _blob) = backup_tree(&cfg, &keys, &[tmp.path().to_path_buf()]).await;
    let paths = list_paths(&plain);
    assert!(paths.iter().any(|p| p.ends_with("keep.txt")));
    assert!(
        !paths.iter().any(|p| p.ends_with("noise.log")),
        "ignored file should not be indexed: {:?}",
        paths
    );
}

/// Sequential multi-writer: each side pulls before the next publish.
///
/// With LWW full-index replace this already works when machines always
/// pull before mutating. Locks acceptance criteria 1-3 from the plan.
#[tokio::test]
async fn multi_device_sequential_adds_visible_after_pull() {
    let tmp = tempdir().unwrap();
    let backend_dir = tmp.path().join("backend");
    let vault_a = tmp.path().join("vault-a");
    let vault_b = tmp.path().join("vault-b");

    let (cfg_a, keys_a) = setup_primary_vault(&vault_a, &backend_dir).await;

    // A publishes a.txt
    let a_txt = vault_a.join("a.txt");
    fs::write(&a_txt, b"content from machine A").unwrap();
    backup_tree_and_push(&cfg_a, &keys_a, std::slice::from_ref(&a_txt)).await;

    // B opens and sees a.txt
    let (cfg_b, keys_b) = setup_secondary_vault(&vault_b, &backend_dir).await;
    let plain_b = cfg_b.load_plain_index(&keys_b).unwrap();
    assert_eq!(
        basenames(&plain_b),
        HashSet::from(["a.txt".into()]),
        "B after open should see A's file"
    );

    // B publishes b.txt
    let b_txt = vault_b.join("b.txt");
    fs::write(&b_txt, b"content from machine B").unwrap();
    backup_tree_and_push(&cfg_b, &keys_b, std::slice::from_ref(&b_txt)).await;

    // A pulls and sees a.txt + b.txt
    pull_indexes(&cfg_a, &keys_a).await;
    let plain_a = cfg_a.load_plain_index(&keys_a).unwrap();
    assert_eq!(
        basenames(&plain_a),
        HashSet::from(["a.txt".into(), "b.txt".into()]),
        "A after pull should see B's add"
    );

    // A publishes a2.txt (local index already merged remote via pull)
    let a2_txt = vault_a.join("a2.txt");
    fs::write(&a2_txt, b"second file from A").unwrap();
    backup_tree_and_push(&cfg_a, &keys_a, std::slice::from_ref(&a2_txt)).await;

    // B pulls and sees the full union
    pull_indexes(&cfg_b, &keys_b).await;
    let plain_b = cfg_b.load_plain_index(&keys_b).unwrap();
    assert_eq!(
        basenames(&plain_b),
        HashSet::from(["a.txt".into(), "b.txt".into(), "a2.txt".into()]),
        "B after pull should see A's second add"
    );
}

/// Concurrent multi-writer: both sides add without pulling each other first.
///
/// Desired: after both push and both pull, the index is the union of adds.
/// Current LWW full-index replace loses the first pusher's exclusive add.
/// This is the red test for multi-device index merge.
#[tokio::test]
async fn multi_device_concurrent_adds_preserve_union() {
    let tmp = tempdir().unwrap();
    let backend_dir = tmp.path().join("backend");
    let vault_a = tmp.path().join("vault-a");
    let vault_b = tmp.path().join("vault-b");

    let (cfg_a, keys_a) = setup_primary_vault(&vault_a, &backend_dir).await;

    // Shared baseline so both machines start from the same remote index.
    let base = vault_a.join("base.txt");
    fs::write(&base, b"shared baseline").unwrap();
    backup_tree_and_push(&cfg_a, &keys_a, std::slice::from_ref(&base)).await;

    let (cfg_b, keys_b) = setup_secondary_vault(&vault_b, &backend_dir).await;
    let plain_b = cfg_b.load_plain_index(&keys_b).unwrap();
    assert_eq!(basenames(&plain_b), HashSet::from(["base.txt".into()]));

    // Divergent adds without intermediate pull.
    let a_only = vault_a.join("a_only.txt");
    fs::write(&a_only, b"only on A").unwrap();
    backup_tree_and_push(&cfg_a, &keys_a, std::slice::from_ref(&a_only)).await;

    let b_only = vault_b.join("b_only.txt");
    fs::write(&b_only, b"only on B").unwrap();
    // B still has local index {base} only; merge-on-push keeps a_only.
    backup_tree_and_push(&cfg_b, &keys_b, std::slice::from_ref(&b_only)).await;

    // Both pull the merged remote index.
    pull_indexes(&cfg_a, &keys_a).await;
    pull_indexes(&cfg_b, &keys_b).await;

    let plain_a = cfg_a.load_plain_index(&keys_a).unwrap();
    let plain_b = cfg_b.load_plain_index(&keys_b).unwrap();
    let expected = HashSet::from(["base.txt".into(), "a_only.txt".into(), "b_only.txt".into()]);

    assert_eq!(
        basenames(&plain_a),
        expected,
        "A after concurrent push+pull should keep both machines' adds"
    );
    assert_eq!(
        basenames(&plain_b),
        expected,
        "B after concurrent push+pull should keep both machines' adds"
    );
}

/// A deletes a shared file and pushes; B still has it locally and pushes
/// without pulling first. After both pull, the tombstone must win so the
/// file does not reanimate on either side.
#[tokio::test]
async fn multi_device_delete_tombstone_propagates() {
    let tmp = tempdir().unwrap();
    let backend_dir = tmp.path().join("backend");
    let vault_a = tmp.path().join("vault-a");
    let vault_b = tmp.path().join("vault-b");

    let (cfg_a, keys_a) = setup_primary_vault(&vault_a, &backend_dir).await;

    let shared = vault_a.join("shared.txt");
    fs::write(&shared, b"shared content").unwrap();
    backup_tree_and_push(&cfg_a, &keys_a, std::slice::from_ref(&shared)).await;

    let (cfg_b, keys_b) = setup_secondary_vault(&vault_b, &backend_dir).await;
    assert_eq!(
        basenames(&cfg_b.load_plain_index(&keys_b).unwrap()),
        HashSet::from(["shared.txt".into()])
    );

    // A deletes and publishes the tombstone.
    let plain_a_before = cfg_a.load_plain_index(&keys_a).unwrap();
    let all_a: Vec<Hash> = plain_a_before.files_map_ref().keys().cloned().collect();
    let dead = cascade_delete(&cfg_a, &keys_a, &all_a);
    let (plain_a, _, deleted) = publish_and_reclaim(&cfg_a, &keys_a, dead).await;
    assert!(plain_a.files_map_ref().is_empty());
    assert!(!plain_a.deleted_files_ref().is_empty());
    assert_eq!(
        deleted.len(),
        1,
        "the fully-dead blob must be reclaimed after the catalog publish"
    );

    // B never pulled the delete; still has shared.txt and pushes a new file.
    let b_extra = vault_b.join("b_extra.txt");
    fs::write(&b_extra, b"extra on B").unwrap();
    backup_tree_and_push(&cfg_b, &keys_b, std::slice::from_ref(&b_extra)).await;

    pull_indexes(&cfg_a, &keys_a).await;
    pull_indexes(&cfg_b, &keys_b).await;

    let plain_a = cfg_a.load_plain_index(&keys_a).unwrap();
    let plain_b = cfg_b.load_plain_index(&keys_b).unwrap();
    let expected = HashSet::from(["b_extra.txt".into()]);

    assert_eq!(
        basenames(&plain_a),
        expected,
        "A should keep B's add and not revive deleted shared.txt: {:?}",
        basenames(&plain_a)
    );
    assert_eq!(
        basenames(&plain_b),
        expected,
        "B should drop shared.txt after merging A's tombstone: {:?}",
        basenames(&plain_b)
    );

    // The delete did not resurrect a chunk or leave live chunks pointing
    // at missing ciphertext on either side.
    let backend = cfg_a.init_storage_backend().await.unwrap();
    for (cfg, keys) in [(&cfg_a, &keys_a), (&cfg_b, &keys_b)] {
        let blob = cfg.load_blob_index_or_default(keys);
        assert_catalog_ciphertext_present(&backend, &blob).await;
    }
}

/// Single-device `rm` against a populated remote backend.
///
/// The dead blob's ciphertext must survive until the catalog is
/// published, and the publish must not resurrect the deleted chunk or
/// blob on either side.
#[tokio::test]
async fn rm_defers_dead_blob_delete_until_after_push() {
    let tmp = tempdir().unwrap();
    let backend_dir = tmp.path().join("backend");
    let vault = tmp.path().join("vault-a");
    let (cfg, keys) = setup_primary_vault(&vault, &backend_dir).await;

    // Separate backups so each file lands in its own blob.
    let a = vault.join("a.txt");
    fs::write(&a, b"alpha only on device one").unwrap();
    backup_tree_and_push(&cfg, &keys, std::slice::from_ref(&a)).await;

    let b = vault.join("b.txt");
    fs::write(&b, b"bravo stays live on device one").unwrap();
    backup_tree_and_push(&cfg, &keys, std::slice::from_ref(&b)).await;

    let plain = cfg.load_plain_index(&keys).unwrap();
    let blob = cfg.load_blob_index_or_default(&keys);
    assert_eq!(blob.path_index.len(), 2, "test needs two distinct blobs");

    let a_hash = file_hash_for_path(&plain, "a.txt");
    let a_chunk = plain.get_fileref_ref(&a_hash).unwrap().chunkmetas[0]
        .hash
        .clone();
    let dead_path = blob
        .get_block_location_ref(&a_chunk)
        .unwrap()
        .blob_path()
        .clone();

    let backend = cfg.init_storage_backend().await.unwrap();
    assert!(backend.exists(&dead_path).await.unwrap());

    let dead = cascade_delete(&cfg, &keys, std::slice::from_ref(&a_hash));
    assert_eq!(dead, HashSet::from([dead_path.clone()]));

    // Nothing is published yet, so the ciphertext must still be there.
    assert!(
        backend.exists(&dead_path).await.unwrap(),
        "the dead blob must survive until the catalog publish"
    );
    let local_blob = cfg.load_blob_index_or_default(&keys);
    assert!(
        local_blob.retired_blobs.contains(&dead_path),
        "the local blob index must record the retirement"
    );
    assert!(
        local_blob.paths_to_delete.is_empty(),
        "the drained delete set must stay clean for doctor"
    );

    let (merged_plain, merged_blob, deleted) = publish_and_reclaim(&cfg, &keys, dead).await;
    assert_eq!(deleted, vec![dead_path.clone()]);
    assert!(
        !backend.exists(&dead_path).await.unwrap(),
        "the retired blob must be gone after the publish"
    );

    // Neither catalog resurrects the deleted chunk or blob.
    assert!(!merged_blob.has_chunk(&a_chunk));
    assert!(!merged_blob.path_index.contains_key(&dead_path));
    assert!(merged_blob.retired_blobs.contains(&dead_path));
    assert!(!merged_plain.blocks_map_ref().contains_key(&a_chunk));
    assert!(merged_plain.deleted_files_ref().contains_key(&a_hash));
    assert!(basenames(&merged_plain).contains("b.txt"));
    assert!(!basenames(&merged_plain).contains("a.txt"));

    // Every remaining live chunk still resolves to real ciphertext.
    assert_catalog_ciphertext_present(&backend, &merged_blob).await;

    let (peer_plain, peer_blob) = peer_catalog(&backend, &keys, tmp.path().join("probe")).await;
    assert!(!peer_blob.has_chunk(&a_chunk));
    assert!(!peer_blob.path_index.contains_key(&dead_path));
    assert!(peer_blob.retired_blobs.contains(&dead_path));
    assert!(basenames(&peer_plain).contains("b.txt"));
    assert!(!basenames(&peer_plain).contains("a.txt"));
    assert_catalog_ciphertext_present(&backend, &peer_blob).await;
}

/// Multi-device: device 1 deletes a file whose blob a peer still needs
/// for a different file sharing the same chunk.
///
/// The merge must keep the blob live and un-retired, device 1 must not
/// delete it, and the peer's file must still restore.
#[tokio::test]
async fn concurrent_peer_keeps_chunk_in_locally_dead_blob() {
    let tmp = tempdir().unwrap();
    let backend_dir = tmp.path().join("backend");
    let vault_a = tmp.path().join("vault-a");
    let vault_b = tmp.path().join("vault-b");

    let (cfg_a, keys_a) = setup_primary_vault(&vault_a, &backend_dir).await;

    // Device A publishes a file that is exactly one FastCDC chunk, which
    // lands in blob B1. Taking the first chunk of a deterministic buffer
    // makes the shared bytes an exact chunk of both files: chunking only
    // looks backwards, so D's first chunk cannot differ from A's only chunk.
    let fixture = deterministic_bytes(4 * 1024 * 1024);
    let shared_chunk = chunk_bytes(&fixture).into_iter().next().unwrap();
    assert!(shared_chunk.len() >= MIN_CHUNK_SIZE);
    let a_file = vault_a.join("a.bin");
    fs::write(&a_file, &shared_chunk).unwrap();
    backup_tree_and_push(&cfg_a, &keys_a, std::slice::from_ref(&a_file)).await;

    // Device B sees it, then adds a different file whose first chunk is
    // the same bytes: dedup makes D reference the chunk in B1 without a
    // new blob for it.
    let (cfg_b, keys_b) = setup_secondary_vault(&vault_b, &backend_dir).await;
    let mut d_content = shared_chunk.clone();
    d_content.extend_from_slice(b"distinct tail so D has its own file hash");
    let d_file = vault_b.join("d.bin");
    fs::write(&d_file, &d_content).unwrap();
    backup_tree_and_push(&cfg_b, &keys_b, std::slice::from_ref(&d_file)).await;

    let plain_b = cfg_b.load_plain_index(&keys_b).unwrap();
    let blob_b = cfg_b.load_blob_index_or_default(&keys_b);
    let d_hash = file_hash_for_path(&plain_b, "d.bin");
    let d_chunks: Vec<Hash> = plain_b
        .get_fileref_ref(&d_hash)
        .unwrap()
        .chunkmetas
        .iter()
        .map(|cm| cm.hash.clone())
        .collect();
    assert_eq!(d_chunks.len(), 2, "D must span two chunks");
    let d_chunk = d_chunks[0].clone();
    let b1 = blob_b
        .get_block_location_ref(&d_chunk)
        .unwrap()
        .blob_path()
        .clone();

    let plain_a = cfg_a.load_plain_index(&keys_a).unwrap();
    let a_hash = file_hash_for_path(&plain_a, "a.bin");
    let a_chunks: Vec<Hash> = plain_a
        .get_fileref_ref(&a_hash)
        .unwrap()
        .chunkmetas
        .iter()
        .map(|cm| cm.hash.clone())
        .collect();
    assert_eq!(a_chunks, vec![d_chunk.clone()]);
    let blob_a = cfg_a.load_blob_index_or_default(&keys_a);
    assert_eq!(
        blob_a.get_block_location_ref(&d_chunk).unwrap().blob_path(),
        &b1,
        "both files must share the chunk and its blob"
    );

    // A deletes a.bin while the remote already references the chunk from D.
    let dead = cascade_delete(&cfg_a, &keys_a, std::slice::from_ref(&a_hash));
    assert_eq!(dead, HashSet::from([b1.clone()]));

    let backend = cfg_a.init_storage_backend().await.unwrap();
    let (merged_plain, merged_blob, deleted) = publish_and_reclaim(&cfg_a, &keys_a, dead).await;

    assert!(
        deleted.is_empty(),
        "a blob a peer still needs must not be deleted"
    );
    assert!(
        backend.exists(&b1).await.unwrap(),
        "the peer's ciphertext must survive device 1's delete"
    );
    assert!(
        !merged_blob.retired_blobs.contains(&b1),
        "the merge must un-retire the peer's blob"
    );
    assert!(merged_blob.has_chunk(&d_chunk));
    assert_eq!(
        merged_blob
            .get_block_location_ref(&d_chunk)
            .unwrap()
            .blob_path(),
        &b1
    );
    assert!(basenames(&merged_plain).contains("d.bin"));
    assert_catalog_ciphertext_present(&backend, &merged_blob).await;

    // Device B pulls the merged catalog and restores d.bin cleanly.
    pull_indexes(&cfg_b, &keys_b).await;
    let plain_b = cfg_b.load_plain_index(&keys_b).unwrap();
    let blob_b = cfg_b.load_blob_index_or_default(&keys_b);
    assert!(basenames(&plain_b).contains("d.bin"));
    let restored = restore_file_bytes(&plain_b, &blob_b, &keys_b, &backend, &d_hash).await;
    assert_eq!(restored, d_content);
    assert_catalog_ciphertext_present(&backend, &blob_b).await;
}
