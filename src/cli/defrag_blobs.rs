use std::path::PathBuf;

use crate::blob::{delete_old_blobs, repack_blobs};
use crate::cli::clapargs::DefragBlobsArgs;
use crate::cli::helpers::{init_backend, load_config_and_keys, push_indexes_or_fail, LoadOptions};
use crate::error::BluError;
use crate::storage::BackendKind;

/// Repack partially-dead blobs that have accumulated dead chunks from prior
/// delete operations.
///
/// Reports candidates (dry-run) or performs the repack and writes the
/// updated index back.
pub async fn defrag_blobs(args: DefragBlobsArgs) -> Result<(), BluError> {
    let (cfg, keys) = load_config_and_keys(&LoadOptions::default())?;
    let mut blob_index = cfg.load_blob_index(&keys)?;

    let pending = blob_index.paths_to_repack.len();
    if pending == 0 {
        println!("No blobs need repacking");
        return Ok(());
    }

    println!("{} blob(s) queued for repack", pending);

    if args.dry_run {
        for blob_path in &blob_index.paths_to_repack {
            let live_chunks = blob_index
                .path_index
                .get(blob_path)
                .map(|s| s.len())
                .unwrap_or(0);
            println!("  {} ({} live chunks)", blob_path.display(), live_chunks,);
        }
        println!("(dry run, no changes made)");
        return Ok(());
    }

    let backend = init_backend(&cfg, args.backend.as_deref()).await?;

    let result = repack_blobs(&mut blob_index, &backend, &keys).await?;

    cfg.write_blob_index(&blob_index, &keys)?;

    // Repacking rewrote blobs on the backend; sync the indexes so they
    // reflect the new blob layout. Old blobs are only deleted after the
    // remote catalog no longer references them.
    push_indexes_or_fail(&cfg, &keys, args.backend.as_deref(), Some(&backend)).await?;

    // The merged catalog decides: a peer that still needs a chunk from a
    // replaced blob makes the merge un-retire it, so it must survive.
    let merged_blob = cfg.load_blob_index_or_default(&keys);
    let old_blobs: Vec<PathBuf> = result
        .old_blobs
        .iter()
        .filter(|p| {
            merged_blob.retired_blobs.contains(*p) && !merged_blob.path_index.contains_key(*p)
        })
        .cloned()
        .collect();
    let blobs_deleted = delete_blobs_and_warn(&backend, &old_blobs).await;

    println!(
        "Repacked {} blob(s), moved {} chunks, deleted {} old blob(s)",
        result.blobs_repacked, result.chunks_moved, blobs_deleted,
    );

    Ok(())
}

/// Delete replaced blob paths from `backend`, warning about any
/// non-fatal deletion failures.
///
/// Returns the number of blobs actually deleted.
async fn delete_blobs_and_warn(backend: &BackendKind, paths: &[PathBuf]) -> usize {
    let (deleted, errors) = delete_old_blobs(backend, paths).await;
    if !errors.is_empty() {
        eprintln!(
            "Warning: failed to delete {} old blob(s) from backend:",
            errors.len()
        );
        for (path, error) in &errors {
            eprintln!("  {}: {}", path.display(), error);
        }
    }
    deleted
}
