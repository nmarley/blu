use std::path::PathBuf;

use crate::cli::clapargs::RestoreArgs;
use crate::cli::helpers::{load_config_and_keys, LoadOptions};
use crate::error::BluError;
use crate::format::human_bytes;
use crate::restore::{execute_restore, plan_restore, RestoreConfig, RestoreEvent, RestoreSummary};
use crate::storage::{self, RestoreTier};
use crate::thaw::{
    self, blocked_restore_error, classify_blobs, default_poll_backoff, default_restore_options,
    format_cold_summary, initiate_thaw, wait_until_readable, Selection,
};

/// Concurrent HEAD requests used to classify blob availability before
/// restore. Eight keeps the initial burst from stampeding TLS
/// handshakes on a slow link.
const COLD_CLASSIFY_CONCURRENCY: usize = 8;
const COLD_THAW_CONCURRENCY: usize = 8;

/// Materialize plaintext files from the catalog and encrypted blobs.
///
/// Restore plans first, so completed files are skipped and cold blobs that
/// nothing needs are never probed. Only the blobs the plan still needs are
/// classified, thawed, and streamed.
pub async fn restore(args: RestoreArgs) -> Result<(), BluError> {
    info!("Started restore");

    let selection = Selection {
        all: args.all,
        hash_prefixes: args.file_hashes.clone(),
        path_glob: args.path.clone(),
    };
    if selection.is_empty() {
        return Err(BluError::Internal(
            "Must specify --file-hashes, --path, or --all".into(),
        ));
    }

    let (cfg, keys) = load_config_and_keys(&LoadOptions::default())?;
    let plain_index = cfg.load_plain_index(&keys)?;
    let blob_index = cfg.load_blob_index_or_default(&keys);

    let backend = match &args.backend {
        Some(name) => cfg.init_named_backend(name).await?,
        None => cfg.init_storage_backend().await?,
    };

    let matched = thaw::match_files(&plain_index, &selection)?;
    if matched.is_empty() {
        println!("No files matched the specified criteria");
        return Ok(());
    }
    println!("Found {} file(s) to restore", matched.len());

    let dest_dir = args.to.as_ref().map(PathBuf::from);
    let plan = plan_restore(
        &plain_index,
        &blob_index,
        &matched,
        dest_dir.as_deref(),
        &mut report_event,
    )?;

    let needed_blob_paths = plan.needed_blob_paths();
    if needed_blob_paths.is_empty() {
        report_summary(plan.initial_summary());
        return Ok(());
    }

    println!(
        "Restoring {} file(s) from {} blob(s)",
        plan.pending_files_count(),
        plan.total_blobs(),
    );

    thaw_needed_blobs(&args, &backend, &needed_blob_paths).await?;

    let summary = execute_restore(
        plan,
        &backend,
        &keys,
        RestoreConfig::default(),
        report_event,
    )
    .await?;

    report_summary(&summary);
    Ok(())
}

/// Classify the plan's blobs and, when asked, thaw and wait for them.
async fn thaw_needed_blobs(
    args: &RestoreArgs,
    backend: &storage::BackendKind,
    blob_paths: &[PathBuf],
) -> Result<(), BluError> {
    let do_thaw = args.thaw || args.wait;
    let mut cold = classify_blobs(backend, blob_paths, COLD_CLASSIFY_CONCURRENCY).await?;

    if cold.blocked_count() > 0 || !cold.errors.is_empty() || !cold.missing.is_empty() {
        println!("Cold status: {}", format_cold_summary(&cold));
    }
    if !cold.errors.is_empty() {
        return Err(BluError::StorageError(format!(
            "{} blob stat error(s) before restore",
            cold.errors.len()
        )));
    }
    if !cold.missing.is_empty() {
        return Err(BluError::StorageError(format!(
            "{} blob(s) missing from backend",
            cold.missing.len()
        )));
    }
    if cold.blocked_count() == 0 {
        return Ok(());
    }
    if !do_thaw {
        return Err(blocked_restore_error(&cold));
    }

    let mut opts = default_restore_options();
    if args.standard {
        opts.tier = RestoreTier::Standard;
    }
    if !cold.archived.is_empty() {
        println!(
            "Initiating thaw for {} archived blob(s)...",
            cold.archived.len()
        );
        let init = initiate_thaw(backend, &cold, &opts, COLD_THAW_CONCURRENCY).await?;
        if !init.failed.is_empty() {
            for (path, err) in &init.failed {
                eprintln!("  failed {}: {}", path.display(), err);
            }
            return Err(BluError::StorageError(format!(
                "{} blob restore request(s) failed",
                init.failed.len()
            )));
        }
        cold = classify_blobs(backend, blob_paths, COLD_CLASSIFY_CONCURRENCY).await?;
    }

    if cold.blocked_count() > 0 {
        if !args.wait {
            return Err(blocked_restore_error(&cold));
        }
        println!(
            "Waiting for {} blob(s) to become readable...",
            cold.blocked_count()
        );
        let timeout = args
            .timeout_hours
            .map(|hours| std::time::Duration::from_secs(hours * 3600));
        cold = wait_until_readable(
            backend,
            blob_paths,
            COLD_CLASSIFY_CONCURRENCY,
            default_poll_backoff(),
            timeout,
        )
        .await?;
    }

    if cold.blocked_count() > 0 {
        return Err(blocked_restore_error(&cold));
    }
    Ok(())
}

/// Print one restore event.
fn report_event(event: RestoreEvent) {
    match event {
        RestoreEvent::FileSkipped { path, bytes } => {
            println!("  skipped {} ({})", path.display(), human_bytes(bytes));
        }
        RestoreEvent::FileConflict { path, reason } => {
            eprintln!("  conflict {}: {}", path.display(), reason);
        }
        RestoreEvent::FileUnavailable { file_hash, reason } => {
            eprintln!("  unavailable {}: {}", file_hash.dbg_short(9), reason);
        }
        RestoreEvent::PartResumed {
            path,
            reused_bytes,
            remaining_bytes,
        } => {
            println!(
                "  resuming {} ({} reused, {} to fetch)",
                path.display(),
                human_bytes(reused_bytes),
                human_bytes(remaining_bytes),
            );
        }
        RestoreEvent::BlobRetrying {
            blob_path,
            attempt,
            max_attempts,
        } => {
            eprintln!(
                "  retrying {} (attempt {}/{})",
                blob_path.display(),
                attempt,
                max_attempts
            );
        }
        RestoreEvent::BytesWritten { .. } => {}
        RestoreEvent::BlobCompleted {
            blobs_done,
            blobs_total,
            fetched_bytes,
        } => {
            println!(
                "  blob {}/{} ({} fetched)",
                blobs_done,
                blobs_total,
                human_bytes(fetched_bytes),
            );
        }
        RestoreEvent::FileCompleted {
            path,
            bytes,
            hard_links_created,
            ..
        } => {
            let links = if hard_links_created > 0 {
                format!(", {} hard link(s)", hard_links_created)
            } else {
                String::new()
            };
            println!(
                "  restored {} ({}{})",
                path.display(),
                human_bytes(bytes),
                links
            );
        }
        RestoreEvent::Warning { message } => {
            eprintln!("  warning: {}", message);
        }
    }
}

/// Print the closing tally for a restore run.
fn report_summary(summary: &RestoreSummary) {
    if summary.files_restored == 0
        && summary.files_conflicted == 0
        && summary.files_unavailable == 0
    {
        println!(
            "Nothing to do: {} file(s) already present",
            summary.files_skipped
        );
        return;
    }

    println!(
        "Restored {} of {} file(s): {} skipped, {} conflict(s), {} unavailable",
        summary.files_restored,
        summary.files_matched,
        summary.files_skipped,
        summary.files_conflicted,
        summary.files_unavailable,
    );
    println!(
        "Fetched {} blob(s) ({}), wrote {}{}",
        summary.blobs_fetched,
        human_bytes(summary.bytes_fetched),
        human_bytes(summary.bytes_written),
        if summary.bytes_reused_from_part > 0 {
            format!(
                ", reused {} from partial files",
                human_bytes(summary.bytes_reused_from_part)
            )
        } else {
            String::new()
        },
    );
}
