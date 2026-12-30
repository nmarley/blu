//! `blu thaw`: initiate and report S3 archive restores for vault blobs.

use std::time::Duration;

use crate::cli::clapargs::ThawArgs;
use crate::cli::helpers::{init_backend, load_config_and_keys, LoadOptions};
use crate::error::BluError;
use crate::storage::RestoreTier;
use crate::thaw::{
    self, all_indexed_blob_paths, classify_blobs, default_poll_backoff, default_restore_options,
    format_cold_summary, initiate_thaw, plan_blob_set, wait_for_plan, Selection,
    WAIT_POLL_INITIAL_SECS, WAIT_POLL_MAX_SECS,
};

/// Max indexed blobs a bare `blu thaw --status` will HEAD without an
/// explicit selection. Larger indexes need `--all --status` (explicit
/// opt-in to the full scan) or a narrowed `--path` / `--file-hashes`.
///
/// The value is four times the pre-v4 limit because blobs shrank from
/// roughly 64 MiB to exactly 16 MiB of payload, so the same data now means
/// about four times as many objects.
const FULL_STATUS_SCAN_LIMIT: usize = 20_000;

/// Initiate or report archive restores for blobs needed by a catalog selection.
pub async fn thaw(args: ThawArgs) -> Result<(), BluError> {
    info!("Started thaw");

    let selection = Selection {
        all: args.all,
        hash_prefixes: args.file_hashes.clone(),
        path_glob: args.path.clone(),
    };

    let (cfg, keys) = load_config_and_keys(&LoadOptions::default())?;
    let plain_index = cfg.load_plain_index(&keys)?;
    let blob_index = cfg.load_blob_index_or_default(&keys);

    let backend = init_backend(&cfg, args.backend.as_deref()).await?;

    let blob_paths = if selection.is_empty() {
        if !args.status {
            return Err(BluError::Internal(
                "Must specify --file-hashes, --path, --all, or --status \
                 (status alone classifies every indexed blob)"
                    .into(),
            ));
        }
        let all = all_indexed_blob_paths(&blob_index);
        if all.len() > FULL_STATUS_SCAN_LIMIT {
            return Err(BluError::Internal(format!(
                "{} indexed blobs; a bare --status scan issues that many HEAD \
                 requests. Narrow with --path or --file-hashes, or re-run with \
                 `--all --status` to confirm a full scan.",
                all.len()
            )));
        }
        all
    } else {
        let set = plan_blob_set(&plain_index, &blob_index, &selection)?;
        if set.file_hashes.is_empty() {
            println!("No files matched the specified criteria");
            return Ok(());
        }
        println!(
            "Selected {} file(s) -> {} unique blob(s)",
            set.file_hashes.len(),
            set.blob_paths.len(),
        );
        set.blob_paths
    };

    if blob_paths.is_empty() {
        println!("No blobs to classify");
        return Ok(());
    }

    let mut plan = classify_blobs(&backend, &blob_paths).await?;
    print_plan(&plan);

    if args.status {
        return finalize_status(&plan);
    }

    if plan.blocked_count() == 0 && plan.errors.is_empty() && plan.missing.is_empty() {
        println!("All blobs are readable; nothing to thaw");
        return Ok(());
    }

    let mut opts = default_restore_options();
    if args.standard {
        opts.tier = RestoreTier::Standard;
    }
    if let Some(days) = args.days {
        opts.days = days;
    }

    let mut initiated_any = false;
    if !plan.archived.is_empty() {
        println!(
            "Initiating restore for {} archived blob(s) (tier={:?}, days={})...",
            plan.archived.len(),
            opts.tier,
            opts.days,
        );
        let init = initiate_thaw(&backend, &plan, &opts).await?;
        println!(
            "  initiated={} already_restoring={} failed={}",
            init.initiated.len(),
            init.already_restoring.len(),
            init.failed.len(),
        );
        for (path, err) in &init.failed {
            eprintln!("  failed {}: {}", path.display(), err);
        }
        if !init.failed.is_empty() {
            return Err(BluError::StorageError(format!(
                "{} blob restore request(s) failed",
                init.failed.len()
            )));
        }
        initiated_any = !init.initiated.is_empty();
        plan.mark_initiated(&init);
        print_plan(&plan);
    }

    if args.wait {
        if plan.blocked_count() == 0 {
            println!("All blobs readable");
            return finalize_status(&plan);
        }
        println!(
            "Waiting for {} blob(s) to become readable (poll {}s, backing off to {}s)...",
            plan.blocked_count(),
            WAIT_POLL_INITIAL_SECS,
            WAIT_POLL_MAX_SECS,
        );
        let timeout = args.timeout_hours.map(|h| Duration::from_secs(h * 3600));
        plan = wait_for_plan(
            &backend,
            plan,
            initiated_any,
            default_poll_backoff(),
            timeout,
        )
        .await?;
        print_plan(&plan);
        println!("All requested blobs are readable");
    } else if plan.blocked_count() > 0 {
        println!(
            "Still blocked: {} blob(s). Retry later, or re-run with --wait.",
            plan.blocked_count(),
        );
    }

    finalize_status(&plan)
}

fn print_plan(plan: &thaw::ColdPlan) {
    println!("Cold status: {}", format_cold_summary(plan));
    for cold in &plan.archived {
        println!(
            "  archived  {} class={:?} archive={:?}",
            cold.path.display(),
            cold.stat.storage_class,
            cold.stat.archive_status,
        );
    }
    for cold in &plan.restoring {
        println!(
            "  restoring {} restore={:?}",
            cold.path.display(),
            cold.stat.restore_header,
        );
    }
    for path in &plan.missing {
        println!("  missing   {}", path.display());
    }
    for (path, err) in &plan.errors {
        println!("  error     {}: {}", path.display(), err);
    }
}

fn finalize_status(plan: &thaw::ColdPlan) -> Result<(), BluError> {
    if !plan.errors.is_empty() {
        return Err(BluError::StorageError(format!(
            "{} blob stat error(s)",
            plan.errors.len()
        )));
    }
    if !plan.missing.is_empty() {
        return Err(BluError::StorageError(format!(
            "{} blob(s) missing from backend",
            plan.missing.len()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod test {
    use super::FULL_STATUS_SCAN_LIMIT;

    #[test]
    fn full_status_scan_limit_is_twenty_thousand() {
        // Pinned: 16 MiB blobs mean four times as many objects as the old
        // 64 MiB pack, so the bare `--status` HEAD budget scales with them.
        assert_eq!(FULL_STATUS_SCAN_LIMIT, 20_000);
    }
}
