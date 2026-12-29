//! Backend management subcommands.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::cli::clapargs::{
    BackendAddArgs, BackendArgs, BackendCommand, BackendDiffArgs, BackendItPrintArgs,
    BackendListArgs, BackendMirrorArgs, BackendRemoveArgs, BackendRenameArgs,
    BackendSetDefaultArgs, IntelligentTieringCommand,
};
use crate::cli::helpers::init_backend;
use crate::config;
use crate::config::backend::BackendConfig;
use crate::error::BluError;
use crate::storage::{
    intelligent_tiering_apply_hint, intelligent_tiering_config_json, DEFAULT_DEEP_ARCHIVE_DAYS,
    DEFAULT_IT_CONFIG_ID,
};

/// Dispatch backend subcommands.
pub async fn backend(args: BackendArgs) -> Result<(), BluError> {
    match args.command {
        BackendCommand::Add(a) => add(a),
        BackendCommand::List(a) => list(a).await,
        BackendCommand::Remove(a) => remove(a),
        BackendCommand::Rename(a) => rename(a),
        BackendCommand::SetDefault(a) => set_default(a),
        BackendCommand::Mirror(a) => mirror(a).await,
        BackendCommand::Diff(a) => diff(a).await,
        BackendCommand::IntelligentTiering(a) => match a.command {
            IntelligentTieringCommand::Print(p) => intelligent_tiering_print(p),
        },
    }
}

/// Print recommended Intelligent-Tiering archive configuration JSON.
fn intelligent_tiering_print(args: BackendItPrintArgs) -> Result<(), BluError> {
    let cfg = config::read_config(".")?;
    let name = args
        .backend
        .as_deref()
        .unwrap_or(cfg.default_backend.as_str());
    let backend_cfg = cfg
        .backends
        .get(name)
        .ok_or_else(|| BluError::InvalidConfig(format!("backend \"{}\" not found", name)))?;

    let (bucket, prefix, region) = match backend_cfg {
        BackendConfig::AmazonS3(s3) => (
            Some(s3.bucket.as_str()),
            args.prefix
                .as_deref()
                .or(s3.prefix.as_deref())
                .map(|s| s.to_string()),
            s3.region.clone(),
        ),
        BackendConfig::Local(_) => (None, args.prefix.clone(), None),
    };

    let id = args.id.as_deref().unwrap_or(DEFAULT_IT_CONFIG_ID);
    let days = args.days.unwrap_or(DEFAULT_DEEP_ARCHIVE_DAYS);
    let json = intelligent_tiering_config_json(id, prefix.as_deref(), days, args.archive_days)?;
    println!("{}", json);

    eprintln!(
        "# Filter: prefix blobs/ AND tag {}={} (catalog objects stay STANDARD).",
        crate::storage::TAG_ROLE_KEY,
        crate::storage::TAG_ROLE_BLOB
    );
    if let Some(archive_days) = args.archive_days {
        eprintln!(
            "# Archive Access after {} day(s) of no access, then",
            archive_days
        );
    }
    eprintln!(
        "# Deep Archive Access after {} day(s) of no access. Apply once per bucket;",
        days
    );
    eprintln!("# blu does not apply this automatically.");
    if let Some(bucket) = bucket {
        eprintln!(
            "# Example apply:\n#   {}",
            intelligent_tiering_apply_hint(bucket, id, region.as_deref())
        );
        eprintln!("# (save stdout to blu-it-config.json first, or use process substitution)");
    } else {
        eprintln!(
            "# Backend \"{}\" is local; point --backend at an S3 backend for a \
             bucket-specific apply hint.",
            name
        );
    }

    Ok(())
}

/// Add a named storage backend to the config.
fn add(args: BackendAddArgs) -> Result<(), BluError> {
    let mut cfg = config::read_config(".")?;

    if cfg.backends.contains_key(&args.name) {
        return Err(BluError::InvalidConfig(format!(
            "backend \"{}\" already exists",
            args.name
        )));
    }

    let backend_cfg = match args.backend_type.as_str() {
        "local" => {
            let path = args.path.ok_or_else(|| {
                BluError::InvalidConfig("--path is required for local backends".into())
            })?;
            BackendConfig::Local(config::backend::LocalConfig {
                path: PathBuf::from(path),
            })
        }
        "s3" => {
            let bucket = args.bucket.ok_or_else(|| {
                BluError::InvalidConfig("--bucket is required for S3 backends".into())
            })?;
            BackendConfig::AmazonS3(config::backend::S3Config {
                bucket,
                prefix: args.prefix,
                region: args.region,
            })
        }
        other => {
            return Err(BluError::InvalidConfig(format!(
                "unknown backend type: \"{}\"",
                other
            )));
        }
    };

    cfg.backends.insert(args.name.clone(), backend_cfg);

    if args.default {
        cfg.default_backend = args.name.clone();
    }

    cfg.save()?;
    println!("Added backend \"{}\"", args.name);

    if args.default {
        println!("Set \"{}\" as default", args.name);
    }

    Ok(())
}

/// Count how many of the given paths exist in a backend, concurrently.
///
/// Task fan-out is bounded by `concurrency`, so a large backend does not
/// spawn one task per blob up front.
async fn count_existing(
    backend: &crate::storage::BackendKind,
    paths: &[PathBuf],
    concurrency: usize,
) -> u64 {
    use indicatif::{ProgressBar, ProgressStyle};
    use tokio::task::JoinSet;

    let total = paths.len();
    if total == 0 {
        return 0;
    }
    let concurrency = concurrency.max(1);

    let pb = ProgressBar::new(total as u64);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("{bar:40} {pos}/{len} [{elapsed_precise}]")
            .expect("valid progress bar template"),
    );

    let mut tasks = JoinSet::new();
    let mut pending = paths.iter();
    for _ in 0..concurrency {
        let Some(path) = pending.next() else {
            break;
        };
        spawn_exists(&mut tasks, backend, path);
    }

    let mut present = 0u64;
    while let Some(result) = tasks.join_next().await {
        if matches!(result, Ok(true)) {
            present += 1;
        }
        pb.inc(1);
        if let Some(path) = pending.next() {
            spawn_exists(&mut tasks, backend, path);
        }
    }

    pb.finish_and_clear();
    present
}

/// Spawn one existence probe onto `tasks`.
fn spawn_exists(
    tasks: &mut tokio::task::JoinSet<bool>,
    backend: &crate::storage::BackendKind,
    path: &Path,
) {
    let backend = backend.clone();
    let path = path.to_path_buf();
    tasks.spawn(async move { matches!(backend.exists(&path).await, Ok(true)) });
}

/// List all configured backends.
async fn list(args: BackendListArgs) -> Result<(), BluError> {
    use crate::cli::helpers::{load_config_and_keys, LoadOptions};

    let cfg = config::read_config(".")?;

    // If --stats, load the blob index to count blobs per backend
    let blob_paths: Option<Vec<PathBuf>> = if args.stats {
        let (cfg2, keys) = load_config_and_keys(&LoadOptions::default())?;
        Some(
            cfg2.load_blob_index_or_default(&keys)
                .path_index
                .keys()
                .cloned()
                .collect(),
        )
    } else {
        None
    };

    for (name, backend_cfg) in &cfg.backends {
        let is_default = if name == &cfg.default_backend {
            "  (default)"
        } else {
            ""
        };

        let detail = match backend_cfg {
            BackendConfig::Local(local) => {
                format!("local  path={}", local.path.display())
            }
            BackendConfig::AmazonS3(s3) => {
                let mut parts = vec![format!("bucket={}", s3.bucket)];
                if let Some(ref prefix) = s3.prefix {
                    parts.push(format!("prefix={}", prefix));
                }
                if let Some(ref region) = s3.region {
                    parts.push(format!("region={}", region));
                }
                format!("s3     {}", parts.join(" "))
            }
        };

        let stats_str = if let Some(ref paths) = blob_paths {
            let be = init_backend(&cfg, Some(name)).await?;
            let present = count_existing(&be, paths, be.concurrency()).await;
            format!("  [{}/{} blobs]", present, paths.len())
        } else {
            String::new()
        };

        println!("{:<16}{}{}{}", name, detail, is_default, stats_str);
    }

    Ok(())
}

/// Remove a named backend from the config.
fn remove(args: BackendRemoveArgs) -> Result<(), BluError> {
    let mut cfg = config::read_config(".")?;

    if !cfg.backends.contains_key(&args.name) {
        return Err(BluError::InvalidConfig(format!(
            "backend \"{}\" not found",
            args.name
        )));
    }

    if cfg.default_backend == args.name {
        return Err(BluError::InvalidConfig(format!(
            "cannot remove \"{}\" because it is the default backend; \
             run `blu backend set-default <other>` first",
            args.name
        )));
    }

    cfg.backends.remove(&args.name);
    cfg.save()?;
    println!("Removed backend \"{}\"", args.name);

    Ok(())
}

/// Rename a named backend key in config.
///
/// Config-only: does not move storage. Updates `default_backend` when
/// the renamed entry was the default.
fn rename(args: BackendRenameArgs) -> Result<(), BluError> {
    let mut cfg = config::read_config(".")?;
    rename_in_config(&mut cfg, &args.old, &args.new)?;
    cfg.save()?;
    println!("Renamed backend \"{}\" to \"{}\"", args.old, args.new);
    Ok(())
}

/// Rename a backend entry in an in-memory config.
fn rename_in_config(cfg: &mut config::Config, old: &str, new: &str) -> Result<(), BluError> {
    if old == new {
        return Err(BluError::InvalidConfig(format!(
            "backend is already named \"{}\"",
            old
        )));
    }

    if !cfg.backends.contains_key(old) {
        return Err(BluError::InvalidConfig(format!(
            "backend \"{}\" not found",
            old
        )));
    }

    if cfg.backends.contains_key(new) {
        return Err(BluError::InvalidConfig(format!(
            "backend \"{}\" already exists",
            new
        )));
    }

    let backend_cfg = cfg
        .backends
        .remove(old)
        .expect("backend presence checked above");
    cfg.backends.insert(new.to_string(), backend_cfg);

    if cfg.default_backend == old {
        cfg.default_backend = new.to_string();
    }

    Ok(())
}

/// Set the default backend.
fn set_default(args: BackendSetDefaultArgs) -> Result<(), BluError> {
    let mut cfg = config::read_config(".")?;

    if !cfg.backends.contains_key(&args.name) {
        return Err(BluError::InvalidConfig(format!(
            "backend \"{}\" not found",
            args.name
        )));
    }

    cfg.default_backend = args.name.clone();
    cfg.save()?;
    println!("Default backend set to \"{}\"", args.name);

    Ok(())
}

/// Collect the set of blob paths relevant to a given tag.
///
/// Joins tag index -> plain index (file hashes -> chunk hashes) ->
/// blob index (chunk hashes -> blob paths).
fn blob_paths_for_tag(
    tag: &str,
    cfg: &config::Config,
    keys: &crate::dek_provider::DekProvider,
) -> Result<HashSet<PathBuf>, BluError> {
    let tag_index = match cfg.load_tag_index(keys) {
        Ok(idx) => idx,
        Err(BluError::IndexNotFound(_)) => {
            return Err(BluError::IndexNotFound(
                "tag index not found (no tags exist)".into(),
            ));
        }
        Err(e) => return Err(e),
    };

    let file_hashes: Vec<_> = tag_index.search(tag).cloned().collect();
    if file_hashes.is_empty() {
        return Err(BluError::IndexNotFound(format!(
            "no files found with tag \"{}\"",
            tag
        )));
    }

    let plain_index = cfg.load_plain_index(keys)?;
    let blob_index = match cfg.load_blob_index(keys) {
        Ok(idx) => idx,
        Err(BluError::IndexNotFound(_)) => {
            return Err(BluError::IndexNotFound("no blob index found".into()));
        }
        Err(e) => return Err(e),
    };

    let mut paths = HashSet::new();
    for file_hash in &file_hashes {
        if let Some(file_ref) = plain_index.get_fileref_ref(file_hash) {
            for cm in &file_ref.chunkmetas {
                if let Ok(loc) = blob_index.get_block_location_ref(&cm.hash) {
                    paths.insert(loc.blob_path().clone());
                }
            }
        }
    }

    Ok(paths)
}

/// Verify that downloaded blob bytes match the path they came from.
///
/// Re-hashes `data`, derives the content-addressed path for that hash, and
/// compares it with `expected_path`. A mismatch means the source blob is
/// corrupt, truncated, or stored under the wrong name, so the caller must
/// not write it to the destination. On success returns the hash to write
/// the blob under.
fn verify_mirrored_blob(expected_path: &Path, data: &[u8]) -> Result<crate::hash::Hash, String> {
    let hash = crate::hash::Hash::from(crate::hash::multihash(data).to_bytes());
    let actual_path = crate::storage::path_for(&hash)
        .map_err(|e| format!("cannot derive path for {}: {}", expected_path.display(), e))?;

    if actual_path != expected_path {
        return Err(format!(
            "downloaded blob for {} hashed to {}; refusing to mirror corrupt data",
            expected_path.display(),
            actual_path.display()
        ));
    }

    Ok(hash)
}

/// Progress event sent from worker tasks to the progress consumer.
enum MirrorEvent {
    /// Destination already had the blob.
    Skipped,
    /// Dry run: blob would have been copied.
    WouldCopy,
    /// Source read complete; carries the number of bytes read.
    ReadComplete(u64),
    /// Destination write complete; carries the number of bytes written.
    WriteComplete(u64),
    /// An error occurred (message included for reporting).
    Failed(String),
}

/// Mirror blobs from one backend to another.
async fn mirror(args: BackendMirrorArgs) -> Result<(), BluError> {
    use indicatif::{ProgressBar, ProgressStyle};
    use tokio::sync::mpsc;

    use crate::cli::helpers::{load_config_and_keys, LoadOptions};

    let (cfg, keys) = load_config_and_keys(&LoadOptions::default())?;

    if !cfg.backends.contains_key(&args.from) {
        return Err(BluError::InvalidConfig(format!(
            "source backend \"{}\" not found",
            args.from
        )));
    }
    if !cfg.backends.contains_key(&args.to) {
        return Err(BluError::InvalidConfig(format!(
            "destination backend \"{}\" not found",
            args.to
        )));
    }
    if args.from == args.to {
        return Err(BluError::InvalidConfig(
            "source and destination must be different".into(),
        ));
    }

    let from_backend = init_backend(&cfg, Some(&args.from)).await?;
    let to_backend = init_backend(&cfg, Some(&args.to)).await?;

    // The worker closure below takes ownership of `to_backend`; keep a
    // cheap clone (BackendKind is Arc-backed) to push indexes to the
    // destination after mirroring completes.
    let to_backend_for_push = to_backend.clone();

    // Determine which blob paths to mirror
    let blob_paths_set: HashSet<PathBuf> = if let Some(ref tag) = args.tag {
        blob_paths_for_tag(tag, &cfg, &keys)?
    } else {
        let blob_index = match cfg.load_blob_index(&keys) {
            Ok(idx) => idx,
            Err(BluError::IndexNotFound(_)) => {
                println!("No blob index found, nothing to mirror");
                return Ok(());
            }
            Err(BluError::IndexLoadFailed { ref reason, .. })
                if reason.contains("deserialization") =>
            {
                println!("Blob index unreadable ({}), nothing to mirror", reason);
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        blob_index.path_index.keys().cloned().collect()
    };

    let blob_paths: Vec<PathBuf> = blob_paths_set.into_iter().collect();
    let total = blob_paths.len();

    if total == 0 {
        println!("No blobs to mirror");
        return Ok(());
    }

    let mode = if args.dry_run { " (dry run)" } else { "" };
    let tag_info = if let Some(ref tag) = args.tag {
        format!(" [tag: {}]", tag)
    } else {
        String::new()
    };

    println!(
        "Mirroring {} blob(s) from \"{}\" to \"{}\"{}{}",
        total, args.from, args.to, tag_info, mode
    );

    let concurrency = from_backend.concurrency().max(1);
    let dry_run = args.dry_run;

    // Channel for progress events from worker tasks
    let (tx, mut rx) = mpsc::channel::<MirrorEvent>(concurrency * 4);

    // Mirror with bounded fan-out: only `concurrency` tasks exist at once,
    // and each backend request additionally draws on the shared transport
    // permit pool.
    let workers = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        let mut pending = blob_paths.into_iter();

        for _ in 0..concurrency {
            let Some(path) = pending.next() else {
                break;
            };
            spawn_mirror(
                &mut tasks,
                path,
                from_backend.clone(),
                to_backend.clone(),
                tx.clone(),
                dry_run,
            );
        }

        while tasks.join_next().await.is_some() {
            if let Some(path) = pending.next() {
                spawn_mirror(
                    &mut tasks,
                    path,
                    from_backend.clone(),
                    to_backend.clone(),
                    tx.clone(),
                    dry_run,
                );
            }
        }

        // Drop our copy of the sender; remaining copies are in tasks.
        // When all tasks finish, all senders drop and rx.recv() returns None.
        drop(tx);
    });

    // Progress bar consumer: drain channel events and update display
    let pb = ProgressBar::new(total as u64);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("{bar:40} {pos}/{len} [{elapsed_precise}] {msg}")
            .expect("valid progress bar template"),
    );

    let mut copied = 0u64;
    let mut skipped = 0u64;
    let mut would_copy = 0u64;
    let mut failed = 0u64;
    let mut active_reads = 0u64;
    let mut bytes_transferred = 0u64;

    while let Some(event) = rx.recv().await {
        match event {
            MirrorEvent::Skipped => {
                skipped += 1;
                pb.inc(1);
            }
            MirrorEvent::WouldCopy => {
                would_copy += 1;
                pb.inc(1);
            }
            MirrorEvent::ReadComplete(_bytes) => {
                active_reads += 1;
            }
            MirrorEvent::WriteComplete(bytes) => {
                copied += 1;
                active_reads = active_reads.saturating_sub(1);
                bytes_transferred += bytes;
                pb.inc(1);
            }
            MirrorEvent::Failed(msg) => {
                pb.suspend(|| eprintln!("  {}", msg));
                failed += 1;
                pb.inc(1);
            }
        }

        pb.set_message(format!(
            "{} copied, {} skipped, {} uploading, {}",
            copied,
            skipped,
            active_reads,
            crate::format::human_bytes(bytes_transferred),
        ));
    }

    pb.finish_and_clear();

    // Wait for the worker coordinator to finish (should already be done
    // since the channel is drained, but this propagates any panics).
    workers.await?;

    if dry_run {
        println!(
            "Dry run complete: {} would be copied, {} already present",
            would_copy, skipped
        );
    } else {
        println!(
            "Mirror complete: {} copied ({}), {} skipped, {} failed",
            copied,
            crate::format::human_bytes(bytes_transferred),
            skipped,
            failed
        );
    }

    if failed > 0 {
        return Err(BluError::StorageError(format!(
            "{} blob(s) failed to mirror",
            failed
        )));
    }

    // A mirrored backend is useless without indexes and the UK-wrapped
    // KEK store, so push them to the destination after a real
    // (non-dry-run) mirror completes. push_indexes also uploads keys,
    // making the destination a complete, recoverable replica.
    // Verbatim push (no merge): destination should receive this vault's
    // indexes as-is, not fold destination state back into local.
    if !dry_run {
        println!("Syncing indexes and KEK store to \"{}\"...", args.to);
        cfg.push_indexes(&to_backend_for_push).await.map_err(|e| {
            BluError::Internal(format!(
                "Local indexes updated, but push to backend `{}` failed: {}. \
                 Re-run when the backend is reachable.",
                args.to, e
            ))
        })?;
    }

    Ok(())
}

/// Spawn one blob mirror task onto `tasks`.
fn spawn_mirror(
    tasks: &mut tokio::task::JoinSet<()>,
    path: PathBuf,
    src: crate::storage::BackendKind,
    dst: crate::storage::BackendKind,
    tx: tokio::sync::mpsc::Sender<MirrorEvent>,
    dry_run: bool,
) {
    tasks.spawn(async move {
        mirror_one(path, src, dst, tx, dry_run).await;
    });
}

/// Copy one blob from `src` to `dst`, reporting progress on `tx`.
///
/// Every failure becomes a `MirrorEvent::Failed` string so the progress
/// channel never carries a non-`Send` error and one bad blob does not stop
/// the run.
async fn mirror_one(
    path: PathBuf,
    src: crate::storage::BackendKind,
    dst: crate::storage::BackendKind,
    tx: tokio::sync::mpsc::Sender<MirrorEvent>,
    dry_run: bool,
) {
    // Check if destination already has this blob.
    // Format errors to String for progress channel display.
    let exists = dst
        .exists(&path)
        .await
        .map_err(|e| format!("error checking {}: {}", path.display(), e));

    match exists {
        Ok(true) => {
            let _ = tx.send(MirrorEvent::Skipped).await;
            return;
        }
        Ok(false) => {}
        Err(msg) => {
            let _ = tx.send(MirrorEvent::Failed(msg)).await;
            return;
        }
    }

    if dry_run {
        let _ = tx.send(MirrorEvent::WouldCopy).await;
        return;
    }

    // Read from source
    let data = src
        .read_data(&path)
        .await
        .map_err(|e| format!("error reading {}: {}", path.display(), e));

    let data = match data {
        Ok(data) => data,
        Err(msg) => {
            let _ = tx.send(MirrorEvent::Failed(msg)).await;
            return;
        }
    };

    let bytes = data.len() as u64;
    let _ = tx.send(MirrorEvent::ReadComplete(bytes)).await;

    // Derive the content hash from the blob data itself and verify it
    // matches the source path before writing. The on-disk filename has
    // the multihash prefix stripped, so the path cannot be trusted on its
    // own; re-hashing both names the destination blob and rejects corrupt
    // data.
    let hash = match verify_mirrored_blob(&path, &data) {
        Ok(hash) => hash,
        Err(msg) => {
            let _ = tx.send(MirrorEvent::Failed(msg)).await;
            return;
        }
    };

    let result = dst
        .write_data(&hash, data)
        .await
        .map_err(|e| format!("error writing {}: {}", path.display(), e));

    match result {
        Ok(_) => {
            let _ = tx.send(MirrorEvent::WriteComplete(bytes)).await;
        }
        Err(msg) => {
            let _ = tx.send(MirrorEvent::Failed(msg)).await;
        }
    }
}

/// Outcome of a single blob diff task.
enum DiffResult {
    /// Blob exists in both backends.
    Both,
    /// Blob exists only in the source ("from") backend.
    FromOnly,
    /// Blob exists only in the destination ("to") backend.
    ToOnly,
    /// Blob not found in either backend (includes path for warning).
    Neither(String),
    /// An error occurred checking existence (message for reporting).
    Error(String),
}

/// Compare blob sets between two backends.
async fn diff(args: BackendDiffArgs) -> Result<(), BluError> {
    use indicatif::{ProgressBar, ProgressStyle};
    use tokio::task::JoinSet;

    use crate::cli::helpers::{load_config_and_keys, LoadOptions};

    let (cfg, keys) = load_config_and_keys(&LoadOptions::default())?;

    if !cfg.backends.contains_key(&args.from) {
        return Err(BluError::InvalidConfig(format!(
            "backend \"{}\" not found",
            args.from
        )));
    }
    if !cfg.backends.contains_key(&args.to) {
        return Err(BluError::InvalidConfig(format!(
            "backend \"{}\" not found",
            args.to
        )));
    }

    let from_backend = init_backend(&cfg, Some(&args.from)).await?;
    let to_backend = init_backend(&cfg, Some(&args.to)).await?;

    let blob_index = match cfg.load_blob_index(&keys) {
        Ok(idx) => idx,
        Err(BluError::IndexNotFound(_)) => {
            println!("No blob index found, nothing to diff");
            return Ok(());
        }
        Err(BluError::IndexLoadFailed { ref reason, .. }) if reason.contains("deserialization") => {
            println!("Blob index unreadable ({}), nothing to diff", reason);
            return Ok(());
        }
        Err(e) => return Err(e),
    };

    let blob_paths: Vec<PathBuf> = blob_index.path_index.into_keys().collect();
    let total = blob_paths.len();

    if total == 0 {
        println!("No blobs in index");
        return Ok(());
    }

    println!(
        "Comparing {} blob(s) between \"{}\" and \"{}\"",
        total, args.from, args.to
    );

    let from_name = args.from.clone();
    let to_name = args.to.clone();
    let concurrency = from_backend.concurrency().max(1);
    let mut tasks = JoinSet::new();
    let mut pending = blob_paths.into_iter();

    // Bound the task fan-out; each probe also draws on the shared
    // transport permit pool.
    for _ in 0..concurrency {
        let Some(path) = pending.next() else {
            break;
        };
        spawn_diff(
            &mut tasks,
            path,
            from_backend.clone(),
            to_backend.clone(),
            from_name.clone(),
            to_name.clone(),
        );
    }

    let pb = ProgressBar::new(total as u64);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("{bar:40} {pos}/{len} [{elapsed_precise}]")
            .expect("valid progress bar template"),
    );

    let mut both = 0u64;
    let mut from_only = 0u64;
    let mut to_only = 0u64;
    let mut errors = 0u64;

    while let Some(result) = tasks.join_next().await {
        if let Some(path) = pending.next() {
            spawn_diff(
                &mut tasks,
                path,
                from_backend.clone(),
                to_backend.clone(),
                from_name.clone(),
                to_name.clone(),
            );
        }
        match result {
            Ok(DiffResult::Both) => both += 1,
            Ok(DiffResult::FromOnly) => from_only += 1,
            Ok(DiffResult::ToOnly) => to_only += 1,
            Ok(DiffResult::Neither(p)) => {
                pb.suspend(|| {
                    eprintln!("  warning: {} not found in either backend", p);
                });
            }
            Ok(DiffResult::Error(msg)) => {
                pb.suspend(|| eprintln!("  {}", msg));
                errors += 1;
            }
            Err(e) => {
                pb.suspend(|| eprintln!("  task panicked: {}", e));
                errors += 1;
            }
        }
        pb.inc(1);
    }

    pb.finish_and_clear();

    println!();
    println!("  both:           {}", both);
    println!("  \"{}\" only:  {}", from_name, from_only);
    println!("  \"{}\" only:  {}", to_name, to_only);
    if errors > 0 {
        println!("  errors:         {}", errors);
    }

    Ok(())
}

/// Spawn one blob comparison task onto `tasks`.
fn spawn_diff(
    tasks: &mut tokio::task::JoinSet<DiffResult>,
    path: PathBuf,
    src: crate::storage::BackendKind,
    dst: crate::storage::BackendKind,
    from_name: String,
    to_name: String,
) {
    tasks.spawn(async move {
        // Check both backends concurrently.
        let (from_res, to_res) = tokio::join!(src.exists(&path), dst.exists(&path));

        let in_from = match from_res {
            Ok(v) => v,
            Err(e) => {
                return DiffResult::Error(format!(
                    "error checking {} in \"{}\": {}",
                    path.display(),
                    from_name,
                    e
                ));
            }
        };
        let in_to = match to_res {
            Ok(v) => v,
            Err(e) => {
                return DiffResult::Error(format!(
                    "error checking {} in \"{}\": {}",
                    path.display(),
                    to_name,
                    e
                ));
            }
        };

        match (in_from, in_to) {
            (true, true) => DiffResult::Both,
            (true, false) => DiffResult::FromOnly,
            (false, true) => DiffResult::ToOnly,
            (false, false) => DiffResult::Neither(path.display().to_string()),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::backend::{BackendConfig, LocalConfig, S3Config};
    use std::path::PathBuf;

    fn two_backend_config() -> config::Config {
        let mut cfg = config::Config::default();
        cfg.backends.clear();
        cfg.backends.insert(
            "default".into(),
            BackendConfig::Local(LocalConfig {
                path: PathBuf::from(".blu/data"),
            }),
        );
        cfg.backends.insert(
            "cold".into(),
            BackendConfig::AmazonS3(S3Config {
                bucket: "my-bucket".into(),
                prefix: Some("photos".into()),
                region: Some("us-east-1".into()),
            }),
        );
        cfg.default_backend = "default".into();
        cfg
    }

    #[test]
    fn rename_moves_entry_and_preserves_config() {
        let mut cfg = two_backend_config();
        rename_in_config(&mut cfg, "cold", "archive").unwrap();

        assert!(!cfg.backends.contains_key("cold"));
        assert!(cfg.backends.contains_key("archive"));
        assert_eq!(cfg.default_backend, "default");
        match cfg.backends.get("archive") {
            Some(BackendConfig::AmazonS3(s3)) => {
                assert_eq!(s3.bucket, "my-bucket");
                assert_eq!(s3.prefix.as_deref(), Some("photos"));
                assert_eq!(s3.region.as_deref(), Some("us-east-1"));
            }
            other => panic!("expected S3 config, got {:?}", other),
        }
    }

    #[test]
    fn rename_updates_default_backend() {
        let mut cfg = two_backend_config();
        rename_in_config(&mut cfg, "default", "local").unwrap();

        assert!(!cfg.backends.contains_key("default"));
        assert!(cfg.backends.contains_key("local"));
        assert_eq!(cfg.default_backend, "local");
    }

    #[test]
    fn rename_missing_old_errors() {
        let mut cfg = two_backend_config();
        let err = rename_in_config(&mut cfg, "nope", "other").unwrap_err();
        assert!(err.to_string().contains("not found"));
    }

    #[test]
    fn rename_colliding_new_errors() {
        let mut cfg = two_backend_config();
        let err = rename_in_config(&mut cfg, "cold", "default").unwrap_err();
        assert!(err.to_string().contains("already exists"));
    }

    #[test]
    fn rename_same_name_errors() {
        let mut cfg = two_backend_config();
        let err = rename_in_config(&mut cfg, "cold", "cold").unwrap_err();
        assert!(err.to_string().contains("already named"));
    }

    #[test]
    fn verify_mirrored_blob_accepts_matching_bytes() {
        let data = b"blob contents".to_vec();
        let hash = crate::hash::Hash::from(crate::hash::multihash(&data).to_bytes());
        let path = crate::storage::path_for(&hash).unwrap();

        let verified = verify_mirrored_blob(&path, &data).unwrap();

        assert_eq!(verified, hash);
    }

    #[test]
    fn verify_mirrored_blob_rejects_corrupt_bytes() {
        let good = b"original blob contents".to_vec();
        let good_hash = crate::hash::Hash::from(crate::hash::multihash(&good).to_bytes());
        let expected_path = crate::storage::path_for(&good_hash).unwrap();

        let truncated = &good[..good.len() / 2];
        let err = verify_mirrored_blob(&expected_path, truncated).unwrap_err();

        let actual_path = crate::storage::path_for(&crate::hash::Hash::from(
            crate::hash::multihash(truncated).to_bytes(),
        ))
        .unwrap();
        assert!(err.contains(&expected_path.display().to_string()));
        assert!(err.contains(&actual_path.display().to_string()));
        assert!(err.contains("refusing to mirror"));
    }
}
