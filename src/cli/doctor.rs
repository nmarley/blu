//! Vault health diagnostics (`blu doctor`).

use std::path::PathBuf;

use crate::agent::AgentClient;
use crate::block::{PlainIndex, CURRENT_INDEX_VERSION, INDEX_FILENAME};
use crate::catalog::{BlobIndex, BLOB_INDEX_FILENAME};
use crate::cli::clapargs::DoctorArgs;
use crate::cli::helpers::{self, load_config_and_keys, LoadOptions};
use crate::config::Config;
use crate::dek_provider::DekProvider;
use crate::error::BluError;
use crate::keys::kek::KekStore;
use crate::storage::{BackendKind, ObjectAvailability, TransportConfig};
use crate::tag::TAG_INDEX_FILENAME;
use crate::thaw::{all_indexed_blob_paths, classify_blobs, format_cold_summary, sample_evenly};

/// Outcome of a single doctor check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    /// Check passed.
    Pass,
    /// Non-fatal issue.
    Warn,
    /// Fatal issue; doctor should exit non-zero.
    Fail,
}

/// One named check in a doctor report.
#[derive(Debug, Clone)]
pub struct CheckResult {
    /// Short check name.
    pub name: String,
    /// Pass / warn / fail.
    pub status: CheckStatus,
    /// Human-readable detail.
    pub detail: String,
}

/// Full doctor report.
#[derive(Debug, Clone, Default)]
pub struct DoctorReport {
    /// Ordered check results.
    pub checks: Vec<CheckResult>,
}

impl DoctorReport {
    fn push(&mut self, name: impl Into<String>, status: CheckStatus, detail: impl Into<String>) {
        self.checks.push(CheckResult {
            name: name.into(),
            status,
            detail: detail.into(),
        });
    }

    fn pass(&mut self, name: impl Into<String>, detail: impl Into<String>) {
        self.push(name, CheckStatus::Pass, detail);
    }

    fn warn(&mut self, name: impl Into<String>, detail: impl Into<String>) {
        self.push(name, CheckStatus::Warn, detail);
    }

    fn fail(&mut self, name: impl Into<String>, detail: impl Into<String>) {
        self.push(name, CheckStatus::Fail, detail);
    }

    /// True if any check failed.
    pub fn has_failures(&self) -> bool {
        self.checks.iter().any(|c| c.status == CheckStatus::Fail)
    }

    /// Number of failed checks.
    pub fn fail_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == CheckStatus::Fail)
            .count()
    }

    /// Print the report to stdout.
    pub fn print(&self) {
        for c in &self.checks {
            let label = match c.status {
                CheckStatus::Pass => "ok  ",
                CheckStatus::Warn => "warn",
                CheckStatus::Fail => "FAIL",
            };
            println!("[{}] {}: {}", label, c.name, c.detail);
        }
        let fails = self.fail_count();
        let warns = self
            .checks
            .iter()
            .filter(|c| c.status == CheckStatus::Warn)
            .count();
        if fails == 0 && warns == 0 {
            println!("doctor: all checks passed");
        } else {
            println!("doctor: {} failure(s), {} warning(s)", fails, warns);
        }
    }
}

/// CLI entry point for `blu doctor`.
pub async fn doctor(args: DoctorArgs) -> Result<(), BluError> {
    let (cfg, keys) = load_config_and_keys(&LoadOptions::default())?;
    // The CLI path honours `--jobs` and `--full`; `diagnose` stays on the
    // pure default policy so tests never depend on process-global state.
    let report = diagnose_with_options(&cfg, &keys, helpers::transport_config(), args.full).await?;
    report.print();
    if report.has_failures() {
        Err(BluError::Internal(format!(
            "doctor found {} issue(s)",
            report.fail_count()
        )))
    } else {
        Ok(())
    }
}

/// Run phase-1 vault health checks without requiring the agent.
///
/// Callers supply an already-loaded config and key provider (agent or local).
/// Uses the default transport policy and the bounded blob probe sample; the
/// CLI path passes `--jobs` and `--full` through [`diagnose_with_options`].
pub async fn diagnose(cfg: &Config, keys: &DekProvider) -> Result<DoctorReport, BluError> {
    diagnose_with_options(cfg, keys, TransportConfig::default(), false).await
}

/// Run phase-1 vault health checks with an explicit transport policy.
///
/// Samples indexed blob paths instead of probing all of them; use
/// [`diagnose_with_options`] to request the exhaustive probe.
pub async fn diagnose_with_transport(
    cfg: &Config,
    keys: &DekProvider,
    transport: TransportConfig,
) -> Result<DoctorReport, BluError> {
    diagnose_with_options(cfg, keys, transport, false).await
}

/// Run phase-1 vault health checks with an explicit transport policy and
/// blob probe scope.
///
/// The backend is built once and shared by every check that needs one, so
/// doctor neither duplicates clients nor overrides the operator's
/// concurrency budget. Blob presence and cold status come from a single
/// bounded, concurrent classification pass: `full_presence` probes every
/// indexed blob path, otherwise doctor samples [`BLOB_SAMPLE_CAP`] of them.
pub async fn diagnose_with_options(
    cfg: &Config,
    keys: &DekProvider,
    transport: TransportConfig,
    full_presence: bool,
) -> Result<DoctorReport, BluError> {
    let mut report = DoctorReport::default();

    check_config(cfg, &mut report);
    check_encryption(cfg, &mut report);
    check_kek_store(cfg, &mut report);
    check_agent(&mut report);

    let plain = match cfg.load_plain_index(keys) {
        Ok(idx) => {
            report.pass(
                "plain-index",
                format!(
                    "decrypted ({} files, {} chunks)",
                    idx.files_map_ref().len(),
                    idx.count_blocks()
                ),
            );
            Some(idx)
        }
        Err(e) => {
            report.fail("plain-index", format!("failed to load: {}", e));
            None
        }
    };

    let blob = match cfg.load_blob_index(keys) {
        Ok(idx) => {
            report.pass(
                "blob-index",
                format!(
                    "decrypted ({} blobs, {} chunks)",
                    idx.count_blob_files(),
                    idx.count_chunks_indexed()
                ),
            );
            Some(idx)
        }
        Err(BluError::IndexNotFound(_)) => {
            report.pass("blob-index", "not present (empty vault)");
            Some(BlobIndex::new())
        }
        Err(e) => {
            report.fail("blob-index", format!("failed to load: {}", e));
            None
        }
    };

    match cfg.load_tag_index(keys) {
        Ok(idx) => {
            report.pass(
                "tag-index",
                format!("decrypted ({} tags)", idx.list_all_tags().len()),
            );
        }
        Err(BluError::IndexNotFound(_)) => {
            report.pass("tag-index", "not present");
        }
        Err(e) => {
            report.fail("tag-index", format!("failed to load: {}", e));
        }
    }

    if let Some(ref plain) = plain {
        check_plain_version(plain, &mut report);
        check_cross_refs(plain, &mut report);
    }

    let backend = cfg.init_storage_backend_with(transport).await;
    let backend_err = backend
        .as_ref()
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    let backend_ref: Result<&BackendKind, &str> = match &backend {
        Ok(b) => Ok(b),
        Err(_) => Err(backend_err.as_str()),
    };

    if let (Some(ref plain), Some(ref blob)) = (&plain, &blob) {
        check_encryption_coverage(plain, blob, &mut report);
        check_gc_queues(blob, &mut report);
        check_blob_presence_and_cold(backend_ref, blob, full_presence, &mut report).await;
        check_blob_orphans(backend_ref, blob, &mut report).await;
    }

    check_catalog_hot(cfg, backend_ref, &mut report).await;
    check_bucket_it_config(backend_ref, &mut report).await;
    check_catalog_remote(cfg, keys, backend_ref, &mut report).await;

    Ok(report)
}

/// Report whether the local catalog is fully published to the default backend.
async fn check_catalog_remote(
    cfg: &Config,
    keys: &DekProvider,
    backend: Result<&BackendKind, &str>,
    report: &mut DoctorReport,
) {
    let backend = match backend {
        Ok(b) => b,
        Err(e) => {
            report.warn(
                "catalog-remote",
                format!("unable to open default backend: {}", e),
            );
            return;
        }
    };

    match cfg.catalog_remote_state(backend, keys).await {
        Ok(state) => {
            use crate::config::CatalogRemoteState;
            match state {
                CatalogRemoteState::InSync | CatalogRemoteState::NoRemote => {
                    report.pass("catalog-remote", state.as_str());
                }
                CatalogRemoteState::Ahead => {
                    report.warn(
                        "catalog-remote",
                        "local catalog not fully on remote (run `blu backup`)",
                    );
                }
                CatalogRemoteState::Behind => {
                    report.warn(
                        "catalog-remote",
                        "remote catalog has entries not local (run `blu pull`)",
                    );
                }
                CatalogRemoteState::Diverged => {
                    report.warn(
                        "catalog-remote",
                        "local and remote catalogs diverged (pull, then backup)",
                    );
                }
            }
        }
        Err(e) => {
            report.warn(
                "catalog-remote",
                format!("unable to compare with remote: {}", e),
            );
        }
    }
}

fn check_config(cfg: &Config, report: &mut DoctorReport) {
    if cfg.backends.is_empty() {
        report.fail("config", "no backends configured");
        return;
    }
    if !cfg.backends.contains_key(&cfg.default_backend) {
        report.fail(
            "config",
            format!(
                "default_backend \"{}\" not found in backends",
                cfg.default_backend
            ),
        );
        return;
    }
    report.pass(
        "config",
        format!(
            "{} backend(s), default \"{}\"",
            cfg.backends.len(),
            cfg.default_backend
        ),
    );
}

fn check_encryption(cfg: &Config, report: &mut DoctorReport) {
    if cfg.has_encryption() {
        report.pass("encryption", "pq_recipient configured");
    } else {
        report.fail("encryption", "no encryption configured");
    }
}

fn check_kek_store(cfg: &Config, report: &mut DoctorReport) {
    let store = KekStore::new(&cfg.bludir());
    if !store.exists() {
        report.fail("kek-store", "missing .blu/keys/kek.toml");
        return;
    }
    match store.load_metadata() {
        Ok(meta) => {
            report.pass(
                "kek-store",
                format!(
                    "present (current version {}, {} recorded version(s))",
                    meta.current_version,
                    meta.versions.len()
                ),
            );
        }
        Err(e) => {
            report.fail("kek-store", format!("metadata unreadable: {}", e));
        }
    }
}

fn check_agent(report: &mut DoctorReport) {
    let client = match AgentClient::new() {
        Ok(c) => c,
        Err(e) => {
            report.warn("agent", format!("unavailable: {}", e));
            return;
        }
    };
    if !client.is_running() {
        report.warn("agent", "daemon not running");
        return;
    }
    match client.status() {
        Ok(resp) => {
            let unlocked = resp["result"]["unlocked"].as_bool().unwrap_or(false);
            if unlocked {
                report.pass("agent", "running, unlocked");
            } else {
                report.warn("agent", "running, locked");
            }
        }
        Err(e) => {
            report.warn("agent", format!("status failed: {}", e));
        }
    }
}

fn check_plain_version(plain: &PlainIndex, report: &mut DoctorReport) {
    if plain.version == CURRENT_INDEX_VERSION {
        report.pass(
            "index-version",
            format!("plain index version {}", plain.version),
        );
    } else {
        report.warn(
            "index-version",
            format!(
                "plain index version {} (current is {})",
                plain.version, CURRENT_INDEX_VERSION
            ),
        );
    }
}

fn check_cross_refs(plain: &PlainIndex, report: &mut DoctorReport) {
    let mut issues = 0usize;

    for (file_hash, fileref) in plain.files_map_ref() {
        if fileref.paths.is_empty() {
            issues += 1;
        }
        for cm in &fileref.chunkmetas {
            match plain.blocks_map_ref().get(&cm.hash) {
                None => issues += 1,
                Some(blockref) => {
                    if !blockref.references.contains_key(file_hash) {
                        issues += 1;
                    }
                }
            }
        }
    }

    for (block_hash, blockref) in plain.blocks_map_ref() {
        if blockref.references.is_empty() {
            issues += 1;
            continue;
        }
        for file_hash in blockref.references.keys() {
            match plain.files_map_ref().get(file_hash) {
                None => issues += 1,
                Some(fileref) => {
                    if !fileref.chunkmetas.iter().any(|cm| &cm.hash == block_hash) {
                        issues += 1;
                    }
                }
            }
        }
    }

    if issues == 0 {
        report.pass("cross-refs", "plain index internal refs consistent");
    } else {
        report.fail(
            "cross-refs",
            format!("{} inconsistency(ies) in plain index refs", issues),
        );
    }
}

fn check_encryption_coverage(plain: &PlainIndex, blob: &BlobIndex, report: &mut DoctorReport) {
    let total = plain.count_blocks();
    if total == 0 {
        report.pass("encryption-coverage", "no chunks in plain index");
        return;
    }
    let encrypted = plain
        .blocks_map_ref()
        .keys()
        .filter(|h| blob.has_chunk(h))
        .count();
    let pct = (encrypted as f64 / total as f64) * 100.0;
    if encrypted == total {
        report.pass(
            "encryption-coverage",
            format!("{}/{} chunks encrypted ({:.1}%)", encrypted, total, pct),
        );
    } else {
        report.fail(
            "encryption-coverage",
            format!(
                "{}/{} chunks encrypted ({:.1}%); {} unencrypted (run `blu backup`)",
                encrypted,
                total,
                pct,
                total - encrypted
            ),
        );
    }
}

fn check_gc_queues(blob: &BlobIndex, report: &mut DoctorReport) {
    let delete_n = blob.paths_to_delete.len();
    let repack_n = blob.paths_to_repack.len();
    if delete_n == 0 && repack_n == 0 {
        report.pass("gc-queues", "no pending delete or repack");
    } else {
        report.warn(
            "gc-queues",
            format!(
                "{} path(s) pending delete, {} path(s) pending repack",
                delete_n, repack_n
            ),
        );
    }
}

/// Cap on blob HEAD probes in a routine `blu doctor` run.
///
/// Doctor runs routinely, so it samples instead of scanning the whole
/// index: 64 probes is effectively free, while an unbounded scan gets
/// slow and spendy on massive media vaults. `--full` and
/// `blu thaw --status` do the exhaustive scan on demand.
pub(crate) const BLOB_SAMPLE_CAP: usize = 64;

/// Check indexed blob presence and archive-tier status in one probe pass.
///
/// Both answers come from a single bounded, concurrent
/// [`classify_blobs`] call using HEAD-style [`BackendKind::stat_object`],
/// so a routine doctor run costs at most [`BLOB_SAMPLE_CAP`] probes no
/// matter how many checks need the result. Presence fails on stat errors
/// and missing objects; cold status is informational and warns only.
async fn check_blob_presence_and_cold(
    backend: Result<&BackendKind, &str>,
    blob: &BlobIndex,
    full_presence: bool,
    report: &mut DoctorReport,
) {
    if blob.path_index.is_empty() {
        report.pass("blob-presence", "no indexed blobs");
        report.pass("blob-cold-status", "no indexed blobs");
        return;
    }

    let backend = match backend {
        Ok(b) => b,
        Err(e) => {
            report.fail("blob-presence", format!("backend init failed: {e}"));
            report.warn("blob-cold-status", format!("backend init failed: {e}"));
            return;
        }
    };

    let all_paths = all_indexed_blob_paths(blob);
    let total = all_paths.len();
    let sample = if full_presence {
        all_paths
    } else {
        sample_evenly(&all_paths, BLOB_SAMPLE_CAP)
    };
    let sampled = sample.len() < total;

    let plan = match classify_blobs(backend, &sample).await {
        Ok(plan) => plan,
        Err(e) => {
            report.fail("blob-presence", format!("unable to classify blobs: {e}"));
            report.warn("blob-cold-status", format!("unable to classify blobs: {e}"));
            return;
        }
    };

    if let Some((path, msg)) = plan.errors.first() {
        report.fail(
            "blob-presence",
            format!(
                "{} blob stat error(s); first {}: {}",
                plan.errors.len(),
                path.display(),
                msg
            ),
        );
    } else if !plan.missing.is_empty() {
        let detail = if sampled {
            format!(
                "{}/{} sampled indexed blob path(s) missing from backend ({} total)",
                plan.missing.len(),
                sample.len(),
                total
            )
        } else {
            format!(
                "{}/{} indexed blob path(s) missing from backend",
                plan.missing.len(),
                total
            )
        };
        report.fail("blob-presence", detail);
    } else if sampled {
        report.pass(
            "blob-presence",
            format!(
                "sampled {} of {} indexed blob path(s) present on backend \
                 (use --full to check all)",
                sample.len(),
                total
            ),
        );
    } else {
        report.pass(
            "blob-presence",
            format!("all {} indexed blob path(s) present on backend", total),
        );
    }

    if matches!(backend, BackendKind::Local(_)) {
        report.pass(
            "blob-cold-status",
            format!("local backend ({} blob path(s) always available)", total),
        );
        return;
    }

    if !plan.errors.is_empty() {
        report.fail(
            "blob-cold-status",
            format!(
                "{} blob stat error(s); {}",
                plan.errors.len(),
                format_cold_summary(&plan)
            ),
        );
        return;
    }

    let sampled_note = if sampled {
        format!("sampled {} of ", sample.len())
    } else {
        String::new()
    };
    let detail = format!(
        "{}{} indexed blob(s): {}",
        sampled_note,
        total,
        format_cold_summary(&plan)
    );

    if plan.blocked_count() > 0 {
        report.warn(
            "blob-cold-status",
            format!("{detail}; run `blu thaw --status` / `blu thaw --all` before full restore"),
        );
    } else {
        report.pass("blob-cold-status", detail);
    }
}

/// Cap orphan path samples in doctor output.
const MAX_ORPHAN_SAMPLES: usize = 5;

/// Backend objects not referenced by the blob index (orphans).
///
/// Warn-only: publish completeness should prevent this; multi-device-safe
/// reclaim is a separate follow-up.
async fn check_blob_orphans(
    backend: Result<&BackendKind, &str>,
    blob: &BlobIndex,
    report: &mut DoctorReport,
) {
    let backend = match backend {
        Ok(b) => b,
        Err(e) => {
            report.warn("blob-orphans", format!("backend init failed: {}", e));
            return;
        }
    };

    let listed = match backend.list_blob_paths().await {
        Ok(paths) => paths,
        Err(e) => {
            report.warn(
                "blob-orphans",
                format!("unable to list backend blobs: {}", e),
            );
            return;
        }
    };

    let indexed: std::collections::HashSet<_> = blob.path_index.keys().cloned().collect();
    let mut orphans: Vec<_> = listed
        .into_iter()
        .filter(|p| !indexed.contains(p))
        .collect();
    orphans.sort();

    if orphans.is_empty() {
        report.pass(
            "blob-orphans",
            format!(
                "no unreferenced blob objects ({} indexed path(s))",
                indexed.len()
            ),
        );
        return;
    }

    let sample: Vec<String> = orphans
        .iter()
        .take(MAX_ORPHAN_SAMPLES)
        .map(|p| p.display().to_string())
        .collect();
    let more = orphans.len().saturating_sub(sample.len());
    let mut detail = format!("{} backend blob object(s) not in catalog", orphans.len());
    if !sample.is_empty() {
        detail.push_str(": ");
        detail.push_str(&sample.join(", "));
        if more > 0 {
            detail.push_str(&format!(" … and {} more", more));
        }
    }
    report.warn("blob-orphans", detail);
}

/// Ensure catalog objects (indexes + keys) are immediately readable.
///
/// Uses HeadObject-style [`BackendKind::stat_object`] so probes do not
/// re-warm Intelligent-Tiering objects. Fail if any present catalog
/// object is archived. Warn when S3 storage class is not STANDARD.
async fn check_catalog_hot(
    cfg: &Config,
    backend: Result<&BackendKind, &str>,
    report: &mut DoctorReport,
) {
    let backend = match backend {
        Ok(b) => b,
        Err(e) => {
            report.warn("catalog-hot", format!("backend init failed: {}", e));
            return;
        }
    };

    if matches!(backend, BackendKind::Local(_)) {
        report.pass("catalog-hot", "local backend (always hot)");
        return;
    }

    let paths = catalog_object_paths(cfg);
    if paths.is_empty() {
        report.pass("catalog-hot", "no catalog objects to probe");
        return;
    }

    let mut checked = 0usize;
    let mut missing = 0usize;
    let mut non_standard = 0usize;
    let mut archived: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    for path in &paths {
        match backend.stat_object(path).await {
            Ok(stat) => {
                checked += 1;
                if matches!(
                    stat.availability,
                    ObjectAvailability::Archived | ObjectAvailability::Restoring
                ) {
                    archived.push(format!(
                        "{} ({})",
                        path.display(),
                        match &stat.availability {
                            ObjectAvailability::Archived => "archived",
                            ObjectAvailability::Restoring => "restoring",
                            _ => "blocked",
                        }
                    ));
                }
                if let Some(ref class) = stat.storage_class {
                    if class != "STANDARD" {
                        non_standard += 1;
                    }
                }
            }
            Err(BluError::StorageFileNotFound { .. }) => {
                missing += 1;
            }
            Err(e) => {
                errors.push(format!("{}: {}", path.display(), e));
            }
        }
    }

    if !errors.is_empty() {
        report.fail(
            "catalog-hot",
            format!(
                "stat failed for {} catalog object(s): {}",
                errors.len(),
                errors.join("; ")
            ),
        );
        return;
    }

    if !archived.is_empty() {
        report.fail(
            "catalog-hot",
            format!(
                "{} catalog object(s) not immediately readable: {}",
                archived.len(),
                archived.join(", ")
            ),
        );
        return;
    }

    if checked == 0 {
        report.pass(
            "catalog-hot",
            format!(
                "no catalog objects on backend yet ({} path(s) absent)",
                missing
            ),
        );
        return;
    }

    if non_standard > 0 {
        report.warn(
            "catalog-hot",
            format!(
                "{} present object(s) readable; {} not STANDARD storage class \
                 (indexes/keys should stay STANDARD)",
                checked, non_standard
            ),
        );
    } else {
        report.pass(
            "catalog-hot",
            format!(
                "{} present catalog object(s) immediately readable ({} absent)",
                checked, missing
            ),
        );
    }
}

/// Verify the S3 bucket actually archives blobs.
///
/// Blobs upload as `INTELLIGENT_TIERING`, but without an
/// operator-applied bucket Intelligent-Tiering configuration they only
/// reach the automatic (instant) tiers and never Deep Archive Access.
/// Warn-only: IAM may deny `s3:GetIntelligentTieringConfiguration`.
async fn check_bucket_it_config(backend: Result<&BackendKind, &str>, report: &mut DoctorReport) {
    let backend = match backend {
        Ok(b) => b,
        Err(e) => {
            report.warn("bucket-it-config", format!("backend init failed: {}", e));
            return;
        }
    };

    if matches!(backend, BackendKind::Local(_)) {
        report.pass(
            "bucket-it-config",
            "local backend (no bucket configuration)",
        );
        return;
    }

    let summary = match backend.intelligent_tiering_summary().await {
        Ok(Some(s)) => s,
        Ok(None) => {
            report.pass("bucket-it-config", "backend has no bucket configuration");
            return;
        }
        Err(e) => {
            report.warn(
                "bucket-it-config",
                format!(
                    "unable to read bucket Intelligent-Tiering configuration \
                     (needs s3:GetIntelligentTieringConfiguration): {}",
                    e
                ),
            );
            return;
        }
    };

    if summary.ids.is_empty() {
        report.warn(
            "bucket-it-config",
            "no Intelligent-Tiering configuration on bucket; blobs upload as \
             INTELLIGENT_TIERING but never reach Deep Archive Access. Print one \
             with `blu backend intelligent-tiering print` and apply it via aws s3api."
                .to_string(),
        );
        return;
    }

    if !summary.deep_archive_enabled {
        report.warn(
            "bucket-it-config",
            format!(
                "Intelligent-Tiering config(s) {} present, but none enable Deep \
                 Archive Access; blobs will not deep-archive after 365 days",
                summary.ids.join(", ")
            ),
        );
        return;
    }

    report.pass(
        "bucket-it-config",
        format!(
            "Deep Archive Access enabled (config id(s): {})",
            summary.ids.join(", ")
        ),
    );
}

/// Remote catalog object paths that must stay hot (indexes + KEK material).
fn catalog_object_paths(cfg: &Config) -> Vec<PathBuf> {
    let mut paths = vec![
        PathBuf::from("indexes").join(INDEX_FILENAME),
        PathBuf::from("indexes").join(BLOB_INDEX_FILENAME),
        PathBuf::from("indexes").join(TAG_INDEX_FILENAME),
        PathBuf::from("keys/kek.toml"),
    ];

    let store = KekStore::new(&cfg.bludir());
    if store.exists() {
        if let Ok(meta) = store.load_metadata() {
            for version in meta.versions {
                paths.push(PathBuf::from(format!(
                    "keys/kek_v{}/wrapped.age",
                    version.version
                )));
            }
        }
    }

    paths
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::BlobBlockLocation;
    use crate::cli::{init_vault, InitVaultParams};
    use crate::hash::Hash;
    use crate::keys::mnemonic;
    use age::Identity;
    use std::fs;
    use std::path::Path;
    use tempfile::tempdir;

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
        // Ensure local backend path is absolute so tests work without chdir.
        let mut cfg = crate::config::read_config(tmp.path()).unwrap();
        let data_path = tmp.path().join(".blu/data");
        fs::create_dir_all(&data_path).unwrap();
        let default_name = cfg.default_backend.clone();
        if let Some(crate::config::backend::BackendConfig::Local(ref mut local)) =
            cfg.backends.get_mut(&default_name)
        {
            local.path = data_path;
        }
        cfg.save().unwrap();
        let cfg = crate::config::read_config(tmp.path()).unwrap();
        let keys = local_keys(&cfg);
        (tmp, cfg, keys)
    }

    #[tokio::test]
    async fn healthy_empty_vault_passes() {
        let (_tmp, cfg, keys) = setup_vault();
        let report = diagnose(&cfg, &keys).await.unwrap();
        assert!(
            !report.has_failures(),
            "unexpected failures: {:?}",
            report.checks
        );
        assert!(report
            .checks
            .iter()
            .any(|c| c.name == "plain-index" && c.status == CheckStatus::Pass));
        assert!(report
            .checks
            .iter()
            .any(|c| c.name == "blob-presence" && c.status == CheckStatus::Pass));
        assert!(report
            .checks
            .iter()
            .any(|c| c.name == "catalog-hot" && c.status == CheckStatus::Pass));
        assert!(report
            .checks
            .iter()
            .any(|c| c.name == "blob-cold-status" && c.status == CheckStatus::Pass));
        assert!(report
            .checks
            .iter()
            .any(|c| c.name == "bucket-it-config" && c.status == CheckStatus::Pass));
    }

    #[tokio::test]
    async fn missing_blob_path_fails() {
        let (_tmp, cfg, keys) = setup_vault();

        let mut blob = BlobIndex::new();
        let fake = Path::new("a/aaa/aaaaaaaa_missing_blob");
        let location = BlobBlockLocation::new(
            fake.to_path_buf(),
            &crate::blob::TocEntry {
                chunk_hash: Hash::from(
                    crate::hash::multihash(b"doctor-missing-blob-test").to_bytes(),
                ),
                payload_offset: 0,
                stored_len: 16,
                raw_len: 16,
                codec: 0,
            },
        );
        let chunk = Hash::from(crate::hash::multihash(b"doctor-missing-blob-test").to_bytes());
        blob.add_chunk_location(&chunk, &location);
        cfg.write_blob_index(&blob, &keys).unwrap();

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
    async fn orphan_blob_on_backend_warns() {
        let (_tmp, cfg, keys) = setup_vault();

        let backend = cfg.init_storage_backend().await.unwrap();
        let data = b"orphan-blob-bytes".to_vec();
        let hash = Hash::from(crate::hash::multihash(&data).to_bytes());
        let orphan_path = backend.write_data(&hash, data).await.unwrap();

        // Empty blob index: the written object is unreferenced.
        cfg.write_blob_index(&BlobIndex::new(), &keys).unwrap();

        let report = diagnose(&cfg, &keys).await.unwrap();
        assert!(
            !report.has_failures(),
            "orphans are warn-only: {:?}",
            report.checks
        );
        let orphans = report
            .checks
            .iter()
            .find(|c| c.name == "blob-orphans")
            .expect("blob-orphans check");
        assert_eq!(orphans.status, CheckStatus::Warn);
        assert!(
            orphans.detail.contains("1 backend blob object"),
            "detail={}",
            orphans.detail
        );
        assert!(
            orphans.detail.contains(&orphan_path.display().to_string())
                || orphans.detail.contains("not in catalog"),
            "detail={}",
            orphans.detail
        );
    }

    /// Write `count` distinct blobs to `backend` and index them.
    async fn blob_index_with_blobs(backend: &BackendKind, count: usize) -> BlobIndex {
        let mut blob = BlobIndex::new();
        for i in 0..count {
            let data = format!("doctor-blob-{i}").into_bytes();
            let hash = Hash::from(crate::hash::multihash(&data).to_bytes());
            let path = backend.write_data(&hash, data).await.unwrap();
            let location = BlobBlockLocation::new(
                path,
                &crate::blob::TocEntry {
                    chunk_hash: hash.clone(),
                    payload_offset: 0,
                    stored_len: 4,
                    raw_len: 4,
                    codec: 0,
                },
            );
            blob.add_chunk_location(&hash, &location);
        }
        blob
    }

    #[tokio::test]
    async fn blob_checks_sample_indexed_paths_by_default() {
        let datadir = tempdir().unwrap();
        let local = crate::storage::Local::new(datadir.path());
        let backend = BackendKind::Local(local.clone());
        let blob = blob_index_with_blobs(&backend, 100).await;

        let mut report = DoctorReport::default();
        check_blob_presence_and_cold(Ok(&backend), &blob, false, &mut report).await;

        assert_eq!(
            local.stat_calls(),
            BLOB_SAMPLE_CAP as u64,
            "a routine run must probe exactly one bounded sample"
        );

        let presence = report
            .checks
            .iter()
            .find(|c| c.name == "blob-presence")
            .expect("blob-presence check");
        assert_eq!(presence.status, CheckStatus::Pass);
        assert!(
            presence.detail.contains("sampled 64 of 100"),
            "detail={}",
            presence.detail
        );
        assert!(
            presence.detail.contains("--full"),
            "detail={}",
            presence.detail
        );

        let cold = report
            .checks
            .iter()
            .find(|c| c.name == "blob-cold-status")
            .expect("blob-cold-status check");
        assert_eq!(cold.status, CheckStatus::Pass);
        assert!(
            cold.detail.contains("100 blob path(s) always available"),
            "detail={}",
            cold.detail
        );
    }

    #[tokio::test]
    async fn diagnose_samples_blob_probes_on_a_large_vault() {
        let (_tmp, cfg, keys) = setup_vault();
        let backend = cfg.init_storage_backend().await.unwrap();
        let blob = blob_index_with_blobs(&backend, 100).await;
        cfg.write_blob_index(&blob, &keys).unwrap();

        let report = diagnose(&cfg, &keys).await.unwrap();
        assert!(
            !report.has_failures(),
            "unexpected failures: {:?}",
            report.checks
        );
        let presence = report
            .checks
            .iter()
            .find(|c| c.name == "blob-presence")
            .expect("blob-presence check");
        assert_eq!(presence.status, CheckStatus::Pass);
        assert!(
            presence.detail.contains("sampled 64 of 100"),
            "detail={}",
            presence.detail
        );
    }

    #[tokio::test]
    async fn blob_checks_full_probe_finds_unsampled_missing_blob() {
        let datadir = tempdir().unwrap();
        let local = crate::storage::Local::new(datadir.path());
        let backend = BackendKind::Local(local.clone());
        let blob = blob_index_with_blobs(&backend, 100).await;

        // Delete a blob the default sample never reaches.
        let all = all_indexed_blob_paths(&blob);
        let sample = sample_evenly(&all, BLOB_SAMPLE_CAP);
        let unsampled = all
            .iter()
            .find(|path| !sample.contains(path))
            .expect("100 paths, 64 sampled")
            .clone();
        fs::remove_file(local.datadir().join(&unsampled)).unwrap();

        let mut report = DoctorReport::default();
        check_blob_presence_and_cold(Ok(&backend), &blob, true, &mut report).await;

        assert_eq!(local.stat_calls(), all.len() as u64);
        let presence = report
            .checks
            .iter()
            .find(|c| c.name == "blob-presence")
            .expect("blob-presence check");
        assert_eq!(presence.status, CheckStatus::Fail);
        assert!(
            presence
                .detail
                .contains("1/100 indexed blob path(s) missing"),
            "detail={}",
            presence.detail
        );
        assert!(
            !presence.detail.contains("sampled"),
            "detail={}",
            presence.detail
        );
    }

    #[tokio::test]
    async fn corrupt_cross_ref_fails() {
        let (tmp, cfg, keys) = setup_vault();

        let file_path = tmp.path().join("only.txt");
        fs::write(&file_path, b"hello doctor").unwrap();
        let mut plain = PlainIndex::new_empty();
        plain.add(&file_path).unwrap();

        // Drop all blocks to force a dangling chunkmeta reference.
        plain.blocks.clear();
        cfg.write_plain_index(&plain, &keys).unwrap();

        let report = diagnose(&cfg, &keys).await.unwrap();
        assert!(report.has_failures());
        let xref = report
            .checks
            .iter()
            .find(|c| c.name == "cross-refs")
            .expect("cross-refs check");
        assert_eq!(xref.status, CheckStatus::Fail);
    }

    #[tokio::test]
    async fn incomplete_encryption_coverage_fails() {
        let (tmp, cfg, keys) = setup_vault();

        let file_path = tmp.path().join("plain-only.txt");
        fs::write(&file_path, b"catalog without ciphertext").unwrap();
        let mut plain = PlainIndex::new_empty();
        plain.add(&file_path).unwrap();
        cfg.write_plain_index(&plain, &keys).unwrap();
        // No blob index / encrypt: coverage incomplete.

        let report = diagnose(&cfg, &keys).await.unwrap();
        assert!(report.has_failures());
        let cov = report
            .checks
            .iter()
            .find(|c| c.name == "encryption-coverage")
            .expect("encryption-coverage check");
        assert_eq!(cov.status, CheckStatus::Fail);
        assert!(
            cov.detail.contains("unencrypted") && cov.detail.contains("blu backup"),
            "detail={}",
            cov.detail
        );
    }
}
