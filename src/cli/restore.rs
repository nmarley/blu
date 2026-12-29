use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};

use crate::cli::clapargs::RestoreArgs;
use crate::cli::helpers::{init_backend, load_config_and_keys, LoadOptions};
use crate::cli::progress::should_draw_progress;
use crate::error::BluError;
use crate::format::human_bytes;
use crate::restore::{
    execute_restore, plan_restore, RestoreConfig, RestoreEvent, RestorePlan, RestoreSummary,
};
use crate::storage::{self, RestoreTier};
use crate::thaw::{
    self, blocked_restore_error, classify_blobs, default_poll_backoff, default_restore_options,
    format_cold_summary, initiate_thaw, wait_for_plan, Selection,
};

/// Refresh interval for the interactive restore bar, so it never looks
/// wedged while a single blob is in flight.
const STEADY_TICK: Duration = Duration::from_millis(100);

/// Interactive restore bar: bytes moved, live rate, and the file/blob tally.
const RESTORE_BAR_TEMPLATE: &str =
    "{prefix:.bold} {bar:40.cyan/blue} {bytes}/{total_bytes} ({bytes_per_sec}, eta {eta}) {msg}";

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

    let backend = init_backend(&cfg, args.backend.as_deref()).await?;

    let matched = thaw::match_files(&plain_index, &selection)?;
    if matched.is_empty() {
        println!("No files matched the specified criteria");
        return Ok(());
    }
    println!("Found {} file(s) to restore", matched.len());

    // Planning reports skips, conflicts, and reused `.part` bytes before any
    // blob is fetched, so the reporter exists before the plan does.
    let mut reporter = RestoreReporter::new(should_draw_progress(false));
    let dest_dir = args.to.as_ref().map(PathBuf::from);
    let plan = plan_restore(
        &plain_index,
        &blob_index,
        &matched,
        dest_dir.as_deref(),
        &mut |event| reporter.report_plan_event(event),
    )?;

    let needed_blob_paths = plan.needed_blob_paths();
    if needed_blob_paths.is_empty() {
        let elapsed = reporter.elapsed();
        reporter.report_summary(plan.initial_summary(), elapsed);
        return Ok(());
    }

    println!(
        "Restoring {} file(s) from {} blob(s)",
        plan.pending_files_count(),
        plan.total_blobs(),
    );

    thaw_needed_blobs(&args, &backend, &needed_blob_paths).await?;

    reporter.begin(&plan);
    let config = RestoreConfig {
        max_inflight_blobs: backend.concurrency(),
    };
    let result = execute_restore(plan, &backend, &keys, config, |event| {
        reporter.on_event(event)
    })
    .await;
    // Clear the bar before printing the tally, whether the run landed or not.
    reporter.finish();

    let summary = result?;
    let elapsed = reporter.elapsed();
    reporter.report_summary(&summary, elapsed);
    Ok(())
}

/// Classify the plan's blobs and, when asked, thaw and wait for them.
async fn thaw_needed_blobs(
    args: &RestoreArgs,
    backend: &storage::BackendKind,
    blob_paths: &[PathBuf],
) -> Result<(), BluError> {
    let do_thaw = args.thaw || args.wait;
    let mut cold = classify_blobs(backend, blob_paths).await?;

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
    let mut initiated_any = false;
    if !cold.archived.is_empty() {
        println!(
            "Initiating thaw for {} archived blob(s)...",
            cold.archived.len()
        );
        let init = initiate_thaw(backend, &cold, &opts).await?;
        if !init.failed.is_empty() {
            for (path, err) in &init.failed {
                eprintln!("  failed {}: {}", path.display(), err);
            }
            return Err(BluError::StorageError(format!(
                "{} blob restore request(s) failed",
                init.failed.len()
            )));
        }
        initiated_any = !init.initiated.is_empty();
        cold.mark_initiated(&init);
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
        cold = wait_for_plan(
            backend,
            cold,
            initiated_any,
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

/// Byte and file counters the progress formatting helpers read.
#[derive(Debug, Clone, Copy)]
struct ProgressCounters {
    /// Plaintext bytes written so far.
    written_bytes: u64,
    /// Plaintext bytes the plan still has to write.
    total_bytes: u64,
    /// Files whose last chunk landed.
    completed_files: usize,
    /// Files the plan still has to finish.
    total_files: usize,
    /// Blob groups written so far.
    completed_blobs: usize,
    /// Blob groups in the plan.
    total_blobs: usize,
    /// Time spent fetching and writing bytes.
    elapsed: Duration,
}

/// Renders restore planning facts, execution progress, and the closing tally.
///
/// An interactive terminal gets a byte progress bar on stderr. Anything else,
/// including a redirected stderr, gets plain lines so a piped restore is still
/// observable byte by byte and file by file.
struct RestoreReporter {
    /// Whether an interactive bar may be drawn at all.
    draw_bar: bool,
    /// Plaintext bytes the plan still has to write.
    total_bytes: u64,
    /// Plaintext bytes written so far.
    written_bytes: u64,
    /// Files the plan still has to finish.
    total_files: usize,
    /// Files whose last chunk landed during execution.
    completed_files: usize,
    /// Blob groups in the plan.
    total_blobs: usize,
    /// Blob groups written so far.
    completed_blobs: usize,
    /// Start of the fetch and write phase, used for throughput.
    started: Instant,
    /// Interactive bar, present only on a terminal with bytes to write.
    bar: Option<ProgressBar>,
}

impl RestoreReporter {
    /// Create a reporter. The bar starts only once a plan has totals.
    fn new(draw_bar: bool) -> Self {
        Self {
            draw_bar,
            total_bytes: 0,
            written_bytes: 0,
            total_files: 0,
            completed_files: 0,
            total_blobs: 0,
            completed_blobs: 0,
            started: Instant::now(),
            bar: None,
        }
    }

    /// Adopt the plan's totals and start the interactive bar when allowed.
    fn begin(&mut self, plan: &RestorePlan) {
        self.begin_with_totals(
            plan.total_bytes_to_write(),
            plan.pending_files_count(),
            plan.total_blobs(),
        );
    }

    /// Adopt explicit totals and start the bar.
    fn begin_with_totals(&mut self, total_bytes: u64, total_files: usize, total_blobs: usize) {
        self.total_bytes = total_bytes;
        self.total_files = total_files;
        self.total_blobs = total_blobs;
        self.started = Instant::now();

        if !self.draw_bar || total_bytes == 0 {
            return;
        }
        let bar = ProgressBar::with_draw_target(Some(total_bytes), ProgressDrawTarget::stderr());
        bar.set_style(
            ProgressStyle::default_bar()
                .template(RESTORE_BAR_TEMPLATE)
                .expect("valid restore bar template")
                .progress_chars("=>-"),
        );
        bar.set_prefix("restore");
        bar.set_message(self.execution_message());
        bar.enable_steady_tick(STEADY_TICK);
        self.bar = Some(bar);
    }

    /// Time spent in the fetch and write phase.
    fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    /// Snapshot of the counters the formatting helpers render.
    fn counters(&self) -> ProgressCounters {
        ProgressCounters {
            written_bytes: self.written_bytes,
            total_bytes: self.total_bytes,
            completed_files: self.completed_files,
            total_files: self.total_files,
            completed_blobs: self.completed_blobs,
            total_blobs: self.total_blobs,
            elapsed: self.elapsed(),
        }
    }

    /// Trailing bar message: the file and blob tallies.
    fn execution_message(&self) -> String {
        format!(
            "files {}/{}, blobs {}/{}",
            self.completed_files, self.total_files, self.completed_blobs, self.total_blobs,
        )
    }

    /// Report one planning event. Runs before the bar starts.
    fn report_plan_event(&mut self, event: RestoreEvent) {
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
            RestoreEvent::FileCompleted {
                path,
                bytes,
                hard_links_created,
                ..
            } => {
                // A zero-byte file or a fully populated `.part` finalized
                // during planning: it never counted toward the byte total.
                println!(
                    "  restored {} ({}{})",
                    path.display(),
                    human_bytes(bytes),
                    format_hard_links(hard_links_created),
                );
            }
            RestoreEvent::Warning { message } => {
                eprintln!("  warning: {}", message);
            }
            // Execution-only events have nothing to report while planning.
            RestoreEvent::BytesWritten { .. }
            | RestoreEvent::BlobCompleted { .. }
            | RestoreEvent::BlobRetrying { .. } => {}
        }
    }

    /// Report one execution event while blobs stream into `.part` files.
    fn on_event(&mut self, event: RestoreEvent) {
        match event {
            RestoreEvent::BytesWritten { bytes } => {
                self.written_bytes = self.written_bytes.saturating_add(bytes);
                if let Some(bar) = &self.bar {
                    bar.inc(bytes);
                    bar.set_message(self.execution_message());
                }
            }
            RestoreEvent::BlobCompleted {
                blobs_done,
                fetched_bytes,
                ..
            } => {
                self.completed_blobs = blobs_done;
                match &self.bar {
                    Some(bar) => bar.set_message(self.execution_message()),
                    None => println!(
                        "{}",
                        format_blob_progress_line(self.counters(), fetched_bytes)
                    ),
                }
            }
            RestoreEvent::FileCompleted {
                path,
                bytes,
                hard_links_created,
                ..
            } => {
                self.completed_files = self.completed_files.saturating_add(1);
                let line =
                    format_file_completed_line(&path, bytes, hard_links_created, self.counters());
                match &self.bar {
                    Some(bar) => {
                        bar.println(line);
                        bar.set_message(self.execution_message());
                    }
                    None => println!("{}", line),
                }
            }
            RestoreEvent::BlobRetrying {
                blob_path,
                attempt,
                max_attempts,
            } => {
                self.emit_stderr(&format!(
                    "  retrying {} (attempt {}/{})",
                    blob_path.display(),
                    attempt,
                    max_attempts,
                ));
            }
            RestoreEvent::Warning { message } => {
                self.emit_stderr(&format!("  warning: {}", message));
            }
            // Planning-only events were already reported before execution.
            RestoreEvent::FileSkipped { .. }
            | RestoreEvent::FileConflict { .. }
            | RestoreEvent::FileUnavailable { .. }
            | RestoreEvent::PartResumed { .. } => {}
        }
    }

    /// Write a diagnostics line to stderr without tearing the bar.
    fn emit_stderr(&self, line: &str) {
        match &self.bar {
            Some(bar) => bar.suspend(|| eprintln!("{}", line)),
            None => eprintln!("{}", line),
        }
    }

    /// Clear the bar. Safe to call repeatedly, and called by `Drop` too.
    fn finish(&mut self) {
        if let Some(bar) = self.bar.take() {
            bar.finish_and_clear();
        }
    }

    /// Print the closing tally.
    fn report_summary(&self, summary: &RestoreSummary, elapsed: Duration) {
        for line in format_summary_lines(summary, elapsed) {
            println!("{}", line);
        }
    }
}

impl Drop for RestoreReporter {
    /// Never leave a half-drawn bar on the terminal after an error exit.
    fn drop(&mut self) {
        self.finish();
    }
}

/// Percent complete, clamped to 100, with one decimal place.
fn format_percent(written_bytes: u64, total_bytes: u64) -> String {
    if total_bytes == 0 {
        return "0.0%".to_string();
    }
    let percent = written_bytes as f64 * 100.0 / total_bytes as f64;
    format!("{:.1}%", percent.min(100.0))
}

/// Average throughput as a human-readable rate, e.g. `12.00 MiB/s`.
fn format_rate_bytes_per_sec(bytes: u64, elapsed: Duration) -> String {
    let seconds = elapsed.as_secs_f64();
    if seconds <= 0.0 || !seconds.is_finite() {
        return format!("{}/s", human_bytes(0));
    }
    format!("{}/s", human_bytes((bytes as f64 / seconds) as u64))
}

/// `, N hard link(s)` when links were created, empty otherwise.
fn format_hard_links(hard_links_created: usize) -> String {
    if hard_links_created > 0 {
        format!(", {} hard link(s)", hard_links_created)
    } else {
        String::new()
    }
}

/// One observable byte-progress line, printed per finished blob off a TTY.
fn format_blob_progress_line(counters: ProgressCounters, fetched_bytes: u64) -> String {
    format!(
        "  progress {}/{} ({}, {}) | blob {}/{} ({} fetched)",
        human_bytes(counters.written_bytes),
        human_bytes(counters.total_bytes),
        format_percent(counters.written_bytes, counters.total_bytes),
        format_rate_bytes_per_sec(counters.written_bytes, counters.elapsed),
        counters.completed_blobs,
        counters.total_blobs,
        human_bytes(fetched_bytes),
    )
}

/// One per-file completion line with cumulative byte progress.
fn format_file_completed_line(
    path: &Path,
    file_bytes: u64,
    hard_links_created: usize,
    counters: ProgressCounters,
) -> String {
    format!(
        "  restored {} ({}{}) [{}/{} ({}), {}, files {}/{}]",
        path.display(),
        human_bytes(file_bytes),
        format_hard_links(hard_links_created),
        human_bytes(counters.written_bytes),
        human_bytes(counters.total_bytes),
        format_percent(counters.written_bytes, counters.total_bytes),
        format_rate_bytes_per_sec(counters.written_bytes, counters.elapsed),
        counters.completed_files,
        counters.total_files,
    )
}

/// Closing tally: files, blobs, bytes, elapsed, and average throughput.
fn format_summary_lines(summary: &RestoreSummary, elapsed: Duration) -> Vec<String> {
    if summary.files_restored == 0
        && summary.files_conflicted == 0
        && summary.files_unavailable == 0
    {
        return vec![format!(
            "Nothing to do: {} file(s) already present",
            summary.files_skipped
        )];
    }

    let mut bytes_line = format!(
        "Fetched {} blob(s) ({} encrypted), wrote {} plaintext",
        summary.blobs_fetched,
        human_bytes(summary.bytes_fetched),
        human_bytes(summary.bytes_written),
    );
    if summary.bytes_reused_from_part > 0 {
        bytes_line.push_str(&format!(
            ", reused {} from partial files",
            human_bytes(summary.bytes_reused_from_part)
        ));
    }

    vec![
        format!(
            "Restored {} of {} file(s): {} skipped, {} conflict(s), {} unavailable",
            summary.files_restored,
            summary.files_matched,
            summary.files_skipped,
            summary.files_conflicted,
            summary.files_unavailable,
        ),
        bytes_line,
        format!(
            "Elapsed {:.2}s, average {}",
            elapsed.as_secs_f64(),
            format_rate_bytes_per_sec(summary.bytes_written, elapsed),
        ),
    ]
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::hash::{self, Hash};

    fn test_hash(seed: u8) -> Hash {
        Hash::from(hash::multihash(&[seed]).to_bytes())
    }

    fn counters(written_bytes: u64, total_bytes: u64, elapsed: Duration) -> ProgressCounters {
        ProgressCounters {
            written_bytes,
            total_bytes,
            completed_files: 1,
            total_files: 2,
            completed_blobs: 1,
            total_blobs: 2,
            elapsed,
        }
    }

    #[test]
    fn format_percent_covers_empty_partial_and_overflow() {
        assert_eq!(format_percent(0, 0), "0.0%");
        assert_eq!(format_percent(0, 1024), "0.0%");
        assert_eq!(format_percent(512, 1024), "50.0%");
        assert_eq!(format_percent(1024, 1024), "100.0%");
        assert_eq!(format_percent(4096, 1024), "100.0%");
    }

    #[test]
    fn format_rate_handles_zero_elapsed() {
        assert_eq!(format_rate_bytes_per_sec(0, Duration::ZERO), "0 B/s");
        assert_eq!(
            format_rate_bytes_per_sec(1024 * 1024, Duration::ZERO),
            "0 B/s"
        );
        assert_eq!(
            format_rate_bytes_per_sec(2 * 1024 * 1024, Duration::from_secs(1)),
            "2.00 MiB/s"
        );
        assert_eq!(
            format_rate_bytes_per_sec(1024 * 1024, Duration::from_secs(2)),
            "512.00 KiB/s"
        );
    }

    #[test]
    fn format_blob_progress_line_is_observable() {
        let line = format_blob_progress_line(counters(512, 2048, Duration::from_secs(1)), 700);
        assert_eq!(
            line,
            "  progress 512 B/2.00 KiB (25.0%, 512 B/s) | blob 1/2 (700 B fetched)"
        );
    }

    #[test]
    fn format_file_completed_line_reports_bytes_links_and_totals() {
        let path = Path::new("out/a.bin");
        let with_links =
            format_file_completed_line(path, 1024, 2, counters(1024, 2048, Duration::from_secs(2)));
        assert_eq!(
            with_links,
            "  restored out/a.bin (1.00 KiB, 2 hard link(s)) \
             [1.00 KiB/2.00 KiB (50.0%), 512 B/s, files 1/2]"
        );

        let without_links =
            format_file_completed_line(path, 1024, 0, counters(1024, 2048, Duration::from_secs(2)));
        assert_eq!(
            without_links,
            "  restored out/a.bin (1.00 KiB) [1.00 KiB/2.00 KiB (50.0%), 512 B/s, files 1/2]"
        );
    }

    #[test]
    fn reporter_tracks_planning_and_execution_events() {
        let mut reporter = RestoreReporter::new(false);

        reporter.report_plan_event(RestoreEvent::FileSkipped {
            path: PathBuf::from("out/old.bin"),
            bytes: 4096,
        });
        reporter.report_plan_event(RestoreEvent::FileConflict {
            path: PathBuf::from("out/busy.bin"),
            reason: "different content".into(),
        });
        reporter.report_plan_event(RestoreEvent::FileUnavailable {
            file_hash: test_hash(7),
            reason: "missing chunk".into(),
        });
        reporter.report_plan_event(RestoreEvent::PartResumed {
            path: PathBuf::from("out/part.bin"),
            reused_bytes: 1024,
            remaining_bytes: 1024,
        });
        reporter.report_plan_event(RestoreEvent::FileCompleted {
            path: PathBuf::from("out/empty.bin"),
            file_hash: test_hash(9),
            bytes: 0,
            hard_links_created: 0,
        });
        reporter.report_plan_event(RestoreEvent::Warning {
            message: "planning warning".into(),
        });
        // Planning-phase completions never count toward the execution total.
        assert_eq!(reporter.completed_files, 0);

        reporter.begin_with_totals(4096, 2, 2);
        assert!(reporter.bar.is_none(), "no bar without a terminal");
        assert_eq!(reporter.total_bytes, 4096);
        assert_eq!(reporter.total_files, 2);
        assert_eq!(reporter.total_blobs, 2);

        reporter.on_event(RestoreEvent::BytesWritten { bytes: 1024 });
        reporter.on_event(RestoreEvent::BlobCompleted {
            blobs_done: 1,
            blobs_total: 2,
            fetched_bytes: 1030,
        });
        reporter.on_event(RestoreEvent::FileCompleted {
            path: PathBuf::from("out/a.bin"),
            file_hash: test_hash(1),
            bytes: 1024,
            hard_links_created: 1,
        });
        reporter.on_event(RestoreEvent::BytesWritten { bytes: 3072 });
        reporter.on_event(RestoreEvent::BlobCompleted {
            blobs_done: 2,
            blobs_total: 2,
            fetched_bytes: 3080,
        });
        reporter.on_event(RestoreEvent::FileCompleted {
            path: PathBuf::from("out/b.bin"),
            file_hash: test_hash(2),
            bytes: 3072,
            hard_links_created: 0,
        });
        reporter.on_event(RestoreEvent::BlobRetrying {
            blob_path: PathBuf::from("blobs/aa/bb"),
            attempt: 2,
            max_attempts: 3,
        });
        reporter.on_event(RestoreEvent::Warning {
            message: "execution warning".into(),
        });

        let snapshot = reporter.counters();
        assert_eq!(snapshot.written_bytes, 4096);
        assert_eq!(snapshot.total_bytes, 4096);
        assert_eq!(snapshot.completed_files, 2);
        assert_eq!(snapshot.total_files, 2);
        assert_eq!(snapshot.completed_blobs, 2);
        assert_eq!(snapshot.total_blobs, 2);
        assert_eq!(
            format_percent(snapshot.written_bytes, snapshot.total_bytes),
            "100.0%"
        );

        reporter.finish();
        reporter.finish();
    }

    #[test]
    fn reporter_handles_zero_byte_plan() {
        let mut reporter = RestoreReporter::new(true);
        reporter.begin_with_totals(0, 0, 0);
        assert!(
            reporter.bar.is_none(),
            "a zero-byte plan must not start a bar"
        );

        reporter.on_event(RestoreEvent::BlobCompleted {
            blobs_done: 0,
            blobs_total: 0,
            fetched_bytes: 0,
        });

        let snapshot = reporter.counters();
        assert_eq!(snapshot.total_bytes, 0);
        assert_eq!(snapshot.total_files, 0);
        assert_eq!(snapshot.completed_blobs, 0);

        let line = format_blob_progress_line(snapshot, 0);
        assert!(line.contains("0 B/0 B (0.0%"), "unexpected line: {}", line);
        assert!(line.contains("blob 0/0"), "unexpected line: {}", line);
        assert!(
            format_file_completed_line(Path::new("out/empty"), 0, 0, snapshot)
                .contains("(0 B) [0 B/0 B (0.0%")
        );
        drop(reporter);
    }

    #[test]
    fn format_summary_lines_cover_noop_normal_and_resume() {
        let noop = RestoreSummary {
            files_matched: 3,
            files_skipped: 3,
            ..RestoreSummary::default()
        };
        assert_eq!(
            format_summary_lines(&noop, Duration::from_millis(1)),
            vec!["Nothing to do: 3 file(s) already present".to_string()]
        );

        let normal = RestoreSummary {
            files_matched: 4,
            files_restored: 4,
            blobs_fetched: 2,
            bytes_fetched: 2 * 1024 * 1024,
            bytes_written: 3 * 1024 * 1024,
            ..RestoreSummary::default()
        };
        let lines = format_summary_lines(&normal, Duration::from_secs(4));
        assert_eq!(lines.len(), 3);
        assert_eq!(
            lines[0],
            "Restored 4 of 4 file(s): 0 skipped, 0 conflict(s), 0 unavailable"
        );
        assert_eq!(
            lines[1],
            "Fetched 2 blob(s) (2.00 MiB encrypted), wrote 3.00 MiB plaintext"
        );
        assert!(!lines[1].contains("reused"));
        assert_eq!(lines[2], "Elapsed 4.00s, average 768.00 KiB/s");

        let resumed = RestoreSummary {
            files_matched: 4,
            files_restored: 2,
            files_skipped: 2,
            blobs_fetched: 1,
            bytes_fetched: 1024,
            bytes_written: 512,
            bytes_reused_from_part: 1024,
            ..RestoreSummary::default()
        };
        let lines = format_summary_lines(&resumed, Duration::from_secs(1));
        assert_eq!(
            lines[1],
            "Fetched 1 blob(s) (1.00 KiB encrypted), wrote 512 B plaintext, \
             reused 1.00 KiB from partial files"
        );
        assert_eq!(lines[2], "Elapsed 1.00s, average 512 B/s");
    }

    /// Restore must classify the plan's blobs exactly once before any thaw
    /// or wait work. A Local backend counts its own metadata probes, so a
    /// second classification pass shows up as extra stat calls.
    #[tokio::test]
    async fn thaw_needed_blobs_classifies_each_blob_once() {
        use crate::storage::{BackendKind, Local};
        use tempfile::tempdir;

        let datadir = tempdir().unwrap();
        let local = Local::new(datadir.path());
        let backend = BackendKind::Local(local.clone());

        let mut blob_paths = Vec::new();
        for i in 0..4u8 {
            let data = vec![i; 8];
            let hash = Hash::from(hash::multihash(&data).to_bytes());
            blob_paths.push(backend.write_data(&hash, data).await.unwrap());
        }

        let args = RestoreArgs {
            file_hashes: Vec::new(),
            path: None,
            all: true,
            to: None,
            backend: None,
            thaw: false,
            wait: false,
            standard: false,
            timeout_hours: None,
        };
        thaw_needed_blobs(&args, &backend, &blob_paths)
            .await
            .unwrap();

        assert_eq!(
            local.stat_calls(),
            blob_paths.len() as u64,
            "expected exactly one classification pass over the needed blobs"
        );
    }
}
