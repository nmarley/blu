#![allow(clippy::uninlined_format_args)]

use clap::Parser;
use log::{LevelFilter, Log, Metadata, Record};
use simplelog::{ColorChoice, Config, TermLogger, TerminalMode};
use std::env;
use std::path::{Path, PathBuf};

use blu::cli::{self, clapargs, helpers};
use blu::error::BluError;

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("{}", e);
        std::process::exit(1);
    }
}

pub async fn run() -> Result<(), BluError> {
    let args = clapargs::Args::parse();
    init_logger(args.verbose, &args.action);

    // Set global flags from CLI args
    helpers::set_no_passphrase(args.no_passphrase);
    helpers::set_jobs(args.jobs);

    // Commands that do not require a blu repository
    match &args.action {
        clapargs::Action::Agent(a) => return cli::agent(a.clone()),
        clapargs::Action::Identity(a) => return cli::identity(a.clone()),
        clapargs::Action::Lock => return cli::lock(),
        clapargs::Action::Unlock => return cli::unlock(),
        clapargs::Action::Open(a) => return cli::open(a.clone()).await,
        clapargs::Action::AgentDaemon => {
            let paths = blu::agent::AgentPaths::resolve()?;
            return blu::agent::run_daemon(&paths);
        }
        _ => {}
    }

    let blu_basedir = match find_blu_basedir(&args.bludir) {
        Some(dir) => dir,
        None => {
            match args.action {
                // init can run without an existing repository
                clapargs::Action::Init(a) => return cli::init(a),
                _ => {
                    return Err(BluError::NotARepository);
                }
            };
        }
    };

    let abspath = match std::fs::canonicalize(&blu_basedir) {
        Ok(path) => path,
        Err(_e) => {
            // likely won't ever happen ...
            return Err(BluError::Internal(format!(
                "fatal: unable to get absolute path for {:?}",
                blu_basedir
            )));
        }
    };

    // move into the basedir for all operations, like `git -C <dir>`
    if let Err(e) = env::set_current_dir(&abspath) {
        return Err(BluError::Internal(format!(
            "unable to chdir to '{:?}': {}",
            abspath, e
        )));
    }

    // TODO: Should key(s) be read and stored here in some kind of state or context?

    match args.action {
        clapargs::Action::Backend(a) => cli::backend(a).await,
        clapargs::Action::DefragBlobs(a) => cli::defrag_blobs(a).await,
        clapargs::Action::Rm(a) => cli::rm(a).await,
        clapargs::Action::Doctor(a) => cli::doctor(a).await,
        clapargs::Action::EncryptFiles(a) => cli::encrypt_files(a).await,
        clapargs::Action::Init(a) => cli::init(a),
        clapargs::Action::ListFiles(a) => cli::list_files(a),
        clapargs::Action::Ls(a) => cli::list_files(a),
        clapargs::Action::Pull(a) => cli::pull(a).await,
        clapargs::Action::ReadIndex(a) => cli::read_index(a),
        clapargs::Action::Restore(a) => cli::restore(a).await,
        clapargs::Action::Thaw(a) => cli::thaw(a).await,
        clapargs::Action::Search(a) => cli::search(a),
        clapargs::Action::Status(a) => cli::status(a).await,
        clapargs::Action::Backup(a) => cli::backup(a).await,
        clapargs::Action::Tagger(a) => cli::tagger(a).await,
        clapargs::Action::WriteIndex(a) => cli::write_index(a),
        clapargs::Action::Serve(a) => {
            // `--cache-mib` is a byte budget for decrypted segments. `None`
            // leaves the reader's 64 MiB default; anything above the
            // daemon's cap is clamped so RSS stays bounded.
            let cache_bytes = a.cache_mib.map(|mib| {
                mib.saturating_mul(1024 * 1024)
                    .min(blu::blob::MAX_SEGMENT_CACHE_BYTES)
            });
            blu::serve::serve(a.bind, cache_bytes).await
        }
        // These are dispatched above, before basedir resolution
        clapargs::Action::Agent(_)
        | clapargs::Action::AgentDaemon
        | clapargs::Action::Identity(_)
        | clapargs::Action::Lock
        | clapargs::Action::Open(_)
        | clapargs::Action::Unlock => {
            unreachable!()
        }
    }
}

/// Returns true when a log target belongs to this crate.
///
/// The `log` facade is shared with dependencies, so the target is the only
/// reliable way to attribute a record: `tracing`'s `log` bridge forwards AWS
/// SDK records with a target like `aws_smithy_runtime::...` and
/// `module_path = None`, which makes `record.module_path()` useless here.
fn is_blu_target(target: &str) -> bool {
    target == "blu" || target.starts_with("blu::")
}

/// Per-target log level policy.
///
/// blu's own records follow `-v`, while dependency records stay at `Warn` so
/// that third-party chatter never leaks into normal output.
#[derive(Debug, Clone, Copy)]
struct LogPolicy {
    blu_level: LevelFilter,
    external_level: LevelFilter,
}

impl LogPolicy {
    fn for_cli(verbose: u8, action: &clapargs::Action) -> Self {
        let blu_level = match verbose {
            0 => match action {
                // Long-running processes keep lifecycle logs without -v.
                clapargs::Action::Serve(_) | clapargs::Action::AgentDaemon => LevelFilter::Info,
                _ => LevelFilter::Warn,
            },
            1 => LevelFilter::Info,
            2 => LevelFilter::Debug,
            _ => LevelFilter::Trace,
        };
        Self {
            blu_level,
            external_level: LevelFilter::Warn,
        }
    }

    /// Whether a record at `metadata`'s level and target clears the policy.
    fn allows(&self, metadata: &Metadata<'_>) -> bool {
        let limit = if is_blu_target(metadata.target()) {
            self.blu_level
        } else {
            self.external_level
        };
        metadata.level() <= limit
    }

    /// The loosest level needed to let the policy's records through.
    fn max_level(&self) -> LevelFilter {
        self.blu_level.max(self.external_level)
    }
}

/// A `log::Log` wrapper that applies a [`LogPolicy`] before delegating.
struct FilteredLogger<L: Log> {
    inner: L,
    policy: LogPolicy,
}

impl<L: Log> Log for FilteredLogger<L> {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.policy.allows(metadata) && self.inner.enabled(metadata)
    }

    fn log(&self, record: &Record<'_>) {
        if self.enabled(record.metadata()) {
            self.inner.log(record);
        }
    }

    fn flush(&self) {
        self.inner.flush();
    }
}

fn init_logger(verbose: u8, action: &clapargs::Action) {
    let policy = LogPolicy::for_cli(verbose, action);
    let inner = TermLogger::new(
        policy.max_level(),
        Config::default(),
        TerminalMode::Mixed,
        ColorChoice::Auto,
    );
    let logger = FilteredLogger { inner, policy };
    if log::set_boxed_logger(Box::new(logger)).is_ok() {
        log::set_max_level(policy.max_level());
    }
}

fn find_blu_basedir<P: AsRef<Path>>(dest: P) -> Option<PathBuf> {
    let mut d = dest.as_ref().to_path_buf();
    if d.join(".blu").exists() {
        return Some(d);
    }

    while let Some(parent) = d.parent() {
        if parent.join(".blu").exists() {
            return Some(parent.to_path_buf());
        }
        d = parent.to_path_buf();
    }

    None
}

#[cfg(test)]
mod test {
    use std::fs;
    use std::path::PathBuf;
    use tempfile::tempdir;

    macro_rules! test_find_blu_basedir {
        ($name:ident, $in:expr, $out:expr) => {
            #[test]
            fn $name() {
                let root = tempdir().unwrap();
                let path = root.path().join($in);
                let rv = fs::create_dir_all(&path);
                assert!(rv.is_ok(), "Couldn't create test directories");

                let expected = $out.map(|pb| root.path().join(pb).to_path_buf());

                let bludir = super::find_blu_basedir(&path);
                assert_eq!(bludir, expected);
            }
        };
    }

    test_find_blu_basedir!(blu_basedir1, "sub1/.blu", Some(PathBuf::from("sub1")));
    test_find_blu_basedir!(
        blu_basedir2,
        "sub1/sub2/sub3/.blu",
        Some(PathBuf::from("sub1/sub2/sub3"))
    );
    test_find_blu_basedir!(
        blu_basedir3,
        "sub1/.blu/sub2/sub3",
        Some(PathBuf::from("sub1"))
    );
    // return the innermost nested instance, like git does
    test_find_blu_basedir!(
        blu_basedir4,
        "sub1/.blu/sub2/sub3/.blu",
        Some(PathBuf::from("sub1/.blu/sub2/sub3"))
    );
    test_find_blu_basedir!(blu_basedir5, "sub1/sub2/sub3", None::<PathBuf>);

    use super::{is_blu_target, FilteredLogger, LogPolicy};
    use blu::cli::clapargs;
    use log::{Level, LevelFilter, Log, Metadata, Record};
    use std::sync::{Arc, Mutex};

    fn backup_action() -> clapargs::Action {
        clapargs::Action::Backup(clapargs::BackupArgs {
            paths: Vec::new(),
            force: false,
            backend: None,
            quiet: false,
        })
    }

    fn serve_action() -> clapargs::Action {
        clapargs::Action::Serve(clapargs::ServeArgs {
            bind: None,
            cache_mib: None,
        })
    }

    #[test]
    fn blu_targets_are_recognized() {
        assert!(is_blu_target("blu"));
        assert!(is_blu_target("blu::blob"));
        assert!(is_blu_target("blu::cli::backup"));
    }

    #[test]
    fn non_blu_targets_are_rejected() {
        assert!(!is_blu_target("bluetooth"));
        assert!(!is_blu_target("aws_smithy_runtime::client::identity"));
        assert!(!is_blu_target("aws_sdk_s3::operation::put_object"));
        assert!(!is_blu_target("hyper_util"));
        assert!(!is_blu_target(""));
    }

    #[test]
    fn policy_without_verbose_is_quiet_for_commands() {
        let policy = LogPolicy::for_cli(0, &backup_action());
        assert_eq!(policy.blu_level, LevelFilter::Warn);
        assert_eq!(policy.external_level, LevelFilter::Warn);
        assert_eq!(policy.max_level(), LevelFilter::Warn);
    }

    #[test]
    fn policy_without_verbose_keeps_lifecycle_logs_for_servers() {
        let serve = LogPolicy::for_cli(0, &serve_action());
        assert_eq!(serve.blu_level, LevelFilter::Info);
        assert_eq!(serve.external_level, LevelFilter::Warn);
        assert_eq!(serve.max_level(), LevelFilter::Info);

        let daemon = LogPolicy::for_cli(0, &clapargs::Action::AgentDaemon);
        assert_eq!(daemon.blu_level, LevelFilter::Info);
        assert_eq!(daemon.external_level, LevelFilter::Warn);
        assert_eq!(daemon.max_level(), LevelFilter::Info);
    }

    #[test]
    fn policy_scales_with_verbose_count() {
        let info = LogPolicy::for_cli(1, &backup_action());
        assert_eq!(info.blu_level, LevelFilter::Info);
        assert_eq!(info.external_level, LevelFilter::Warn);
        assert_eq!(info.max_level(), LevelFilter::Info);

        let debug = LogPolicy::for_cli(2, &backup_action());
        assert_eq!(debug.blu_level, LevelFilter::Debug);
        assert_eq!(debug.external_level, LevelFilter::Warn);
        assert_eq!(debug.max_level(), LevelFilter::Debug);

        let trace = LogPolicy::for_cli(3, &backup_action());
        assert_eq!(trace.blu_level, LevelFilter::Trace);
        assert_eq!(trace.external_level, LevelFilter::Warn);
        assert_eq!(trace.max_level(), LevelFilter::Trace);
    }

    /// A captured log record: target, level, and rendered message.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Captured {
        target: String,
        level: Level,
        message: String,
    }

    /// A `log::Log` that stores every record it sees.
    struct MockLog {
        records: Arc<Mutex<Vec<Captured>>>,
    }

    impl Log for MockLog {
        fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
            true
        }

        fn log(&self, record: &Record<'_>) {
            self.records.lock().unwrap().push(Captured {
                target: record.target().to_string(),
                level: record.level(),
                message: record.args().to_string(),
            });
        }

        fn flush(&self) {}
    }

    /// Build a record with no module path, matching what the `tracing` bridge
    /// produces for AWS SDK events.
    fn record<'a>(target: &'a str, level: Level, args: std::fmt::Arguments<'a>) -> Record<'a> {
        let metadata = Metadata::builder().level(level).target(target).build();
        let captured = Record::builder()
            .args(args)
            .level(level)
            .target(target)
            .metadata(metadata)
            .build();
        // The `tracing` bridge forwards AWS SDK events with no module path.
        assert!(captured.module_path().is_none());
        captured
    }

    #[test]
    fn debug_policy_filters_blu_and_external_records() {
        let records = Arc::new(Mutex::new(Vec::new()));
        let logger = FilteredLogger {
            inner: MockLog {
                records: Arc::clone(&records),
            },
            policy: LogPolicy::for_cli(2, &backup_action()),
        };

        // blu records pass through at Debug but not at Trace.
        let blu_debug = record("blu", Level::Debug, format_args!("blu debug"));
        assert!(logger.enabled(blu_debug.metadata()));
        logger.log(&blu_debug);

        let blob_debug = record("blu::blob", Level::Debug, format_args!("blob debug"));
        assert!(logger.enabled(blob_debug.metadata()));
        logger.log(&blob_debug);

        let blu_trace = record("blu", Level::Trace, format_args!("blu trace"));
        assert!(!logger.enabled(blu_trace.metadata()));
        logger.log(&blu_trace);

        // AWS SDK records can carry an access key ID in the message while
        // having no module path; they must never reach the terminal.
        let aws_target = "aws_smithy_runtime::client::identity::cache::lazy";
        let aws_debug = record(
            aws_target,
            Level::Debug,
            format_args!("loaded credentials for AKIAIOSFODNN7EXAMPLE"),
        );
        assert!(!logger.enabled(aws_debug.metadata()));
        logger.log(&aws_debug);

        let aws_info = record(
            aws_target,
            Level::Info,
            format_args!("using access key AKIAIOSFODNN7EXAMPLE"),
        );
        assert!(!logger.enabled(aws_info.metadata()));
        logger.log(&aws_info);

        // Warnings and errors from dependencies stay visible.
        let aws_warn = record(
            aws_target,
            Level::Warn,
            format_args!("retrying AKIAIOSFODNN7EXAMPLE"),
        );
        assert!(logger.enabled(aws_warn.metadata()));
        logger.log(&aws_warn);

        let hyper_error = record("hyper_util", Level::Error, format_args!("connection reset"));
        assert!(logger.enabled(hyper_error.metadata()));
        logger.log(&hyper_error);

        let captured = records.lock().unwrap();
        assert_eq!(
            *captured,
            vec![
                Captured {
                    target: "blu".to_string(),
                    level: Level::Debug,
                    message: "blu debug".to_string(),
                },
                Captured {
                    target: "blu::blob".to_string(),
                    level: Level::Debug,
                    message: "blob debug".to_string(),
                },
                Captured {
                    target: aws_target.to_string(),
                    level: Level::Warn,
                    message: "retrying AKIAIOSFODNN7EXAMPLE".to_string(),
                },
                Captured {
                    target: "hyper_util".to_string(),
                    level: Level::Error,
                    message: "connection reset".to_string(),
                },
            ]
        );
    }

    #[test]
    fn trace_policy_allows_blu_trace_but_still_hides_external_chatter() {
        let records = Arc::new(Mutex::new(Vec::new()));
        let logger = FilteredLogger {
            inner: MockLog {
                records: Arc::clone(&records),
            },
            policy: LogPolicy::for_cli(3, &backup_action()),
        };

        let blob_trace = record("blu::blob", Level::Trace, format_args!("blob trace"));
        assert!(logger.enabled(blob_trace.metadata()));
        logger.log(&blob_trace);

        let aws_target = "aws_smithy_runtime::client::identity::cache::lazy";
        for level in [Level::Debug, Level::Info, Level::Trace] {
            let aws = record(
                aws_target,
                level,
                format_args!("credentials AKIAIOSFODNN7EXAMPLE"),
            );
            assert!(!logger.enabled(aws.metadata()), "level {:?}", level);
            logger.log(&aws);
        }

        let captured = records.lock().unwrap();
        assert_eq!(
            *captured,
            vec![Captured {
                target: "blu::blob".to_string(),
                level: Level::Trace,
                message: "blob trace".to_string(),
            }]
        );
    }
}
