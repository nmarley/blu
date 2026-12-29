/// clapargs for CLI args
pub mod clapargs;
/// helper functions for CLI commands
pub mod helpers;
/// unified CLI output structs for all CLI modules
pub mod output;
/// env-var passphrase resolution for headless automation
pub mod passphrase;
/// shared progress UI primitives and backup event protocol
pub(crate) mod progress;

mod agent_cmd;
mod backend_cmd;
mod backup;
mod defrag_blobs;
mod doctor;
mod encrypt_files;
mod identity_cmd;
mod init;
mod list_files;
mod open;
mod pull;
mod read_index;
mod restore;
mod rm;
mod search;
#[cfg(test)]
mod smoke;
mod status;
mod tagger;
mod thaw_cmd;
mod write_index;

pub use agent_cmd::agent;
pub use agent_cmd::lock;
pub use agent_cmd::unlock;
pub use backend_cmd::backend;
pub use backup::backup;
pub use defrag_blobs::defrag_blobs;
pub use doctor::doctor;
pub use doctor::{diagnose, diagnose_with_transport, CheckResult, CheckStatus, DoctorReport};
pub use encrypt_files::encrypt_files;
pub use identity_cmd::identity;
pub use identity_cmd::{global_identity_age_path, load_global_identity, IdentityMeta};
pub use init::{init, init_vault, InitVaultParams, InitVaultResult};
pub use list_files::list_files;
pub use open::{open, open_vault, OpenVaultParams};
pub use pull::pull;
pub use read_index::read_index;
pub use restore::restore;
pub use rm::rm;
pub use search::search;
pub use status::status;
pub use tagger::tagger;
pub use thaw_cmd::thaw;
pub use write_index::write_index;

pub(crate) use write_index::{check_outfile_writable, write_index_file};
