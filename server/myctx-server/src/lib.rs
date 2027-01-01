//! What runs, and with which settings?
//!
//! Never knows: The rights of the owner of the database.
//!
//! `myctx` reads the command line and calls one function for each command. The rest is public only for tests.
//!
//! It opens the port, the connections to the database and the file stores, and `myctx healthcheck` asks the running server
//! over HTTP. It logs how the server starts and stops, and why a background job or `/readyz` failed, because nobody gets
//! the reason as an answer there.

mod app;
mod connected_account_commands;
mod connectors;
mod doctor;
mod healthcheck;
pub mod options;
mod run;
mod self_check;

pub use self::app::{ServerComponents, build_app};
pub use self::connected_account_commands::{
    ImapConnectedAccount, UpsertedConnectedAccount, sync_connected_account,
    sync_connected_accounts, upsert_connected_account,
};
pub use self::connectors::connectors;
pub use self::doctor::{check_blob_stores, run_doctor};
pub use self::healthcheck::healthcheck;
pub use self::run::{serve, worker};
pub use self::self_check::boot_self_check;
