//! What runs, and with which settings?
//!
//! Never knows: The rights of the owner of the database.
//!
//! `myctx` reads the command line and calls one function for each command. The rest is public only for tests.

mod app;
mod doctor;
mod healthcheck;
pub mod options;
mod plugin_commands;
mod plugins;
mod run;
mod self_check;

pub use self::app::{ServerComponents, build_app};
pub use self::doctor::{check_blob_stores, run_doctor};
pub use self::healthcheck::healthcheck;
pub use self::plugin_commands::{
    ImapPlugin, UpsertedPlugin, sync_plugin, sync_plugins, upsert_plugin,
};
pub use self::plugins::plugins;
pub use self::run::{serve, worker};
pub use self::self_check::boot_self_check;
