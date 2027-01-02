//! What does the database look like?
//!
//! Never knows: Who uses the database, and for what.
//!
//! Migrations change tables and data. The access rules are files that an upgrade loads as a whole. Before the first
//! upgrade, an administrator runs [`SETUP_SQL`].
//!
//! It talks to PostgreSQL, because an upgrade also does what SQL cannot, such as encrypting. [`migrate`], [`revert`],
//! [`allow_all_keys`] and [`allow_only_key`] need the login of the owner. At startup the server may register its first key ID
//! on an empty database. It can neither replace the ID nor prove a copy.
//!
//! It promises that an upgrade and the way back change everything or nothing. It does not log.

mod access_rules;
mod data_key;
mod imports;
mod names;
mod server_start;
mod upgrade;

pub use access_rules::check_access;
pub use data_key::{KeyUse, UpgradeKey, allow_all_keys, allow_only_key, open_data_key};
pub use server_start::{DatabaseUnreachable, check_and_open_keys};
pub use upgrade::{
    AppliedMigration, MIGRATOR, applied_migrations, check_version, migrate, refuse_old_database,
    revert, up_migrations,
};

/// Roles, extensions and owner of the database.
pub const SETUP_SQL: &str = include_str!("../sql/setup.sql");
