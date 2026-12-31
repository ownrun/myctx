//! What does the database look like?
//!
//! Never knows: Who uses the database, and for what.
//!
//! Migrations change tables and data. The access rules are files that an upgrade loads as a whole. Before the first
//! upgrade, an administrator runs [`SETUP_SQL`].
//!
//! It talks to PostgreSQL, because an upgrade also does what SQL cannot, such as encrypting. [`migrate`], [`revert`] and
//! [`allow_all_keys`] need the login of the owner. The others only read, and the login of the server is enough.
//!
//! It promises that an upgrade and the way back change everything or nothing. It does not log.

mod access_rules;
mod data_key;
mod imports;
mod migrations;
mod names;
mod old_versions;
mod upgrade;

pub use access_rules::check_access;
pub use data_key::{UpgradeKey, allow_all_keys, open_data_key};
pub use migrations::{AppliedMigration, MIGRATOR, applied_migrations, up_migrations};
pub use old_versions::{OldLogin, OldSecrets, OpenField, SealLogin, SecretField};
pub use upgrade::{check_version, migrate, revert};

/// Roles, extensions and owner of the database.
pub const SETUP_SQL: &str = include_str!("../sql/setup.sql");
