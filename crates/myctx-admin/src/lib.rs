//! What can the owner of the server do?
//!
//! Never knows: The running server, its routes and tools.
//!
//! The database owner `myctx_owner` manages the schema, accounts, file moves and backups. Manual
//! clean-up runs as `myctx_runtime` and uses the same workflow as the worker. Most commands for
//! file keys need no database. Nothing that answers requests may use this crate.
//!
//! `myctx` reads the command line and calls one function per command. The rest is public only for tests.
//!
//! It logs what a command goes on after, such as a file or a store that it could not clean up, because the report of the
//! command comes only at its end.

/// Open the settings for one command, also when its key comes through a pipe.
pub use myctx_config::with_key_file;

pub mod auth;
pub mod blobs;
mod data_key;
pub mod database;
pub mod embedding_models;
pub mod embeddings;
pub mod gc;
mod key_file;
mod owner;
pub mod ownership;
pub mod users;
