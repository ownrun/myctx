//! What can the owner of the server do?
//!
//! Never knows: The running server, its routes and tools.
//!
//! Everything that works as the database owner `context`, so the access rules do not limit it: the
//! commands for the database, people, circles, the trash and stored contents. Nothing that answers
//! requests may use this crate. `myctx` reads the command line and calls it.

pub mod auth;
pub mod blobs;
pub mod blobs_cli;
pub mod database;
pub mod database_key;
pub mod embedding_models;
pub mod embeddings;
mod owner;
pub mod provision;
mod secret_fields;
pub mod trash;
pub mod users;

#[cfg(test)]
mod tests;
