//! What can the owner of the server do?
//!
//! Never knows: The running server, its routes and tools.
//!
//! Everything that works as the database owner `context`, so the access rules do not limit it: the commands for the
//! database, people, circles, the trash and stored contents. Also the commands for the file stores that need no
//! database, such as most of those for their keys. Nothing that answers requests may use this crate. `myctx` reads the
//! command line and calls one function for each command. The rest is public only for tests.

pub mod auth;
pub mod blobs;
pub mod database;
mod database_key;
pub mod embedding_models;
pub mod embeddings;
pub mod gc;
mod key_file;
mod old_login;
mod owner;
mod provision;
mod secret_fields;
mod trash;
pub mod users;

#[cfg(test)]
mod tests;
