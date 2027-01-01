//! What can the owner of the server do?
//!
//! Never knows: The running server, its routes and tools.
//!
//! Everything that works as the database owner `context`, so the access rules do not limit it: the commands for the
//! database, people, circles, the trash and stored contents. Also the commands for the file stores that need no
//! database, such as most of those for their keys. Nothing that answers requests may use this crate. `myctx` reads the
//! command line and calls one function for each command. The rest is public only for tests.
//!
//! It logs what a command goes on after, such as a file or a store that it could not clean up, because the report of the
//! command comes only at its end.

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
mod provision;
mod trash;
pub mod users;

#[cfg(test)]
mod tests;
