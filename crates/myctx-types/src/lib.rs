//! Which values do several crates share, and which of them does the browser use too?
//!
//! Never knows: How the browser or the server works, or a value that only one crate and its callers need.
//!
//! The console and the server share most of them. The names and addresses in the file stores are here too, because
//! crates that do not know each other use them.
//!
//! A value of these types was checked when it was made or read. A wrong one is refused in the same way in the browser
//! and on the server, so nobody has to check it again. Everything here must also compile for the browser.

#[macro_use]
mod macros;

pub mod access;
pub mod auth;
pub mod blob;
pub mod connected_accounts;
pub mod content;
mod database_key;
pub mod embeddings;
pub mod error;
pub mod ids;
pub mod mime;
pub mod storage;

pub use access::*;
pub use auth::*;
pub use blob::*;
pub use connected_accounts::*;
pub use content::*;
pub use database_key::{DatabaseKey, InvalidDatabaseKey};
pub use embeddings::*;
pub use error::*;
pub use ids::*;
pub use mime::*;
pub use storage::*;

#[cfg(test)]
mod tests;
