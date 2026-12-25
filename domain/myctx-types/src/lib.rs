#[macro_use]
mod macros;

pub mod access;
pub mod auth;
pub mod blob;
pub mod content;
pub mod error;
pub mod ids;
pub mod mime;
pub mod sources;
pub mod storage;
pub mod validated;

/// Compatibility re-export module for search and agent client identity structs.
pub mod search {
    pub use crate::access::AgentClientIdentity;
    pub use crate::content::{SearchMatch, SecretFileRef};
}

pub use access::*;
pub use auth::*;
pub use blob::*;
pub use content::*;
pub use error::*;
pub use ids::*;
pub use mime::*;
pub use sources::*;
pub use storage::*;
