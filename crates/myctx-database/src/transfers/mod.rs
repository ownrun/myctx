//! What may a link do, and how far is an upload?
//!
//! Never knows: Where the bytes of a file are stored, or what comes next if a store fails.
//!
//! Most functions here work without a person, with the few rights of the server. So only a workflow can call them, and
//! it finds out first who asks. For a link, its token is the permission.

pub mod links;
pub mod multipart;
pub mod publish;
