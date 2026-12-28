//! How is a text or login encrypted?
//!
//! Never knows: Where it is saved.
//!
//! The only place that encrypts and opens sensitive texts and the logins of services.
//!
//! One random database key does both. The database holds it sealed with `age` for the key of the server and
//! for the recovery key. This crate knows neither the database nor the web, so that a process of its own can
//! hold the keys later. See section 8 of docs/decisions/0019-standalone-files.md.

mod sealed_key;
mod value;

pub use sealed_key::{SealedKey, SealedKeyInfo, new_identity};
pub use value::{DatabaseKey, KeyError, KeyId, LoginPlace};
