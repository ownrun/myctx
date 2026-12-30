//! How is a text or login encrypted?
//!
//! Never knows: Where it is saved.
//!
//! One random database key encrypts sensitive texts, and the logins of services with what else belongs to their
//! plugins, such as a list of passwords. The database holds it as a [`SealedKey`], an `age` file for the server key and
//! for the recovery key. Only that makes and opens a [`DatabaseKey`].
//!
//! No error and no `Debug` shows a key, a login or a text.
//!
//! This crate is separate so that a process of its own can hold the keys later. See section 8 of
//! docs/decisions/0019-standalone-files.md.

mod database_key;
mod sealed_key;

pub use database_key::{DatabaseKey, KeyId, LoginPlace, OpenError, SealError};
pub use sealed_key::{OpenedKey, SealedKey, SealedKeyError};
