//! How is a text or login encrypted?
//!
//! Never knows: Where it is saved.
//!
//! One random database key encrypts sensitive texts and the logins of services, and nothing else does. The database
//! holds it as a [`SealedKey`], an `age` file for the server key and for the recovery key. Only that makes and opens a
//! [`DatabaseKey`].
//!
//! No error and no `Debug` shows a key, a login or a text. But a text comes back as a plain `String`, so the caller
//! must not log it.
//!
//! This crate knows neither the database nor the web, so that a process of its own can hold the keys later. See
//! section 8 of docs/decisions/0019-standalone-files.md.

mod sealed_key;
mod value;

pub use sealed_key::{OpenedKey, SealedKey, SealedKeyError};
pub use value::{DatabaseKey, KeyId, LoginPlace, OpenError, SealError};
