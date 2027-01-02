//! How is a text or login encrypted?
//!
//! Never knows: Where it is saved.
//!
//! The configured database key gives the [`DataKey`] for texts and logins. The main key and restore key of an
//! older installation can still open its [`SealedKey`] to move that same key out of the database.
//!
//! An encrypted value is a [`SealedValue`]. It belongs to a place and does not open at another one. The place of a text
//! is its record, so all versions share it. That of a description is its upload, and that of a login or another secret is
//! a [`LoginPlace`]. With the same key, the same value at the same place always looks the same when it is encrypted.
//!
//! [`Keys`] is what the server holds: the opened data key, or none.
//!
//! No error and no `Debug` shows a secret key, a login or a text.
//!
//! This crate is separate so that a process of its own can hold the keys later. See section 8 of
//! docs/decisions/0019-standalone-files.md.

mod data_key;
mod keys;
mod sealed_key;
mod sealed_value;

pub use data_key::{DataKey, KeyId, LoginPlace, OpenError, SealError};
pub use keys::{Keys, KeysError};
pub use sealed_key::{OpenedKey, SealedKey, SealedKeyError};
pub use sealed_value::{SealedValue, SealedValueError};
