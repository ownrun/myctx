//! How is a text or login encrypted?
//!
//! Never knows: Where it is saved.
//!
//! Three keys, each with one role:
//!
//! - **The data key** ([`DataKey`]) encrypts the texts of sensitive records, the descriptions of their uploads, and the
//!   logins and other secrets of connected accounts. It is random, and the database holds it only as a [`SealedKey`], an `age` file
//!   that the other two keys open. Only a [`SealedKey`] makes and opens it.
//! - **The main key** opens the data key at each start of the server. It also proves that a server with
//!   this key sealed it.
//! - **The restore key** opens the data key if the main key is lost. A person keeps it, and not on the server.
//!   Without a restore key, myctx makes no data key.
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
