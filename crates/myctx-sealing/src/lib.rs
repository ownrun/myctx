//! How is a text or login encrypted?
//!
//! Never knows: Where it is saved.
//!
//! One random key, the database key, encrypts the texts of sensitive records and the logins of plugins. It also encrypts
//! other secrets of a plugin, such as a list of passwords.
//!
//! The database holds this key only as a [`SealedKey`], an `age` file that two keys can open: the server key, which the
//! server has, and the recovery key, which a person keeps elsewhere in case the server key is lost. Only a
//! [`SealedKey`] makes and opens a [`DatabaseKey`].
//!
//! No error and no `Debug` shows a secret key, a login or a text.
//!
//! This crate is separate so that a process of its own can hold the keys later. See section 8 of
//! docs/decisions/0019-standalone-files.md.

mod database_key;
mod sealed_key;
mod sealed_value;

pub use database_key::{DatabaseKey, KeyId, LoginPlace, OpenError, SealError};
pub use sealed_key::{OpenedKey, SealedKey, SealedKeyError};
pub use sealed_value::{SealedValue, SealedValueError};
