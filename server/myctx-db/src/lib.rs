//! With whose rights does this run?
//!
//! Never knows: The web addresses and tools of the server.
//!
//! The type of a transaction says it. A [`UserTx`](tx::UserTx) has the rights of one person or assistant, and the
//! access rules of PostgreSQL apply. A [`SystemTx`](tx::SystemTx) has no person. PostgreSQL allows it only sign-in,
//! links, uploads and the queues of background work. The caller chooses the right one, and whether it only reads.
//!
//! [`Keys`] encrypts and opens sensitive texts and logins. Without a database key, only that fails.

pub mod db;
mod error;
pub mod keys;
pub mod options;
pub mod row;
pub mod time;
pub mod uuids;

pub use db::tx;
pub use error::from_sqlx;
pub use keys::Keys;
pub use row::{RowValidated, collect_validated};
pub use time::{RowTimestamp, format_ts};
pub use uuids::{RowEntityUuid, collect_entity_uuids, to_raw_uuids};
