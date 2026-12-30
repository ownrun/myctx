//! With whose rights does this run?
//!
//! Never knows: The web addresses and tools of the server.
//!
//! The type of a transaction says it: a [`UserTx`](tx::UserTx) has the rights of one person or assistant, and a
//! [`SystemTx`](tx::SystemTx) has no person. The caller chooses the right one, and whether it only reads.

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
/// What [`Keys`] makes and opens. A crate that saves one needs no access to `myctx-sealing`, which has the keys.
pub use myctx_sealing::SealedValue;
pub use row::{RowValidated, collect_validated};
pub use time::{RowTimestamp, format_ts};
pub use uuids::{RowEntityUuid, collect_entity_uuids, to_raw_uuids};
