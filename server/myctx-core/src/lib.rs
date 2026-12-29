//! With whose rights does this run?
//!
//! Never knows: The web addresses and tools of the server.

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
