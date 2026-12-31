//! With whose rights does this run?
//!
//! Never knows: What our records say, or which web addresses and tools there are. Of our tables, it only knows whether an
//! account is enabled, and the names of the rules with which PostgreSQL refuses something.
//!
//! The type of a transaction says it: a [`UserTx`](tx::UserTx) has the rights of one person or assistant, and a
//! [`SystemTx`](tx::SystemTx) has no person. The caller chooses the right one, and whether it only reads. It must also
//! commit: a transaction that is dropped is undone.
//!
//! It also turns the rows and errors of PostgreSQL into our types, because starting a transaction needs the same.
//! `myctx-admin` uses only this part.
//!
//! It talks to PostgreSQL, because only a connection can have these rights. It logs what the answer of [`from_sqlx`]
//! leaves out: that the database is down, which column cannot be read, or an error that has no answer of its own. It
//! also logs a failure to undo or unlock.
//!
//! It promises that a disabled account gets no transaction, and that the next user of a connection has none of the
//! rights of the last one.

pub mod db;
mod error;
pub mod options;
mod row;
mod time;
pub mod tx;
mod uuids;

pub use error::{answer_for_constraint, from_sqlx};
pub use row::RowValidated;
pub use time::RowTimestamp;
pub use uuids::{RowEntityUuid, collect_entity_uuids, to_raw_uuids};
