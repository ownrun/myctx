//! The type of a transaction says whose rights it has. There is no plain one in the services.
#![expect(
    clippy::disallowed_types,
    reason = "it defines the types that say whose rights apply"
)]

use std::ops::{Deref, DerefMut};

use myctx_caller::ServiceError;
use sqlx::{PgConnection, Postgres, Transaction};

use crate::from_sqlx;

/// A transaction with the rights of one person or assistant. The access rules apply. Only
/// [`DbPools`](super::DbPools) starts one, after it checked that the account is enabled.
///
/// The types do not mix:
///
/// ```compile_fail,E0308
/// use myctx_transactions::tx::{SystemTx, UserTx};
///
/// async fn save(_tx: &mut UserTx) {}
///
/// async fn clean_up(tx: &mut SystemTx) {
///     save(tx).await; // Expected error: this needs the rights of a person.
/// }
/// ```
#[derive(Debug)]
#[must_use = "it is undone unless it is committed"]
pub struct UserTx(Transaction<'static, Postgres>);

/// A transaction of the server without a person. The database allows it only sign-in, links, uploads and the queues
/// of background work.
#[derive(Debug)]
#[must_use = "it is undone unless it is committed"]
pub struct SystemTx(Transaction<'static, Postgres>);

pub(super) async fn undo(tx: Transaction<'static, Postgres>) {
    if let Err(err) = tx.rollback().await {
        tracing::warn!(error = %err, "transaction rollback failed");
    }
}

macro_rules! transaction {
    ($name:ident) => {
        impl $name {
            pub(super) fn new(tx: Transaction<'static, Postgres>) -> Self {
                Self(tx)
            }

            pub async fn commit(self) -> sqlx::Result<()> {
                self.0.commit().await
            }

            /// Wait for the lock with this name, and keep it until the transaction ends. The names of each `seed` are
            /// their own. SQL takes the same lock with `pg_advisory_xact_lock(hashtextextended(name, seed))`.
            pub async fn lock(&mut self, name: &str, seed: i64) -> Result<(), ServiceError> {
                sqlx::query(
                    "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1, $2))",
                )
                .bind(name)
                .bind(seed)
                .execute(&mut *self.0)
                .await
                .map_err(from_sqlx)?;
                Ok(())
            }

            /// Undo everything. Dropping it does the same later.
            pub async fn rollback(self) -> sqlx::Result<()> {
                self.0.rollback().await
            }

            /// Undo everything, and only log a failure, so that it does not replace the result of the caller. Dropping
            /// the connection also undoes it.
            pub async fn roll_back(self) {
                undo(self.0).await;
            }
        }

        impl Deref for $name {
            type Target = PgConnection;

            fn deref(&self) -> &PgConnection {
                &self.0
            }
        }

        impl DerefMut for $name {
            fn deref_mut(&mut self) -> &mut PgConnection {
                &mut self.0
            }
        }
    };
}

transaction!(UserTx);
transaction!(SystemTx);
