//! Maintenance as the database owner `context`. The access rules do not limit the owner.
#![expect(
    clippy::disallowed_types,
    reason = "it defines the types that say whose rights apply"
)]

use std::ops::{Deref, DerefMut};

use anyhow::{Context as _, Result};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};

/// A transaction with the rights of the database owner. The access rules do not apply to it, so only this crate can
/// start one.
#[derive(Debug)]
#[must_use = "it is undone unless it is committed"]
pub struct OwnerTx(Transaction<'static, Postgres>);

impl OwnerTx {
    pub(crate) async fn begin(pool: &PgPool) -> sqlx::Result<Self> {
        pool.begin().await.map(Self)
    }

    pub async fn commit(self) -> sqlx::Result<()> {
        self.0.commit().await
    }

    pub async fn rollback(self) -> sqlx::Result<()> {
        self.0.rollback().await
    }
}

impl Deref for OwnerTx {
    type Target = PgConnection;

    fn deref(&self) -> &PgConnection {
        &self.0
    }
}

impl DerefMut for OwnerTx {
    fn deref_mut(&mut self) -> &mut PgConnection {
        &mut self.0
    }
}

/// Require a login as the table owner `context`. Row rules would hide files from another role,
/// and an administrator would run code that `context` can replace.
pub async fn assert_owner(pool: &PgPool) -> Result<()> {
    // No functions, casts or operators: `context` could shadow them.
    let (session, current): (String, String) = sqlx::query_as("SELECT session_user, current_user")
        .fetch_one(pool)
        .await
        .context("failed querying the database login")?;
    if session != "context" || current != "context" {
        anyhow::bail!(
            "this command must log in as the database owner `context`, got login {session:?} with role {current:?}"
        );
    }
    Ok(())
}

/// Start a transaction whose changes the audit log records with this reason.
pub async fn begin_owner_tx(pool: &PgPool, reason: &str) -> sqlx::Result<OwnerTx> {
    let mut tx = OwnerTx::begin(pool).await?;
    sqlx::query(
        "SELECT pg_catalog.set_config('myctx.actor', 'myctx-cli', true),
                pg_catalog.set_config('myctx.reason', $1, true)",
    )
    .bind(reason)
    .execute(&mut *tx)
    .await?;
    Ok(tx)
}
