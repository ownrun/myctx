//! Maintenance as the database owner `context`. The access rules do not limit the owner.

use anyhow::{Context as _, Result};
use sqlx::{PgPool, Postgres, Transaction};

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
pub async fn begin_owner_tx(
    pool: &PgPool,
    reason: &str,
) -> sqlx::Result<Transaction<'static, Postgres>> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "SELECT pg_catalog.set_config('myctx.actor', 'myctx-cli', true),
                pg_catalog.set_config('myctx.reason', $1, true)",
    )
    .bind(reason)
    .execute(&mut *tx)
    .await?;
    Ok(tx)
}
