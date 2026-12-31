//! The key for sensitive texts and logins, which the database holds sealed.

use anyhow::{Context as _, Result};
use myctx_age_keys::AgeIdentities;
use myctx_sealing::{DataKey, Keys, SealedKey};
use sqlx::{Executor as _, PgConnection, PgExecutor};

/// The key of the database, before or after the upgrade.
pub enum UpgradeKey {
    /// For a database without one. Nothing is encrypted there yet.
    New(SealedKey),
    /// The one that the database has. Needed if there are sensitive mails from before `context.record_imports`.
    Present(DataKey),
}

impl UpgradeKey {
    /// The key that opens what is encrypted already.
    pub(crate) fn present(&self) -> Option<&DataKey> {
        match self {
            Self::New(_) => None,
            Self::Present(key) => Some(key),
        }
    }
}

/// Open the key that the database holds. A database without one, or from before the keys, gives an empty set.
pub async fn open_data_key(
    db: impl PgExecutor<'_> + Copy,
    main_key: Option<&AgeIdentities>,
) -> Result<Keys> {
    let known: bool =
        sqlx::query_scalar("SELECT to_regprocedure('mcp.sealed_database_key()') IS NOT NULL")
            .fetch_one(db)
            .await?;
    if !known {
        return Ok(Keys::default());
    }
    let row: Option<(Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT sealed, proof FROM mcp.sealed_database_key()")
            .fetch_optional(db)
            .await?;
    let Some((sealed, proof)) = row else {
        return Ok(Keys::default());
    };
    let main_key = main_key.context(
        "the database has encrypted texts or logins, but MYCTX_MAIN_KEY_FILE and MYCTX_MAIN_KEY are missing (before: MYCTX_SERVER_KEY)",
    )?;
    Ok(SealedKey { sealed, proof }.open(main_key)?.into())
}

/// Save a new key, unless the database has one.
pub(crate) async fn save_data_key(conn: &mut PgConnection, new_key: &SealedKey) -> Result<()> {
    // After an incomplete restore, a new key would hide that nobody can read the old values.
    let lost_key: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT FROM mcp.database_key) AND (
               EXISTS (SELECT FROM context.record_versions WHERE sealed IS NOT NULL)
               OR EXISTS (SELECT FROM ingest.connected_accounts)
               OR EXISTS (SELECT FROM mcp.blob_uploads WHERE sealed_description IS NOT NULL))",
    )
    .fetch_one(&mut *conn)
    .await?;
    anyhow::ensure!(
        !lost_key,
        "the database has encrypted texts or logins, but the row of mcp.database_key that opens them is missing. Restore that row from a backup. Nothing was changed"
    );
    let saved = sqlx::query(
        "INSERT INTO mcp.database_key (sealed, proof) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(&new_key.sealed)
    .bind(&new_key.proof)
    .execute(&mut *conn)
    .await
    .context("failed to save the data key")?;
    if saved.rows_affected() == 1 {
        allow_all_keys(conn).await?;
    }
    Ok(())
}

/// `myctx db key replace-data-key` lets PostgreSQL refuse values of every other data key. Another new key needs that to
/// end first.
pub async fn allow_all_keys(conn: &mut PgConnection) -> sqlx::Result<()> {
    conn.execute(
        "ALTER DOMAIN context.sealed_value DROP CONSTRAINT IF EXISTS sealed_value_data_key",
    )
    .await?;
    Ok(())
}
