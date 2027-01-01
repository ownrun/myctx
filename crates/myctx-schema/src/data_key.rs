//! The key for sensitive texts and logins, which the database holds sealed.

use anyhow::{Context as _, Result};
use myctx_age_keys::AgeIdentities;
use myctx_sealing::{KeyId, Keys, SealedKey};
use sqlx::{AssertSqlSafe, Executor as _, PgConnection, PgExecutor};

/// Open the key that the database holds. A database without one gives an empty set. One of another version can fail here,
/// so ask [`check_version`](crate::check_version) first.
pub async fn open_data_key(
    db: impl PgExecutor<'_>,
    main_key: Option<&AgeIdentities>,
) -> Result<Keys> {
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

/// Undo [`allow_only_key`], which another new key needs first.
pub async fn allow_all_keys(conn: &mut PgConnection) -> sqlx::Result<()> {
    conn.execute(
        "ALTER DOMAIN context.sealed_value DROP CONSTRAINT IF EXISTS sealed_value_data_key",
    )
    .await?;
    Ok(())
}

/// From now on PostgreSQL refuses every value of another data key, in all columns. A server that was not stopped still
/// has the old key, and would save texts that nobody can open. This also checks all values that are there.
pub async fn allow_only_key(conn: &mut PgConnection, key: KeyId) -> sqlx::Result<()> {
    // The ID is behind the byte for the format.
    let rule = format!(
        "ALTER DOMAIN context.sealed_value ADD CONSTRAINT sealed_value_data_key
         CHECK (substring(value FROM 2 FOR 8) = '\\x{key}'::bytea)"
    );
    conn.execute(AssertSqlSafe(rule)).await?;
    Ok(())
}
