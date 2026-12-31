//! The key for sensitive texts and logins, which the database holds sealed.

use anyhow::{Context as _, Result};
use myctx_age_keys::AgeIdentities;
use myctx_sealing::{Keys, SealedKey};
use sqlx::{Executor as _, PgConnection, PgExecutor};

/// Open the key that the database holds. A database without one, or from before the keys, gives an empty set.
pub async fn load_keys(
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

/// `myctx db key replace-data-key` lets PostgreSQL refuse values of every other data key. Another new key needs that to
/// end first.
pub async fn allow_all_keys(conn: &mut PgConnection) -> sqlx::Result<()> {
    conn.execute(
        "ALTER DOMAIN context.sealed_value DROP CONSTRAINT IF EXISTS sealed_value_data_key",
    )
    .await?;
    Ok(())
}
