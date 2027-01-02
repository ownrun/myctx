//! Compare the configured database key with its ID. Only the owner can move a legacy key.
use anyhow::{Context as _, Result};
use myctx_sealing::{DataKey, KeyId, Keys, OpenedKey, SealedKey};
use myctx_types::DatabaseKey;
use sqlx::{Executor as _, PgConnection, PgExecutor};

#[derive(Debug, Clone, Copy)]
pub enum KeyUse {
    /// Only serve and worker may claim a new database.
    Startup,
    /// Commands, including doctor, only check a key already in use.
    Check,
}

/// Only a first start on an empty database may register an ID. Check the version and privileges first.
pub async fn open_data_key(
    db: impl PgExecutor<'_>,
    database_key: Option<&DatabaseKey>,
    usage: KeyUse,
) -> Result<Keys> {
    let key = database_key.map(DataKey::new).transpose()?;
    let id = match usage {
        KeyUse::Startup => key.as_ref().map(DataKey::id),
        KeyUse::Check => None,
    };
    let row: Option<(Vec<u8>, bool, bool)> =
        sqlx::query_as("SELECT key_id, sensitive, copy_proved FROM mcp.database_key_status($1)")
            .bind(id.as_ref().map(KeyId::as_bytes))
            .fetch_optional(db)
            .await?;
    let Some((saved, sensitive, proved)) = row else {
        anyhow::ensure!(
            key.is_none(),
            "no database key ID yet. Start the server first"
        );
        return Ok(Keys::default());
    };
    let key = key.context("the database requires server.database_key")?;
    anyhow::ensure!(
        key.id().as_bytes() == saved,
        "server.database_key does not match this database. Check the key and database address"
    );
    Ok(Keys::registered(key, sensitive, proved))
}

/// The original sealed row and the key read back from the new location.
pub struct UpgradeKey {
    sealed: SealedKey,
    pub(crate) key: DataKey,
}

impl UpgradeKey {
    pub fn checked(sealed: SealedKey, opened: OpenedKey, configured: &DatabaseKey) -> Result<Self> {
        anyhow::ensure!(
            opened.database_key() == configured,
            "server.database_key does not match the old sealed key. Nothing was changed"
        );
        Ok(Self {
            sealed,
            key: opened.key,
        })
    }
}

/// Recheck the row under the migration lock. Another setup can have finished since the file was read.
pub(crate) async fn save_data_key(conn: &mut PgConnection, key: Option<&UpgradeKey>) -> Result<()> {
    let saved: Option<Vec<u8>> = sqlx::query_scalar("SELECT key_id FROM mcp.database_key_id")
        .fetch_optional(&mut *conn)
        .await?;
    if let Some(saved) = saved {
        anyhow::ensure!(
            key.is_none_or(|key| key.key.id().as_bytes() == saved),
            "another setup registered a different database key"
        );
        return Ok(());
    }
    let Some(key) = key else {
        let legacy: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM mcp.database_key)")
            .fetch_one(conn)
            .await?;
        anyhow::ensure!(
            !legacy,
            "move the sealed key with myctx db key export first"
        );
        return Ok(());
    };
    let id = key.key.id();
    let saved = sqlx::query(
        "INSERT INTO mcp.database_key_id (key_id, sensitive, legacy)
         SELECT $1, mcp.has_sensitive_records(), true
         FROM mcp.database_key WHERE sealed = $2 AND proof = $3",
    )
    .bind(id.as_bytes())
    .bind(&key.sealed.sealed)
    .bind(&key.sealed.proof)
    .execute(&mut *conn)
    .await?;
    anyhow::ensure!(
        saved.rows_affected() == 1,
        "the old sealed key changed. Try again"
    );
    allow_only_key(conn, id).await?;
    Ok(())
}

/// The owner removes the old constraint only inside the transaction that replaces the key.
pub async fn allow_all_keys(conn: &mut PgConnection) -> sqlx::Result<()> {
    conn.execute(
        "ALTER DOMAIN context.sealed_value DROP CONSTRAINT IF EXISTS sealed_value_data_key",
    )
    .await?;
    Ok(())
}

/// Check every encrypted column and refuse late writes from a server with the old key.
pub async fn allow_only_key(conn: &mut PgConnection, key: KeyId) -> sqlx::Result<()> {
    sqlx::query("SELECT mcp.require_database_key($1)")
        .bind(key.as_bytes())
        .execute(conn)
        .await?;
    Ok(())
}
