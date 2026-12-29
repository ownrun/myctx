use std::collections::HashSet;
use std::sync::Mutex;

use anyhow::{Context, Result};
use myctx_core::db::DbPools;
use myctx_types::SourceUuid;
use sha2::{Digest as _, Sha256};

/// RAII guard for per-source single-flight locking inside this process.
/// Because `in_flight` uses `std::sync::Mutex`, dropping this guard on cancellation,
/// timeout, or panic synchronously releases `id` and never wedges the source.
pub struct InFlightGuard<'a> {
    set: &'a Mutex<HashSet<SourceUuid>>,
    id: SourceUuid,
}

impl<'a> InFlightGuard<'a> {
    pub fn try_acquire(set: &'a Mutex<HashSet<SourceUuid>>, id: SourceUuid) -> Option<Self> {
        let mut guard = set.lock().unwrap_or_else(|e| e.into_inner());
        if guard.insert(id) {
            Some(Self { set, id })
        } else {
            None
        }
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.set.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&self.id);
    }
}

/// Cross-process PostgreSQL session advisory lock guard preventing races between
/// `myctx serve`, `myctx worker` and `myctx sync-sources` for the same source.
/// If it is dropped before `release()`, the pool unlocks the connection when it returns.
pub struct PgAdvisoryLockGuard {
    conn: sqlx::pool::PoolConnection<sqlx::Postgres>,
    key: i64,
}

impl PgAdvisoryLockGuard {
    #[expect(
        clippy::disallowed_methods,
        reason = "the sync lock is a session lock and reads no tables"
    )]
    pub async fn try_acquire(pools: &DbPools, source_id: SourceUuid) -> Result<Option<Self>> {
        let key = advisory_lock_key(source_id);
        let mut conn = pools
            .main_pool()
            .acquire()
            .await
            .context("failed acquiring DB connection for source sync advisory lock")?;
        let acquired: bool = sqlx::query_scalar("SELECT pg_catalog.pg_try_advisory_lock($1)")
            .bind(key)
            .fetch_one(&mut *conn)
            .await
            .context("failed executing pg_try_advisory_lock")?;
        Ok(acquired.then_some(Self { conn, key }))
    }

    /// Unlock before the caller goes on, so that the next sync can start at once.
    pub async fn release(mut self) {
        if let Err(error) = sqlx::query("SELECT pg_catalog.pg_advisory_unlock($1)")
            .bind(self.key)
            .execute(&mut *self.conn)
            .await
        {
            tracing::warn!(%error, "failed to release the source sync lock");
        }
    }
}

pub fn advisory_lock_key(source_id: SourceUuid) -> i64 {
    let mut hasher = Sha256::new();
    hasher.update(b"myctx:source_sync:");
    hasher.update(source_id.as_uuid().as_bytes());
    let digest = hasher.finalize();
    i64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}
