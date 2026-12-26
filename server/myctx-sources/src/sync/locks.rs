use std::collections::HashSet;
use std::sync::Mutex;

use anyhow::{Context, Result};
use myctx_types::SourceUuid;
use sha2::{Digest as _, Sha256};
use sqlx::Connection as _;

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
pub struct PgAdvisoryLockGuard {
    conn: Option<sqlx::pool::PoolConnection<sqlx::Postgres>>,
    key: i64,
}

impl PgAdvisoryLockGuard {
    pub async fn try_acquire(pool: &sqlx::PgPool, source_id: SourceUuid) -> Result<Option<Self>> {
        let key = advisory_lock_key(source_id);
        let mut conn = pool
            .acquire()
            .await
            .context("failed acquiring DB connection for source sync advisory lock")?;
        let acquired: bool = sqlx::query_scalar("SELECT pg_catalog.pg_try_advisory_lock($1)")
            .bind(key)
            .fetch_one(&mut *conn)
            .await
            .context("failed executing pg_try_advisory_lock")?;
        if acquired {
            Ok(Some(Self {
                conn: Some(conn),
                key,
            }))
        } else {
            Ok(None)
        }
    }

    pub async fn release(mut self) {
        if let Some(mut conn) = self.conn.take() {
            let unlocked =
                sqlx::query_scalar::<_, bool>("SELECT pg_catalog.pg_advisory_unlock($1)")
                    .bind(self.key)
                    .fetch_one(&mut *conn)
                    .await
                    .unwrap_or(false);
            if !unlocked {
                // Never return a connection with a potentially held advisory lock to the pool.
                if let Err(err) = conn.close().await {
                    tracing::warn!(error = %err, "failed to close advisory lock connection");
                }
            }
        }
    }
}

impl Drop for PgAdvisoryLockGuard {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            // Cancelled or panicked before `release().await`: detach from the pool immediately
            // and close the backend asynchronously so Postgres drops the session advisory lock.
            let detached = conn.detach();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    if let Err(err) = detached.close().await {
                        tracing::warn!(error = %err, "failed to close detached advisory lock connection");
                    }
                });
            }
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
