use sqlx::Postgres;
use sqlx::pool::PoolConnection;

use crate::db::DbPools;

/// A lock for work with several transactions. It keeps a connection of its own. If it is dropped before
/// [`release`](Self::release), the pool unlocks the connection when it returns.
#[derive(Debug)]
pub struct SessionLock {
    conn: PoolConnection<Postgres>,
    key: i64,
}

impl DbPools {
    /// None if somebody else has the lock, also in another process.
    pub async fn try_session_lock(&self, key: i64) -> sqlx::Result<Option<SessionLock>> {
        let mut conn = self.main.acquire().await?;
        let acquired: bool = sqlx::query_scalar("SELECT pg_catalog.pg_try_advisory_lock($1)")
            .bind(key)
            .fetch_one(&mut *conn)
            .await?;
        Ok(acquired.then_some(SessionLock { conn, key }))
    }
}

impl SessionLock {
    /// Unlock before the caller goes on, so that the next one can start at once.
    pub async fn release(mut self) {
        if let Err(error) = sqlx::query("SELECT pg_catalog.pg_advisory_unlock($1)")
            .bind(self.key)
            .execute(&mut *self.conn)
            .await
        {
            tracing::warn!(%error, "failed to release a session lock");
        }
    }
}
