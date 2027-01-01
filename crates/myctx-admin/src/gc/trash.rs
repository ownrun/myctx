//! Removes for good what people deleted and whose days in the trash are over.
use anyhow::{Context, Result};
use sqlx::{Executor as _, PgPool};

/// What left the trash. A record goes with all its versions, so `versions` counts only the others.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Removed {
    pub(super) records: i64,
    pub(super) versions: i64,
}

/// What [`empty_trash`] would remove, and the stored contents that nothing would use after it.
#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
pub(super) struct Overdue {
    pub(super) records: i64,
    pub(super) versions: i64,
    pub(super) contents: i64,
    pub(super) bytes: i64,
}

pub(super) async fn overdue(pool: &PgPool) -> Result<Overdue> {
    sqlx::query_as(
        "WITH due AS MATERIALIZED (
           SELECT v.id, v.checksum, coalesce(r.purge_at <= now(), false) AS whole
           FROM context.record_versions v JOIN context.records r ON r.id = v.record_id
           WHERE r.purge_at <= now() OR v.purge_at <= now()
         )
         SELECT (SELECT count(*) FROM context.records WHERE purge_at <= now()) AS records,
           (SELECT count(*) FROM due WHERE NOT whole) AS versions,
           count(*) AS contents, coalesce(sum(b.size_bytes), 0)::bigint AS bytes
         FROM context.blobs b
         WHERE b.sha256 IN (SELECT checksum FROM due) AND NOT EXISTS (
           SELECT FROM context.record_versions v
           WHERE v.checksum = b.sha256 AND v.id NOT IN (SELECT id FROM due))",
    )
    .fetch_one(pool)
    .await
    .context("failed to count what is overdue in the trash")
}

pub(super) async fn empty_trash(pool: &PgPool) -> Result<Removed> {
    let mut removed = Removed::default();
    loop {
        let (records, versions): (i32, i32) = sqlx::query_as("SELECT * FROM context.purge_trash()")
            .fetch_one(pool)
            .await
            .context("failed to empty the trash")?;
        if (records, versions) == (0, 0) {
            break;
        }
        removed.records += i64::from(records);
        removed.versions += i64::from(versions);
    }
    // Also when nothing was removed now, because an earlier run may have stopped before this.
    let mut conn = pool.acquire().await?.detach();
    conn.execute("SELECT context.rebuild_vocabulary()")
        .await
        .context("failed to rebuild the words for typing errors")?;
    // PostgreSQL warns about each table of the whole server, which the owner of one database cannot clean.
    conn.execute("SET client_min_messages = error").await?;
    // PostgreSQL keeps samples of texts for its plans. This replaces them.
    conn.execute("VACUUM (ANALYZE)")
        .await
        .context("failed to clean the tables")?;
    // A table without rows gives no new samples, so the old ones would stay.
    conn.execute(
        "SELECT pg_clear_attribute_stats(s.schemaname::text, s.tablename::text, s.attname::text, s.inherited)
         FROM pg_stats s JOIN pg_class c ON c.relname = s.tablename AND c.relnamespace = s.schemaname::text::regnamespace
         WHERE c.reltuples = 0 AND s.schemaname IN ('context', 'mcp', 'ingest')",
    )
    .await
    .context("failed to remove the samples of empty tables")?;
    Ok(removed)
}
