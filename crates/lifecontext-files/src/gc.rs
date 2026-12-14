use std::collections::HashSet;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use lifecontext_core::config::{Config, normalize_database_url};
use lifecontext_core::types::{BlobStore, parse_blob_sha256_uri};
use sqlx::postgres::PgPoolOptions;

use crate::blob_store::LocalFsBlobStore;

/// Minimum age before an unreferenced orphan blob is eligible for deletion (RFC Sec 3.2).
pub const GC_GRACE_PERIOD: Duration = Duration::from_secs(24 * 3600);

/// Summary metrics returned by `run_gc_blobs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcStats {
    pub scanned: u64,
    pub referenced: u64,
    pub deleted: u64,
    pub freed_bytes: u64,
}

/// Offline orphan blob garbage collector (`lifecontext-mcp gc-blobs`).
///
/// **CRITICAL RLS DATA-LOSS GUARD (RFC Sec 3.2):**
/// Connects directly with `db_url` and asserts `current_user == "context"` (the table owner).
/// Running as `lifecontext_mcp` or any RLS-filtered user role would hide other family members'
/// `vault.files` rows and delete live blobs, so any other role is unconditionally refused.
///
/// Queries ALL `vault.files` rows (both active AND soft-archived) so archived scans remain
/// recoverable, and deletes only unreferenced blobs whose `mtime` is older than 24 hours.
pub async fn run_gc_blobs(config: &Config, db_url: &str) -> Result<GcStats> {
    let normalized = normalize_database_url(db_url);
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&normalized)
        .await
        .context("gc-blobs failed to connect to PostgreSQL")?;

    let current_usr: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&pool)
        .await
        .context("gc-blobs failed querying current_user")?;

    if current_usr != "context" {
        pool.close().await;
        bail!(
            "gc-blobs MUST run as DB table owner 'context' (connected as {current_usr:?}); \
             refusing to run under an RLS-filtered or proxy role to prevent data loss"
        );
    }

    // Read ALL blob:sha256/... references across BOTH active and soft-archived rows.
    let uris: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT external_uri
         FROM vault.files
         WHERE external_uri LIKE 'blob:sha256/%'",
    )
    .fetch_all(&pool)
    .await
    .context("gc-blobs failed querying vault.files external_uri")?;

    pool.close().await;

    let mut referenced = HashSet::with_capacity(uris.len());
    for uri in &uris {
        if let Some(hex) = parse_blob_sha256_uri(uri) {
            referenced.insert(hex.to_string());
        }
    }

    let store = LocalFsBlobStore::open(config.files.blob_dir.clone())
        .context("gc-blobs failed opening blob_dir")?;

    let stats = sweep_unreferenced_blobs(&store, &referenced, GC_GRACE_PERIOD, SystemTime::now())
        .await
        .context("gc-blobs sweep failed")?;

    tracing::info!(
        scanned = stats.scanned,
        referenced = stats.referenced,
        deleted = stats.deleted,
        freed_bytes = stats.freed_bytes,
        "gc-blobs completed"
    );

    Ok(stats)
}

/// Core GC sweep logic separated from PostgreSQL connection for deterministic unit testing.
pub async fn sweep_unreferenced_blobs(
    store: &dyn BlobStore,
    referenced: &HashSet<String>,
    grace_period: Duration,
    now: SystemTime,
) -> Result<GcStats> {
    let entries = store
        .list_all()
        .await
        .context("failed to enumerate blobs in blob_dir")?;

    let mut stats = GcStats {
        scanned: entries.len() as u64,
        referenced: 0,
        deleted: 0,
        freed_bytes: 0,
    };

    for entry in entries {
        if referenced.contains(&entry.sha256_hex) {
            stats.referenced += 1;
            continue;
        }
        // If mtime is newer than `now` (clock skew), duration_since returns Err -> 0s -> skip safely.
        let age = now.duration_since(entry.modified_at).unwrap_or_default();
        if age < grace_period {
            continue;
        }
        if store
            .delete(&entry.sha256_hex)
            .await
            .with_context(|| format!("failed deleting orphan blob {}", entry.sha256_hex))?
        {
            stats.deleted += 1;
            stats.freed_bytes = stats.freed_bytes.saturating_add(entry.size_bytes);
        }
    }

    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;
    use uuid::Uuid;

    #[tokio::test]
    async fn sweep_respects_references_and_grace_period() -> anyhow::Result<()> {
        let root = std::env::temp_dir().join(format!("lifecontext-gc-test-{}", Uuid::now_v7()));
        let store = LocalFsBlobStore::open(root.clone())?;

        let kept = store
            .put(Box::pin(Cursor::new(b"referenced blob".to_vec())), 1024)
            .await?;
        let orphan = store
            .put(Box::pin(Cursor::new(b"orphan blob data".to_vec())), 1024)
            .await?;

        let mut referenced = HashSet::new();
        referenced.insert(kept.sha256_hex.clone());

        // Within 24h grace period -> orphan MUST NOT be deleted
        let stats_fresh =
            sweep_unreferenced_blobs(&store, &referenced, GC_GRACE_PERIOD, SystemTime::now())
                .await?;
        assert_eq!(stats_fresh.scanned, 2);
        assert_eq!(stats_fresh.referenced, 1);
        assert_eq!(stats_fresh.deleted, 0);
        assert!(store.stat(&orphan.sha256_hex).await?.is_some());

        // Past 24h grace period -> orphan deleted, referenced kept
        let future_now = SystemTime::now() + GC_GRACE_PERIOD + Duration::from_secs(60);
        let stats_old =
            sweep_unreferenced_blobs(&store, &referenced, GC_GRACE_PERIOD, future_now).await?;
        assert_eq!(stats_old.scanned, 2);
        assert_eq!(stats_old.referenced, 1);
        assert_eq!(stats_old.deleted, 1);
        assert_eq!(stats_old.freed_bytes, orphan.size_bytes);
        assert!(store.stat(&kept.sha256_hex).await?.is_some());
        assert!(store.stat(&orphan.sha256_hex).await?.is_none());

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
