use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use lifecontext_core::config::{Config, normalize_database_url};
use lifecontext_core::types::{BlobRef, BlobStoreAdmin};
use sqlx::postgres::PgPoolOptions;

use crate::blob_store::LocalFsBlobStore;

/// Minimum age before an unreferenced orphan blob is eligible for deletion (RFC Sec 3.2).
pub const GC_GRACE_PERIOD: Duration = Duration::from_secs(24 * 3600);

/// Page size used when enumerating blobs via [`BlobStoreAdmin::list_page`].
const GC_LIST_PAGE_LIMIT: usize = 1000;

/// Summary metrics returned by `run_gc_blobs` and `sweep_unreferenced_blobs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcStats {
    pub scanned: u64,
    pub referenced: u64,
    pub deleted: u64,
    pub freed_bytes: u64,
}

/// Offline orphan blob garbage collector (`lifecontext gc-blobs`).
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

    let s3_store_names = config.files.s3_store_names();
    if !s3_store_names.is_empty() {
        let skipped_s3: Vec<&str> = s3_store_names
            .iter()
            .map(lifecontext_core::validated::StoreName::as_str)
            .collect();
        tracing::info!(
            stores = ?skipped_s3,
            "gc-blobs: skipping S3 store(s) in Phase 1 (S3 orphan GC ships in Phase 3)"
        );
    }

    let Some((_, local_cfg)) = config.files.local_store() else {
        pool.close().await;
        tracing::info!("gc-blobs: no local store configured; skipping local sweep");
        return Ok(GcStats {
            scanned: 0,
            referenced: 0,
            deleted: 0,
            freed_bytes: 0,
        });
    };

    // Read ALL blob:sha256/... references across BOTH active and soft-archived rows using
    // wildcard-safe `starts_with(...)`.
    let uris: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT external_uri
         FROM vault.files
         WHERE starts_with(external_uri, 'blob:sha256/')",
    )
    .fetch_all(&pool)
    .await
    .context("gc-blobs failed querying vault.files external_uri")?;

    pool.close().await;

    let mut referenced = HashSet::with_capacity(uris.len());
    for uri in &uris {
        if let Some(blob_ref) = BlobRef::parse_uri(uri) {
            referenced.insert(blob_ref);
        }
    }

    let store = LocalFsBlobStore::open(local_cfg.blob_dir.clone())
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

/// Core paginated GC sweep logic over [`BlobStoreAdmin`] (`list_page` + `delete_batch`),
/// separated from PostgreSQL for deterministic unit testing on both local and S3 stores.
pub async fn sweep_unreferenced_blobs(
    store: &dyn BlobStoreAdmin,
    referenced: &HashSet<BlobRef>,
    grace_period: Duration,
    now: SystemTime,
) -> Result<GcStats> {
    let mut stats = GcStats {
        scanned: 0,
        referenced: 0,
        deleted: 0,
        freed_bytes: 0,
    };

    let mut cursor: Option<String> = None;
    loop {
        let page = store
            .list_page(cursor.as_deref(), GC_LIST_PAGE_LIMIT)
            .await
            .context("failed to enumerate blob page")?;

        let mut to_delete: Vec<BlobRef> = Vec::new();
        let mut sizes_by_ref: HashMap<BlobRef, u64> = HashMap::new();

        for entry in page.entries {
            stats.scanned += 1;
            if referenced.contains(&entry.blob_ref) {
                stats.referenced += 1;
                continue;
            }
            // If mtime is newer than `now` (clock skew), duration_since returns Err -> 0s -> skip safely.
            let age = now.duration_since(entry.modified_at).unwrap_or_default();
            if age < grace_period {
                continue;
            }
            sizes_by_ref.insert(entry.blob_ref.clone(), entry.size_bytes);
            to_delete.push(entry.blob_ref);
        }

        if !to_delete.is_empty() {
            let batch = store
                .delete_batch(&to_delete)
                .await
                .context("failed deleting orphan blob batch")?;
            for deleted_ref in batch.deleted {
                stats.deleted += 1;
                if let Some(sz) = sizes_by_ref.get(&deleted_ref) {
                    stats.freed_bytes = stats.freed_bytes.saturating_add(*sz);
                }
            }
            for (failed_ref, reason) in batch.failed {
                tracing::warn!(
                    blob_ref = %failed_ref,
                    reason = %reason,
                    "gc-blobs failed to delete orphan blob"
                );
            }
        }

        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }

    Ok(stats)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Cursor;

    use lifecontext_core::types::BlobStore;
    use uuid::Uuid;

    use super::*;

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
        referenced.insert(kept.blob_ref.clone());

        // Within 24h grace period -> orphan MUST NOT be deleted
        let stats_fresh =
            sweep_unreferenced_blobs(&store, &referenced, GC_GRACE_PERIOD, SystemTime::now())
                .await?;
        assert_eq!(stats_fresh.scanned, 2);
        assert_eq!(stats_fresh.referenced, 1);
        assert_eq!(stats_fresh.deleted, 0);
        assert!(store.stat(&orphan.blob_ref).await?.is_some());

        // Past 24h grace period -> orphan deleted, referenced kept
        let future_now = SystemTime::now() + GC_GRACE_PERIOD + Duration::from_secs(60);
        let stats_old =
            sweep_unreferenced_blobs(&store, &referenced, GC_GRACE_PERIOD, future_now).await?;
        assert_eq!(stats_old.scanned, 2);
        assert_eq!(stats_old.referenced, 1);
        assert_eq!(stats_old.deleted, 1);
        assert_eq!(stats_old.freed_bytes, orphan.size_bytes);
        assert!(store.stat(&kept.blob_ref).await?.is_some());
        assert!(store.stat(&orphan.blob_ref).await?.is_none());

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[tokio::test]
    async fn sweep_s3_store_respects_references_grace_and_never_touches_keys() -> anyhow::Result<()>
    {
        use age::secrecy::ExposeSecret as _;
        use lifecontext_core::config::{
            DEFAULT_S3_CONNECT_TIMEOUT_SECS, DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
            DEFAULT_S3_PROVIDER_MAX_PART_BYTES, DEFAULT_S3_REQUEST_TIMEOUT_SECS, EncryptionMode,
            FilesConfig, GenerationConfig, RecipientPolicy, S3Credentials, S3SseMode,
            S3StoreConfig, StoreEncryptionConfig,
        };
        use lifecontext_core::validated::{
            AgeRecipient, S3Bucket, S3Prefix, S3Region, StoreId, StoreName,
        };
        use secrecy::SecretString;

        use crate::crypto::{GenKekEnvelope, encrypt_gen_kek_envelope};
        use crate::mock_s3::MockS3Server;
        use crate::s3_store::S3BlobStore;

        let mock = MockS3Server::start("gc-s3-bucket").await?;
        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let store_id = StoreId::now_v7();
        let (env, _kek, commitment) = GenKekEnvelope::generate(store_id, 1)?;
        let env_ct = encrypt_gen_kek_envelope(
            &env,
            std::slice::from_ref(&recipient),
            RecipientPolicy::PqRequired,
        )?;
        mock.put_raw_object("prod/keys/gen-1.age", env_ct);

        let store_cfg = S3StoreConfig {
            endpoint: mock.endpoint(),
            region: S3Region::try_new("auto")?,
            bucket: S3Bucket::try_new("gc-s3-bucket")?,
            prefix: S3Prefix::try_new("prod")?,
            path_style: true,
            allow_insecure_http: true,
            upload_cutoff_bytes: None,
            chunks_per_part: None,
            provider_max_part_bytes: DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
            provider_max_object_bytes: DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
            sse: S3SseMode::None,
            request_timeout_secs: DEFAULT_S3_REQUEST_TIMEOUT_SECS,
            connect_timeout_secs: DEFAULT_S3_CONNECT_TIMEOUT_SECS,
            encryption: StoreEncryptionConfig {
                mode: EncryptionMode::Encrypted,
                store_id: Some(store_id),
                recipient_policy: RecipientPolicy::PqRequired,
                active_gen: Some(1),
                min_next_gen: Some(2),
                generations: vec![GenerationConfig { id: 1, commitment }],
                recipients: vec![recipient],
            },
        };
        let creds = S3Credentials {
            access_key_id: SecretString::from("AKIA_GC".to_string()),
            access_key_id_path: None,
            secret_access_key: SecretString::from("SECRET_GC".to_string()),
            secret_access_key_path: None,
            session_token: None,
            session_token_path: None,
        };
        let store = S3BlobStore::open(
            StoreName::try_new("myb2")?,
            store_cfg,
            &FilesConfig::default(),
            &creds,
            &SecretString::from(pq_id.to_string().expose_secret().to_string()),
        )
        .await?;

        let kept = store
            .put(Box::pin(Cursor::new(b"keep-me".to_vec())), 1024)
            .await?;
        let orphan = store
            .put(Box::pin(Cursor::new(b"delete-me".to_vec())), 1024)
            .await?;

        let mut referenced = HashSet::new();
        referenced.insert(kept.blob_ref.clone());

        let future_now = SystemTime::now() + GC_GRACE_PERIOD + Duration::from_secs(60);
        let stats =
            sweep_unreferenced_blobs(&store, &referenced, GC_GRACE_PERIOD, future_now).await?;
        assert_eq!(stats.scanned, 2);
        assert_eq!(stats.referenced, 1);
        assert_eq!(stats.deleted, 1);
        assert!(store.stat(&kept.blob_ref).await?.is_some());
        assert!(store.stat(&orphan.blob_ref).await?.is_none());
        assert!(
            mock.get_raw_object("prod/keys/gen-1.age").is_some(),
            "S3 GC MUST NEVER delete prod/keys/gen-1.age"
        );
        Ok(())
    }
}
