use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use lifecontext_core::config::{Config, FilesConfig, StoreConfig, normalize_database_url};
use lifecontext_core::types::{BlobRef, BlobStoreAdmin};
use lifecontext_core::validated::{BlobId, StoreId, StoreName};
use serde::Serialize;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Postgres, Row as _, Transaction};
use uuid::Uuid;

use crate::blob_store::LocalFsBlobStore;
use crate::s3_store::S3AdminStore;

/// Minimum age before an unreferenced orphan blob is eligible for deletion (RFC 0001 Sec 3.2, RFC 0006 Sec 7.4).
pub const GC_GRACE_PERIOD: Duration = Duration::from_secs(24 * 3600);

/// Page size used when enumerating blobs via [`BlobStoreAdmin::list_page`].
const GC_LIST_PAGE_LIMIT: usize = 1000;

/// Defensive upper bound on pagination iterations to protect against misbehaving S3 servers.
const MAX_GC_PAGES: usize = 100_000;

/// Summary metrics returned by `run_gc_blobs`, `sweep_unreferenced_blobs`, and `GcBlobsReport::totals`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct GcStats {
    pub scanned: u64,
    pub referenced: u64,
    pub skipped_grace: u64,
    pub eligible: u64,
    pub would_delete: u64,
    pub would_free_bytes: u64,
    pub deleted: u64,
    pub freed_bytes: u64,
    pub failed: u64,
}

impl GcStats {
    fn accumulate(&mut self, other: &Self) {
        self.scanned = self.scanned.saturating_add(other.scanned);
        self.referenced = self.referenced.saturating_add(other.referenced);
        self.skipped_grace = self.skipped_grace.saturating_add(other.skipped_grace);
        self.eligible = self.eligible.saturating_add(other.eligible);
        self.would_delete = self.would_delete.saturating_add(other.would_delete);
        self.would_free_bytes = self.would_free_bytes.saturating_add(other.would_free_bytes);
        self.deleted = self.deleted.saturating_add(other.deleted);
        self.freed_bytes = self.freed_bytes.saturating_add(other.freed_bytes);
        self.failed = self.failed.saturating_add(other.failed);
    }
}

/// Compute the minimum safe orphan GC grace period (`max(24h, files.multipart_session_ttl_secs)`).
///
/// Ensures GC cannot delete in-flight or recently completed multipart objects whose provider
/// `LastModified` timestamp reflects `CreateMultipartUpload` initiation time.
pub fn min_safe_gc_grace_period(files: &FilesConfig) -> Duration {
    GC_GRACE_PERIOD.max(Duration::from_secs(files.multipart_session_ttl_secs))
}

/// Options governing offline orphan blob garbage collection ([`run_gc_blobs_with_options`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcBlobsOptions {
    /// Sweep only this named store when `Some`; when `None`, sweep all configured stores.
    pub store: Option<StoreName>,
    /// Explicitly sweep all configured stores (mutually exclusive with `store: Some(_)`).
    pub all_stores: bool,
    /// Optional override for minimum orphan age before deletion. When `None`, defaults to
    /// [`min_safe_gc_grace_period`] (`max(24h, files.multipart_session_ttl_secs)`).
    pub grace_period: Option<Duration>,
    /// Explicitly permit `grace_period < min_safe_gc_grace_period` (ONLY after quiescing live
    /// uploads, `migrate-blobs`, and `rotate-gen`, e.g. Playbook B cleanup).
    pub allow_short_grace: bool,
    /// When `true`, report eligible orphans without issuing any `delete_batch` calls.
    pub dry_run: bool,
}

impl Default for GcBlobsOptions {
    fn default() -> Self {
        Self {
            store: None,
            all_stores: true,
            grace_period: None,
            allow_short_grace: false,
            dry_run: false,
        }
    }
}

/// Per-store orphan garbage collection report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoreGcReport {
    pub store: StoreName,
    pub store_type: String,
    pub dry_run: bool,
    pub scanned: u64,
    pub referenced: u64,
    pub skipped_grace: u64,
    pub eligible: u64,
    pub would_delete: u64,
    pub would_free_bytes: u64,
    pub deleted: u64,
    pub freed_bytes: u64,
    pub failed: u64,
}

impl StoreGcReport {
    fn from_stats(store: StoreName, store_type: &str, dry_run: bool, stats: GcStats) -> Self {
        Self {
            store,
            store_type: store_type.to_string(),
            dry_run,
            scanned: stats.scanned,
            referenced: stats.referenced,
            skipped_grace: stats.skipped_grace,
            eligible: stats.eligible,
            would_delete: stats.would_delete,
            would_free_bytes: stats.would_free_bytes,
            deleted: stats.deleted,
            freed_bytes: stats.freed_bytes,
            failed: stats.failed,
        }
    }
}

/// Aggregate report across all swept stores returned by [`run_gc_blobs_with_options`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GcBlobsReport {
    pub dry_run: bool,
    pub grace_period_secs: u64,
    pub stores: Vec<StoreGcReport>,
    pub totals: GcStats,
}

/// Offline orphan blob garbage collector (`lifecontext gc-blobs`) using default options
/// (all configured stores, 24h grace period, live deletion).
///
/// Delegates to [`run_gc_blobs_with_options`].
pub async fn run_gc_blobs(config: &Config, db_url: &str) -> Result<GcStats> {
    let report = run_gc_blobs_with_options(config, db_url, GcBlobsOptions::default()).await?;
    Ok(report.totals)
}

/// Offline orphan blob garbage collector supporting local and S3 stores (RFC 0006 Section 7.4).
///
/// **Safety invariants:**
/// 1. Validates `grace_period >= max(24h, files.multipart_session_ttl_secs)` unless
///    `allow_short_grace == true`, and validates non-overlapping S3 namespaces before touching DB/S3.
/// 2. Connects directly with `db_url` and asserts `current_user == "context"` BEFORE touching
///    local disk or S3 (refusing RLS-filtered or proxy roles to prevent data loss).
/// 3. Executes ALL live-reference queries and safety cross-checks inside a SINGLE
///    `REPEATABLE READ READ ONLY` transaction so concurrent multipart publishes can never fall
///    between `vault.files` and `mcp.blob_uploads` snapshots.
/// 4. Fails closed if any `vault.files` `store:*` URI or non-terminal `mcp.blob_uploads` row is
///    unparseable, references an unconfigured store name, or has a mismatched `store_id`.
/// 5. Opens S3 stores via least-privilege [`S3AdminStore`] using S3 credentials alone (zero `age`
///    private decryption identities required) and structurally never touches `<prefix>/keys/*`.
pub async fn run_gc_blobs_with_options(
    config: &Config,
    db_url: &str,
    opts: GcBlobsOptions,
) -> Result<GcBlobsReport> {
    if opts.store.is_some() && opts.all_stores {
        bail!("gc-blobs options cannot specify both a single store and all_stores");
    }

    // Enforce safe minimum grace floor (`max(24h, multipart_session_ttl_secs)`) unless explicitly overridden.
    let min_safe_grace = min_safe_gc_grace_period(&config.files);
    let effective_grace = opts.grace_period.unwrap_or(min_safe_grace);
    if effective_grace < min_safe_grace && !opts.allow_short_grace {
        bail!(
            "gc-blobs refused: requested grace period ({}s) is below the minimum safe grace floor \
             ({}s = max(24h, files.multipart_session_ttl_secs)); pass --allow-short-grace ONLY \
             after quiescing live uploads, migrate-blobs, and rotate-gen",
            effective_grace.as_secs(),
            min_safe_grace.as_secs()
        );
    }

    // Validate physical namespace ownership across all configured S3 stores before touching disk or S3.
    config
        .files
        .validate_s3_namespaces()
        .context("gc-blobs refused: invalid or overlapping S3 store namespaces")?;

    // Resolve target stores in deterministic BTreeMap order.
    let target_stores: Vec<StoreName> = match &opts.store {
        Some(name) => {
            if !config.files.stores.contains_key(name) {
                bail!("gc-blobs target store {name:?} is not configured in [files.stores]");
            }
            vec![name.clone()]
        }
        None => config.files.stores.keys().cloned().collect(),
    };

    // Strict RLS data-loss guard: assert DB table owner `context` BEFORE touching local disk or S3.
    let normalized = normalize_database_url(db_url);
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&normalized)
        .await
        .context("gc-blobs failed to connect to PostgreSQL")?;

    let snapshot_res: Result<HashMap<StoreName, HashSet<BlobRef>>> = async {
        let current_usr: String = sqlx::query_scalar("SELECT current_user::text")
            .fetch_one(&pool)
            .await
            .context("gc-blobs failed querying current_user")?;

        if current_usr != "context" {
            bail!(
                "gc-blobs MUST run as DB table owner 'context' (connected as {current_usr:?}); \
                 refusing to run under an RLS-filtered or proxy role to prevent data loss"
            );
        }

        // Load ALL live references and global store safety checks in ONE atomic MVCC snapshot so a
        // concurrent Phase 2 publish can never slip between `vault.files` and `mcp.blob_uploads`.
        let mut tx = pool
            .begin()
            .await
            .context("gc-blobs failed starting PostgreSQL snapshot transaction")?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await
            .context("gc-blobs failed setting REPEATABLE READ READ ONLY isolation")?;

        validate_referenced_stores_against_config(&mut tx, config).await?;

        let mut live_refs_by_store: HashMap<StoreName, HashSet<BlobRef>> =
            HashMap::with_capacity(target_stores.len());
        for store_name in &target_stores {
            let Some(store_cfg) = config.files.stores.get(store_name) else {
                bail!("gc-blobs target store {store_name:?} disappeared from config");
            };
            let refs = match store_cfg {
                StoreConfig::Local(_) => load_local_live_references(&mut tx).await?,
                StoreConfig::S3(s3_cfg) => {
                    let expected_store_id = s3_cfg.encryption.require_store_id()?;
                    load_s3_live_references(&mut tx, store_name, expected_store_id).await?
                }
            };
            live_refs_by_store.insert(store_name.clone(), refs);
        }

        tx.commit()
            .await
            .context("gc-blobs failed committing read-only snapshot transaction")?;
        Ok(live_refs_by_store)
    }
    .await;

    pool.close().await;
    let mut live_refs_by_store = snapshot_res?;

    // Prepare least-privilege admin handles for every targeted store before issuing any deletions.
    let mut prepared: Vec<(StoreName, &'static str, Box<dyn BlobStoreAdmin>)> =
        Vec::with_capacity(target_stores.len());
    for store_name in &target_stores {
        let Some(store_cfg) = config.files.stores.get(store_name) else {
            bail!("gc-blobs target store {store_name:?} not found in config");
        };
        match store_cfg {
            StoreConfig::Local(local_cfg) => {
                let local =
                    LocalFsBlobStore::open(local_cfg.blob_dir.clone()).with_context(|| {
                        format!(
                            "gc-blobs failed opening local store {store_name:?} at {}",
                            local_cfg.blob_dir.display()
                        )
                    })?;
                prepared.push((store_name.clone(), "local", Box::new(local)));
            }
            StoreConfig::S3(s3_cfg) => {
                let creds = config.secrets.s3_credentials(store_name).with_context(|| {
                    format!("gc-blobs missing S3 credentials for configured store {store_name:?}")
                })?;
                // S3AdminStore requires ONLY S3 credentials -- zero `age` private decryption identities.
                let admin = S3AdminStore::open(store_name.clone(), (**s3_cfg).clone(), creds)
                    .with_context(|| {
                        format!("gc-blobs failed initializing S3 admin handle for {store_name:?}")
                    })?;
                prepared.push((store_name.clone(), "s3", Box::new(admin)));
            }
        }
    }

    let now = SystemTime::now();
    let mut store_reports = Vec::with_capacity(prepared.len());
    let mut totals = GcStats::default();

    for (store_name, store_type, admin) in prepared {
        let referenced = live_refs_by_store.remove(&store_name).unwrap_or_default();
        let stats = sweep_unreferenced_blobs_with_options(
            admin.as_ref(),
            &referenced,
            effective_grace,
            now,
            opts.dry_run,
        )
        .await
        .with_context(|| format!("gc-blobs sweep failed for store {store_name:?}"))?;

        tracing::info!(
            store = %store_name,
            store_type,
            dry_run = opts.dry_run,
            grace_period_secs = effective_grace.as_secs(),
            scanned = stats.scanned,
            referenced = stats.referenced,
            skipped_grace = stats.skipped_grace,
            eligible = stats.eligible,
            would_delete = stats.would_delete,
            would_free_bytes = stats.would_free_bytes,
            deleted = stats.deleted,
            freed_bytes = stats.freed_bytes,
            failed = stats.failed,
            "gc-blobs store sweep completed"
        );

        totals.accumulate(&stats);
        store_reports.push(StoreGcReport::from_stats(
            store_name,
            store_type,
            opts.dry_run,
            stats,
        ));
    }

    Ok(GcBlobsReport {
        dry_run: opts.dry_run,
        grace_period_secs: effective_grace.as_secs(),
        stores: store_reports,
        totals,
    })
}

/// Global fail-closed safety guard executed inside the `REPEATABLE READ READ ONLY` snapshot tx:
/// 1. Every `store:*` URI in `vault.files` (active + soft-archived) must parse cleanly and name
///    an S3 store configured in `config.files.stores`.
/// 2. Every non-terminal `mcp.blob_uploads` row must name a configured S3 store AND match that
///    store's configured immutable `store_id`.
async fn validate_referenced_stores_against_config(
    tx: &mut Transaction<'_, Postgres>,
    config: &Config,
) -> Result<()> {
    let all_store_uris: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT external_uri
         FROM vault.files
         WHERE external_uri IS NOT NULL
           AND starts_with(external_uri, 'store:')",
    )
    .fetch_all(&mut **tx)
    .await
    .context("gc-blobs failed checking store:* external_uri rows in vault.files")?;

    for uri in &all_store_uris {
        let Some(BlobRef::StoreV1 { store, .. }) = BlobRef::parse_uri(uri) else {
            bail!(
                "gc-blobs encountered invalid or unparseable store external_uri {uri:?} in \
                 vault.files; refusing to sweep to prevent data loss"
            );
        };
        if config.files.s3_store(&store).is_none() {
            bail!(
                "gc-blobs refused: vault.files references S3 store {store:?} (via {uri:?}) which \
                 is not configured in [files.stores]; refusing to sweep to prevent wiping a \
                 renamed or repointed store"
            );
        }
    }

    let upload_stores = sqlx::query(
        "SELECT DISTINCT store_name, store_id
         FROM mcp.blob_uploads
         WHERE status IN ('initializing', 'open', 'completing', 'object_committed', 'abort_requested')",
    )
    .fetch_all(&mut **tx)
    .await
    .context("gc-blobs failed checking non-terminal mcp.blob_uploads store references")?;

    for row in upload_stores {
        let raw_name: String = row.try_get("store_name")?;
        let raw_store_id: Uuid = row.try_get("store_id")?;
        let parsed_name = StoreName::parse_strict(&raw_name).map_err(|e| {
            anyhow::anyhow!(
                "gc-blobs encountered invalid store_name {raw_name:?} in mcp.blob_uploads: {e}"
            )
        })?;
        let Some(s3_cfg) = config.files.s3_store(&parsed_name) else {
            bail!(
                "gc-blobs refused: non-terminal mcp.blob_uploads references store {parsed_name:?} \
                 which is not configured as an S3 store in [files.stores]; refusing to sweep"
            );
        };
        let cfg_store_id = s3_cfg.encryption.require_store_id()?;
        if cfg_store_id.as_uuid() != raw_store_id {
            bail!(
                "gc-blobs refused: non-terminal mcp.blob_uploads for store {parsed_name:?} pins \
                 store_id {raw_store_id}, which does not match configured store_id {cfg_store_id}; \
                 refusing to sweep a mismatched or repointed store"
            );
        }
    }

    Ok(())
}

async fn load_local_live_references(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<HashSet<BlobRef>> {
    // Query ALL blob:sha256/... references across BOTH active and soft-archived rows using
    // wildcard-safe `starts_with(...)`.
    let uris: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT external_uri
         FROM vault.files
         WHERE external_uri IS NOT NULL
           AND starts_with(external_uri, 'blob:sha256/')",
    )
    .fetch_all(&mut **tx)
    .await
    .context("gc-blobs failed querying local vault.files external_uri")?;

    let mut referenced = HashSet::with_capacity(uris.len());
    for uri in &uris {
        match BlobRef::parse_uri(uri) {
            Some(blob_ref @ BlobRef::LocalSha256(_)) => {
                referenced.insert(blob_ref);
            }
            _ => {
                bail!(
                    "gc-blobs encountered invalid local external_uri {uri:?} in vault.files; \
                     refusing to sweep to prevent data loss"
                );
            }
        }
    }
    Ok(referenced)
}

async fn load_s3_live_references(
    tx: &mut Transaction<'_, Postgres>,
    store_name: &StoreName,
    expected_store_id: StoreId,
) -> Result<HashSet<BlobRef>> {
    let uri_prefix = format!("store:{store_name}/v1/");

    // 1. ALL non-terminal mcp.blob_uploads rows so in-flight or awaiting-reconciliation uploads
    //    are NEVER reaped (queried inside the same REPEATABLE READ READ ONLY snapshot as vault.files).
    let upload_rows = sqlx::query(
        "SELECT DISTINCT blob_id, store_id
         FROM mcp.blob_uploads
         WHERE store_name = $1
           AND status IN ('initializing', 'open', 'completing', 'object_committed', 'abort_requested')",
    )
    .bind(store_name.as_str())
    .fetch_all(&mut **tx)
    .await
    .with_context(|| {
        format!("gc-blobs failed querying non-terminal mcp.blob_uploads for S3 store {store_name:?}")
    })?;

    // 2. ALL vault.files rows (active + soft-archived) referencing this S3 store.
    let uris: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT external_uri
         FROM vault.files
         WHERE external_uri IS NOT NULL
           AND starts_with(external_uri, $1)",
    )
    .bind(&uri_prefix)
    .fetch_all(&mut **tx)
    .await
    .with_context(|| {
        format!("gc-blobs failed querying vault.files external_uri for S3 store {store_name:?}")
    })?;

    let mut referenced = HashSet::with_capacity(uris.len() + upload_rows.len());
    for uri in &uris {
        match BlobRef::parse_uri(uri) {
            Some(BlobRef::StoreV1 { store, blob_id }) if &store == store_name => {
                referenced.insert(BlobRef::StoreV1 { store, blob_id });
            }
            _ => {
                bail!(
                    "gc-blobs encountered invalid S3 external_uri {uri:?} for store {store_name:?} \
                     in vault.files; refusing to sweep to prevent data loss"
                );
            }
        }
    }

    for row in upload_rows {
        let raw_id: Uuid = row.try_get("blob_id")?;
        let raw_store_id: Uuid = row.try_get("store_id")?;
        if raw_store_id != expected_store_id.as_uuid() {
            bail!(
                "gc-blobs encountered mismatched store_id {raw_store_id} (expected {expected_store_id}) \
                 on mcp.blob_uploads for store {store_name:?}; refusing to sweep"
            );
        }
        // Fail closed on any invalid/non-UUIDv7 blob_id rather than silently dropping a live upload.
        let blob_id = BlobId::from_uuid(raw_id).with_context(|| {
            format!(
                "gc-blobs encountered invalid blob_id {raw_id} in mcp.blob_uploads for store \
                 {store_name:?}; refusing to sweep to prevent data loss"
            )
        })?;
        referenced.insert(BlobRef::StoreV1 {
            store: store_name.clone(),
            blob_id,
        });
    }

    Ok(referenced)
}

/// Core paginated GC sweep logic over [`BlobStoreAdmin`] (`list_page` + `delete_batch`),
/// separated from PostgreSQL for deterministic unit testing on both local and S3 stores.
pub async fn sweep_unreferenced_blobs(
    store: &dyn BlobStoreAdmin,
    referenced: &HashSet<BlobRef>,
    grace_period: Duration,
    now: SystemTime,
) -> Result<GcStats> {
    sweep_unreferenced_blobs_with_options(store, referenced, grace_period, now, false).await
}

/// Core paginated GC sweep logic with explicit `dry_run` mode and pagination loop guards.
pub async fn sweep_unreferenced_blobs_with_options(
    store: &dyn BlobStoreAdmin,
    referenced: &HashSet<BlobRef>,
    grace_period: Duration,
    now: SystemTime,
    dry_run: bool,
) -> Result<GcStats> {
    sweep_unreferenced_blobs_with_limits(
        store,
        referenced,
        grace_period,
        now,
        dry_run,
        GC_LIST_PAGE_LIMIT,
        MAX_GC_PAGES,
    )
    .await
}

async fn sweep_unreferenced_blobs_with_limits(
    store: &dyn BlobStoreAdmin,
    referenced: &HashSet<BlobRef>,
    grace_period: Duration,
    now: SystemTime,
    dry_run: bool,
    page_limit: usize,
    max_pages: usize,
) -> Result<GcStats> {
    let mut stats = GcStats::default();

    let mut cursor: Option<String> = None;
    let mut seen_cursors: HashSet<String> = HashSet::new();
    let mut pages_fetched: usize = 0;

    loop {
        pages_fetched += 1;
        if pages_fetched > max_pages {
            bail!("gc-blobs aborted pagination after exceeding safety cap of {max_pages} pages");
        }

        let page = store
            .list_page(cursor.as_deref(), page_limit)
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
            // Clock-skew safe: if mtime is newer than `now`, duration_since returns Err -> 0s -> skip safely.
            let age = now.duration_since(entry.modified_at).unwrap_or_default();
            if age < grace_period {
                stats.skipped_grace += 1;
                continue;
            }
            stats.eligible += 1;
            if dry_run {
                stats.would_delete += 1;
                stats.would_free_bytes = stats.would_free_bytes.saturating_add(entry.size_bytes);
            } else {
                sizes_by_ref.insert(entry.blob_ref.clone(), entry.size_bytes);
                to_delete.push(entry.blob_ref);
            }
        }

        if !dry_run && !to_delete.is_empty() {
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
                stats.failed += 1;
                tracing::warn!(
                    blob_ref = %failed_ref,
                    reason = %reason,
                    "gc-blobs failed to delete orphan blob"
                );
            }
        }

        match page.next_cursor {
            Some(next) => {
                if next.is_empty()
                    || cursor.as_deref() == Some(next.as_str())
                    || !seen_cursors.insert(next.clone())
                {
                    bail!(
                        "gc-blobs detected stuck or cyclic pagination cursor ({next:?}); \
                         aborting sweep"
                    );
                }
                cursor = Some(next);
            }
            None => break,
        }
    }

    Ok(stats)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Cursor;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use age::secrecy::ExposeSecret as _;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use lifecontext_core::config::{
        DEFAULT_S3_CONNECT_TIMEOUT_SECS, DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
        DEFAULT_S3_PROVIDER_MAX_PART_BYTES, DEFAULT_S3_REQUEST_TIMEOUT_SECS, EncryptionMode,
        FilesConfig, GenerationConfig, RecipientPolicy, RuntimeSecrets, S3Credentials, S3SseMode,
        S3StoreConfig, StoreConfig, StoreEncryptionConfig,
    };
    use lifecontext_core::error::AppError;
    use lifecontext_core::types::{
        BlobDeleteBatchResult, BlobListEntry, BlobListPage, BlobStore, BoxFuture,
    };
    use lifecontext_core::validated::{
        AgeRecipient, S3Bucket, S3Prefix, S3Region, StoreId, StoreName,
    };
    use secrecy::SecretString;
    use uuid::Uuid;

    use super::*;
    use crate::crypto::{GenKekEnvelope, encrypt_gen_kek_envelope};
    use crate::mock_s3::MockS3Server;
    use crate::s3_store::S3BlobStore;

    fn test_s3_store_cfg(
        endpoint: String,
        bucket: &str,
        prefix: &str,
        store_id: StoreId,
        commitment: lifecontext_core::validated::GenerationCommitment,
        recipient: AgeRecipient,
    ) -> Result<S3StoreConfig> {
        Ok(S3StoreConfig {
            endpoint,
            region: S3Region::try_new("auto")?,
            bucket: S3Bucket::try_new(bucket)?,
            prefix: S3Prefix::try_new(prefix)?,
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
        })
    }

    fn test_s3_creds() -> S3Credentials {
        S3Credentials {
            access_key_id: SecretString::from("AKIA_GC".to_string()),
            access_key_id_path: None,
            secret_access_key: SecretString::from("SECRET_GC".to_string()),
            secret_access_key_path: None,
            session_token: None,
            session_token_path: None,
        }
    }

    fn test_ed25519_pem() -> String {
        let key = ed25519_dalek::SigningKey::from_bytes(&[19u8; 32]);
        let mut der = [0u8; 48];
        der[..16].copy_from_slice(&[
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ]);
        der[16..].copy_from_slice(&key.to_bytes());
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        )
    }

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
        assert_eq!(stats_fresh.skipped_grace, 1);
        assert_eq!(stats_fresh.eligible, 0);
        assert_eq!(stats_fresh.deleted, 0);
        assert!(store.stat(&orphan.blob_ref).await?.is_some());

        // Past 24h grace period -> orphan deleted, referenced kept
        let future_now = SystemTime::now() + GC_GRACE_PERIOD + Duration::from_secs(60);
        let stats_old =
            sweep_unreferenced_blobs(&store, &referenced, GC_GRACE_PERIOD, future_now).await?;
        assert_eq!(stats_old.scanned, 2);
        assert_eq!(stats_old.referenced, 1);
        assert_eq!(stats_old.skipped_grace, 0);
        assert_eq!(stats_old.eligible, 1);
        assert_eq!(stats_old.deleted, 1);
        assert_eq!(stats_old.freed_bytes, orphan.size_bytes);
        assert_eq!(stats_old.failed, 0);
        assert!(store.stat(&kept.blob_ref).await?.is_some());
        assert!(store.stat(&orphan.blob_ref).await?.is_none());

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[tokio::test]
    async fn sweep_s3_store_respects_references_grace_and_never_touches_keys() -> anyhow::Result<()>
    {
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

        let store_cfg = test_s3_store_cfg(
            mock.endpoint(),
            "gc-s3-bucket",
            "prod",
            store_id,
            commitment,
            recipient,
        )?;
        let creds = test_s3_creds();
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

    #[tokio::test]
    async fn s3_admin_store_sweeps_without_identities_supports_dry_run_and_preserves_keys()
    -> anyhow::Result<()> {
        let mock = MockS3Server::start("gc-admin-bucket").await?;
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

        let store_name = StoreName::try_new("myb2")?;
        let store_cfg = test_s3_store_cfg(
            mock.endpoint(),
            "gc-admin-bucket",
            "prod",
            store_id,
            commitment,
            recipient,
        )?;
        let creds = test_s3_creds();

        // Populate blobs using full S3BlobStore, then drop it so GC uses S3AdminStore alone.
        let writer = S3BlobStore::open(
            store_name.clone(),
            store_cfg.clone(),
            &FilesConfig::default(),
            &creds,
            &SecretString::from(pq_id.to_string().expose_secret().to_string()),
        )
        .await?;
        let referenced_blob = writer
            .put(Box::pin(Cursor::new(b"live-file".to_vec())), 1024)
            .await?;
        let fresh_orphan = writer
            .put(Box::pin(Cursor::new(b"fresh-orphan".to_vec())), 1024)
            .await?;
        let old_orphan = writer
            .put(
                Box::pin(Cursor::new(b"expired-orphan-bytes".to_vec())),
                1024,
            )
            .await?;
        let skew_orphan = writer
            .put(Box::pin(Cursor::new(b"future-clock-skew".to_vec())), 1024)
            .await?;
        drop(writer);

        let now = SystemTime::now();
        let BlobRef::StoreV1 {
            blob_id: old_id, ..
        } = old_orphan.blob_ref
        else {
            bail!("expected StoreV1");
        };
        let BlobRef::StoreV1 {
            blob_id: fresh_id, ..
        } = fresh_orphan.blob_ref
        else {
            bail!("expected StoreV1");
        };
        let BlobRef::StoreV1 {
            blob_id: skew_id, ..
        } = skew_orphan.blob_ref
        else {
            bail!("expected StoreV1");
        };

        let old_key = store_cfg.blob_object_key(old_id);
        let fresh_key = store_cfg.blob_object_key(fresh_id);
        let skew_key = store_cfg.blob_object_key(skew_id);

        assert!(
            mock.set_object_last_modified(
                &old_key,
                now - GC_GRACE_PERIOD - Duration::from_secs(300)
            )
        );
        assert!(mock.set_object_last_modified(&fresh_key, now - Duration::from_secs(600)));
        // Clock skew: modified_at in the future must NOT be deleted!
        assert!(mock.set_object_last_modified(&skew_key, now + Duration::from_secs(3600)));

        // Open S3AdminStore with S3 credentials ONLY (no age private identities!).
        let admin = S3AdminStore::open(store_name, store_cfg, &creds)?;
        let mut referenced = HashSet::new();
        referenced.insert(referenced_blob.blob_ref.clone());

        // 1. dry_run == true: reports eligible / would_delete / would_free_bytes, deletes NOTHING.
        let dry_stats =
            sweep_unreferenced_blobs_with_options(&admin, &referenced, GC_GRACE_PERIOD, now, true)
                .await?;
        assert_eq!(dry_stats.scanned, 4);
        assert_eq!(dry_stats.referenced, 1);
        assert_eq!(dry_stats.skipped_grace, 2);
        assert_eq!(dry_stats.eligible, 1);
        assert_eq!(dry_stats.would_delete, 1);
        assert_eq!(
            dry_stats.would_free_bytes,
            old_orphan.stored_size_bytes.unwrap_or(0)
        );
        assert_eq!(dry_stats.deleted, 0);
        assert_eq!(dry_stats.freed_bytes, 0);
        assert_eq!(dry_stats.failed, 0);
        assert!(
            mock.get_raw_object(&old_key).is_some(),
            "dry_run must NEVER delete objects"
        );

        // 2. dry_run == false: deletes ONLY the expired orphan, preserves keys/ + fresh + skew + live.
        let live_stats =
            sweep_unreferenced_blobs_with_options(&admin, &referenced, GC_GRACE_PERIOD, now, false)
                .await?;
        assert_eq!(live_stats.scanned, 4);
        assert_eq!(live_stats.referenced, 1);
        assert_eq!(live_stats.skipped_grace, 2);
        assert_eq!(live_stats.eligible, 1);
        assert_eq!(live_stats.would_delete, 0);
        assert_eq!(live_stats.would_free_bytes, 0);
        assert_eq!(live_stats.deleted, 1);
        assert_eq!(
            live_stats.freed_bytes,
            old_orphan.stored_size_bytes.unwrap_or(0)
        );
        assert_eq!(live_stats.failed, 0);

        assert!(mock.get_raw_object(&old_key).is_none());
        assert!(mock.get_raw_object(&fresh_key).is_some());
        assert!(mock.get_raw_object(&skew_key).is_some());
        assert!(
            mock.get_raw_object("prod/keys/gen-1.age").is_some(),
            "keys/gen-1.age MUST remain untouched"
        );
        Ok(())
    }

    #[tokio::test]
    async fn sweep_s3_reports_partial_delete_errors_without_false_deleted_counts()
    -> anyhow::Result<()> {
        let mock = MockS3Server::start("gc-partial-err").await?;
        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let store_id = StoreId::now_v7();
        let (env, _kek, commitment) = GenKekEnvelope::generate(store_id, 1)?;
        let env_ct = encrypt_gen_kek_envelope(
            &env,
            std::slice::from_ref(&recipient),
            RecipientPolicy::PqRequired,
        )?;
        mock.put_raw_object("vault/keys/gen-1.age", env_ct);

        let store_name = StoreName::try_new("myb2")?;
        let store_cfg = test_s3_store_cfg(
            mock.endpoint(),
            "gc-partial-err",
            "vault",
            store_id,
            commitment,
            recipient,
        )?;
        let creds = test_s3_creds();

        let writer = S3BlobStore::open(
            store_name.clone(),
            store_cfg.clone(),
            &FilesConfig::default(),
            &creds,
            &SecretString::from(pq_id.to_string().expose_secret().to_string()),
        )
        .await?;
        let ok_orphan = writer
            .put(Box::pin(Cursor::new(b"delete-ok-payload".to_vec())), 1024)
            .await?;
        let err_orphan = writer
            .put(Box::pin(Cursor::new(b"delete-err-payload".to_vec())), 1024)
            .await?;
        drop(writer);

        let BlobRef::StoreV1 { blob_id: ok_id, .. } = ok_orphan.blob_ref else {
            bail!("expected StoreV1");
        };
        let BlobRef::StoreV1 {
            blob_id: err_id, ..
        } = err_orphan.blob_ref
        else {
            bail!("expected StoreV1");
        };
        let ok_key = store_cfg.blob_object_key(ok_id);
        let err_key = store_cfg.blob_object_key(err_id);

        // Inject `<DeleteResult><Error>` for `err_key` only.
        mock.set_delete_error_keys([err_key.clone()]);

        let admin = S3AdminStore::open(store_name, store_cfg, &creds)?;
        let future_now = SystemTime::now() + GC_GRACE_PERIOD + Duration::from_secs(60);
        let stats = sweep_unreferenced_blobs_with_options(
            &admin,
            &HashSet::new(),
            GC_GRACE_PERIOD,
            future_now,
            false,
        )
        .await?;

        assert_eq!(stats.scanned, 2);
        assert_eq!(stats.eligible, 2);
        assert_eq!(stats.deleted, 1);
        assert_eq!(stats.failed, 1);
        assert_eq!(stats.freed_bytes, ok_orphan.stored_size_bytes.unwrap_or(0));
        assert!(mock.get_raw_object(&ok_key).is_none());
        assert!(
            mock.get_raw_object(&err_key).is_some(),
            "failed delete object must remain in bucket"
        );
        assert!(mock.get_raw_object("vault/keys/gen-1.age").is_some());
        Ok(())
    }

    struct StubAdminStore {
        cursors: Mutex<Vec<Option<String>>>,
        delete_calls: AtomicUsize,
    }

    impl StubAdminStore {
        fn new(cursors: Vec<Option<String>>) -> Self {
            Self {
                cursors: Mutex::new(cursors),
                delete_calls: AtomicUsize::new(0),
            }
        }
    }

    impl BlobStoreAdmin for StubAdminStore {
        fn list_page(
            &self,
            _cursor: Option<&str>,
            _limit: usize,
        ) -> BoxFuture<'_, Result<BlobListPage, AppError>> {
            let next = self
                .cursors
                .lock()
                .ok()
                .and_then(|mut q| {
                    if q.is_empty() {
                        None
                    } else {
                        Some(q.remove(0))
                    }
                })
                .flatten();
            Box::pin(async move {
                let store = StoreName::try_new("myb2").map_err(|e| AppError::Internal(e.into()))?;
                let blob_id = BlobId::now_v7();
                Ok(BlobListPage {
                    entries: vec![BlobListEntry {
                        blob_ref: BlobRef::StoreV1 { store, blob_id },
                        key: format!("blobs/00/00/{blob_id}"),
                        size_bytes: 128,
                        modified_at: SystemTime::UNIX_EPOCH,
                    }],
                    next_cursor: next,
                })
            })
        }

        fn delete_batch(
            &self,
            blobs: &[BlobRef],
        ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, AppError>> {
            self.delete_calls.fetch_add(1, Ordering::SeqCst);
            let deleted = blobs.to_vec();
            Box::pin(async move {
                Ok(BlobDeleteBatchResult {
                    deleted,
                    failed: Vec::new(),
                })
            })
        }
    }

    #[tokio::test]
    async fn sweep_aborts_on_stuck_cyclic_empty_or_excessive_pagination() -> anyhow::Result<()> {
        let now = SystemTime::now();

        // 1. Stuck cursor: returns same cursor twice ("tok1" -> "tok1")
        let stuck = StubAdminStore::new(vec![Some("tok1".to_string()), Some("tok1".to_string())]);
        let err = sweep_unreferenced_blobs_with_options(
            &stuck,
            &HashSet::new(),
            GC_GRACE_PERIOD,
            now,
            true,
        )
        .await
        .err()
        .context("stuck cursor must fail")?;
        assert!(
            err.to_string()
                .contains("stuck or cyclic pagination cursor")
        );
        assert_eq!(stuck.delete_calls.load(Ordering::SeqCst), 0);

        // 2. Cyclic cursor: "tok1" -> "tok2" -> "tok1"
        let cyclic = StubAdminStore::new(vec![
            Some("tok1".to_string()),
            Some("tok2".to_string()),
            Some("tok1".to_string()),
        ]);
        let err = sweep_unreferenced_blobs_with_options(
            &cyclic,
            &HashSet::new(),
            GC_GRACE_PERIOD,
            now,
            true,
        )
        .await
        .err()
        .context("cyclic cursor must fail")?;
        assert!(
            err.to_string()
                .contains("stuck or cyclic pagination cursor")
        );

        // 3. Empty cursor: Some("")
        let empty = StubAdminStore::new(vec![Some(String::new())]);
        assert!(
            sweep_unreferenced_blobs_with_options(
                &empty,
                &HashSet::new(),
                GC_GRACE_PERIOD,
                now,
                true
            )
            .await
            .is_err()
        );

        // 4. Exceeding max_pages safety cap
        let endless = StubAdminStore::new(vec![
            Some("p1".to_string()),
            Some("p2".to_string()),
            Some("p3".to_string()),
            Some("p4".to_string()),
        ]);
        let err = sweep_unreferenced_blobs_with_limits(
            &endless,
            &HashSet::new(),
            GC_GRACE_PERIOD,
            now,
            true,
            1000,
            2,
        )
        .await
        .err()
        .context("excessive pages must fail")?;
        assert!(err.to_string().contains("exceeding safety cap"));
        Ok(())
    }

    #[tokio::test]
    async fn run_gc_blobs_with_options_validates_flags_store_name_and_overlapping_namespaces()
    -> anyhow::Result<()> {
        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let store_id_a = StoreId::now_v7();
        let store_id_b = StoreId::now_v7();
        let (_env_a, _kek_a, comm_a) = GenKekEnvelope::generate(store_id_a, 1)?;
        let (_env_b, _kek_b, comm_b) = GenKekEnvelope::generate(store_id_b, 1)?;

        let toml = r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
rauthy_internal_url = "http://127.0.0.1:8085"
rauthy_client_id = "lifecontext-mcp"
"#;
        let secrets = RuntimeSecrets {
            db_url: SecretString::from("postgres://context:pw@127.0.0.1:5432/context".to_string()),
            oauth_signing_key_pem: SecretString::from(test_ed25519_pem()),
            oauth_signing_key_path: None,
            oidc_client_secret: None,
            oidc_client_secret_path: None,
            oidc_client_secrets: HashMap::new(),
            oidc_client_secret_paths: HashMap::new(),
            sources_key: None,
            sources_key_path: None,
            store_secrets: HashMap::new(),
        };
        let mut config = Config::from_toml_and_secrets(toml, secrets)?;

        // 1. Conflicting options: store = Some(...) AND all_stores = true
        let err = run_gc_blobs_with_options(
            &config,
            "postgres://context:pw@127.0.0.1:1/context",
            GcBlobsOptions {
                store: Some(StoreName::try_new("local")?),
                all_stores: true,
                grace_period: Some(GC_GRACE_PERIOD),
                allow_short_grace: false,
                dry_run: true,
            },
        )
        .await
        .err()
        .context("conflicting options must fail")?;
        assert!(
            err.to_string()
                .contains("both a single store and all_stores")
        );

        // 1b. Short grace period without allow_short_grace MUST fail closed
        let short_err = run_gc_blobs_with_options(
            &config,
            "postgres://context:pw@127.0.0.1:1/context",
            GcBlobsOptions {
                store: Some(StoreName::try_new("local")?),
                all_stores: false,
                grace_period: Some(Duration::ZERO),
                allow_short_grace: false,
                dry_run: true,
            },
        )
        .await
        .err()
        .context("short grace period without allow_short_grace must fail closed")?;
        assert!(short_err.to_string().contains("allow-short-grace"));

        // 2. Unknown store name rejected
        let err = run_gc_blobs_with_options(
            &config,
            "postgres://context:pw@127.0.0.1:1/context",
            GcBlobsOptions {
                store: Some(StoreName::try_new("missing_store")?),
                all_stores: false,
                grace_period: Some(GC_GRACE_PERIOD),
                allow_short_grace: false,
                dry_run: true,
            },
        )
        .await
        .err()
        .context("unknown store must fail")?;
        assert!(err.to_string().contains("is not configured"));

        // 3. Overlapping S3 physical namespaces rejected BEFORE connecting to DB or touching S3
        let s3_a = test_s3_store_cfg(
            "https://s3.example.com".to_string(),
            "shared-bucket",
            "prod",
            store_id_a,
            comm_a,
            recipient.clone(),
        )?;
        let s3_b = test_s3_store_cfg(
            "https://S3.EXAMPLE.COM:443/".to_string(),
            "shared-bucket",
            "prod/v2",
            store_id_b,
            comm_b,
            recipient,
        )?;
        config.files.stores.insert(
            StoreName::try_new("store_a")?,
            StoreConfig::S3(Box::new(s3_a)),
        );
        config.files.stores.insert(
            StoreName::try_new("store_b")?,
            StoreConfig::S3(Box::new(s3_b)),
        );

        let err = run_gc_blobs_with_options(
            &config,
            "postgres://context:pw@127.0.0.1:1/context",
            GcBlobsOptions::default(),
        )
        .await
        .err()
        .context("overlapping S3 namespaces must fail")?;
        assert!(err.to_string().contains("overlapping"));
        Ok(())
    }
}
