use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use myctx_blobs::blob_store::{BlobStoreGc, LocalPlaintextBlobStore};
use myctx_blobs::local_encrypted_store::{LocalEncryptedGcStore, TmpSweepStats};
use myctx_blobs::s3_store::S3EncryptedGcStore;
use myctx_blobs::safe_fs::{StoreLockGuard, validate_local_store_dirfd_overlaps};
use myctx_core::RowEntityUuid;
use myctx_core::config::{Config, FilesConfig, StoreConfig, normalize_database_url};
use myctx_core::types::BlobRef;
use myctx_types::{BlobId, StoreId, StoreKind, StoreName};
use serde::Serialize;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Postgres, Row as _, Transaction};

/// Minimum age before an unreferenced orphan blob is eligible for deletion (RFC 0001 Sec 3.2, RFC 0006 Sec 7.4).
pub const GC_GRACE_PERIOD: Duration = Duration::from_secs(24 * 3600);

/// Page size used when enumerating blobs via [`BlobStoreGc::list_page`].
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

fn accumulate_store_gc_totals(
    totals: &mut GcStats,
    stats: &GcStats,
    tmp_orphans: Option<TmpSweepStats>,
) {
    totals.accumulate(stats);
    if let Some(tmp) = tmp_orphans {
        totals.failed = totals.failed.saturating_add(tmp.failed);
    }
}

/// Require a login as the table owner `context`. Row rules would hide files from another role,
/// and an administrator would run code that `context` can replace.
pub async fn assert_db_owner_context(pool: &PgPool) -> Result<()> {
    // No functions, casts or operators: `context` could shadow them.
    let (session, current): (String, String) = sqlx::query_as("SELECT session_user, current_user")
        .fetch_one(pool)
        .await
        .context("failed querying the database login")?;
    if session != "context" || current != "context" {
        anyhow::bail!(
            "this command must log in as the database owner `context`, got login {session:?} with role {current:?}"
        );
    }
    Ok(())
}

/// Compute the minimum safe orphan GC grace period (`max(24h, files.multipart_session_ttl)`).
///
/// Ensures GC cannot delete in-flight or recently completed multipart objects whose provider
/// `LastModified` timestamp reflects `CreateMultipartUpload` initiation time.
pub fn min_safe_gc_grace_period(files: &FilesConfig) -> Duration {
    GC_GRACE_PERIOD.max(files.multipart_session_ttl)
}

/// Options governing offline orphan blob garbage collection ([`run_gc_blobs_with_options`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcBlobsOptions {
    /// Sweep only this named store when `Some`; when `None`, sweep all configured stores.
    pub store: Option<StoreName>,
    /// Explicitly sweep all configured stores (mutually exclusive with `store: Some(_)`).
    pub all_stores: bool,
    /// Optional override for minimum orphan age before deletion. When `None`, defaults to
    /// [`min_safe_gc_grace_period`] (`max(24h, files.multipart_session_ttl)`).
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
    pub store_type: StoreKind,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tmp_orphans: Option<TmpSweepStats>,
}

impl StoreGcReport {
    fn from_stats(
        store: StoreName,
        store_type: StoreKind,
        dry_run: bool,
        stats: GcStats,
        tmp_orphans: Option<TmpSweepStats>,
    ) -> Self {
        Self {
            store,
            store_type,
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
            tmp_orphans,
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

/// Offline orphan blob garbage collector (`myctx gc-blobs`) using default options
/// (all configured stores, 24h grace period, live deletion).
///
/// Delegates to [`run_gc_blobs_with_options`].
pub async fn run_gc_blobs(config: &Config, db_url: &str) -> Result<GcStats> {
    let report = run_gc_blobs_with_options(config, db_url, GcBlobsOptions::default()).await?;
    Ok(report.totals)
}

enum PreparedGcStore {
    LocalPlaintext(LocalPlaintextBlobStore),
    LocalEncrypted(Box<LocalEncryptedGcStore>),
    S3Encrypted(Box<S3EncryptedGcStore>),
}

impl PreparedGcStore {
    fn store_type(&self) -> StoreKind {
        match self {
            Self::LocalPlaintext(_) => StoreKind::Local,
            Self::LocalEncrypted(_) => StoreKind::LocalEncrypted,
            Self::S3Encrypted(_) => StoreKind::S3,
        }
    }

    fn as_gc(&self) -> &dyn BlobStoreGc {
        match self {
            Self::LocalPlaintext(s) => s,
            Self::LocalEncrypted(s) => s.as_ref(),
            Self::S3Encrypted(s) => s.as_ref(),
        }
    }
}

/// Offline orphan blob garbage collector supporting `LocalPlaintext`, `LocalEncrypted`, and
/// `S3Encrypted` stores (RFC 0006 Section 7.4, RFC 0008 Section 6.1).
///
/// **Safety invariants:**
/// 1. Validates `grace_period >= max(24h, files.multipart_session_ttl)` unless
///    `allow_short_grace == true`, and validates non-overlapping store namespaces (Stage 1 + Stage 2
///    dirfd overlap checks) before touching DB or deleting objects.
/// 2. Opens all targeted GC handles BEFORE connecting to PostgreSQL (validating
///    `.myctx-store` `store_id` AND strict `initial_store_name == configured store_name` on
///    every `LocalEncrypted` store, with zero `age` private identities required).
/// 3. Acquires exclusive `.maintenance.lock` on all targeted `LocalEncrypted` stores in
///    deterministic ascending `StoreName` order BEFORE capturing `cutoff_now` or taking the
///    PostgreSQL snapshot.
/// 4. Captures `cutoff_now` BEFORE opening the single `REPEATABLE READ READ ONLY` PostgreSQL
///    snapshot transaction (asserting `current_user == "context"`).
/// 5. Fails closed if any `vault.blobs` `store:*` URI or non-terminal `mcp.blob_uploads` row is
///    unparseable, references an unconfigured store name, or has a mismatched `store_id`.
/// 6. Sweeps unreferenced blobs (and `.tmp/*.part` orphans on `LocalEncrypted` stores) under the
///    held exclusive lock(s), strictly skipping invalid or future timestamps even at zero grace.
pub async fn run_gc_blobs_with_options(
    config: &Config,
    db_url: &str,
    opts: GcBlobsOptions,
) -> Result<GcBlobsReport> {
    if opts.store.is_some() && opts.all_stores {
        anyhow::bail!("gc-blobs options cannot specify both a single store and all_stores");
    }

    // Enforce safe minimum grace floor (`max(24h, multipart_session_ttl)`) unless explicitly overridden.
    let min_safe_grace = min_safe_gc_grace_period(&config.files);
    let effective_grace = opts.grace_period.unwrap_or(min_safe_grace);
    if effective_grace < min_safe_grace && !opts.allow_short_grace {
        anyhow::bail!(
            "gc-blobs refused: requested grace period ({}s) is below the minimum safe grace floor \
             ({}s = max(24h, files.multipart_session_ttl)); pass --allow-short-grace ONLY \
             after quiescing live uploads, migrate-blobs, and rotate-gen",
            effective_grace.as_secs(),
            min_safe_grace.as_secs()
        );
    }

    // Stage 1: Validate physical namespace ownership across ALL configured stores.
    config
        .files
        .validate_store_namespaces()
        .context("gc-blobs refused: invalid or overlapping store namespaces")?;

    // Resolve target stores in deterministic ascending `StoreName` order (BTreeMap keys).
    let target_stores: Vec<StoreName> = match &opts.store {
        Some(name) => {
            if !config.files.stores.contains_key(name) {
                anyhow::bail!("gc-blobs target store {name:?} is not configured in [files.stores]");
            }
            vec![name.clone()]
        }
        None => config.files.stores.keys().cloned().collect(),
    };

    // 1. Prepare ALL targeted least-privilege GC handles BEFORE connecting to PostgreSQL.
    let prepared = target_stores
        .iter()
        .map(|store_name| {
            let Some(store_cfg) = config.files.stores.get(store_name) else {
                anyhow::bail!("gc-blobs target store {store_name:?} not found in config");
            };
            let gc_store = match store_cfg {
                StoreConfig::LocalPlaintext(local_cfg) => {
                    let local = if opts.dry_run {
                        LocalPlaintextBlobStore::open_readonly(local_cfg.blob_dir.clone())
                    } else {
                        LocalPlaintextBlobStore::open_existing_for_gc(local_cfg.blob_dir.clone())
                    }
                    .with_context(|| {
                        format!(
                            "gc-blobs failed opening local CAS store {store_name:?} at {}",
                            local_cfg.blob_dir.display()
                        )
                    })?;
                    PreparedGcStore::LocalPlaintext(local)
                }
                StoreConfig::LocalEncrypted(enc_cfg) => {
                    // Identity-free GC handle; validates `.myctx-store` including strict
                    // `initial_store_name == store_name` match.
                    let gc_store = LocalEncryptedGcStore::open(
                        store_name.clone(),
                        (**enc_cfg).clone(),
                    )
                    .with_context(|| {
                        format!(
                            "gc-blobs failed opening local encrypted GC handle for {store_name:?}"
                        )
                    })?;
                    PreparedGcStore::LocalEncrypted(Box::new(gc_store))
                }
                StoreConfig::S3Encrypted(s3_cfg) => {
                    let creds = config.secrets.s3_credentials(store_name).with_context(|| {
                        format!(
                            "gc-blobs missing S3 credentials for configured store {store_name:?}"
                        )
                    })?;
                    // S3EncryptedGcStore requires ONLY S3 credentials -- zero `age` private decryption identities.
                    let gc_store =
                        S3EncryptedGcStore::open(store_name.clone(), (**s3_cfg).clone(), creds)
                            .with_context(|| {
                                format!(
                                    "gc-blobs failed initializing S3 GC handle for {store_name:?}"
                                )
                            })?;
                    PreparedGcStore::S3Encrypted(Box::new(gc_store))
                }
            };
            Ok((store_name.clone(), gc_store))
        })
        .collect::<Result<Vec<_>>>()?;

    // Stage 2: Validate dirfd `(st_dev, st_ino)` non-overlap across all configured local stores.
    #[cfg(unix)]
    {
        let all_local_roots: Vec<(StoreName, PathBuf)> = config
            .files
            .local_stores()
            .map(|(name, path, _)| (name.clone(), path.to_path_buf()))
            .collect();
        validate_local_store_dirfd_overlaps(&all_local_roots)
            .context("gc-blobs refused: Stage 2 local directory overlap detected")?;
    }

    // 2. Acquire exclusive `.maintenance.lock` on all targeted `LocalEncrypted` stores in
    //    deterministic ascending `StoreName` order BEFORE taking `cutoff_now` or DB snapshot.
    let mut exclusive_locks: HashMap<StoreName, StoreLockGuard> = HashMap::new();
    for (store_name, gc_store) in &prepared {
        if let PreparedGcStore::LocalEncrypted(local_enc) = gc_store {
            let guard = local_enc.acquire_exclusive_lock().await.with_context(|| {
                format!("gc-blobs failed acquiring exclusive maintenance lock for {store_name:?}")
            })?;
            exclusive_locks.insert(store_name.clone(), guard);
        }
    }

    // 3. Capture `cutoff_now` BEFORE opening the PostgreSQL `REPEATABLE READ READ ONLY` snapshot.
    let cutoff_now = SystemTime::now();

    // 4. Strict RLS data-loss guard + single atomic MVCC snapshot of live references.
    let normalized = normalize_database_url(db_url);
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&normalized)
        .await
        .context("gc-blobs failed to connect to PostgreSQL")?;

    let snapshot_res: Result<HashMap<StoreName, HashSet<BlobRef>>> = async {
        assert_db_owner_context(&pool).await?;

        if !opts.dry_run {
            sqlx::query(
                "DELETE FROM vault.blobs b
                 WHERE NOT EXISTS (SELECT FROM vault.files f WHERE f.blob_sha256 = b.sha256)",
            )
            .execute(&pool)
            .await
            .context("gc-blobs failed removing contents that no file uses")?;
        }

        // Load ALL live references and global store safety checks in ONE atomic MVCC snapshot so a
        // concurrent publish can never slip between `vault.blobs` and `mcp.blob_uploads`.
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
                anyhow::bail!("gc-blobs target store {store_name:?} disappeared from config");
            };
            let refs = if let Some(enc) = store_cfg.encryption() {
                let expected_store_id = enc.require_store_id()?;
                load_encrypted_store_live_references(&mut tx, store_name, expected_store_id).await?
            } else {
                load_local_live_references(&mut tx).await?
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

    // 5. Sweep unreferenced blobs (and `.tmp/*.part` orphans on `LocalEncrypted`) under the held
    //    exclusive locks, then release locks on return.
    let mut store_reports = Vec::with_capacity(prepared.len());
    let mut totals = GcStats::default();

    for (store_name, gc_store) in prepared {
        let store_type = gc_store.store_type();
        let referenced = live_refs_by_store.remove(&store_name).unwrap_or_default();
        let stats = sweep_unreferenced_blobs_with_options(
            gc_store.as_gc(),
            &referenced,
            effective_grace,
            cutoff_now,
            opts.dry_run,
        )
        .await
        .with_context(|| format!("gc-blobs sweep failed for store {store_name:?}"))?;

        let tmp_orphans = match &gc_store {
            PreparedGcStore::LocalEncrypted(local_enc) => {
                let lock = exclusive_locks.get(&store_name).with_context(|| {
                    format!("missing exclusive lock for local encrypted store {store_name:?}")
                })?;
                let tmp_stats = local_enc
                    .sweep_tmp_orphans(lock, effective_grace, cutoff_now, opts.dry_run)
                    .await
                    .with_context(|| {
                        format!("gc-blobs .tmp/*.part sweep failed for store {store_name:?}")
                    })?;
                Some(tmp_stats)
            }
            PreparedGcStore::LocalPlaintext(_) | PreparedGcStore::S3Encrypted(_) => None,
        };

        tracing::info!(
            store = %store_name,
            store_type = %store_type,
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
            tmp_deleted = tmp_orphans.map_or(0, |t| t.deleted),
            tmp_would_delete = tmp_orphans.map_or(0, |t| t.would_delete),
            tmp_failed = tmp_orphans.map_or(0, |t| t.failed),
            "gc-blobs store sweep completed"
        );

        accumulate_store_gc_totals(&mut totals, &stats, tmp_orphans);
        store_reports.push(StoreGcReport::from_stats(
            store_name,
            store_type,
            opts.dry_run,
            stats,
            tmp_orphans,
        ));
    }

    drop(exclusive_locks);

    Ok(GcBlobsReport {
        dry_run: opts.dry_run,
        grace_period_secs: effective_grace.as_secs(),
        stores: store_reports,
        totals,
    })
}

/// Global fail-closed safety guard executed inside the `REPEATABLE READ READ ONLY` snapshot tx:
/// 1. Every `store:*` URI in `vault.blobs` must parse cleanly and name
///    an encrypted store (`LocalEncrypted` or `S3Encrypted`) configured in `config.files.stores`.
/// 2. Every non-terminal `mcp.blob_uploads` row must name a configured encrypted store AND match
///    that store's configured immutable `store_id`.
async fn validate_referenced_stores_against_config(
    tx: &mut Transaction<'_, Postgres>,
    config: &Config,
) -> Result<()> {
    let all_store_uris: Vec<String> =
        sqlx::query_scalar("SELECT uri FROM vault.blobs WHERE starts_with(uri, 'store:')")
            .fetch_all(&mut **tx)
            .await
            .context("gc-blobs failed checking store:* rows in vault.blobs")?;

    all_store_uris.iter().try_for_each(|uri| {
        let Some(BlobRef::StoreV1 { store, .. }) = BlobRef::parse_uri(uri) else {
            anyhow::bail!(
                "gc-blobs encountered invalid or unparseable store uri {uri:?} in \
                 vault.blobs; refusing to sweep to prevent data loss"
            );
        };
        if config.files.encrypted_store(&store).is_none() {
            anyhow::bail!(
                "gc-blobs refused: vault.blobs references encrypted store {store:?} (via {uri:?}) \
                 which is not configured as an encrypted store in [files.stores]; refusing to sweep \
                 to prevent wiping a renamed or repointed store"
            );
        }
        Ok(())
    })?;

    let upload_stores = sqlx::query(
        "SELECT DISTINCT store_name, store_id
         FROM mcp.blob_uploads
         WHERE status IN ('initializing', 'open', 'completing', 'object_committed', 'abort_requested')",
    )
    .fetch_all(&mut **tx)
    .await
    .context("gc-blobs failed checking non-terminal mcp.blob_uploads store references")?;

    upload_stores.into_iter().try_for_each(|row| {
        let raw_name: String = row.try_get("store_name")?;
        let parsed_name = StoreName::parse_strict(&raw_name).map_err(|e| {
            anyhow::anyhow!(
                "gc-blobs encountered invalid store_name {raw_name:?} in mcp.blob_uploads: {e}"
            )
        })?;
        let row_store_id: StoreId = row.entity_uuid("store_id").with_context(|| {
            format!(
                "gc-blobs encountered invalid store_id in mcp.blob_uploads for store {parsed_name:?}; \
                 refusing to sweep"
            )
        })?;
        let Some(enc_cfg) = config.files.encrypted_store(&parsed_name) else {
            anyhow::bail!(
                "gc-blobs refused: non-terminal mcp.blob_uploads references store {parsed_name:?} \
                 which is not configured as an encrypted store in [files.stores]; refusing to sweep"
            );
        };
        let cfg_store_id = enc_cfg.require_store_id()?;
        if cfg_store_id != row_store_id {
            anyhow::bail!(
                "gc-blobs refused: non-terminal mcp.blob_uploads for store {parsed_name:?} pins \
                 store_id {row_store_id}, which does not match configured store_id {cfg_store_id}; \
                 refusing to sweep a mismatched or repointed store"
            );
        }
        Ok(())
    })
}

async fn load_local_live_references(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<HashSet<BlobRef>> {
    // Active and archived files both keep their contents.
    let uris: Vec<String> = sqlx::query_scalar(
        "SELECT uri FROM vault.blobs b WHERE starts_with(uri, 'blob:sha256/')
           AND EXISTS (SELECT FROM vault.files f WHERE f.blob_sha256 = b.sha256)",
    )
    .fetch_all(&mut **tx)
    .await
    .context("gc-blobs failed querying local vault.blobs uri")?;

    uris.iter()
        .map(|uri| match BlobRef::parse_uri(uri) {
            Some(blob_ref @ BlobRef::LocalSha256(_)) => Ok(blob_ref),
            _ => {
                anyhow::bail!(
                    "gc-blobs encountered invalid local uri {uri:?} in vault.blobs; \
                     refusing to sweep to prevent data loss"
                );
            }
        })
        .collect()
}

async fn load_encrypted_store_live_references(
    tx: &mut Transaction<'_, Postgres>,
    store_name: &StoreName,
    expected_store_id: StoreId,
) -> Result<HashSet<BlobRef>> {
    let uri_prefix = format!("store:{store_name}/v1/");

    // 1. ALL non-terminal mcp.blob_uploads rows so in-flight or awaiting-reconciliation uploads
    //    are NEVER reaped (queried inside the same REPEATABLE READ READ ONLY snapshot as vault.blobs).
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

    // 2. The contents of all files (active and archived) in this store.
    let uris: Vec<String> = sqlx::query_scalar(
        "SELECT uri FROM vault.blobs b WHERE starts_with(uri, $1)
           AND EXISTS (SELECT FROM vault.files f WHERE f.blob_sha256 = b.sha256)",
    )
    .bind(&uri_prefix)
    .fetch_all(&mut **tx)
    .await
    .with_context(|| {
        format!("gc-blobs failed querying vault.blobs uri for S3 store {store_name:?}")
    })?;

    let committed = uris.iter().map(|uri| match BlobRef::parse_uri(uri) {
        Some(BlobRef::StoreV1 { store, blob_id }) if &store == store_name => {
            Ok(BlobRef::StoreV1 { store, blob_id })
        }
        _ => {
            anyhow::bail!(
                "gc-blobs encountered invalid S3 uri {uri:?} for store {store_name:?} \
                     in vault.blobs; refusing to sweep to prevent data loss"
            );
        }
    });

    let uploading = upload_rows.into_iter().map(|row| {
        let row_store_id: StoreId = row.entity_uuid("store_id").with_context(|| {
            format!(
                "gc-blobs encountered invalid store_id in mcp.blob_uploads for store \
                 {store_name:?}; refusing to sweep"
            )
        })?;
        if row_store_id != expected_store_id {
            anyhow::bail!(
                "gc-blobs encountered mismatched store_id {row_store_id} (expected {expected_store_id}) \
                 on mcp.blob_uploads for store {store_name:?}; refusing to sweep"
            );
        }
        // Fail closed on any invalid/non-UUIDv7 blob_id rather than silently dropping a live upload.
        let blob_id: BlobId = row.entity_uuid("blob_id").with_context(|| {
            format!(
                "gc-blobs encountered invalid blob_id in mcp.blob_uploads for store \
                 {store_name:?}; refusing to sweep to prevent data loss"
            )
        })?;
        Ok(BlobRef::StoreV1 {
            store: store_name.clone(),
            blob_id,
        })
    });

    committed.chain(uploading).collect()
}

/// Core paginated GC sweep logic over [`BlobStoreGc`] (`list_page` + `delete_batch`),
/// separated from PostgreSQL for deterministic unit testing on both local and S3 stores.
pub async fn sweep_unreferenced_blobs(
    store: &dyn BlobStoreGc,
    referenced: &HashSet<BlobRef>,
    grace_period: Duration,
    now: SystemTime,
) -> Result<GcStats> {
    sweep_unreferenced_blobs_with_options(store, referenced, grace_period, now, false).await
}

/// Core paginated GC sweep logic with explicit `dry_run` mode and pagination loop guards.
pub async fn sweep_unreferenced_blobs_with_options(
    store: &dyn BlobStoreGc,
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
    store: &dyn BlobStoreGc,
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
            anyhow::bail!(
                "gc-blobs aborted pagination after exceeding safety cap of {max_pages} pages"
            );
        }

        let page = store
            .list_page(cursor.as_deref(), page_limit)
            .await
            .context("failed to enumerate blob page")?;

        let mut to_delete: Vec<BlobRef> = Vec::new();
        let mut sizes_by_ref: HashMap<BlobRef, u64> = HashMap::new();

        page.entries.into_iter().for_each(|entry| {
            stats.scanned += 1;
            if referenced.contains(&entry.blob_ref) {
                stats.referenced += 1;
                return;
            }
            // Strict timestamp safety (RFC 0008 Section 6.1): if modified_at > now (future timestamp or
            // invalid-timestamp sentinel), ALWAYS skip deletion even when grace_period == ZERO!
            let Ok(age) = now.duration_since(entry.modified_at) else {
                stats.skipped_grace += 1;
                return;
            };
            if age < grace_period {
                stats.skipped_grace += 1;
                return;
            }
            stats.eligible += 1;
            if dry_run {
                stats.would_delete += 1;
                stats.would_free_bytes = stats.would_free_bytes.saturating_add(entry.size_bytes);
            } else {
                sizes_by_ref.insert(entry.blob_ref.clone(), entry.size_bytes);
                to_delete.push(entry.blob_ref);
            }
        });

        if !dry_run && !to_delete.is_empty() {
            let batch = store
                .delete_batch(&to_delete)
                .await
                .context("failed deleting orphan blob batch")?;
            batch.deleted.into_iter().for_each(|deleted_ref| {
                stats.deleted += 1;
                if let Some(sz) = sizes_by_ref.get(&deleted_ref) {
                    stats.freed_bytes = stats.freed_bytes.saturating_add(*sz);
                }
            });
            batch.failed.into_iter().for_each(|(failed_ref, reason)| {
                stats.failed += 1;
                tracing::warn!(
                    blob_ref = %failed_ref,
                    reason = %reason,
                    "gc-blobs failed to delete orphan blob"
                );
            });
        }

        match page.next_cursor {
            Some(next) => {
                if next.is_empty()
                    || cursor.as_deref() == Some(next.as_str())
                    || !seen_cursors.insert(next.clone())
                {
                    anyhow::bail!(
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
    use myctx_blobs::BlobStore;
    use myctx_blobs::crypto::{GenKekEnvelope, encrypt_gen_kek_envelope};
    use myctx_blobs::mock_s3::MockS3Server;
    use myctx_blobs::s3_store::S3EncryptedBlobStore;
    use myctx_core::config::{
        DEFAULT_S3_CONNECT_TIMEOUT, DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
        DEFAULT_S3_PROVIDER_MAX_PART_BYTES, DEFAULT_S3_REQUEST_TIMEOUT, EncryptionMode,
        FilesConfig, GenerationConfig, RecipientPolicy, RuntimeSecrets, S3Credentials, S3SseMode,
        S3StoreConfig, StoreConfig, StoreEncryptionConfig,
    };
    use myctx_core::types::{
        BlobDeleteBatchResult, BlobError, BlobListEntry, BlobListPage, BoxFuture,
    };
    use myctx_types::{AgeRecipient, S3Bucket, S3Prefix, S3Region, StoreId, StoreName};
    use secrecy::SecretString;

    use super::*;

    fn test_s3_store_cfg(
        endpoint: String,
        bucket: &str,
        prefix: &str,
        store_id: StoreId,
        commitment: myctx_types::GenerationCommitment,
        recipient: AgeRecipient,
    ) -> Result<S3StoreConfig> {
        Ok(S3StoreConfig {
            endpoint: endpoint.parse()?,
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
            request_timeout: DEFAULT_S3_REQUEST_TIMEOUT,
            connect_timeout: DEFAULT_S3_CONNECT_TIMEOUT,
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

    #[tokio::test]
    async fn sweep_respects_references_and_grace_period() -> anyhow::Result<()> {
        let root = myctx_blobs::test_helpers::TestTempDir::uncreated("gc-test");
        let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;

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
        let store = S3EncryptedBlobStore::open(
            StoreName::try_new("myb2")?,
            store_cfg,
            &FilesConfig::try_default()?,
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
    async fn s3_gc_store_sweeps_without_identities_supports_dry_run_and_preserves_keys()
    -> anyhow::Result<()> {
        let mock = MockS3Server::start("gc-store-bucket").await?;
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
            "gc-store-bucket",
            "prod",
            store_id,
            commitment,
            recipient,
        )?;
        let creds = test_s3_creds();

        // Populate blobs using full S3EncryptedBlobStore, then drop it so GC uses S3EncryptedGcStore alone.
        let writer = S3EncryptedBlobStore::open(
            store_name.clone(),
            store_cfg.clone(),
            &FilesConfig::try_default()?,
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
            anyhow::bail!("expected StoreV1");
        };
        let BlobRef::StoreV1 {
            blob_id: fresh_id, ..
        } = fresh_orphan.blob_ref
        else {
            anyhow::bail!("expected StoreV1");
        };
        let BlobRef::StoreV1 {
            blob_id: skew_id, ..
        } = skew_orphan.blob_ref
        else {
            anyhow::bail!("expected StoreV1");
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

        // Open S3EncryptedGcStore with S3 credentials ONLY (no age private identities!).
        let gc_store = S3EncryptedGcStore::open(store_name, store_cfg, &creds)?;
        let mut referenced = HashSet::new();
        referenced.insert(referenced_blob.blob_ref.clone());

        // 1. dry_run == true: reports eligible / would_delete / would_free_bytes, deletes NOTHING.
        let dry_stats = sweep_unreferenced_blobs_with_options(
            &gc_store,
            &referenced,
            GC_GRACE_PERIOD,
            now,
            true,
        )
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
        let live_stats = sweep_unreferenced_blobs_with_options(
            &gc_store,
            &referenced,
            GC_GRACE_PERIOD,
            now,
            false,
        )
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

        let writer = S3EncryptedBlobStore::open(
            store_name.clone(),
            store_cfg.clone(),
            &FilesConfig::try_default()?,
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
            anyhow::bail!("expected StoreV1");
        };
        let BlobRef::StoreV1 {
            blob_id: err_id, ..
        } = err_orphan.blob_ref
        else {
            anyhow::bail!("expected StoreV1");
        };
        let ok_key = store_cfg.blob_object_key(ok_id);
        let err_key = store_cfg.blob_object_key(err_id);

        // Inject `<DeleteResult><Error>` for `err_key` only.
        mock.set_delete_error_keys([err_key.clone()]);

        let gc_store = S3EncryptedGcStore::open(store_name, store_cfg, &creds)?;
        let future_now = SystemTime::now() + GC_GRACE_PERIOD + Duration::from_secs(60);
        let stats = sweep_unreferenced_blobs_with_options(
            &gc_store,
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

    struct StubGcStore {
        cursors: Mutex<Vec<Option<String>>>,
        delete_calls: AtomicUsize,
    }

    impl StubGcStore {
        fn new(cursors: Vec<Option<String>>) -> Self {
            Self {
                cursors: Mutex::new(cursors),
                delete_calls: AtomicUsize::new(0),
            }
        }
    }

    impl BlobStoreGc for StubGcStore {
        fn list_page(
            &self,
            _cursor: Option<&str>,
            _limit: usize,
        ) -> BoxFuture<'_, Result<BlobListPage, BlobError>> {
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
                let store =
                    StoreName::try_new("myb2").map_err(|e| BlobError::Internal(e.into()))?;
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
        ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, BlobError>> {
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
        let stuck = StubGcStore::new(vec![Some("tok1".to_string()), Some("tok1".to_string())]);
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
        let cyclic = StubGcStore::new(vec![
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
        let empty = StubGcStore::new(vec![Some(String::new())]);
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
        let endless = StubGcStore::new(vec![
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

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "vault:read", "vault:write"]
required_scopes = ["context:read"]
"#;
        let secrets =
            RuntimeSecrets::empty_for_db_url("postgres://context:pw@127.0.0.1:5432/context");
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
            StoreConfig::S3Encrypted(Box::new(s3_a)),
        );
        config.files.stores.insert(
            StoreName::try_new("store_b")?,
            StoreConfig::S3Encrypted(Box::new(s3_b)),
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

    #[tokio::test]
    async fn sweep_skips_future_and_invalid_timestamps_even_at_zero_grace() -> Result<()> {
        struct FutureGcStore {
            entries: Vec<BlobListEntry>,
            deleted: Mutex<Vec<BlobRef>>,
        }

        impl BlobStoreGc for FutureGcStore {
            fn list_page(
                &self,
                cursor: Option<&str>,
                _limit: usize,
            ) -> BoxFuture<'_, Result<BlobListPage, BlobError>> {
                let entries = if cursor.is_none() {
                    self.entries.clone()
                } else {
                    Vec::new()
                };
                Box::pin(async move {
                    Ok(BlobListPage {
                        entries,
                        next_cursor: None,
                    })
                })
            }

            fn delete_batch(
                &self,
                blobs: &[BlobRef],
            ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, BlobError>> {
                let blobs = blobs.to_vec();
                Box::pin(async move {
                    if let Ok(mut guard) = self.deleted.lock() {
                        guard.extend(blobs.clone());
                    }
                    Ok(BlobDeleteBatchResult {
                        deleted: blobs,
                        failed: Vec::new(),
                    })
                })
            }
        }

        let store_name = StoreName::try_new("local_enc")?;
        let now = SystemTime::now();
        let future_ref = BlobRef::StoreV1 {
            store: store_name.clone(),
            blob_id: BlobId::now_v7(),
        };
        let invalid_ref = BlobRef::StoreV1 {
            store: store_name.clone(),
            blob_id: BlobId::now_v7(),
        };
        let past_ref = BlobRef::StoreV1 {
            store: store_name,
            blob_id: BlobId::now_v7(),
        };

        let gc_store = FutureGcStore {
            entries: vec![
                BlobListEntry {
                    blob_ref: future_ref.clone(),
                    key: "00/00/future".to_string(),
                    size_bytes: 100,
                    modified_at: now + Duration::from_secs(5),
                },
                BlobListEntry {
                    blob_ref: invalid_ref.clone(),
                    key: "00/00/invalid".to_string(),
                    size_bytes: 200,
                    modified_at: myctx_blobs::safe_fs::invalid_timestamp_sentinel(),
                },
                BlobListEntry {
                    blob_ref: past_ref.clone(),
                    key: "00/00/past".to_string(),
                    size_bytes: 300,
                    modified_at: now - Duration::from_secs(1),
                },
            ],
            deleted: Mutex::new(Vec::new()),
        };

        let stats = sweep_unreferenced_blobs_with_options(
            &gc_store,
            &HashSet::new(),
            Duration::ZERO,
            now,
            false,
        )
        .await?;

        assert_eq!(stats.scanned, 3);
        assert_eq!(stats.skipped_grace, 2);
        assert_eq!(stats.eligible, 1);
        assert_eq!(stats.deleted, 1);
        assert_eq!(stats.freed_bytes, 300);
        let deleted = gc_store
            .deleted
            .lock()
            .map_err(|_poisoned| anyhow::anyhow!("poisoned"))?
            .clone();
        assert_eq!(deleted, vec![past_ref]);
        Ok(())
    }

    #[tokio::test]
    async fn local_encrypted_gc_sweep_and_lock_serialization() -> Result<()> {
        let fx = myctx_blobs::test_helpers::TestLocalEncFixture::open_new(
            "gc-lenc",
            "local_enc",
            RecipientPolicy::PqRequired,
        )
        .await?;

        let kept = fx
            .store
            .put(Box::pin(Cursor::new(b"live-blob".to_vec())), 1024)
            .await?;
        let orphan = fx
            .store
            .put(Box::pin(Cursor::new(b"orphan-blob".to_vec())), 1024)
            .await?;

        // Identity-free GC handle opens with zero age identities
        let gc_store = LocalEncryptedGcStore::open(fx.store_name.clone(), fx.config.clone())?;

        // Concurrent writer holding shared lock blocks GC's exclusive lock until released
        let write_lock = fx.store.acquire_write_lock().await?;
        assert!(
            gc_store
                .acquire_exclusive_lock_with_timeout(Duration::from_millis(60))
                .await
                .is_err()
        );
        drop(write_lock);

        let gc_lock = gc_store.acquire_exclusive_lock().await?;
        let mut referenced = HashSet::new();
        referenced.insert(kept.blob_ref.clone());

        let future_now = SystemTime::now() + GC_GRACE_PERIOD + Duration::from_secs(60);
        let stats = sweep_unreferenced_blobs_with_options(
            &gc_store,
            &referenced,
            GC_GRACE_PERIOD,
            future_now,
            false,
        )
        .await?;
        assert_eq!(stats.scanned, 2);
        assert_eq!(stats.referenced, 1);
        assert_eq!(stats.deleted, 1);
        assert!(fx.store.stat(&kept.blob_ref).await?.is_some());
        assert!(fx.store.stat(&orphan.blob_ref).await?.is_none());
        // keys/gen-1.age MUST remain completely untouched
        assert!(fx.root.join("keys/gen-1.age").exists());

        drop(gc_lock);
        Ok(())
    }

    #[tokio::test]
    async fn gc_totals_include_tmp_orphan_deletion_failures() -> Result<()> {
        let store_name = StoreName::try_new("local_enc")?;
        let blob_stats = GcStats {
            scanned: 3,
            referenced: 2,
            deleted: 1,
            freed_bytes: 512,
            failed: 0,
            ..Default::default()
        };
        let tmp_stats = TmpSweepStats {
            scanned: 2,
            eligible: 2,
            failed: 2,
            ..Default::default()
        };

        let mut totals = GcStats::default();
        accumulate_store_gc_totals(&mut totals, &blob_stats, Some(tmp_stats));
        assert_eq!(
            totals.failed, 2,
            "report.totals.failed must include tmp_orphans.failed when blob failures == 0"
        );

        let report = GcBlobsReport {
            dry_run: false,
            grace_period_secs: 0,
            stores: vec![StoreGcReport::from_stats(
                store_name.clone(),
                StoreKind::LocalEncrypted,
                false,
                blob_stats,
                Some(tmp_stats),
            )],
            totals,
        };
        let json = serde_json::to_value(&report)?;
        assert_eq!(json["totals"]["failed"], 2);
        assert_eq!(json["stores"][0]["store_type"], "local_encrypted");
        assert_eq!(json["stores"][0]["tmp_orphans"]["failed"], 2);

        // End-to-end non-root filesystem test: read-only `.tmp/` causes unlink failure recorded
        // in `tmp_orphans.failed` and propagated into `totals.failed`.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

            let fx = myctx_blobs::test_helpers::TestLocalEncFixture::open_new(
                "gc-tmp-fail",
                "local_enc",
                RecipientPolicy::PqRequired,
            )
            .await?;

            if fs::metadata(&fx.root)?.uid() != 0 {
                let orphan_part = fx.root.join(".tmp/stuck.part");
                fs::write(&orphan_part, b"stuck-orphan-bytes")?;
                let gc_store =
                    LocalEncryptedGcStore::open(fx.store_name.clone(), fx.config.clone())?;
                let lock = gc_store.acquire_exclusive_lock().await?;

                // Make `.tmp/` read-only so unlink_child fails with EACCES.
                fs::set_permissions(fx.root.join(".tmp"), fs::Permissions::from_mode(0o500))?;
                let cutoff = SystemTime::now() + Duration::from_secs(7200);
                let live_tmp = gc_store
                    .sweep_tmp_orphans(&lock, Duration::from_secs(60), cutoff, false)
                    .await?;
                fs::set_permissions(fx.root.join(".tmp"), fs::Permissions::from_mode(0o700))?;

                assert_eq!(live_tmp.failed, 1);
                assert_eq!(live_tmp.deleted, 0);
                let mut live_totals = GcStats::default();
                accumulate_store_gc_totals(&mut live_totals, &GcStats::default(), Some(live_tmp));
                assert_eq!(live_totals.failed, 1);

                drop(lock);
            }
        }

        Ok(())
    }
}
