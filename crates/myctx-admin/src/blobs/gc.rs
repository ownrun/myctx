use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use myctx_blobs::{
    BlobStoreGc, LocalEncryptedGcStore, LocalPlaintextBlobStore, S3EncryptedGcStore, SweepStats,
    TmpSweepStats, refuse_overlapping_stores, sweep_unused,
};
use myctx_config::stores::s3_location;
use myctx_config::{Config, FilesConfig, StoreConfig};
use myctx_database::RowEntityUuid;
use myctx_database::options::DatabaseUrl;
use myctx_types::{BlobId, BlobRef, StoreId, StoreKind, StoreName};
use serde::Serialize;
use sqlx::Row as _;

use crate::blobs::verify::refuse_unknown_stores;
use crate::database::connect_same_version;
use crate::owner::OwnerTx;

/// Minimum age before an unreferenced orphan blob is eligible for deletion.
pub const GC_GRACE_PERIOD: Duration = Duration::from_secs(24 * 3600);

fn accumulate_store_gc_totals(
    totals: &mut SweepStats,
    stats: &SweepStats,
    tmp_orphans: Option<TmpSweepStats>,
) {
    totals.add(stats);
    if let Some(tmp) = tmp_orphans {
        totals.failed = totals.failed.saturating_add(tmp.failed);
    }
}

/// Compute the minimum safe orphan GC grace period (`max(24h, files.multipart_session_ttl)`).
///
/// Ensures GC cannot delete in-flight or recently completed multipart objects whose provider
/// `LastModified` timestamp reflects `CreateMultipartUpload` initiation time.
pub fn min_safe_gc_grace_period(files: &FilesConfig) -> Duration {
    GC_GRACE_PERIOD.max(files.multipart_session_ttl.into_inner())
}

/// Options governing offline orphan blob garbage collection ([`run_gc_blobs_with_options`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcBlobsOptions {
    /// Sweep only this named store when `Some`; when `None`, sweep all configured stores.
    pub store: Option<StoreName>,
    /// Explicitly sweep all configured stores (mutually exclusive with `store: Some(_)`).
    pub all_stores: bool,
    /// Optional override for minimum orphan age before deletion. When `None`, defaults to
    /// `max(24h, files.multipart_session_ttl)`.
    pub grace_period: Option<Duration>,
    /// Explicitly permit `grace_period < min_safe_gc_grace_period` (ONLY after quiescing live
    /// uploads, `migrate-blobs`, and `rotate-gen`).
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

impl GcBlobsOptions {
    /// Refuse what the settings do not allow. Returns the grace period and the stores to sweep.
    fn check(&self, files: &FilesConfig) -> Result<(Duration, Vec<StoreName>)> {
        if self.store.is_some() && self.all_stores {
            anyhow::bail!("gc-blobs options cannot specify both a single store and all_stores");
        }

        // Enforce safe minimum grace floor (`max(24h, multipart_session_ttl)`) unless explicitly overridden.
        let min_safe_grace = min_safe_gc_grace_period(files);
        let effective_grace = self.grace_period.unwrap_or(min_safe_grace);
        if effective_grace < min_safe_grace && !self.allow_short_grace {
            anyhow::bail!(
                "gc-blobs refused: requested grace period ({}s) is below the minimum safe grace floor \
                 ({}s = max(24h, files.multipart_session_ttl)); pass --allow-short-grace ONLY \
                 after quiescing live uploads, migrate-blobs, and rotate-gen",
                effective_grace.as_secs(),
                min_safe_grace.as_secs()
            );
        }

        // Stage 1: Validate physical namespace ownership across ALL configured stores.
        files
            .validate_store_namespaces()
            .context("gc-blobs refused: invalid or overlapping store namespaces")?;

        // Resolve target stores in deterministic ascending `StoreName` order (BTreeMap keys).
        let target_stores = match &self.store {
            Some(name) => {
                if !files.stores.contains_key(name) {
                    anyhow::bail!(
                        "gc-blobs target store {:?} is not configured in [files.stores]",
                        name.as_str()
                    );
                }
                vec![name.clone()]
            }
            None => files.stores.keys().cloned().collect(),
        };
        Ok((effective_grace, target_stores))
    }
}

/// Per-store orphan garbage collection report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoreGcReport {
    pub store: StoreName,
    pub store_type: StoreKind,
    pub dry_run: bool,
    #[serde(flatten)]
    /// `failed` is one more if the store could not be cleaned completely.
    pub stats: SweepStats,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tmp_orphans: Option<TmpSweepStats>,
}

/// Aggregate report across all swept stores returned by [`run_gc_blobs_with_options`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GcBlobsReport {
    pub dry_run: bool,
    pub grace_period_secs: u64,
    pub stores: Vec<StoreGcReport>,
    pub totals: SweepStats,
}

/// Offline orphan blob garbage collector (`myctx gc-blobs`) using default options
/// (all configured stores, the default grace period, live deletion).
///
/// Delegates to [`run_gc_blobs_with_options`].
pub async fn run_gc_blobs(config: &Config, db_url: &DatabaseUrl) -> Result<SweepStats> {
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

/// A clean-up whose settings are right and whose stores are open. Nothing is deleted yet.
pub(crate) struct OpenedGc {
    files: FilesConfig,
    opts: GcBlobsOptions,
    effective_grace: Duration,
    stores: Vec<(StoreName, PreparedGcStore)>,
}

impl OpenedGc {
    pub(crate) fn open(files: &FilesConfig, opts: GcBlobsOptions) -> Result<Self> {
        let (effective_grace, target_stores) = opts.check(files)?;

        // 1. Prepare ALL targeted least-privilege GC handles BEFORE connecting to PostgreSQL.
        let prepared = target_stores
            .iter()
            .map(|store_name| {
                let Some(store_cfg) = files.stores.get(store_name) else {
                    anyhow::bail!("gc-blobs target store {store_name:?} not found in config");
                };
                let gc_store = match store_cfg {
                    StoreConfig::LocalPlaintext(local_cfg) => {
                        let local = if opts.dry_run {
                            LocalPlaintextBlobStore::open_read_only(local_cfg.blob_dir.clone())
                        } else {
                            LocalPlaintextBlobStore::open_existing(local_cfg.blob_dir.clone())
                        }
                        .with_context(|| {
                            format!(
                                "gc-blobs failed opening unencrypted local store {store_name:?} at {}",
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
                            &enc_cfg.blob_dir,
                            enc_cfg.encryption.require_store_id()?,
                        )
                        .with_context(|| {
                            format!(
                                "gc-blobs failed opening local encrypted GC handle for {store_name:?}"
                            )
                        })?;
                        PreparedGcStore::LocalEncrypted(Box::new(gc_store))
                    }
                    StoreConfig::S3Encrypted(s3_cfg) => {
                        // S3EncryptedGcStore requires ONLY S3 credentials -- zero `age` private decryption identities.
                        let gc_store = S3EncryptedGcStore::open(
                            store_name.clone(),
                            s3_location(s3_cfg),
                            &s3_cfg.credentials,
                        )
                        .with_context(|| {
                            format!("gc-blobs failed initializing S3 GC handle for {store_name:?}")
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
            let all_local_roots: Vec<(StoreName, PathBuf)> = files
                .local_stores()
                .map(|(name, path, _)| (name.clone(), path.to_path_buf()))
                .collect();
            refuse_overlapping_stores(&all_local_roots)
                .context("gc-blobs refused: Stage 2 local directory overlap detected")?;
        }

        Ok(Self {
            files: files.clone(),
            opts,
            effective_grace,
            stores: prepared,
        })
    }

    pub(crate) async fn run(self, db_url: &DatabaseUrl) -> Result<GcBlobsReport> {
        let Self {
            files,
            opts,
            effective_grace,
            stores,
        } = self;
        // 2. Capture `cutoff_now` BEFORE opening the PostgreSQL `REPEATABLE READ READ ONLY` snapshot.
        let cutoff_now = SystemTime::now();

        // 3. Strict RLS data-loss guard + single atomic MVCC snapshot of live references.
        let pool = connect_same_version(db_url).await?;

        let snapshot_res: Result<HashMap<StoreName, HashSet<BlobRef>>> = async {
            if !opts.dry_run {
                sqlx::query(
                    "DELETE FROM context.blobs b
                     WHERE NOT EXISTS (SELECT FROM context.record_versions f WHERE f.checksum = b.sha256)",
                )
                .execute(&pool)
                .await
                .context("gc-blobs failed removing contents that no file uses")?;
            }

            // Load ALL live references and global store safety checks in ONE atomic MVCC snapshot so a
            // concurrent publish can never slip between `context.blobs` and `mcp.blob_uploads`.
            let mut tx = OwnerTx::begin(&pool)
                .await
                .context("gc-blobs failed starting PostgreSQL snapshot transaction")?;
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(&mut *tx)
                .await
                .context("gc-blobs failed setting REPEATABLE READ READ ONLY isolation")?;

            validate_referenced_stores_against_config(&mut tx, &files).await?;

            let mut live_refs_by_store: HashMap<StoreName, HashSet<BlobRef>> =
                HashMap::with_capacity(stores.len());
            for store_name in stores.iter().map(|(name, _)| name) {
                let Some(store_cfg) = files.stores.get(store_name) else {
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

        // 4. Sweep unreferenced blobs (and `.tmp/*.part` orphans on `LocalEncrypted`).
        let mut store_reports = Vec::with_capacity(stores.len());
        let mut totals = SweepStats::default();

        for (store_name, gc_store) in stores {
            let store_type = gc_store.store_type();
            let referenced = live_refs_by_store.remove(&store_name).unwrap_or_default();
            // Outside of what can fail, so that the report also has what was deleted before.
            let mut stats = SweepStats::default();
            let mut tmp_orphans = None;
            let swept = async {
                sweep_unused(
                    gc_store.as_gc(),
                    &referenced,
                    effective_grace,
                    cutoff_now,
                    opts.dry_run,
                    &mut stats,
                )
                .await?;
                if let PreparedGcStore::LocalEncrypted(local_enc) = &gc_store {
                    tmp_orphans = Some(
                        local_enc
                            .sweep_tmp_orphans(effective_grace, cutoff_now, opts.dry_run)
                            .await
                            .context("cannot clean .tmp")?,
                    );
                }
                anyhow::Ok(())
            }
            .await;
            if let Err(error) = swept {
                stats.failed += 1;
                tracing::error!(
                    store = %store_name,
                    error = %format_args!("{error:#}"),
                    "gc-blobs could not clean this store completely and goes on with the others"
                );
            }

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
                "gc-blobs store sweep ended"
            );

            accumulate_store_gc_totals(&mut totals, &stats, tmp_orphans);
            store_reports.push(StoreGcReport {
                store: store_name,
                store_type,
                dry_run: opts.dry_run,
                stats,
                tmp_orphans,
            });
        }

        Ok(GcBlobsReport {
            dry_run: opts.dry_run,
            grace_period_secs: effective_grace.as_secs(),
            stores: store_reports,
            totals,
        })
    }
}

/// Offline orphan blob garbage collector supporting `LocalPlaintext`, `LocalEncrypted`, and
/// `S3Encrypted` stores.
///
/// **Safety invariants:**
/// 1. Validates `grace_period >= max(24h, files.multipart_session_ttl)` unless
///    `allow_short_grace == true`, and validates non-overlapping store namespaces (Stage 1 + Stage 2
///    dirfd overlap checks) before touching DB or deleting objects.
/// 2. Opens all targeted GC handles BEFORE connecting to PostgreSQL (validating
///    `.myctx-store` `store_id` AND strict `initial_store_name == configured store_name` on
///    every `LocalEncrypted` store, with zero `age` private identities required).
/// 3. Captures `cutoff_now` BEFORE opening the single `REPEATABLE READ READ ONLY` PostgreSQL
///    snapshot transaction (asserting `current_user == "myctx_owner"`).
/// 4. Fails closed if any `context.blobs` `store:*` URI or non-terminal `mcp.blob_uploads` row is
///    unparseable, references an unconfigured store name, or has a mismatched `store_id`.
/// 5. Sweeps unreferenced blobs (and `.tmp/*.part` orphans on `LocalEncrypted` stores), strictly
///    skipping invalid or future timestamps even at zero grace.
pub async fn run_gc_blobs_with_options(
    config: &Config,
    db_url: &DatabaseUrl,
    opts: GcBlobsOptions,
) -> Result<GcBlobsReport> {
    OpenedGc::open(&config.files, opts)?.run(db_url).await
}

/// Global fail-closed safety guard executed inside the `REPEATABLE READ READ ONLY` snapshot tx:
/// 1. Every `store:*` URI in `context.blobs` must parse cleanly and name
///    an encrypted store (`LocalEncrypted` or `S3Encrypted`) configured in `config.files.stores`.
/// 2. Every non-terminal `mcp.blob_uploads` row must name a configured encrypted store AND match
///    that store's configured immutable `store_id`.
async fn validate_referenced_stores_against_config(
    tx: &mut OwnerTx,
    files: &FilesConfig,
) -> Result<()> {
    refuse_unknown_stores(&mut **tx, files).await?;

    let upload_stores = sqlx::query(
        "SELECT DISTINCT store_name, store_id
         FROM mcp.blob_uploads
         WHERE status NOT IN ('published', 'aborted')",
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
        let Some(enc_cfg) = files.encrypted_store(&parsed_name) else {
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

async fn load_local_live_references(tx: &mut OwnerTx) -> Result<HashSet<BlobRef>> {
    // Active and archived files both keep their contents.
    let uris: Vec<String> = sqlx::query_scalar(
        "SELECT uri FROM context.blobs b WHERE starts_with(uri, 'blob:sha256/')
           AND EXISTS (SELECT FROM context.record_versions f WHERE f.checksum = b.sha256)",
    )
    .fetch_all(&mut **tx)
    .await
    .context("gc-blobs failed querying local context.blobs uri")?;

    uris.iter()
        .map(|uri| match BlobRef::parse_uri(uri) {
            Some(blob_ref @ BlobRef::LocalSha256(_)) => Ok(blob_ref),
            _ => {
                anyhow::bail!(
                    "gc-blobs encountered invalid local uri {uri:?} in context.blobs; \
                     refusing to sweep to prevent data loss"
                );
            }
        })
        .collect()
}

async fn load_encrypted_store_live_references(
    tx: &mut OwnerTx,
    store_name: &StoreName,
    expected_store_id: StoreId,
) -> Result<HashSet<BlobRef>> {
    let uri_prefix = format!("store:{store_name}/v1/");

    // 1. ALL non-terminal mcp.blob_uploads rows so in-flight or awaiting-reconciliation uploads
    //    are NEVER reaped (queried inside the same REPEATABLE READ READ ONLY snapshot as context.blobs).
    let upload_rows = sqlx::query(
        "SELECT DISTINCT blob_id, store_id
         FROM mcp.blob_uploads
         WHERE store_name = $1
           AND status NOT IN ('published', 'aborted')",
    )
    .bind(store_name.as_str())
    .fetch_all(&mut **tx)
    .await
    .with_context(|| {
        format!(
            "gc-blobs failed querying non-terminal mcp.blob_uploads for S3 store {store_name:?}"
        )
    })?;

    // 2. The contents of all files (active and archived) in this store.
    let uris: Vec<String> = sqlx::query_scalar(
        "SELECT uri FROM context.blobs b WHERE starts_with(uri, $1)
           AND EXISTS (SELECT FROM context.record_versions f WHERE f.checksum = b.sha256)",
    )
    .bind(&uri_prefix)
    .fetch_all(&mut **tx)
    .await
    .with_context(|| {
        format!("gc-blobs failed querying context.blobs uri for S3 store {store_name:?}")
    })?;

    let committed = uris.iter().map(|uri| match BlobRef::parse_uri(uri) {
        Some(BlobRef::StoreV1 { store, blob_id }) if &store == store_name => {
            Ok(BlobRef::StoreV1 { store, blob_id })
        }
        _ => {
            anyhow::bail!(
                "gc-blobs encountered invalid S3 uri {uri:?} for store {store_name:?} \
                     in context.blobs; refusing to sweep to prevent data loss"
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

#[cfg(test)]
mod tests {
    use std::fs;

    use myctx_age_keys::AgeRecipient;
    use myctx_blobs::options::RecipientPolicy;
    use myctx_config::{RuntimeSecrets, StoreConfig};
    use myctx_types::{GenerationCommitment, StoreId, StoreName};

    use super::*;
    use crate::blobs::tests::test_s3_store_cfg;

    #[tokio::test]
    async fn run_gc_blobs_with_options_validates_flags_store_name_and_overlapping_namespaces()
    -> anyhow::Result<()> {
        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let store_id_a = StoreId::now_v7();
        let store_id_b = StoreId::now_v7();
        let comm_a = GenerationCommitment::try_from_bytes([0xA1; 32])?;
        let comm_b = GenerationCommitment::try_from_bytes([0xB2; 32])?;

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
        let secrets = RuntimeSecrets::default();
        let mut config = Config::from_toml_and_secrets(toml, secrets)?;

        // 1. Conflicting options: store = Some(...) AND all_stores = true
        let err = run_gc_blobs_with_options(
            &config,
            &DatabaseUrl::try_new("postgres://myctx_owner:pw@127.0.0.1:1/context".into())?,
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
            &DatabaseUrl::try_new("postgres://myctx_owner:pw@127.0.0.1:1/context".into())?,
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
            &DatabaseUrl::try_new("postgres://myctx_owner:pw@127.0.0.1:1/context".into())?,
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
            &DatabaseUrl::try_new("postgres://myctx_owner:pw@127.0.0.1:1/context".into())?,
            GcBlobsOptions::default(),
        )
        .await
        .err()
        .context("overlapping S3 namespaces must fail")?;
        assert!(err.to_string().contains("overlapping"));
        Ok(())
    }

    #[tokio::test]
    async fn gc_totals_include_tmp_orphan_deletion_failures() -> Result<()> {
        let store_name = StoreName::try_new("local_enc")?;
        let blob_stats = SweepStats {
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

        let mut totals = SweepStats::default();
        accumulate_store_gc_totals(&mut totals, &blob_stats, Some(tmp_stats));
        assert_eq!(
            totals.failed, 2,
            "report.totals.failed must include tmp_orphans.failed when blob failures == 0"
        );

        let report = GcBlobsReport {
            dry_run: false,
            grace_period_secs: 0,
            stores: vec![StoreGcReport {
                store: store_name.clone(),
                store_type: StoreKind::LocalEncrypted,
                dry_run: false,
                stats: blob_stats,
                tmp_orphans: Some(tmp_stats),
            }],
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

            let fx = myctx_test_stores::TestLocalEncFixture::open_new(
                "gc-tmp-fail",
                "local_enc",
                RecipientPolicy::PqRequired,
            )
            .await?;

            if fs::metadata(&fx.root)?.uid() != 0 {
                let orphan_part = fx.root.join(".tmp/stuck.part");
                fs::write(&orphan_part, b"stuck-orphan-bytes")?;
                let gc_store =
                    LocalEncryptedGcStore::open(fx.store_name.clone(), &fx.root, fx.store_id)?;

                // Make `.tmp/` read-only so unlink_child fails with EACCES.
                fs::set_permissions(fx.root.join(".tmp"), fs::Permissions::from_mode(0o500))?;
                let cutoff = SystemTime::now() + Duration::from_secs(7200);
                let live_tmp = gc_store
                    .sweep_tmp_orphans(Duration::from_secs(60), cutoff, false)
                    .await?;
                fs::set_permissions(fx.root.join(".tmp"), fs::Permissions::from_mode(0o700))?;

                assert_eq!(live_tmp.failed, 1);
                assert_eq!(live_tmp.deleted, 0);
                let mut live_totals = SweepStats::default();
                accumulate_store_gc_totals(
                    &mut live_totals,
                    &SweepStats::default(),
                    Some(live_tmp),
                );
                assert_eq!(live_totals.failed, 1);
            }
        }

        Ok(())
    }
}
