use std::io::Cursor;

use anyhow::{Context as _, Result};
use clap::Args;
use futures_util::stream::{self, StreamExt as _};
use myctx_blobs::blob_store::{BlobRangeStream, BlobStore as _, encode_hex_lower};
use myctx_blobs::registry::StoreRegistry;
use myctx_config::options::stores::registry_options;
use myctx_config::{Config, StoreConfig};
use myctx_types::{BlobPutResult, BlobRef, StoreName};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use subtle::ConstantTimeEq as _;
use tokio::io::AsyncReadExt as _;

use crate::database::{DatabaseUrlArg, connect_same_version, resolve_owner_database_url};
use crate::owner::{assert_owner, begin_owner_tx};

/// Default bounded row concurrency for `migrate-blobs`.
pub const DEFAULT_MIGRATE_CONCURRENCY: usize = 4;

/// Maximum permitted row concurrency for `migrate-blobs`.
pub const MAX_MIGRATE_CONCURRENCY: usize = 16;

/// `--from` name of the contents that older versions kept in the database.
const DATABASE: &str = "database";

/// Options controlling optional crash-resumable blob migration ([`run_migrate_blobs`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrateBlobsOptions {
    pub from_store: StoreName,
    pub to_store: StoreName,
    pub dry_run: bool,
    /// Optional explicit readback verification override:
    /// - `None`: defaults to `true` for plaintext (`LocalPlaintext`) -> encrypted migrations AND for
    ///   encrypted -> plaintext (`LocalPlaintext`) rollbacks (verifying CAS destination content), and
    ///   `false` for encrypted -> encrypted migrations.
    /// - `Some(true)`: force full destination readback verification (`--verify`).
    /// - `Some(false)`: explicitly disable readback verification (`--no-verify`).
    pub verify: Option<bool>,
    pub concurrency: usize,
}

impl MigrateBlobsOptions {
    pub fn new(from_store: StoreName, to_store: StoreName) -> Self {
        Self {
            from_store,
            to_store,
            dry_run: false,
            verify: None,
            concurrency: DEFAULT_MIGRATE_CONCURRENCY,
        }
    }

    /// Resolve the effective verification flag for the given `(from_cfg, to_cfg)` store pair.
    pub fn resolve_verify(&self, from_cfg: &StoreConfig, to_cfg: &StoreConfig) -> bool {
        match self.verify {
            Some(explicit) => explicit,
            None => {
                (from_cfg.uses_legacy_cas() && to_cfg.encryption().is_some())
                    || to_cfg.uses_legacy_cas()
            }
        }
    }
}

/// Open a [`StoreRegistry`] configured for [`run_migrate_blobs`], opening `LocalPlaintext`
/// stores read-only via [`myctx_blobs::LocalPlaintextBlobStore::open_readonly`] during `--dry-run` or when
/// `LocalPlaintext` is only read (source or unrelated store).
pub async fn open_registry_for_migrate_blobs(
    config: &Config,
    opts: &MigrateBlobsOptions,
) -> Result<StoreRegistry> {
    StoreRegistry::open_for_migration(
        config.files.default_store.clone(),
        registry_options(config)?,
        &opts.to_store,
        opts.dry_run,
    )
    .await
}

/// Per-file failure captured during [`run_migrate_blobs`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MigrateBlobFailure {
    pub sha256: String,
    /// Empty for contents in the database.
    pub uri: String,
    pub error: String,
}

/// Summary report returned by [`run_migrate_blobs`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MigrateBlobsReport {
    pub from_store: StoreName,
    pub to_store: StoreName,
    pub dry_run: bool,
    pub verified: bool,
    pub total_candidates: u64,
    pub migrated: u64,
    pub skipped_already_migrated: u64,
    pub failed: u64,
    pub bytes_copied: u64,
    pub failures: Vec<MigrateBlobFailure>,
}

#[derive(sqlx::FromRow)]
struct Candidate {
    sha256: String,
    /// `None` for contents in the database.
    uri: Option<String>,
    size_bytes: Option<i64>,
}

/// Copy one blob from `src_ref` to `to_store`, verifying plaintext size, SHA-256 checksum,
/// and (when `verify == true`) performing a full destination readback verification.
///
/// Always writes a fresh object for S3 destinations (fresh `BlobId` + fresh `per_blob_dek`),
/// preserving the zero cross-user deduplication invariant. Never deletes the source blob.
pub async fn copy_and_verify_single_blob(
    registry: &StoreRegistry,
    src_ref: &BlobRef,
    to_store: &StoreName,
    expected_size: Option<u64>,
    expected_sha256: Option<&str>,
    verify: bool,
) -> Result<BlobPutResult> {
    let stream = registry
        .open_range(src_ref, 0, None, expected_size, expected_sha256)
        .await
        .with_context(|| format!("failed opening source blob {src_ref}"))?;

    if let Some(exp_size) = expected_size
        && stream.total_size != exp_size
    {
        anyhow::bail!(
            "source blob {src_ref} size {} does not match expected size {exp_size}",
            stream.total_size
        );
    }

    write_and_verify(
        registry,
        stream,
        to_store,
        expected_size,
        expected_sha256,
        verify,
    )
    .await
}

async fn write_and_verify(
    registry: &StoreRegistry,
    stream: BlobRangeStream,
    to_store: &StoreName,
    expected_size: Option<u64>,
    expected_sha256: Option<&str>,
    verify: bool,
) -> Result<BlobPutResult> {
    let put = registry
        .put_to_store(to_store, stream.reader, stream.total_size)
        .await
        .with_context(|| {
            format!("failed writing migrated blob to destination store {to_store:?}")
        })?;

    if put.size_bytes != stream.total_size {
        anyhow::bail!(
            "migrated blob size {} does not match source plaintext length {}",
            put.size_bytes,
            stream.total_size
        );
    }
    if let Some(exp_size) = expected_size
        && put.size_bytes != exp_size
    {
        anyhow::bail!(
            "migrated blob size {} does not match context.blobs.size_bytes {exp_size}",
            put.size_bytes
        );
    }
    if let Some(exp_sha) = expected_sha256
        && !bool::from(put.sha256_hex.as_bytes().ct_eq(exp_sha.as_bytes()))
    {
        anyhow::bail!(
            "migrated blob SHA-256 ({}) does not match expected checksum ({exp_sha})",
            put.sha256_hex
        );
    }

    if verify {
        verify_destination_blob(registry, &put).await?;
    }

    Ok(put)
}

async fn verify_destination_blob(registry: &StoreRegistry, put: &BlobPutResult) -> Result<()> {
    match &put.blob_ref {
        BlobRef::StoreV1 { store, blob_id } => {
            let encrypted = registry.encrypted_store(store).with_context(|| {
                format!(
                    "destination encrypted store {store:?} not registered for readback verification"
                )
            })?;
            let report = encrypted
                .verify_blob(*blob_id, Some(put.size_bytes), Some(&put.sha256_hex), false)
                .await
                .with_context(|| {
                    format!(
                        "encrypted readback verification failed for newly migrated blob {}",
                        put.blob_ref
                    )
                })?;
            if !report.full_payload_verified
                || report.plaintext_len != put.size_bytes
                || !bool::from(
                    report
                        .plaintext_sha256_hex
                        .as_bytes()
                        .ct_eq(put.sha256_hex.as_bytes()),
                )
            {
                anyhow::bail!(
                    "encrypted readback verification mismatch for newly migrated blob {}",
                    put.blob_ref
                );
            }
        }
        BlobRef::LocalSha256(_) => {
            let mut stream = registry
                .open_range(
                    &put.blob_ref,
                    0,
                    None,
                    Some(put.size_bytes),
                    Some(&put.sha256_hex),
                )
                .await
                .with_context(|| {
                    format!(
                        "local readback open failed for newly migrated blob {}",
                        put.blob_ref
                    )
                })?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; 64 * 1024];
            let mut total_read = 0u64;
            loop {
                let n = stream.reader.read(&mut buf).await.with_context(|| {
                    format!(
                        "local readback read failed for newly migrated blob {}",
                        put.blob_ref
                    )
                })?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                total_read = total_read.saturating_add(n as u64);
            }
            if total_read != put.size_bytes {
                anyhow::bail!(
                    "local readback length mismatch for {}: read {total_read} B, expected {} B",
                    put.blob_ref,
                    put.size_bytes
                );
            }
            let readback_hex = encode_hex_lower(&hasher.finalize());
            if !bool::from(readback_hex.as_bytes().ct_eq(put.sha256_hex.as_bytes())) {
                anyhow::bail!(
                    "local readback SHA-256 mismatch for {}: got {readback_hex}, expected {}",
                    put.blob_ref,
                    put.sha256_hex
                );
            }
        }
    }
    Ok(())
}

enum RowMigrateOutcome {
    Migrated { bytes_copied: u64 },
    SkippedAlreadyMigrated,
    Failed(MigrateBlobFailure),
}

/// Optional crash-resumable batch blob copier (`local -> s3`, `s3 -> s3`, `s3 -> local`),
/// implementing RFC 0006 Section 7.3.
///
/// **Safety invariants:**
/// 1. Asserts PostgreSQL `current_user == "context"` (table owner) before querying or writing.
/// 2. Rejects `from_store == to_store`, missing stores, and `legacy-read-only` S3 destinations.
/// 3. Copies each `context.blobs` row once, with bounded concurrency. The files that share these
///    contents do not change.
/// 4. Never deletes source blobs during migration (crash-resumable and reversible).
pub async fn run_migrate_blobs(
    registry: &StoreRegistry,
    config: &Config,
    pool: &PgPool,
    opts: MigrateBlobsOptions,
) -> Result<MigrateBlobsReport> {
    if opts.concurrency == 0 || opts.concurrency > MAX_MIGRATE_CONCURRENCY {
        anyhow::bail!(
            "migrate-blobs concurrency ({}) must be between 1 and {MAX_MIGRATE_CONCURRENCY}",
            opts.concurrency
        );
    }
    if opts.from_store == opts.to_store {
        anyhow::bail!(
            "migrate-blobs --from and --to must name distinct stores (both were {:?})",
            opts.from_store
        );
    }

    // Older versions kept small files in the database. A store may also have this name.
    let from_cfg = config.files.store(&opts.from_store);
    if from_cfg.is_none() && opts.from_store.as_str() != DATABASE {
        anyhow::bail!(
            "migrate-blobs source store {:?} is not configured in [files.stores]",
            opts.from_store
        );
    }
    let to_cfg = config.files.store(&opts.to_store).with_context(|| {
        format!(
            "migrate-blobs destination store {:?} is not configured in [files.stores]",
            opts.to_store
        )
    })?;

    if from_cfg.is_some() && !registry.contains_store(&opts.from_store) {
        anyhow::bail!(
            "migrate-blobs source store {:?} is not open in StoreRegistry",
            opts.from_store
        );
    }
    if !registry.contains_store(&opts.to_store) {
        anyhow::bail!(
            "migrate-blobs destination store {:?} is not open in StoreRegistry",
            opts.to_store
        );
    }

    let to_uses_cas = to_cfg.uses_legacy_cas();
    if from_cfg.is_some_and(|c| c.uses_legacy_cas() != registry.uses_legacy_cas(&opts.from_store)) {
        anyhow::bail!(
            "migrate-blobs source store {:?} type mismatch between config and StoreRegistry",
            opts.from_store
        );
    }
    if to_uses_cas != registry.uses_legacy_cas(&opts.to_store) {
        anyhow::bail!(
            "migrate-blobs destination store {:?} type mismatch between config and StoreRegistry",
            opts.to_store
        );
    }

    if !to_cfg.is_writable() {
        anyhow::bail!(
            "migrate-blobs destination store {:?} has recipient_policy = \"legacy-read-only\" and cannot accept writes",
            opts.to_store
        );
    }
    // Verify destination handle is writable in registry when performing a live migration
    // (dry-run registries intentionally open LocalPlaintext handles read-only to guarantee zero mutation).
    if !opts.dry_run {
        let _ = registry
            .open_store_for_write(&opts.to_store)
            .with_context(|| {
                format!(
                    "migrate-blobs destination store {:?} is not writable",
                    opts.to_store
                )
            })?;
    }

    // Strict RLS data-loss guard: must run as table owner `context`.
    assert_owner(pool).await?;

    let uri_prefix = from_cfg.map(|cfg| {
        if cfg.uses_legacy_cas() {
            "blob:sha256/".to_string()
        } else {
            format!("store:{}/v1/", opts.from_store)
        }
    });
    let candidates: Vec<Candidate> = sqlx::query_as(
        "SELECT sha256, uri, size_bytes FROM context.blobs
         WHERE CASE WHEN $1::text IS NULL THEN uri IS NULL ELSE starts_with(uri, $1) END
         ORDER BY created_at, sha256",
    )
    .bind(&uri_prefix)
    .fetch_all(pool)
    .await
    .context("migrate-blobs failed querying context.blobs")?;

    let total_candidates = candidates.len() as u64;
    let verify = match from_cfg {
        Some(cfg) => opts.resolve_verify(cfg, to_cfg),
        None => opts.verify.unwrap_or(true),
    };
    if opts.dry_run {
        return Ok(MigrateBlobsReport {
            from_store: opts.from_store,
            to_store: opts.to_store,
            dry_run: true,
            verified: false,
            total_candidates,
            migrated: 0,
            skipped_already_migrated: 0,
            failed: 0,
            bytes_copied: 0,
            failures: Vec::new(),
        });
    }

    let to_store = opts.to_store.clone();

    let outcomes: Vec<RowMigrateOutcome> = stream::iter(candidates)
        .map(|row| migrate_one_row(registry, pool, row, &to_store, verify))
        .buffer_unordered(opts.concurrency)
        .collect()
        .await;

    record_file_sizes(pool).await?;

    let mut migrated = 0u64;
    let mut skipped_already_migrated = 0u64;
    let mut failed = 0u64;
    let mut bytes_copied = 0u64;
    let mut failures = Vec::new();

    outcomes.into_iter().for_each(|outcome| match outcome {
        RowMigrateOutcome::Migrated { bytes_copied: n } => {
            migrated += 1;
            bytes_copied = bytes_copied.saturating_add(n);
        }
        RowMigrateOutcome::SkippedAlreadyMigrated => {
            skipped_already_migrated += 1;
        }
        RowMigrateOutcome::Failed(failure) => {
            failed += 1;
            failures.push(failure);
        }
    });
    failures.sort_by(|a, b| a.sha256.cmp(&b.sha256));

    tracing::info!(
        from_store = %opts.from_store,
        to_store = %opts.to_store,
        verified = verify,
        total_candidates,
        migrated,
        skipped_already_migrated,
        failed,
        bytes_copied,
        "migrate-blobs completed"
    );

    Ok(MigrateBlobsReport {
        from_store: opts.from_store,
        to_store: opts.to_store,
        dry_run: false,
        verified: verify,
        total_candidates,
        migrated,
        skipped_already_migrated,
        failed,
        bytes_copied,
        failures,
    })
}

/// Give files without a known size the size that a copy has just found. This also counts them
/// against the quota.
pub(crate) async fn record_file_sizes(pool: &PgPool) -> Result<()> {
    let context = "failed recording file sizes in context.record_versions";
    let mut tx = begin_owner_tx(pool, "Recorded the size of the stored contents")
        .await
        .context(context)?;
    sqlx::query(
        "UPDATE context.record_versions f SET size_bytes = b.size_bytes FROM context.blobs b
         WHERE b.sha256 = f.checksum AND f.size_bytes IS NULL AND b.size_bytes IS NOT NULL",
    )
    .execute(&mut *tx)
    .await
    .context(context)?;
    tx.commit().await.context(context)
}

async fn migrate_one_row(
    registry: &StoreRegistry,
    pool: &PgPool,
    row: Candidate,
    to_store: &StoreName,
    verify: bool,
) -> RowMigrateOutcome {
    match migrate_one_row_inner(registry, pool, &row, to_store, verify).await {
        Ok(outcome) => outcome,
        Err(err) => {
            tracing::warn!(sha256 = %row.sha256, uri = ?row.uri, error = %err, "migrate-blobs failed");
            RowMigrateOutcome::Failed(MigrateBlobFailure {
                sha256: row.sha256,
                uri: row.uri.unwrap_or_default(),
                error: format!("{err:#}"),
            })
        }
    }
}

async fn migrate_one_row_inner(
    registry: &StoreRegistry,
    pool: &PgPool,
    row: &Candidate,
    to_store: &StoreName,
    verify: bool,
) -> Result<RowMigrateOutcome> {
    let size = row.size_bytes.map(u64::try_from).transpose()?;

    let put = if let Some(uri) = &row.uri {
        let source = BlobRef::parse(uri).with_context(|| format!("invalid address {uri:?}"))?;
        copy_and_verify_single_blob(registry, &source, to_store, size, Some(&row.sha256), verify)
            .await?
    } else {
        let data: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT data FROM context.blobs WHERE sha256 = $1")
                .bind(&row.sha256)
                .fetch_one(pool)
                .await
                .context("failed reading contents from the database")?;
        let Some(data) = data else {
            return Ok(RowMigrateOutcome::SkippedAlreadyMigrated);
        };
        let len = data.len() as u64;
        let stream = BlobRangeStream {
            reader: Box::pin(Cursor::new(data)),
            total_size: len,
            start: 0,
            end_inclusive: len.saturating_sub(1),
            content_length: len,
        };
        write_and_verify(registry, stream, to_store, size, Some(&row.sha256), verify).await?
    };

    // A newer upload of the same contents may have moved them already.
    let res = sqlx::query(
        "UPDATE context.blobs SET uri = $1, size_bytes = $2, data = NULL
         WHERE sha256 = $3 AND uri IS NOT DISTINCT FROM $4",
    )
    .bind(put.blob_ref.to_uri())
    .bind(i64::try_from(put.size_bytes)?)
    .bind(&row.sha256)
    .bind(&row.uri)
    .execute(pool)
    .await
    .context("failed updating context.blobs")?;

    if res.rows_affected() == 0 {
        Ok(RowMigrateOutcome::SkippedAlreadyMigrated)
    } else {
        Ok(RowMigrateOutcome::Migrated {
            bytes_copied: put.size_bytes,
        })
    }
}

#[derive(Args)]
pub struct MigrateBlobsArgs {
    /// Source configured store name (e.g. `local`, `local_enc`, `myb2`, `my_r2`), or `database` for small files that older versions kept in PostgreSQL
    #[arg(long)]
    from: String,
    /// Destination configured store name (e.g. `local_enc`, `myb2`, `my_r2`, `local`)
    #[arg(long)]
    to: String,
    /// Run preflight checks and count candidate rows without copying blobs or modifying PostgreSQL
    #[arg(long)]
    dry_run: bool,
    /// Perform full destination readback verification (decryption and/or SHA-256 check) after each copy (defaults to true for plaintext -> encrypted and for LocalPlaintext destinations; disable with --no-verify)
    #[arg(long, conflicts_with = "no_verify")]
    verify: bool,
    /// Skip destination readback verification after each copy (overrides default verification for plaintext -> encrypted and LocalPlaintext destinations)
    #[arg(long, conflicts_with = "verify")]
    no_verify: bool,
    /// Bounded concurrent row migration workers (`1..=16`, default `4`)
    #[arg(long, default_value_t = DEFAULT_MIGRATE_CONCURRENCY)]
    concurrency: usize,
    #[command(flatten)]
    db: DatabaseUrlArg,
}

pub async fn cmd_migrate_blobs(args: MigrateBlobsArgs) -> Result<()> {
    let from_store = StoreName::parse_strict(&args.from)
        .map_err(|e| anyhow::anyhow!("invalid --from {:?}: {e}", args.from))?;
    let to_store = StoreName::parse_strict(&args.to)
        .map_err(|e| anyhow::anyhow!("invalid --to {:?}: {e}", args.to))?;
    let url = resolve_owner_database_url(args.db.database_url.as_deref())?;

    let verify_opt = if args.verify {
        Some(true)
    } else if args.no_verify {
        Some(false)
    } else {
        None
    };

    let opts = MigrateBlobsOptions {
        from_store,
        to_store,
        dry_run: args.dry_run,
        verify: verify_opt,
        concurrency: args.concurrency,
    };

    let mut config = Config::load_for_blobs_cli(&url, true, None)?;
    let registry = open_registry_for_migrate_blobs(&config, &opts).await?;
    // Drop and zeroize all raw age private identities immediately after opening stores.
    config.secrets.drop_private_keys();

    let pool = connect_same_version(&url).await?;
    let report = run_migrate_blobs(&registry, &config, &pool, opts).await;
    pool.close().await;

    let report = report?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report.failed > 0 {
        anyhow::bail!(
            "migrate-blobs failed for {} of {} candidate(s) ({} -> {})",
            report.failed,
            report.total_candidates,
            report.from_store,
            report.to_store
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use myctx_blobs::RecipientPolicy;
    use myctx_blobs::blob_store::{BlobStore, LocalPlaintextBlobStore};
    use myctx_blobs::mock_s3::{DEFAULT_MOCK_MIN_PART_BYTES, MockS3Server};
    use myctx_blobs::s3_store::S3EncryptedBlobStore;
    use myctx_blobs::test_helpers::TestS3Fixture;
    use myctx_config::{LocalPlaintextConfig, RuntimeSecrets, StoreSecrets};
    use myctx_types::{BlobError, StoreName};

    use super::*;
    use crate::blobs::tests::test_s3_store_cfg;

    async fn make_s3_store(
        store_name: &str,
        bucket: &str,
        prefix: &str,
        policy: RecipientPolicy,
    ) -> Result<(MockS3Server, Arc<S3EncryptedBlobStore>)> {
        let fx = TestS3Fixture::open_with_policy(
            bucket,
            store_name,
            prefix,
            policy,
            8 * 1024 * 1024,
            5,
            DEFAULT_MOCK_MIN_PART_BYTES,
        )
        .await?;
        Ok((fx.mock, Arc::new(fx.store)))
    }

    #[tokio::test]
    async fn copy_and_verify_supports_local_to_s3_s3_to_s3_s3_to_local() -> Result<()> {
        let local_root = myctx_blobs::test_helpers::TestTempDir::uncreated("migrate-local");
        let local = Arc::new(LocalPlaintextBlobStore::open(
            local_root.path().to_path_buf(),
        )?);

        let (mock_a, s3_a) =
            make_s3_store("s3_a", "mig-bucket-a", "a", RecipientPolicy::PqRequired).await?;
        let (mock_b, s3_b) =
            make_s3_store("s3_b", "mig-bucket-b", "b", RecipientPolicy::PqRequired).await?;
        let (_mock_ro, s3_ro) = make_s3_store(
            "s3_ro",
            "mig-bucket-ro",
            "ro",
            RecipientPolicy::LegacyReadOnly,
        )
        .await?;

        let local_name = StoreName::try_new("local")?;
        let name_a = StoreName::try_new("s3_a")?;
        let name_b = StoreName::try_new("s3_b")?;
        let name_ro = StoreName::try_new("s3_ro")?;

        let registry = StoreRegistry::from_parts(
            local_name.clone(),
            Some((local_name.clone(), local.clone())),
            [
                (name_a.clone(), s3_a.clone()),
                (name_b.clone(), s3_b.clone()),
                (name_ro.clone(), s3_ro.clone()),
            ],
        )?;
        assert!(registry.is_local(&local_name));
        assert!(!registry.is_local(&name_a));
        assert!(registry.is_s3(&name_a));

        // Seed identical plaintext in local store
        let payload = b"%PDF-1.7 identical family tax document bytes".to_vec();
        let local_put = registry
            .put_to_store(&local_name, Box::pin(Cursor::new(payload.clone())), 4096)
            .await?;

        // 1. local -> s3_a twice: each copy has its own BlobId and its own key.
        let s3_a_row1 = copy_and_verify_single_blob(
            &registry,
            &local_put.blob_ref,
            &name_a,
            Some(local_put.size_bytes),
            Some(&local_put.sha256_hex),
            true,
        )
        .await?;
        let s3_a_row2 = copy_and_verify_single_blob(
            &registry,
            &local_put.blob_ref,
            &name_a,
            Some(local_put.size_bytes),
            Some(&local_put.sha256_hex),
            true,
        )
        .await?;
        assert_ne!(
            s3_a_row1.blob_ref, s3_a_row2.blob_ref,
            "S3 migration MUST allocate a fresh BlobId per copy"
        );
        assert_eq!(s3_a_row1.sha256_hex, local_put.sha256_hex);
        assert_eq!(s3_a_row2.sha256_hex, local_put.sha256_hex);

        let BlobRef::StoreV1 { blob_id: id1, .. } = s3_a_row1.blob_ref else {
            anyhow::bail!("expected StoreV1");
        };
        let BlobRef::StoreV1 { blob_id: id2, .. } = s3_a_row2.blob_ref else {
            anyhow::bail!("expected StoreV1");
        };
        let ct1 = mock_a
            .get_raw_object(&s3_a.options().connection.blob_object_key(id1))
            .context("row1 ciphertext missing")?;
        let ct2 = mock_a
            .get_raw_object(&s3_a.options().connection.blob_object_key(id2))
            .context("row2 ciphertext missing")?;
        assert_ne!(
            ct1, ct2,
            "each migrated S3 row MUST use a fresh per_blob_dek and fresh nonces"
        );
        // Source local blob MUST NOT be deleted during migration.
        assert!(local.stat(&local_put.blob_ref).await?.is_some());

        // 2. s3_a -> s3_b (cross-S3 migration with full readback verify)
        let s3_b_put = copy_and_verify_single_blob(
            &registry,
            &s3_a_row1.blob_ref,
            &name_b,
            Some(s3_a_row1.size_bytes),
            Some(&s3_a_row1.sha256_hex),
            true,
        )
        .await?;
        assert_eq!(s3_b_put.blob_ref.store_name(), Some(&name_b));
        assert_eq!(s3_b_put.sha256_hex, local_put.sha256_hex);
        let BlobRef::StoreV1 { blob_id: id_b, .. } = s3_b_put.blob_ref else {
            anyhow::bail!("expected StoreV1");
        };
        assert!(
            mock_b
                .get_raw_object(&s3_b.options().connection.blob_object_key(id_b))
                .is_some()
        );
        // Source s3_a blob MUST NOT be deleted during migration.
        assert!(s3_a.stat(&s3_a_row1.blob_ref).await?.is_some());

        // 3. s3_b -> local (remove local copy first to prove s3_b -> local restores it + verifies readback)
        assert!(local.delete(&local_put.blob_ref).await?);
        assert!(local.stat(&local_put.blob_ref).await?.is_none());

        let restored_local = copy_and_verify_single_blob(
            &registry,
            &s3_b_put.blob_ref,
            &local_name,
            Some(s3_b_put.size_bytes),
            Some(&s3_b_put.sha256_hex),
            true,
        )
        .await?;
        assert_eq!(restored_local.blob_ref, local_put.blob_ref);
        assert_eq!(restored_local.size_bytes, payload.len() as u64);
        assert!(local.stat(&local_put.blob_ref).await?.is_some());

        // 4. Writing to a LegacyReadOnly S3 store MUST be rejected!
        let ro_err = registry
            .put_to_store(&name_ro, Box::pin(Cursor::new(payload)), 4096)
            .await
            .err()
            .context("put_to_store on LegacyReadOnly must fail")?;
        assert!(matches!(ro_err, BlobError::Forbidden(_)));

        Ok(())
    }

    #[tokio::test]
    async fn copy_and_verify_supports_all_local_encrypted_combinations_and_default_verify()
    -> Result<()> {
        let local_root = myctx_blobs::test_helpers::TestTempDir::uncreated("mig-all-cas");
        let local = Arc::new(LocalPlaintextBlobStore::open(
            local_root.path().to_path_buf(),
        )?);
        let (_mock_s3, s3_store) =
            make_s3_store("my_s3", "mig-all-s3", "prod", RecipientPolicy::PqRequired).await?;

        let enc_a_fx = myctx_blobs::test_helpers::TestLocalEncFixture::open_new(
            "mig-all-enca",
            "local_enc_a",
            RecipientPolicy::PqRequired,
        )
        .await?;
        let enc_b_fx = myctx_blobs::test_helpers::TestLocalEncFixture::open_new(
            "mig-all-encb",
            "local_enc_b",
            RecipientPolicy::PqRequired,
        )
        .await?;

        let local_name = StoreName::try_new("local")?;
        let enc_a_name = enc_a_fx.store_name.clone();
        let enc_b_name = enc_b_fx.store_name.clone();
        let s3_name = StoreName::try_new("my_s3")?;
        let enc_files = Config::from_toml_files_only(&format!(
            "[files]\ndefault_store = \"local_enc_a\"\n\n{}",
            enc_a_fx.toml_block()
        ))?;

        let registry = StoreRegistry::from_all_parts(
            enc_a_name.clone(),
            Some((local_name.clone(), local.clone())),
            [
                (enc_a_name.clone(), Arc::new(enc_a_fx.store)),
                (enc_b_name.clone(), Arc::new(enc_b_fx.store)),
            ],
            [(s3_name.clone(), s3_store.clone())],
        )?;

        // Default verify policy: plaintext -> encrypted AND encrypted -> plaintext default to true;
        // encrypted -> encrypted defaults to false.
        let cas_cfg = StoreConfig::LocalPlaintext(LocalPlaintextConfig {
            blob_dir: local_root.path().to_path_buf(),
        });
        let enc_cfg = enc_files
            .store(&enc_a_name)
            .context("missing local_enc_a")?;
        let s3_keys = &s3_store.options().encryption;
        let s3_cfg = StoreConfig::S3Encrypted(Box::new(test_s3_store_cfg(
            "https://s3.example.com".to_string(),
            "mig-all-s3",
            "prod",
            s3_keys.store_id,
            s3_keys.generations[0].commitment.clone(),
            s3_keys.recipients[0].clone(),
        )?));
        let default_opts = MigrateBlobsOptions::new(local_name.clone(), enc_a_name.clone());
        assert!(default_opts.resolve_verify(&cas_cfg, enc_cfg));
        assert!(default_opts.resolve_verify(&cas_cfg, &s3_cfg));
        assert!(
            default_opts.resolve_verify(enc_cfg, &cas_cfg),
            "reverse migration local_enc -> local CAS must default verify to true"
        );
        assert!(
            default_opts.resolve_verify(&s3_cfg, &cas_cfg),
            "reverse migration s3 -> local CAS must default verify to true"
        );
        assert!(!default_opts.resolve_verify(enc_cfg, &s3_cfg));
        let no_verify_opts = MigrateBlobsOptions {
            verify: Some(false),
            ..default_opts.clone()
        };
        assert!(!no_verify_opts.resolve_verify(&cas_cfg, enc_cfg));
        assert!(!no_verify_opts.resolve_verify(enc_cfg, &cas_cfg));

        let payload = b"%PDF-1.7 full 3x3 migration matrix verification payload!".to_vec();
        let cas_put = registry
            .put_to_store(&local_name, Box::pin(Cursor::new(payload.clone())), 4096)
            .await?;

        // 1. local_plaintext -> local_enc_a TWICE (distinct BlobIds)
        let enc_a_1 = copy_and_verify_single_blob(
            &registry,
            &cas_put.blob_ref,
            &enc_a_name,
            Some(cas_put.size_bytes),
            Some(&cas_put.sha256_hex),
            true,
        )
        .await?;
        let enc_a_2 = copy_and_verify_single_blob(
            &registry,
            &cas_put.blob_ref,
            &enc_a_name,
            Some(cas_put.size_bytes),
            Some(&cas_put.sha256_hex),
            true,
        )
        .await?;
        assert_ne!(enc_a_1.blob_ref, enc_a_2.blob_ref);
        assert_eq!(enc_a_1.sha256_hex, cas_put.sha256_hex);

        // 2. local_enc_a -> local_enc_b
        let enc_b_put = copy_and_verify_single_blob(
            &registry,
            &enc_a_1.blob_ref,
            &enc_b_name,
            Some(enc_a_1.size_bytes),
            Some(&enc_a_1.sha256_hex),
            true,
        )
        .await?;
        assert_eq!(enc_b_put.blob_ref.store_name(), Some(&enc_b_name));

        // 3. local_enc_b -> s3
        let s3_put = copy_and_verify_single_blob(
            &registry,
            &enc_b_put.blob_ref,
            &s3_name,
            Some(enc_b_put.size_bytes),
            Some(&enc_b_put.sha256_hex),
            true,
        )
        .await?;
        assert_eq!(s3_put.blob_ref.store_name(), Some(&s3_name));

        // 4. s3 -> local_enc_a
        let back_enc = copy_and_verify_single_blob(
            &registry,
            &s3_put.blob_ref,
            &enc_a_name,
            Some(s3_put.size_bytes),
            Some(&s3_put.sha256_hex),
            true,
        )
        .await?;
        assert_eq!(back_enc.blob_ref.store_name(), Some(&enc_a_name));
        assert_ne!(back_enc.blob_ref, enc_a_1.blob_ref);

        // 5. local_enc_a -> local_plaintext (clean rollback)
        assert!(local.delete(&cas_put.blob_ref).await?);
        let back_cas = copy_and_verify_single_blob(
            &registry,
            &back_enc.blob_ref,
            &local_name,
            Some(back_enc.size_bytes),
            Some(&back_enc.sha256_hex),
            true,
        )
        .await?;
        assert_eq!(back_cas.blob_ref, cas_put.blob_ref);

        // 6. Reverse migration local_enc_a -> local_plaintext repairs a damaged existing file.
        let cas_file_path = local_root
            .join("sha256")
            .join(&cas_put.sha256_hex[0..2])
            .join(&cas_put.sha256_hex[2..4])
            .join(cas_put.sha256_hex.as_str());
        let mut damaged = payload.clone();
        damaged[0] ^= 0xFF;
        fs::write(&cas_file_path, &damaged)?;

        copy_and_verify_single_blob(
            &registry,
            &back_enc.blob_ref,
            &local_name,
            Some(back_enc.size_bytes),
            Some(&back_enc.sha256_hex),
            false,
        )
        .await?;
        assert_eq!(fs::read(&cas_file_path)?, payload);

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn open_registry_for_migrate_blobs_dry_run_does_not_mutate_0500_local_plaintext()
    -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        use std::time::{Duration, SystemTime};

        let local_root = myctx_blobs::test_helpers::TestTempDir::uncreated("mig-ro-cas");
        let _local_writable = LocalPlaintextBlobStore::open(local_root.path().to_path_buf())?;
        let stale_part = local_root.join(".tmp/stale-mig.part");
        fs::write(&stale_part, b"do-not-sweep-on-dry-run")?;
        let old_time = SystemTime::now() - Duration::from_secs(3 * 3600);
        fs::File::options()
            .write(true)
            .open(&stale_part)?
            .set_modified(old_time)?;

        let tmp_dir = local_root.join(".tmp");
        let sha_dir = local_root.join("sha256");
        fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o500))?;
        fs::set_permissions(&sha_dir, fs::Permissions::from_mode(0o500))?;
        fs::set_permissions(local_root.path(), fs::Permissions::from_mode(0o500))?;

        let enc_fx = myctx_blobs::test_helpers::TestLocalEncFixture::open_new(
            "mig-ro-enc",
            "local_enc",
            RecipientPolicy::PqRequired,
        )
        .await?;
        let local_name = StoreName::try_new("local")?;
        let enc_name = enc_fx.store_name.clone();

        let toml = format!(
            "[server]\npublic_base_url = \"https://ctx.example.com\"\n\n\
             [auth.provider]\nid = \"rauthy\"\ndisplay_name = \"Rauthy\"\n\
             issuer = \"https://id.ts.example.com/auth/v1\"\nclient_id = \"myctx-console\"\n\n\
             [auth.external_as]\nprovider = \"rauthy\"\n\
             scopes_supported = [\"context:read\"]\nrequired_scopes = [\"context:read\"]\n\n\
             [files]\ndefault_store = \"local_enc\"\n\n\
             [files.stores.local]\ntype = \"local\"\nblob_dir = {:?}\n\n{}",
            local_root.path().display().to_string(),
            enc_fx.toml_block(),
        );
        let mut secrets =
            RuntimeSecrets::empty_for_db_url("postgres://context:pw@127.0.0.1:5432/context");
        secrets.store_secrets.insert(
            enc_name.clone(),
            StoreSecrets {
                s3: None,
                identities: Some(enc_fx.identities_raw.clone()),
                identities_path: None,
            },
        );
        let cfg = Config::from_toml_and_secrets(&toml, secrets)?;

        // Dry-run reverse migration targeting `local` CAS MUST open it read-only without mutating.
        let dry_opts = MigrateBlobsOptions {
            from_store: enc_name.clone(),
            to_store: local_name.clone(),
            dry_run: true,
            verify: None,
            concurrency: 2,
        };
        let dry_reg = open_registry_for_migrate_blobs(&cfg, &dry_opts).await?;
        assert!(matches!(
            dry_reg.open_store_for_write(&local_name),
            Err(BlobError::Forbidden(_))
        ));

        // Live forward migration reading source `local` CAS MUST also open it read-only.
        let fwd_opts = MigrateBlobsOptions::new(local_name.clone(), enc_name.clone());
        let fwd_reg = open_registry_for_migrate_blobs(&cfg, &fwd_opts).await?;
        assert!(matches!(
            fwd_reg.open_store_for_write(&local_name),
            Err(BlobError::Forbidden(_))
        ));

        // Permissions and stale `.tmp` file MUST remain untouched.
        assert_eq!(
            fs::symlink_metadata(local_root.path())?
                .permissions()
                .mode()
                & 0o777,
            0o500
        );
        assert!(stale_part.exists());

        fs::set_permissions(local_root.path(), fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&sha_dir, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
}
