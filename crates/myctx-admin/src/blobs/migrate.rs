use std::io::Cursor;

use anyhow::{Context as _, Result};
use clap::Args;
use futures_util::stream::{self, StreamExt as _};
use myctx_blobs::{BlobRangeStream, StoreRegistry, copy_file, read_back, save_copy};
use myctx_config::stores::registry_options;
use myctx_config::{Config, StoreConfig};
use myctx_types::{BlobRef, Sha256Hex, StoreName};
use serde::Serialize;
use sqlx::PgPool;

use crate::database::{check_store_database, connect_same_version, resolve_owner_database_url};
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
                (from_cfg.is_plaintext() && to_cfg.encryption().is_some()) || to_cfg.is_plaintext()
            }
        }
    }
}

/// Opens the stores for [`run_migrate_blobs`], see [`StoreRegistry::open_for_migration`].
pub async fn open_registry_for_migrate_blobs(
    config: &Config,
    opts: &MigrateBlobsOptions,
) -> Result<StoreRegistry> {
    Ok(StoreRegistry::open_for_migration(
        config.files.default_store.clone(),
        registry_options(config)?,
        &opts.to_store,
        opts.dry_run,
    )
    .await?)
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

enum RowMigrateOutcome {
    Migrated { bytes_copied: u64 },
    SkippedAlreadyMigrated,
    Failed(MigrateBlobFailure),
}

/// Optional crash-resumable batch blob copier (`local -> s3`, `s3 -> s3`, `s3 -> local`).
///
/// **Safety invariants:**
/// 1. Asserts PostgreSQL `current_user == "myctx_owner"` (table owner) before querying or writing.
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

    if !to_cfg.is_writable() {
        anyhow::bail!(
            "migrate-blobs destination store {:?} has recipient_policy = \"legacy-read-only\" and cannot accept writes",
            opts.to_store
        );
    }
    // Strict RLS data-loss guard: must run as table owner `myctx_owner`.
    assert_owner(pool).await?;

    let uri_prefix = from_cfg.map(|cfg| {
        if cfg.is_plaintext() {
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
            tracing::warn!(sha256 = %row.sha256, uri = ?row.uri, error = %format!("{err:#}"), "migrate-blobs failed");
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
    let sha256 = Sha256Hex::try_new(&row.sha256).context("invalid sha256")?;
    let store = registry
        .store(to_store)
        .with_context(|| format!("store {to_store:?} is not open"))?;

    let put = if let Some(uri) = &row.uri {
        let source = BlobRef::parse(uri).with_context(|| format!("invalid address {uri:?}"))?;
        copy_file(registry, &source, store.as_ref(), size, &sha256).await?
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
        };
        save_copy(store.as_ref(), stream, size, &sha256).await?
    };
    if verify {
        read_back(store.as_ref(), &put).await?;
    }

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
}

pub async fn cmd_migrate_blobs(args: MigrateBlobsArgs) -> Result<()> {
    let from_store = StoreName::parse_strict(&args.from)
        .map_err(|e| anyhow::anyhow!("invalid --from {:?}: {e}", args.from))?;
    let to_store = StoreName::parse_strict(&args.to)
        .map_err(|e| anyhow::anyhow!("invalid --to {:?}: {e}", args.to))?;
    let url = resolve_owner_database_url()?;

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

    let mut config = Config::load_for_blobs_cli(true)?;
    check_store_database(&url, config.server.db_url.as_ref()).await?;
    let registry = open_registry_for_migrate_blobs(&config, &opts).await?;
    // Drop and zeroize all private age keys immediately after opening stores.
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

    use myctx_blobs::options::RecipientPolicy;
    use myctx_blobs::{BlobStore as _, LocalPlaintextBlobStore};
    use myctx_config::{LocalPlaintextConfig, RuntimeSecrets};
    use myctx_test_stores::{DEFAULT_MOCK_MIN_PART_BYTES, TestS3Fixture};
    use myctx_types::{BlobError, StoreName};

    use super::*;
    use crate::blobs::tests::test_s3_store_cfg;

    #[tokio::test]
    async fn a_copy_is_read_back_unless_both_stores_are_encrypted() -> Result<()> {
        let local_root = myctx_test_basics::TestTempDir::uncreated("mig-verify");
        let s3 = TestS3Fixture::open_new(
            "mig-all-s3",
            "my_s3",
            "prod",
            1024 * 1024,
            5,
            DEFAULT_MOCK_MIN_PART_BYTES,
        )
        .await?;
        let enc_a_fx = myctx_test_stores::TestLocalEncFixture::open_new(
            "mig-verify-enc",
            "local_enc_a",
            RecipientPolicy::PqRequired,
        )
        .await?;
        let local_name = StoreName::try_new("local")?;
        let enc_a_name = enc_a_fx.store_name.clone();
        let enc_files = Config::from_toml_files_only(&format!(
            "[files]\ndefault_store = \"local_enc_a\"\n\n{}",
            enc_a_fx.toml_block()
        ))?;

        let cas_cfg = StoreConfig::LocalPlaintext(LocalPlaintextConfig {
            blob_dir: local_root.path().to_path_buf(),
        });
        let enc_cfg = enc_files
            .store(&enc_a_name)
            .context("missing local_enc_a")?;
        let s3_keys = &s3.options.encryption;
        let s3_cfg = StoreConfig::S3Encrypted(Box::new(test_s3_store_cfg(
            "https://s3.example.com".to_string(),
            "mig-all-s3",
            "prod",
            s3_keys.store_id,
            s3_keys.generations[0].commitment.clone(),
            s3_keys.recipients[0].clone(),
        )?));
        let default_opts = MigrateBlobsOptions::new(local_name, enc_a_name.clone());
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
            ..default_opts
        };
        assert!(!no_verify_opts.resolve_verify(&cas_cfg, enc_cfg));
        assert!(!no_verify_opts.resolve_verify(enc_cfg, &cas_cfg));

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn open_registry_for_migrate_blobs_dry_run_does_not_mutate_0500_local_plaintext()
    -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        use std::time::{Duration, SystemTime};

        let local_root = myctx_test_basics::TestTempDir::uncreated("mig-ro-cas");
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

        let enc_fx = myctx_test_stores::TestLocalEncFixture::open_new(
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
        let mut secrets = RuntimeSecrets::default();
        secrets
            .store_identities
            .insert(enc_name.clone(), enc_fx.identities.clone());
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
        let saved = dry_reg
            .put_to_store(&local_name, Box::pin(Cursor::new(b"new")), 1024)
            .await;
        assert!(matches!(saved, Err(BlobError::Forbidden(_))));

        // Live forward migration reading source `local` CAS MUST also open it read-only.
        let fwd_opts = MigrateBlobsOptions::new(local_name.clone(), enc_name.clone());
        let fwd_reg = open_registry_for_migrate_blobs(&cfg, &fwd_opts).await?;
        let saved = fwd_reg
            .put_to_store(&local_name, Box::pin(Cursor::new(b"new")), 1024)
            .await;
        assert!(matches!(saved, Err(BlobError::Forbidden(_))));
        let file = BlobRef::LocalSha256(Sha256Hex::try_new("0".repeat(64))?);
        let deleted = fwd_reg.delete(&file).await;
        assert!(matches!(deleted, Err(BlobError::Forbidden(_))));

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
