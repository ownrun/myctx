use std::collections::BTreeSet;

use anyhow::{Context, Result};
use clap::Args;
use myctx_blobs::EncryptedStore;
use myctx_config::stores;
use myctx_config::{Config, FilesConfig};
use myctx_types::{BlobError, BlobRef, GenerationId, Sha256Hex, StoreName};
use serde::Serialize;
use sqlx::{PgExecutor, PgPool, Row as _};

use crate::database::{check_store_database, connect_same_version, resolve_owner_database_url};
use crate::owner::{assert_owner, begin_owner_tx};

/// Options for `myctx-mcp verify-blobs`.
#[derive(Debug, Clone, Default)]
pub struct VerifyBlobsOptions {
    pub sample: Option<u64>,
    pub headers_only: bool,
    pub forbid_gen: Option<GenerationId>,
}

/// Per-blob failure diagnostic returned by `verify-blobs` (zero secret values).
#[derive(Debug, Clone, Serialize)]
pub struct VerifyBlobFailure {
    pub sha256: String,
    pub uri: String,
    pub error: String,
}

/// Summary report returned by `myctx-mcp verify-blobs`.
#[derive(Debug, Clone, Serialize)]
pub struct VerifyBlobsReport {
    pub store_name: String,
    pub headers_only: bool,
    pub checked: u64,
    pub verified: u64,
    pub failed: u64,
    pub failures: Vec<VerifyBlobFailure>,
}

/// Validate that every `store:*` reference in `context.blobs` is a
/// well-formed `StoreV1` URI pointing to an encrypted store configured in `[files.stores]`.
///
/// Prevents `verify-blobs --all-stores` from returning success with unchecked rows after a store
/// rename or incomplete config restoration (mirrors `gc-blobs` referenced-store safety).
pub async fn validate_all_referenced_encrypted_stores(
    files: &FilesConfig,
    pool: &PgPool,
) -> Result<()> {
    assert_owner(pool)
        .await
        .context("verify-blobs --all-stores MUST connect as PostgreSQL owner role `myctx_owner`")?;

    refuse_unknown_stores(pool, files).await
}

/// Refuse a wrong `store:` address of stored contents, and one that names no encrypted store of the settings.
pub(crate) async fn refuse_unknown_stores<'e>(
    executor: impl PgExecutor<'e>,
    files: &FilesConfig,
) -> Result<()> {
    let uris: Vec<String> =
        sqlx::query_scalar("SELECT uri FROM context.blobs WHERE starts_with(uri, 'store:')")
            .fetch_all(executor)
            .await
            .context("failed querying store:* uri rows in context.blobs")?;
    validate_referenced_store_uris(files, &uris)
}

/// Pure validation helper checking that every `store:*` URI references a configured encrypted store.
pub fn validate_referenced_store_uris<C>(files: &FilesConfig<C>, uris: &[String]) -> Result<()> {
    let mut malformed: BTreeSet<String> = BTreeSet::new();
    let mut unconfigured: BTreeSet<String> = BTreeSet::new();

    uris.iter().for_each(|uri| {
        let Some(BlobRef::StoreV1 { store, .. }) = BlobRef::parse_uri(uri) else {
            malformed.insert(uri.clone());
            return;
        };
        if files.encrypted_store(&store).is_none() {
            unconfigured.insert(store.to_string());
        }
    });

    if !malformed.is_empty() {
        let samples: Vec<&str> = malformed.iter().take(5).map(String::as_str).collect();
        anyhow::bail!(
            "refused, because context.blobs contains {} malformed store:* uri(s) (e.g. {:?})",
            malformed.len(),
            samples
        );
    }
    if !unconfigured.is_empty() {
        let names: Vec<&str> = unconfigured.iter().map(String::as_str).collect();
        anyhow::bail!(
            "refused, because context.blobs references encrypted store(s) not configured in [files.stores]: {}. Was a store renamed, or are its settings missing?",
            names.join(", ")
        );
    }
    Ok(())
}

/// Verify blobs referenced in `context.blobs` for any encrypted store
/// (`LocalEncrypted` or `S3Encrypted`).
///
/// Enforces `current_user == 'myctx_owner'` so Row-Level Security can never hide files.
///
/// For contents that the store does not have, the audit log gets an entry for each version of a file that uses them.
pub async fn run_verify_blobs_encrypted(
    store: &EncryptedStore,
    pool: &PgPool,
    opts: VerifyBlobsOptions,
) -> Result<VerifyBlobsReport> {
    assert_owner(pool).await?;
    myctx_database::maintenance::Maintenance::new(pool.clone())
        .run(myctx_database::maintenance::Operation::Verify, async {
            Box::pin(claimed(store, pool, opts)).await
        })
        .await
}

async fn claimed(
    store: &EncryptedStore,
    pool: &PgPool,
    opts: VerifyBlobsOptions,
) -> Result<VerifyBlobsReport> {
    if let Some(0) = opts.sample {
        anyhow::bail!("--sample must be >= 1");
    }

    // Strict RLS guard: verify-blobs must run as table owner `myctx_owner` so RLS never hides rows.
    assert_owner(pool)
        .await
        .context("verify-blobs MUST connect as PostgreSQL owner role `myctx_owner`")?;

    let store_name = store.store_name().as_str();
    let uri_prefix = format!("store:{store_name}/v1/");

    let rows = if let Some(limit) = opts.sample {
        let limit_i64 = i64::try_from(limit).context("--sample exceeds i64::MAX")?;
        sqlx::query(
            "SELECT sha256, uri, size_bytes FROM context.blobs WHERE starts_with(uri, $1)
             ORDER BY random()
             LIMIT $2",
        )
        .bind(&uri_prefix)
        .bind(limit_i64)
        .fetch_all(pool)
        .await
        .context("failed querying context.blobs for verify-blobs sample")?
    } else {
        sqlx::query(
            "SELECT sha256, uri, size_bytes FROM context.blobs WHERE starts_with(uri, $1)
             ORDER BY created_at, sha256",
        )
        .bind(&uri_prefix)
        .fetch_all(pool)
        .await
        .context("failed querying context.blobs for verify-blobs")?
    };

    let mut checked = 0u64;
    let mut verified = 0u64;
    let mut failures = Vec::new();
    let mut missing = Vec::new();

    for row in rows {
        myctx_database::maintenance::check().await?;
        checked = checked.saturating_add(1);
        let sha256: String = row.get("sha256");
        let uri: String = row.get("uri");
        let size_bytes: Option<i64> = row.get("size_bytes");

        let blob_id = match BlobRef::parse(&uri) {
            Some(BlobRef::StoreV1 { store, blob_id }) if store.as_str() == store_name => blob_id,
            _ => {
                failures.push(VerifyBlobFailure {
                    sha256,
                    uri,
                    error: "invalid or mismatched StoreV1 URI".to_string(),
                });
                continue;
            }
        };

        let expected_size = match size_bytes {
            Some(v) => match u64::try_from(v) {
                Ok(sz) => Some(sz),
                Err(_) => {
                    failures.push(VerifyBlobFailure {
                        sha256,
                        uri,
                        error: format!("invalid negative size_bytes ({v})"),
                    });
                    continue;
                }
            },
            None => None,
        };
        let expected_sha256 = match Sha256Hex::try_new(&sha256) {
            Ok(checksum) => checksum,
            Err(err) => {
                failures.push(VerifyBlobFailure {
                    sha256,
                    uri,
                    error: format!("invalid sha256: {err}"),
                });
                continue;
            }
        };
        match store
            .verify_blob(
                blob_id,
                expected_size,
                Some(&expected_sha256),
                opts.headers_only,
            )
            .await
        {
            Ok(report) => {
                if let Some(forbidden) = opts.forbid_gen
                    && report.gen_id == forbidden
                {
                    failures.push(VerifyBlobFailure {
                        sha256,
                        uri,
                        error: format!(
                            "blob uses forbidden generation {} (forbid_gen={forbidden})",
                            report.gen_id
                        ),
                    });
                } else {
                    verified = verified.saturating_add(1);
                }
            }
            Err(err) => {
                if matches!(err, BlobError::NotFound(_)) {
                    missing.push(uri.clone());
                }
                failures.push(VerifyBlobFailure {
                    sha256,
                    uri,
                    error: format!("{:#}", anyhow::Error::from(err)),
                });
            }
        }
    }

    // Not an error, because the report says more and must not get lost.
    if !missing.is_empty()
        && let Err(err) = log_missing(pool, &missing).await
    {
        tracing::error!(error = %format!("{err:#}"), "cannot write to the audit log that contents are missing");
    }

    let failed = failures.len() as u64;
    Ok(VerifyBlobsReport {
        store_name: store_name.to_string(),
        headers_only: opts.headers_only,
        checked,
        verified,
        failed,
        failures,
    })
}

/// Contents that were moved or removed since they were read from the database have no such address any more, and get no
/// entry.
async fn log_missing(pool: &PgPool, uris: &[String]) -> Result<()> {
    let mut tx = begin_owner_tx(pool, "verify-blobs").await?;
    myctx_database::maintenance::lock(&mut tx).await?;
    sqlx::query(
        "SELECT context.log_change(v.record_id, 'MISSING', '{}', v.id)
         FROM context.record_versions v JOIN context.blobs b ON b.sha256 = v.checksum
         WHERE b.uri = ANY($1)",
    )
    .bind(uris)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

#[derive(Args)]
pub struct VerifyBlobsArgs {
    #[command(flatten)]
    target: VerifyBlobsTarget,
    /// Check N random stored contents in each store
    #[arg(long, conflicts_with = "all")]
    sample: Option<u64>,
    /// Check all stored contents in each store (default)
    #[arg(long, conflicts_with = "sample")]
    all: bool,
    /// Authenticate only the 160-byte EOF footer without streaming full encrypted payload
    #[arg(long)]
    headers_only: bool,
    /// Fail if any verified blob still uses the specified generation ID
    #[arg(long)]
    forbid_gen: Option<GenerationId>,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct VerifyBlobsTarget {
    /// Name of an encrypted store from `[files.stores.<name>]`
    #[arg(long)]
    store: Option<String>,
    /// Check every encrypted store
    #[arg(long)]
    all_stores: bool,
}

pub async fn cmd_verify_blobs(args: VerifyBlobsArgs) -> Result<()> {
    let opts = VerifyBlobsOptions {
        sample: args.sample,
        headers_only: args.headers_only,
        forbid_gen: args.forbid_gen,
    };
    let db_url = resolve_owner_database_url()?;

    if let Some(ref raw_store) = args.target.store {
        let store_name = StoreName::parse_strict(raw_store)
            .map_err(|e| anyhow::anyhow!("invalid --store {raw_store:?}: {e}"))?;
        let (mut bundle, original) = Config::load_encrypted_store_with_database(&store_name, true)?;
        check_store_database(&db_url, original.as_ref()).await?;
        let identities = bundle.identities.take().with_context(|| {
            format!(
                "missing age private identities for store {:?} (set MYCTX_STORE_{}_IDENTITIES_FILE or MYCTX_BLOBS_IDENTITIES_FILE)",
                bundle.store_name,
                bundle.store_name.env_suffix()
            )
        })?;
        let store = stores::open_encrypted_store(&bundle, &identities).await?;
        // Drop and zeroize the private age keys immediately after opening store.
        drop(identities);

        let pool = connect_same_version(&db_url).await?;
        let report = run_verify_blobs_encrypted(&store, &pool, opts).await;
        pool.close().await;

        let report = report?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        if report.failed > 0 {
            anyhow::bail!(
                "verify-blobs failed for {} of {} blob(s) in store {:?}",
                report.failed,
                report.checked,
                report.store_name
            );
        }
        return Ok(());
    }

    // `--all-stores`: verify every configured encrypted store (`LocalEncrypted` and `S3Encrypted`)
    // in deterministic sorted order.
    let mut config = Config::load_for_blobs_cli(true)?;
    check_store_database(&db_url, config.server.db_url.as_ref()).await?;
    let opened = stores::open_encrypted_stores(&config).await?;
    config.secrets.drop_private_keys();

    let pool = connect_same_version(&db_url).await?;
    let maintenance = myctx_database::maintenance::Maintenance::new(pool.clone());
    let result = maintenance
        .run(myctx_database::maintenance::Operation::Verify, async {
            validate_all_referenced_encrypted_stores(&config.files, &pool).await?;
            let mut reports = Vec::with_capacity(opened.len());
            let mut total_checked = 0u64;
            let mut total_verified = 0u64;
            let mut total_failed = 0u64;
            for (_name, store) in &opened {
                let report = claimed(store, &pool, opts.clone()).await?;
                total_checked = total_checked.saturating_add(report.checked);
                total_verified = total_verified.saturating_add(report.verified);
                total_failed = total_failed.saturating_add(report.failed);
                reports.push(report);
            }
            Ok((reports, total_checked, total_verified, total_failed))
        })
        .await;
    pool.close().await;
    let (reports, total_checked, total_verified, total_failed) = result?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "headers_only": opts.headers_only,
            "stores": reports,
            "total_checked": total_checked,
            "total_verified": total_verified,
            "total_failed": total_failed,
        }))?
    );
    if total_failed > 0 {
        anyhow::bail!(
            "verify-blobs --all-stores failed for {total_failed} of {total_checked} blob(s) across {} store(s)",
            reports.len()
        );
    }
    Ok(())
}
