use std::collections::BTreeSet;

use anyhow::{Context, Result};
use myctx_blobs::EncryptedStore;
use serde::Serialize;
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use crate::config::FilesConfig;
use crate::files::assert_db_owner_context;
use crate::types::BlobRef;

/// Options for `myctx-mcp verify-blobs`.
#[derive(Debug, Clone, Default)]
pub struct VerifyBlobsOptions {
    pub sample: Option<u64>,
    pub headers_only: bool,
    pub forbid_gen: Option<u32>,
}

/// Per-blob failure diagnostic returned by `verify-blobs` (zero secret values).
#[derive(Debug, Clone, Serialize)]
pub struct VerifyBlobFailure {
    pub file_id: Uuid,
    pub external_uri: String,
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

/// Validate that every `store:*` reference in `vault.files` (active AND soft-archived) is a
/// well-formed `StoreV1` URI pointing to an encrypted store configured in `[files.stores]`.
///
/// Prevents `verify-blobs --all-stores` from returning success with unchecked rows after a store
/// rename or incomplete config restoration (mirrors `gc-blobs` referenced-store safety).
pub async fn validate_all_referenced_encrypted_stores(
    files: &FilesConfig,
    pool: &PgPool,
) -> Result<()> {
    assert_db_owner_context(pool)
        .await
        .context("verify-blobs --all-stores MUST connect as PostgreSQL owner role `context`")?;

    let all_store_uris: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT external_uri
         FROM vault.files
         WHERE external_uri IS NOT NULL
           AND starts_with(external_uri, 'store:')",
    )
    .fetch_all(pool)
    .await
    .context(
        "verify-blobs --all-stores failed querying store:* external_uri rows in vault.files",
    )?;

    validate_referenced_store_uris(files, &all_store_uris)
}

/// Pure validation helper checking that every `store:*` URI references a configured encrypted store.
pub fn validate_referenced_store_uris(files: &FilesConfig, uris: &[String]) -> Result<()> {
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
            "verify-blobs --all-stores refused: vault.files contains {} malformed store:* external_uri(s) (e.g. {:?})",
            malformed.len(),
            samples
        );
    }
    if !unconfigured.is_empty() {
        let names: Vec<&str> = unconfigured.iter().map(String::as_str).collect();
        anyhow::bail!(
            "verify-blobs --all-stores refused: vault.files references encrypted store(s) not configured in [files.stores]: {} (restore or configure all referenced stores before verifying)",
            names.join(", ")
        );
    }
    Ok(())
}

/// Verify blobs referenced in `vault.files` (active + soft-archived) for any encrypted store
/// (`LocalEncrypted` or `S3Encrypted`).
///
/// Enforces `current_user == 'context'` so Row-Level Security can never hide files.
pub async fn run_verify_blobs_encrypted(
    store: &EncryptedStore,
    pool: &PgPool,
    opts: VerifyBlobsOptions,
) -> Result<VerifyBlobsReport> {
    if let Some(0) = opts.sample {
        anyhow::bail!("--sample must be >= 1");
    }

    // Strict RLS guard: verify-blobs must run as table owner `context` so RLS never hides rows.
    assert_db_owner_context(pool)
        .await
        .context("verify-blobs MUST connect as PostgreSQL owner role `context`")?;

    let store_name = store.store_name().as_str();
    let uri_prefix = format!("store:{store_name}/v1/");

    let rows = if let Some(limit) = opts.sample {
        let limit_i64 = i64::try_from(limit).context("--sample exceeds i64::MAX")?;
        sqlx::query(
            "SELECT id, external_uri, external_size_bytes, checksum
             FROM vault.files
             WHERE external_uri IS NOT NULL
               AND starts_with(external_uri, $1)
             ORDER BY random()
             LIMIT $2",
        )
        .bind(&uri_prefix)
        .bind(limit_i64)
        .fetch_all(pool)
        .await
        .context("failed querying vault.files for verify-blobs sample")?
    } else {
        sqlx::query(
            "SELECT id, external_uri, external_size_bytes, checksum
             FROM vault.files
             WHERE external_uri IS NOT NULL
               AND starts_with(external_uri, $1)
             ORDER BY created_at ASC, id ASC",
        )
        .bind(&uri_prefix)
        .fetch_all(pool)
        .await
        .context("failed querying vault.files for verify-blobs")?
    };

    let mut checked = 0u64;
    let mut verified = 0u64;
    let mut failures = Vec::new();

    for row in rows {
        checked = checked.saturating_add(1);
        let file_id: Uuid = row.get("id");
        let external_uri: String = row.get("external_uri");
        let external_size_bytes: Option<i64> = row.get("external_size_bytes");
        let checksum: String = row.get("checksum");

        let blob_id = match BlobRef::parse(&external_uri) {
            Some(BlobRef::StoreV1 { store, blob_id }) if store.as_str() == store_name => blob_id,
            _ => {
                failures.push(VerifyBlobFailure {
                    file_id,
                    external_uri,
                    error: "invalid or mismatched StoreV1 URI".to_string(),
                });
                continue;
            }
        };

        let expected_size = match external_size_bytes {
            Some(v) => match u64::try_from(v) {
                Ok(sz) => Some(sz),
                Err(_) => {
                    failures.push(VerifyBlobFailure {
                        file_id,
                        external_uri,
                        error: format!("invalid negative external_size_bytes ({v})"),
                    });
                    continue;
                }
            },
            None => None,
        };
        let expected_sha = if checksum.trim().is_empty() {
            None
        } else {
            Some(checksum.as_str())
        };

        match store
            .verify_blob(blob_id, expected_size, expected_sha, opts.headers_only)
            .await
        {
            Ok(report) => {
                if let Some(forbidden) = opts.forbid_gen
                    && report.gen_id == forbidden
                {
                    failures.push(VerifyBlobFailure {
                        file_id,
                        external_uri,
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
                failures.push(VerifyBlobFailure {
                    file_id,
                    external_uri,
                    error: err.to_string(),
                });
            }
        }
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
