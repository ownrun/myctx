use anyhow::{Context as _, Result};
use futures_util::stream::{self, StreamExt as _};
use myctx_blobs::{BlobStore as _, EncryptedStore, StoreLockGuard};
use myctx_core::RowEntityUuid;
use myctx_core::config::RecipientPolicy;
use myctx_core::types::{BlobRef, is_valid_sha256_hex};
use myctx_types::{FileUuid, StoreId, StoreName};
use serde::Serialize;
use sqlx::{PgPool, Row as _};

use crate::gc::assert_db_owner_context;

/// Default bounded concurrent row workers for `keys rotate-gen --from <X> --to <Y>`.
pub const DEFAULT_ROTATE_GEN_CONCURRENCY: usize = 4;

/// Maximum permitted concurrent row workers for `keys rotate-gen --from <X> --to <Y>`.
pub const MAX_ROTATE_GEN_CONCURRENCY: usize = 16;

/// Options for `myctx keys --store <name> rotate-gen --from <X> --to <Y>`.
#[derive(Debug, Clone)]
pub struct RotateGenReencryptOptions {
    pub from_gen: u32,
    pub to_gen: u32,
    pub concurrency: usize,
    pub dry_run: bool,
}

/// Per-file failure captured during `keys rotate-gen --from <X> --to <Y>`.
#[derive(Debug, Clone, Serialize)]
pub struct RotateGenFailure {
    pub file_id: FileUuid,
    pub external_uri: String,
    pub error: String,
}

/// Summary report returned by `myctx keys --store <name> rotate-gen --from <X> --to <Y>`.
#[derive(Debug, Clone, Serialize)]
pub struct RotateGenReencryptReport {
    pub store_name: StoreName,
    pub store_id: StoreId,
    pub from_gen: u32,
    pub to_gen: u32,
    pub dry_run: bool,
    pub scanned: u64,
    pub matched_from_gen: u64,
    pub reencrypted: u64,
    pub skipped_other_gen: u64,
    pub skipped_concurrent_change: u64,
    pub failed: u64,
    pub bytes_reencrypted: u64,
    pub failures: Vec<RotateGenFailure>,
}

struct RotateGenCandidate {
    file_id: FileUuid,
    external_uri: String,
    external_size_bytes: Option<i64>,
    checksum: String,
}

enum RotateGenRowOutcome {
    SkippedOtherGen,
    DryRunMatched,
    Reencrypted { bytes: u64 },
    SkippedConcurrentChange,
    Failed(RotateGenFailure),
}

/// Crash-resumable leak-response re-encryption on any [`EncryptedStore`] (`LocalEncrypted` or
/// `S3Encrypted`), acquiring the store's shared `.maintenance.lock` around each row's copy +
/// PostgreSQL commit on `LocalEncrypted` stores (RFC 0008 Section 5.5).
pub async fn run_keys_rotate_gen_reencrypt_encrypted(
    store: &EncryptedStore,
    pool: &PgPool,
    opts: RotateGenReencryptOptions,
) -> Result<RotateGenReencryptReport> {
    if opts.from_gen == 0 || opts.to_gen == 0 {
        anyhow::bail!("--from and --to generation IDs must be >= 1");
    }
    if opts.from_gen == opts.to_gen {
        anyhow::bail!(
            "--from ({}) and --to ({}) must specify distinct generation IDs",
            opts.from_gen,
            opts.to_gen
        );
    }
    if opts.concurrency == 0 || opts.concurrency > MAX_ROTATE_GEN_CONCURRENCY {
        anyhow::bail!(
            "--concurrency ({}) must be between 1 and {MAX_ROTATE_GEN_CONCURRENCY}",
            opts.concurrency
        );
    }
    if store.encryption_config().recipient_policy != RecipientPolicy::PqRequired {
        anyhow::bail!(
            "store {:?} has recipient_policy = \"legacy-read-only\" and cannot re-encrypt blobs",
            store.store_name()
        );
    }

    let runtime = store.key_runtime();
    if runtime.active_gen() == opts.from_gen {
        anyhow::bail!(
            "Barrier Step 1 guard: refusing to re-encrypt off generation {} while active_gen still points to {}; switch active_gen to {} and restart the server first",
            opts.from_gen,
            opts.from_gen,
            opts.to_gen
        );
    }
    if runtime.active_gen() != opts.to_gen {
        anyhow::bail!(
            "Barrier Step 1 guard: target generation --to {} must equal active_gen ({}) in store {:?} so blobs are never re-encrypted onto a non-active generation",
            opts.to_gen,
            runtime.active_gen(),
            store.store_name()
        );
    }
    if !runtime.contains_gen(opts.from_gen) {
        anyhow::bail!(
            "source generation {} is not loaded in store {:?} (check [files.stores.{}.encryption].generations)",
            opts.from_gen,
            store.store_name(),
            store.store_name()
        );
    }
    if !runtime.contains_gen(opts.to_gen) {
        anyhow::bail!(
            "target generation {} is not loaded in store {:?} (check [files.stores.{}.encryption].generations)",
            opts.to_gen,
            store.store_name(),
            store.store_name()
        );
    }

    assert_db_owner_context(pool)
        .await
        .context("keys rotate-gen MUST connect as PostgreSQL owner role `context`")?;

    let store_name = store.store_name().as_str();
    let store_id = runtime.store_id();

    // Barrier Step 2 guard: zero non-terminal uploads may remain pinned to `(store_id, from_gen)`.
    let non_terminal_uploads: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM mcp.blob_uploads
         WHERE store_id = $1
           AND gen_id = $2
           AND status NOT IN ('published', 'aborted')",
    )
    .bind(store_id.as_uuid())
    .bind(i64::from(opts.from_gen))
    .fetch_one(pool)
    .await
    .context("failed checking non-terminal mcp.blob_uploads for rotate-gen Barrier Step 2")?;
    if non_terminal_uploads > 0 {
        anyhow::bail!(
            "Barrier Step 2 guard: {non_terminal_uploads} non-terminal upload session(s) remain pinned to store {store_name:?} generation {}; run `myctx keys --store {store_name} drain-uploads --gen {}` first",
            opts.from_gen,
            opts.from_gen
        );
    }

    let uri_prefix = format!("store:{store_name}/v1/");
    let raw_rows = sqlx::query(
        "SELECT id, external_uri, external_size_bytes, checksum
         FROM vault.files
         WHERE external_uri IS NOT NULL
           AND starts_with(external_uri, $1)
         ORDER BY created_at ASC, id ASC",
    )
    .bind(&uri_prefix)
    .fetch_all(pool)
    .await
    .context("failed querying vault.files for rotate-gen")?;

    let candidates: Vec<RotateGenCandidate> = raw_rows
        .into_iter()
        .map(|row| {
            Ok(RotateGenCandidate {
                file_id: row
                    .entity_uuid("id")
                    .context("invalid file id in vault.files")?,
                external_uri: row.get("external_uri"),
                external_size_bytes: row.get("external_size_bytes"),
                checksum: row.get("checksum"),
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let scanned = candidates.len() as u64;
    let from_gen = opts.from_gen;
    let to_gen = opts.to_gen;
    let dry_run = opts.dry_run;

    let outcomes: Vec<RotateGenRowOutcome> = stream::iter(candidates)
        .map(|cand| async move {
            rotate_gen_one_row(store, pool, cand, from_gen, to_gen, dry_run).await
        })
        .buffer_unordered(opts.concurrency)
        .collect()
        .await;

    let mut matched_from_gen = 0u64;
    let mut reencrypted = 0u64;
    let mut skipped_other_gen = 0u64;
    let mut skipped_concurrent_change = 0u64;
    let mut failed = 0u64;
    let mut bytes_reencrypted = 0u64;
    let mut failures = Vec::new();

    outcomes.into_iter().for_each(|outcome| match outcome {
        RotateGenRowOutcome::SkippedOtherGen => {
            skipped_other_gen = skipped_other_gen.saturating_add(1);
        }
        RotateGenRowOutcome::DryRunMatched => {
            matched_from_gen = matched_from_gen.saturating_add(1);
        }
        RotateGenRowOutcome::Reencrypted { bytes } => {
            matched_from_gen = matched_from_gen.saturating_add(1);
            reencrypted = reencrypted.saturating_add(1);
            bytes_reencrypted = bytes_reencrypted.saturating_add(bytes);
        }
        RotateGenRowOutcome::SkippedConcurrentChange => {
            matched_from_gen = matched_from_gen.saturating_add(1);
            skipped_concurrent_change = skipped_concurrent_change.saturating_add(1);
        }
        RotateGenRowOutcome::Failed(f) => {
            failed = failed.saturating_add(1);
            failures.push(f);
        }
    });
    failures.sort_by_key(|f| f.file_id);

    Ok(RotateGenReencryptReport {
        store_name: store.store_name().clone(),
        store_id,
        from_gen,
        to_gen,
        dry_run,
        scanned,
        matched_from_gen,
        reencrypted,
        skipped_other_gen,
        skipped_concurrent_change,
        failed,
        bytes_reencrypted,
        failures,
    })
}

async fn rotate_gen_one_row(
    store: &EncryptedStore,
    pool: &PgPool,
    cand: RotateGenCandidate,
    from_gen: u32,
    to_gen: u32,
    dry_run: bool,
) -> RotateGenRowOutcome {
    let file_id = cand.file_id;
    let external_uri = cand.external_uri.clone();
    match rotate_gen_one_row_inner(store, pool, &cand, from_gen, to_gen, dry_run).await {
        Ok(outcome) => outcome,
        Err(err) => RotateGenRowOutcome::Failed(RotateGenFailure {
            file_id,
            external_uri,
            error: format!("{err:#}"),
        }),
    }
}

async fn rotate_gen_one_row_inner(
    store: &EncryptedStore,
    pool: &PgPool,
    cand: &RotateGenCandidate,
    from_gen: u32,
    to_gen: u32,
    dry_run: bool,
) -> Result<RotateGenRowOutcome> {
    let store_name = store.store_name();
    let old_ref = BlobRef::parse_uri(&cand.external_uri).with_context(|| {
        format!(
            "invalid managed blob URI {:?} on vault.files row {}",
            cand.external_uri, cand.file_id
        )
    })?;
    let blob_id = match &old_ref {
        BlobRef::StoreV1 { store, blob_id } if store == store_name => *blob_id,
        _ => anyhow::bail!(
            "URI {:?} does not belong to encrypted store {store_name:?}",
            cand.external_uri
        ),
    };

    let expected_size = match cand.external_size_bytes {
        Some(v) => Some(
            u64::try_from(v)
                .with_context(|| format!("invalid negative external_size_bytes ({v})"))?,
        ),
        None => None,
    };
    let expected_sha = {
        let trimmed = cand.checksum.trim();
        if trimmed.is_empty() {
            None
        } else {
            let lower = trimmed.to_ascii_lowercase();
            if !is_valid_sha256_hex(&lower) {
                anyhow::bail!("invalid non-hex vault.files.checksum {:?}", cand.checksum);
            }
            Some(lower)
        }
    };

    let footer = store
        .verify_blob(blob_id, expected_size, expected_sha.as_deref(), true)
        .await
        .with_context(|| format!("EOF footer inspection failed for {}", cand.external_uri))?;
    if footer.gen_id != from_gen {
        return Ok(RotateGenRowOutcome::SkippedOtherGen);
    }
    if dry_run {
        return Ok(RotateGenRowOutcome::DryRunMatched);
    }

    // Hold shared `.maintenance.lock` on `LocalEncrypted` stores around copy + PG commit
    // (RFC 0008 Section 5.5).
    let write_lock: Option<StoreLockGuard> = store
        .acquire_write_lock()
        .await
        .with_context(|| format!("failed acquiring write lock for store {store_name:?}"))?;

    let stream = store
        .open_range(&old_ref, 0, None, expected_size, expected_sha.as_deref())
        .await
        .with_context(|| format!("failed opening source blob {}", cand.external_uri))?;
    let max_bytes = stream.total_size;
    let put = store
        .put_with_gen(stream.reader, max_bytes, to_gen)
        .await
        .with_context(|| {
            format!("failed re-encrypting blob under generation {to_gen} for store {store_name:?}")
        })?;

    if put.size_bytes != max_bytes {
        anyhow::bail!(
            "re-encrypted blob size {} != source plaintext length {max_bytes}",
            put.size_bytes
        );
    }
    if let Some(exp_size) = expected_size
        && put.size_bytes != exp_size
    {
        anyhow::bail!(
            "re-encrypted blob size {} != vault.files.external_size_bytes {exp_size}",
            put.size_bytes
        );
    }
    if let Some(ref exp_sha) = expected_sha
        && put.sha256_hex.as_str() != exp_sha.as_str()
    {
        anyhow::bail!(
            "re-encrypted blob SHA-256 ({}) != vault.files.checksum ({exp_sha})",
            put.sha256_hex
        );
    }

    let new_uri = put.blob_ref.to_uri();
    let new_size_i64 = i64::try_from(put.size_bytes)
        .context("re-encrypted blob plaintext size exceeds PostgreSQL BIGINT max")?;

    let mut tx = pool
        .begin()
        .await
        .context("failed starting rotate-gen PostgreSQL transaction")?;
    sqlx::query("SELECT pg_catalog.set_config('myctx.actor', 'myctx-cli', true)")
        .execute(&mut *tx)
        .await
        .context("failed setting myctx.actor GUC")?;
    sqlx::query("SELECT pg_catalog.set_config('myctx.reason', 'keys-rotate-gen', true)")
        .execute(&mut *tx)
        .await
        .context("failed setting myctx.reason GUC")?;

    let res = sqlx::query(
        "UPDATE vault.files
         SET external_uri = $1, external_size_bytes = $2
         WHERE id = $3 AND external_uri = $4",
    )
    .bind(&new_uri)
    .bind(new_size_i64)
    .bind(cand.file_id.as_uuid())
    .bind(&cand.external_uri)
    .execute(&mut *tx)
    .await
    .context("failed updating vault.files.external_uri during rotate-gen")?;

    tx.commit()
        .await
        .context("failed committing rotate-gen PostgreSQL transaction")?;
    drop(write_lock);

    if res.rows_affected() == 0 {
        Ok(RotateGenRowOutcome::SkippedConcurrentChange)
    } else {
        Ok(RotateGenRowOutcome::Reencrypted {
            bytes: put.size_bytes,
        })
    }
}
