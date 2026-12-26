use anyhow::{Context as _, Result};
use futures_util::stream::{self, StreamExt as _};
use myctx_blobs::{BlobStore as _, EncryptedStore, StoreLockGuard};
use myctx_core::config::RecipientPolicy;
use myctx_core::owner::assert_owner;
use myctx_core::types::BlobRef;
use myctx_types::{StoreId, StoreName};
use serde::Serialize;
use sqlx::PgPool;

use crate::migrate::record_file_sizes;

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

/// Per-blob failure captured during `keys rotate-gen --from <X> --to <Y>`.
#[derive(Debug, Clone, Serialize)]
pub struct RotateGenFailure {
    pub sha256: String,
    pub uri: String,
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

#[derive(sqlx::FromRow)]
struct RotateGenCandidate {
    sha256: String,
    uri: String,
    size_bytes: Option<i64>,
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

    assert_owner(pool)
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
    let candidates: Vec<RotateGenCandidate> = sqlx::query_as(
        "SELECT sha256, uri, size_bytes FROM vault.blobs WHERE starts_with(uri, $1)
         ORDER BY created_at, sha256",
    )
    .bind(&uri_prefix)
    .fetch_all(pool)
    .await
    .context("failed querying vault.blobs for rotate-gen")?;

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
    if !dry_run {
        record_file_sizes(pool).await?;
    }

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
    failures.sort_by(|a, b| a.sha256.cmp(&b.sha256));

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
    match rotate_gen_one_row_inner(store, pool, &cand, from_gen, to_gen, dry_run).await {
        Ok(outcome) => outcome,
        Err(err) => RotateGenRowOutcome::Failed(RotateGenFailure {
            sha256: cand.sha256,
            uri: cand.uri,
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
    let old_ref = BlobRef::parse_uri(&cand.uri).with_context(|| {
        format!(
            "invalid managed blob URI {:?} of contents {}",
            cand.uri, cand.sha256
        )
    })?;
    let blob_id = match &old_ref {
        BlobRef::StoreV1 { store, blob_id } if store == store_name => *blob_id,
        _ => anyhow::bail!(
            "URI {:?} does not belong to encrypted store {store_name:?}",
            cand.uri
        ),
    };

    let expected_size = match cand.size_bytes {
        Some(v) => {
            Some(u64::try_from(v).with_context(|| format!("invalid negative size_bytes ({v})"))?)
        }
        None => None,
    };
    let footer = store
        .verify_blob(blob_id, expected_size, Some(&cand.sha256), true)
        .await
        .with_context(|| format!("EOF footer inspection failed for {}", cand.uri))?;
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
        .open_range(&old_ref, 0, None, expected_size, Some(&cand.sha256))
        .await
        .with_context(|| format!("failed opening source blob {}", cand.uri))?;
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
            "re-encrypted blob size {} != vault.blobs.size_bytes {exp_size}",
            put.size_bytes
        );
    }
    if put.sha256_hex.as_str() != cand.sha256 {
        anyhow::bail!(
            "re-encrypted blob SHA-256 ({}) != vault.blobs.sha256 ({})",
            put.sha256_hex,
            cand.sha256
        );
    }

    let new_uri = put.blob_ref.to_uri();
    let new_size_i64 = i64::try_from(put.size_bytes)
        .context("re-encrypted blob plaintext size exceeds PostgreSQL BIGINT max")?;

    let res = sqlx::query(
        "UPDATE vault.blobs SET uri = $1, size_bytes = $2 WHERE sha256 = $3 AND uri = $4",
    )
    .bind(&new_uri)
    .bind(new_size_i64)
    .bind(&cand.sha256)
    .bind(&cand.uri)
    .execute(pool)
    .await
    .context("failed updating vault.blobs during rotate-gen")?;
    drop(write_lock);

    if res.rows_affected() == 0 {
        Ok(RotateGenRowOutcome::SkippedConcurrentChange)
    } else {
        Ok(RotateGenRowOutcome::Reencrypted {
            bytes: put.size_bytes,
        })
    }
}
