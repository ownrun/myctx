use anyhow::{Context as _, Result};
use futures_util::stream::{self, StreamExt as _};
use myctx_blobs::options::RecipientPolicy;
use myctx_blobs::{EncryptedStore, copy_file};
use myctx_types::{BlobRef, GenerationId, Sha256Hex, StoreId, StoreName};
use serde::Serialize;
use sqlx::PgPool;

use crate::blobs::drain::count_open_uploads;
use crate::blobs::migrate::record_file_sizes;
use crate::owner::assert_owner;

/// Default bounded concurrent row workers for `keys rotate-gen --from <X> --to <Y>`.
pub const DEFAULT_ROTATE_GEN_CONCURRENCY: usize = 4;

/// Maximum permitted concurrent row workers for `keys rotate-gen --from <X> --to <Y>`.
pub const MAX_ROTATE_GEN_CONCURRENCY: usize = 16;

/// Options for `myctx keys --store <name> rotate-gen --from <X> --to <Y>`.
#[derive(Debug, Clone)]
pub struct RotateGenReencryptOptions {
    pub from_gen: GenerationId,
    pub to_gen: GenerationId,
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
    pub from_gen: GenerationId,
    pub to_gen: GenerationId,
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
    Reencrypted {
        bytes: u64,
    },
    SkippedConcurrentChange,
    Failed {
        /// The file is of the old generation, and what failed came after finding that out.
        matched: bool,
        failure: RotateGenFailure,
    },
}

/// Crash-resumable leak-response re-encryption on any [`EncryptedStore`] (`LocalEncrypted` or
/// `S3Encrypted`).
pub async fn run_keys_rotate_gen_reencrypt_encrypted(
    store: &EncryptedStore,
    pool: &PgPool,
    opts: RotateGenReencryptOptions,
) -> Result<RotateGenReencryptReport> {
    if opts.dry_run {
        return claimed(store, pool, opts).await;
    }
    assert_owner(pool).await?;
    myctx_database::maintenance::Maintenance::new(pool.clone())
        .run(myctx_database::maintenance::Operation::Rotate, async {
            claimed(store, pool, opts).await
        })
        .await
}

async fn claimed(
    store: &EncryptedStore,
    pool: &PgPool,
    opts: RotateGenReencryptOptions,
) -> Result<RotateGenReencryptReport> {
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
    if store.encryption().recipient_policy != RecipientPolicy::PqRequired {
        anyhow::bail!(
            "store {:?} has recipient_policy = \"legacy-read-only\" and cannot re-encrypt blobs",
            store.store_name()
        );
    }

    let encryption = store.encryption();
    if encryption.active_gen == opts.from_gen {
        anyhow::bail!(
            "Barrier Step 1 guard: refusing to re-encrypt off generation {} while active_gen still points to {}; switch active_gen to {} and restart the server first",
            opts.from_gen,
            opts.from_gen,
            opts.to_gen
        );
    }
    if encryption.active_gen != opts.to_gen {
        anyhow::bail!(
            "Barrier Step 1 guard: target generation --to {} must equal active_gen ({}) in store {:?} so blobs are never re-encrypted onto a non-active generation",
            opts.to_gen,
            encryption.active_gen,
            store.store_name()
        );
    }
    if encryption.generation(opts.from_gen).is_none() {
        anyhow::bail!(
            "source generation {} is not loaded in store {:?} (check [files.stores.{}.encryption].generations)",
            opts.from_gen,
            store.store_name(),
            store.store_name()
        );
    }
    if encryption.generation(opts.to_gen).is_none() {
        anyhow::bail!(
            "target generation {} is not loaded in store {:?} (check [files.stores.{}.encryption].generations)",
            opts.to_gen,
            store.store_name(),
            store.store_name()
        );
    }

    assert_owner(pool)
        .await
        .context("keys rotate-gen MUST connect as PostgreSQL owner role `myctx_owner`")?;

    let store_name = store.store_name().as_str();
    let store_id = store.store_id();

    // Barrier Step 2 guard: zero non-terminal uploads may remain pinned to `(store_id, from_gen)`.
    let non_terminal_uploads = count_open_uploads(pool, store_id, Some(opts.from_gen))
        .await
        .context("failed checking rotate-gen Barrier Step 2")?;
    if non_terminal_uploads > 0 {
        anyhow::bail!(
            "Barrier Step 2 guard: {non_terminal_uploads} non-terminal upload session(s) remain pinned to store {store_name:?} generation {}; run `myctx keys --store {store_name} drain-uploads --gen {}` first",
            opts.from_gen,
            opts.from_gen
        );
    }

    let uri_prefix = format!("store:{store_name}/v1/");
    let candidates: Vec<RotateGenCandidate> = sqlx::query_as(
        "SELECT sha256, uri, size_bytes FROM context.blobs WHERE starts_with(uri, $1)
         ORDER BY created_at, sha256",
    )
    .bind(&uri_prefix)
    .fetch_all(pool)
    .await
    .context("failed querying context.blobs for rotate-gen")?;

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
        RotateGenRowOutcome::Failed { matched, failure } => {
            matched_from_gen = matched_from_gen.saturating_add(u64::from(matched));
            failed = failed.saturating_add(1);
            failures.push(failure);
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
    from_gen: GenerationId,
    to_gen: GenerationId,
    dry_run: bool,
) -> RotateGenRowOutcome {
    let (matched, err) = match find_old_file(store, &cand, from_gen).await {
        Ok(None) => return RotateGenRowOutcome::SkippedOtherGen,
        Ok(Some(_)) if dry_run => return RotateGenRowOutcome::DryRunMatched,
        Ok(Some(old)) => match encrypt_again(store, pool, &cand, old, to_gen).await {
            Ok(outcome) => return outcome,
            Err(err) => (true, err),
        },
        Err(err) => (false, err),
    };
    let error = format!("{err:#}");
    tracing::warn!(
        sha256 = %cand.sha256,
        uri = %cand.uri,
        %error,
        "keys rotate-gen could not encrypt a file again"
    );
    RotateGenRowOutcome::Failed {
        matched,
        failure: RotateGenFailure {
            sha256: cand.sha256,
            uri: cand.uri,
            error,
        },
    }
}

/// A stored file of the old generation, and what its copy must have.
struct OldFile {
    blob_ref: BlobRef,
    expected_size: Option<u64>,
    expected_sha256: Sha256Hex,
}

/// `None` if the file is of another generation.
async fn find_old_file(
    store: &EncryptedStore,
    cand: &RotateGenCandidate,
    from_gen: GenerationId,
) -> Result<Option<OldFile>> {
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
    let expected_sha256 = Sha256Hex::try_new(&cand.sha256).context("invalid sha256")?;
    let info = store
        .verify_blob(blob_id, expected_size, Some(&expected_sha256), true)
        .await
        .with_context(|| format!("EOF footer inspection failed for {}", cand.uri))?;
    Ok((info.gen_id == from_gen).then_some(OldFile {
        blob_ref: old_ref,
        expected_size,
        expected_sha256,
    }))
}

async fn encrypt_again(
    store: &EncryptedStore,
    pool: &PgPool,
    cand: &RotateGenCandidate,
    old: OldFile,
    to_gen: GenerationId,
) -> Result<RotateGenRowOutcome> {
    myctx_database::maintenance::check().await?;
    let put = copy_file(
        store,
        &old.blob_ref,
        store,
        old.expected_size,
        &old.expected_sha256,
    )
    .await
    .with_context(|| {
        format!(
            "failed re-encrypting {} under generation {to_gen}",
            cand.uri
        )
    })?;

    myctx_blobs::read_back(store, &put).await?;
    let new_uri = put.blob_ref.to_uri();
    let new_size_i64 = i64::try_from(put.size_bytes)
        .context("re-encrypted blob plaintext size exceeds PostgreSQL BIGINT max")?;

    let mut tx = crate::owner::OwnerTx::begin(pool).await?;
    myctx_database::maintenance::lock(&mut tx).await?;
    let res = sqlx::query(
        "UPDATE context.blobs SET uri = $1, size_bytes = $2 WHERE sha256 = $3 AND uri = $4",
    )
    .bind(&new_uri)
    .bind(new_size_i64)
    .bind(&cand.sha256)
    .bind(&cand.uri)
    .execute(&mut *tx)
    .await
    .context("failed updating context.blobs during rotate-gen")?;

    tx.commit().await?;
    if res.rows_affected() == 0 {
        Ok(RotateGenRowOutcome::SkippedConcurrentChange)
    } else {
        Ok(RotateGenRowOutcome::Reencrypted {
            bytes: put.size_bytes,
        })
    }
}
