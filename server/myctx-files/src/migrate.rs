use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{Context as _, Result};
use futures_util::stream::{self, StreamExt as _};
use myctx_blobs::blob_store::{BlobStore as _, encode_hex_lower};
use myctx_blobs::registry::StoreRegistry;
use myctx_core::RowEntityUuid;
use myctx_core::config::{Config, StoreConfig};
use myctx_core::types::{BlobPutResult, BlobRef, is_valid_sha256_hex};
use myctx_types::{DocumentUuid, FileUuid, StoreName};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use sqlx::{PgPool, Row as _};
use subtle::ConstantTimeEq as _;
use tokio::io::AsyncReadExt as _;

use crate::gc::assert_db_owner_context;

/// Default bounded row concurrency for `migrate-blobs`.
pub const DEFAULT_MIGRATE_CONCURRENCY: usize = 4;

/// Maximum permitted row concurrency for `migrate-blobs`.
pub const MAX_MIGRATE_CONCURRENCY: usize = 16;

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
    StoreRegistry::open_from_config_for_migration(config, &opts.to_store, opts.dry_run).await
}

/// Per-file failure captured during [`run_migrate_blobs`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MigrateBlobFailure {
    pub file_id: FileUuid,
    pub external_uri: String,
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

/// Candidate `vault.files` row loaded for migration and preflight checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrateCandidateRow {
    pub file_id: FileUuid,
    pub document_id: DocumentUuid,
    pub external_uri: String,
    pub external_size_bytes: Option<u64>,
    pub checksum: String,
    pub is_archived: bool,
}

/// Conflict detected during `--to local` `uq_vault_files_document_uri` preflight validation
/// (RFC 0006 Section 7.3 step 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalPreflightConflict {
    /// Active source row lacks a valid 64-hex SHA-256 checksum required for `blob:sha256/<hex>`.
    InvalidChecksum {
        file_id: FileUuid,
        document_id: DocumentUuid,
        checksum: String,
    },
    /// Two or more active source rows on the same document share a checksum and would violate
    /// `uq_vault_files_document_uri` once rewritten to `blob:sha256/<checksum>`.
    DuplicateActiveSource {
        document_id: DocumentUuid,
        target_uri: String,
        file_ids: Vec<FileUuid>,
    },
    /// An active source row would collide with an already-existing active local row on the same document.
    ExistingActiveLocalCollision {
        document_id: DocumentUuid,
        target_uri: String,
        source_file_id: FileUuid,
        existing_file_id: FileUuid,
    },
}

/// Pure preflight validator for `--to local` migrations against `uq_vault_files_document_uri`
/// (`UNIQUE (document_id, external_uri) WHERE external_uri IS NOT NULL AND archived_at IS NULL`).
///
/// Checks ALL active (`!is_archived`) source rows for:
/// 1. Missing or invalid 64-hex SHA-256 `checksum`.
/// 2. Duplicate `(document_id, lower(checksum))` pairs among active source rows.
/// 3. Collisions with already-existing active destination-local rows (`existing_active_local`,
///    supplied as `(file_id, document_id, external_uri)` tuples).
pub fn check_local_destination_preflight(
    candidates: &[MigrateCandidateRow],
    existing_active_local: &[(FileUuid, DocumentUuid, String)],
) -> Vec<LocalPreflightConflict> {
    let mut conflicts = Vec::new();
    let mut active_by_target: BTreeMap<(DocumentUuid, String), Vec<FileUuid>> = BTreeMap::new();
    let mut active_valid_targets: Vec<(FileUuid, DocumentUuid, String)> = Vec::new();

    candidates.iter().for_each(|row| {
        if row.is_archived {
            return;
        }
        let norm_checksum = row.checksum.trim().to_ascii_lowercase();
        if !is_valid_sha256_hex(&norm_checksum) {
            conflicts.push(LocalPreflightConflict::InvalidChecksum {
                file_id: row.file_id,
                document_id: row.document_id,
                checksum: row.checksum.clone(),
            });
            return;
        }
        let target_uri = format!("blob:sha256/{norm_checksum}");
        active_by_target
            .entry((row.document_id, target_uri.clone()))
            .or_default()
            .push(row.file_id);
        active_valid_targets.push((row.file_id, row.document_id, target_uri));
    });

    conflicts.extend(
        active_by_target
            .into_iter()
            .filter(|(_, file_ids)| file_ids.len() > 1)
            .map(|((document_id, target_uri), file_ids)| {
                LocalPreflightConflict::DuplicateActiveSource {
                    document_id,
                    target_uri,
                    file_ids,
                }
            }),
    );

    let existing_map: HashMap<(DocumentUuid, String), FileUuid> = existing_active_local
        .iter()
        .map(|(file_id, document_id, uri)| ((*document_id, uri.clone()), *file_id))
        .collect();

    active_valid_targets
        .into_iter()
        .for_each(|(source_file_id, document_id, target_uri)| {
            if let Some(&existing_file_id) = existing_map.get(&(document_id, target_uri.clone()))
                && existing_file_id != source_file_id
            {
                conflicts.push(LocalPreflightConflict::ExistingActiveLocalCollision {
                    document_id,
                    target_uri,
                    source_file_id,
                    existing_file_id,
                });
            }
        });

    conflicts
}

/// Format `--to local` preflight conflicts into a human-readable operator diagnostic listing all
/// conflicting `file_id`s.
pub fn format_local_preflight_conflicts(conflicts: &[LocalPreflightConflict]) -> String {
    let mut lines = Vec::with_capacity(conflicts.len() + 1);
    lines.push(format!(
        "migrate-blobs --to local preflight failed with {} conflict(s) (no blobs copied or rows updated):",
        conflicts.len()
    ));
    lines.extend(conflicts.iter().map(|conflict| match conflict {
            LocalPreflightConflict::InvalidChecksum {
                file_id,
                document_id,
                checksum,
            } => {
                format!(
                    "  - invalid/missing SHA-256 checksum for active file_id={file_id} (document_id={document_id}, checksum={checksum:?})"
                )
            }
            LocalPreflightConflict::DuplicateActiveSource {
                document_id,
                target_uri,
                file_ids,
            } => {
                let ids: Vec<String> = file_ids.iter().map(FileUuid::to_string).collect();
                format!(
                    "  - duplicate active source rows on document_id={document_id} targeting {target_uri}: file_ids=[{}]",
                    ids.join(", ")
                )
            }
            LocalPreflightConflict::ExistingActiveLocalCollision {
                document_id,
                target_uri,
                source_file_id,
                existing_file_id,
            } => {
                format!(
                    "  - active source file_id={source_file_id} collides with existing active local file_id={existing_file_id} on document_id={document_id} ({target_uri})"
                )
            }
    }));
    lines.join("\n")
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
            "source blob {src_ref} size {} does not match expected external_size_bytes {exp_size}",
            stream.total_size
        );
    }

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
            "migrated blob size {} does not match vault.files.external_size_bytes {exp_size}",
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
/// 3. Runs complete `uq_vault_files_document_uri` preflight validation for `--to local` BEFORE
///    copying any blob or modifying any row.
/// 4. Processes per `vault.files.id` row with bounded concurrency (zero cross-user dedup: S3
///    destinations always mint a fresh `BlobId` and fresh `per_blob_dek` per row).
/// 5. Never deletes source blobs during migration (crash-resumable and reversible).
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

    let from_cfg = config.files.store(&opts.from_store).with_context(|| {
        format!(
            "migrate-blobs source store {:?} is not configured in [files.stores]",
            opts.from_store
        )
    })?;
    let to_cfg = config.files.store(&opts.to_store).with_context(|| {
        format!(
            "migrate-blobs destination store {:?} is not configured in [files.stores]",
            opts.to_store
        )
    })?;

    if !registry.contains_store(&opts.from_store) {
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

    let from_uses_cas = from_cfg.uses_legacy_cas();
    let to_uses_cas = to_cfg.uses_legacy_cas();
    if from_uses_cas != registry.uses_legacy_cas(&opts.from_store) {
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
    assert_db_owner_context(pool).await?;

    let uri_prefix = if from_uses_cas {
        "blob:sha256/".to_string()
    } else {
        format!("store:{}/v1/", opts.from_store)
    };

    // Query ALL matching rows (active AND soft-archived) in deterministic order.
    let raw_rows = sqlx::query(
        "SELECT id, document_id, external_uri, external_size_bytes, checksum, (archived_at IS NOT NULL) AS is_archived
         FROM vault.files
         WHERE external_uri IS NOT NULL
           AND starts_with(external_uri, $1)
         ORDER BY created_at ASC, id ASC",
    )
    .bind(&uri_prefix)
    .fetch_all(pool)
    .await
    .context("migrate-blobs failed querying candidate vault.files rows")?;

    let candidates = raw_rows
        .into_iter()
        .map(|r| {
            let file_id: FileUuid = r
                .entity_uuid("id")
                .context("invalid file id in vault.files")?;
            let document_id: DocumentUuid = r
                .entity_uuid("document_id")
                .context("invalid document_id in vault.files")?;
            let external_uri: String = r.try_get("external_uri")?;
            let raw_size: Option<i64> = r.try_get("external_size_bytes")?;
            let external_size_bytes = match raw_size {
                Some(v) => Some(u64::try_from(v).with_context(|| {
                    format!("vault.files row {file_id} has negative external_size_bytes ({v})")
                })?),
                None => None,
            };
            let checksum: String = r.try_get("checksum")?;
            let is_archived: bool = r.try_get("is_archived")?;
            Ok(MigrateCandidateRow {
                file_id,
                document_id,
                external_uri,
                external_size_bytes,
                checksum,
                is_archived,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    // Complete `uq_vault_files_document_uri` preflight ONLY when destination uses legacy CAS (`blob:sha256/*`).
    if to_uses_cas {
        let active_document_ids: Vec<_> = candidates
            .iter()
            .filter(|c| !c.is_archived)
            .map(|c| c.document_id)
            .collect::<HashSet<DocumentUuid>>()
            .into_iter()
            .map(DocumentUuid::into_uuid)
            .collect();

        let existing_active_local: Vec<(FileUuid, DocumentUuid, String)> =
            if active_document_ids.is_empty() {
                Vec::new()
            } else {
                let existing_rows = sqlx::query(
                    "SELECT id, document_id, external_uri
                     FROM vault.files
                     WHERE document_id = ANY($1)
                       AND archived_at IS NULL
                       AND external_uri IS NOT NULL
                       AND starts_with(external_uri, 'blob:sha256/')",
                )
                .bind(&active_document_ids)
                .fetch_all(pool)
                .await
                .context("migrate-blobs failed querying existing active local vault.files rows")?;

                existing_rows
                    .into_iter()
                    .map(|er| {
                        Ok((
                            er.entity_uuid("id")
                                .context("invalid existing local file id in vault.files")?,
                            er.entity_uuid("document_id")
                                .context("invalid existing local document_id in vault.files")?,
                            er.try_get("external_uri")?,
                        ))
                    })
                    .collect::<Result<Vec<_>>>()?
            };

        let conflicts = check_local_destination_preflight(&candidates, &existing_active_local);
        if !conflicts.is_empty() {
            anyhow::bail!("{}", format_local_preflight_conflicts(&conflicts));
        }
    }

    let total_candidates = candidates.len() as u64;
    let verify = opts.resolve_verify(from_cfg, to_cfg);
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

    let from_store = opts.from_store.clone();
    let to_store = opts.to_store.clone();

    let outcomes: Vec<RowMigrateOutcome> = stream::iter(candidates)
        .map(|row| {
            let from_store = &from_store;
            let to_store = &to_store;
            async move {
                migrate_one_row(
                    registry,
                    pool,
                    row,
                    from_store,
                    from_uses_cas,
                    to_store,
                    verify,
                )
                .await
            }
        })
        .buffer_unordered(opts.concurrency)
        .collect()
        .await;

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
    failures.sort_by_key(|f| f.file_id);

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

async fn migrate_one_row(
    registry: &StoreRegistry,
    pool: &PgPool,
    row: MigrateCandidateRow,
    from_store: &StoreName,
    from_is_local: bool,
    to_store: &StoreName,
    verify: bool,
) -> RowMigrateOutcome {
    let file_id = row.file_id;
    let external_uri = row.external_uri.clone();

    match migrate_one_row_inner(
        registry,
        pool,
        &row,
        from_store,
        from_is_local,
        to_store,
        verify,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            tracing::warn!(
                file_id = %file_id,
                external_uri = %external_uri,
                error = %err,
                "migrate-blobs failed migrating file row"
            );
            RowMigrateOutcome::Failed(MigrateBlobFailure {
                file_id,
                external_uri,
                error: format!("{err:#}"),
            })
        }
    }
}

async fn migrate_one_row_inner(
    registry: &StoreRegistry,
    pool: &PgPool,
    row: &MigrateCandidateRow,
    from_store: &StoreName,
    from_is_local: bool,
    to_store: &StoreName,
    verify: bool,
) -> Result<RowMigrateOutcome> {
    let src_ref = BlobRef::parse_uri(&row.external_uri).with_context(|| {
        format!(
            "invalid managed blob URI {:?} on vault.files row {}",
            row.external_uri, row.file_id
        )
    })?;

    match (&src_ref, from_is_local) {
        (BlobRef::LocalSha256(_), true) => {}
        (BlobRef::StoreV1 { store, .. }, false) if store == from_store => {}
        _ => {
            anyhow::bail!(
                "source URI {:?} on vault.files row {} does not match source store {from_store:?}",
                row.external_uri,
                row.file_id
            );
        }
    }

    let expected_sha = {
        let trimmed = row.checksum.trim();
        if trimmed.is_empty() {
            // When migrating a local `blob:sha256/<hex>` row with an empty checksum column,
            // fall back to the content-addressed URI's SHA-256 so integrity is still verified.
            match &src_ref {
                BlobRef::LocalSha256(uri_sha) => Some(uri_sha.as_str().to_string()),
                BlobRef::StoreV1 { .. } => None,
            }
        } else {
            let lower = trimmed.to_ascii_lowercase();
            if !is_valid_sha256_hex(&lower) {
                anyhow::bail!(
                    "vault.files row {} has invalid non-hex checksum {:?}",
                    row.file_id,
                    row.checksum
                );
            }
            Some(lower)
        }
    };

    // Hold destination shared write lock from staging/copy through PostgreSQL commit (RFC 0008 Section 5.5).
    let _write_lock = registry
        .acquire_write_lock(to_store)
        .await
        .with_context(|| {
            format!("migrate-blobs failed acquiring shared write lock for {to_store:?}")
        })?;

    let put = copy_and_verify_single_blob(
        registry,
        &src_ref,
        to_store,
        row.external_size_bytes,
        expected_sha.as_deref(),
        verify,
    )
    .await?;

    let new_uri = put.blob_ref.to_uri();
    let new_size_i64 = i64::try_from(put.size_bytes)
        .context("migrated blob plaintext size exceeds PostgreSQL BIGINT max")?;

    let mut tx = pool
        .begin()
        .await
        .context("failed starting migrate-blobs PostgreSQL transaction")?;
    sqlx::query("SELECT pg_catalog.set_config('myctx.actor', 'myctx-cli', true)")
        .execute(&mut *tx)
        .await
        .context("failed setting myctx.actor GUC")?;
    sqlx::query("SELECT pg_catalog.set_config('myctx.reason', 'migrate-blobs', true)")
        .execute(&mut *tx)
        .await
        .context("failed setting myctx.reason GUC")?;

    let res = sqlx::query(
        "UPDATE vault.files
         SET external_uri = $1,
             external_size_bytes = $2,
             checksum = CASE WHEN btrim(checksum) = '' THEN $3 ELSE checksum END
         WHERE id = $4 AND external_uri = $5",
    )
    .bind(&new_uri)
    .bind(new_size_i64)
    .bind(put.sha256_hex.as_str())
    .bind(row.file_id.as_uuid())
    .bind(&row.external_uri)
    .execute(&mut *tx)
    .await
    .context("failed updating vault.files.external_uri")?;

    tx.commit()
        .await
        .context("failed committing migrate-blobs PostgreSQL transaction")?;

    drop(_write_lock);

    if res.rows_affected() == 0 {
        Ok(RowMigrateOutcome::SkippedAlreadyMigrated)
    } else {
        Ok(RowMigrateOutcome::Migrated {
            bytes_copied: put.size_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Cursor;
    use std::sync::Arc;

    use myctx_blobs::blob_store::{BlobStore, LocalPlaintextBlobStore};
    use myctx_blobs::mock_s3::{DEFAULT_MOCK_MIN_PART_BYTES, MockS3Server};
    use myctx_blobs::s3_store::S3EncryptedBlobStore;
    use myctx_blobs::test_helpers::TestS3Fixture;
    use myctx_core::config::RecipientPolicy;
    use myctx_core::types::BlobError;
    use myctx_types::{BlobId, DocumentUuid, FileUuid, StoreName};

    use super::*;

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

    #[test]
    fn preflight_local_detects_invalid_checksum_active_dupes_and_existing_local_collisions() {
        let document_a = DocumentUuid::now_v7();
        let document_b = DocumentUuid::now_v7();
        let sha1 = "a".repeat(64);
        let sha1_upper = "A".repeat(64);
        let sha2 = "b".repeat(64);
        let sha3 = "c".repeat(64);

        let f_bad_sha = FileUuid::now_v7();
        let f_dup_1 = FileUuid::now_v7();
        let f_dup_2 = FileUuid::now_v7();
        let f_archived_same = FileUuid::now_v7();
        let f_other_document_same = FileUuid::now_v7();
        let f_collides_existing = FileUuid::now_v7();
        let f_existing_local = FileUuid::now_v7();
        let f_clean = FileUuid::now_v7();

        let candidates = vec![
            // 1. Missing/invalid checksum on active row -> InvalidChecksum
            MigrateCandidateRow {
                file_id: f_bad_sha,
                document_id: document_a,
                external_uri: format!("store:myb2/v1/{}", BlobId::now_v7()),
                external_size_bytes: Some(10),
                checksum: "not-hex".to_string(),
                is_archived: false,
            },
            // 2. Duplicate active source rows on same document (case-insensitive checksum match)
            MigrateCandidateRow {
                file_id: f_dup_1,
                document_id: document_a,
                external_uri: format!("store:myb2/v1/{}", BlobId::now_v7()),
                external_size_bytes: Some(20),
                checksum: sha1.clone(),
                is_archived: false,
            },
            MigrateCandidateRow {
                file_id: f_dup_2,
                document_id: document_a,
                external_uri: format!("store:myb2/v1/{}", BlobId::now_v7()),
                external_size_bytes: Some(20),
                checksum: sha1_upper,
                is_archived: false,
            },
            // 3. Soft-archived row with same checksum on same document -> NOT a conflict!
            MigrateCandidateRow {
                file_id: f_archived_same,
                document_id: document_a,
                external_uri: format!("store:myb2/v1/{}", BlobId::now_v7()),
                external_size_bytes: Some(20),
                checksum: sha1.clone(),
                is_archived: true,
            },
            // 4. Same checksum on DIFFERENT document -> NOT a conflict!
            MigrateCandidateRow {
                file_id: f_other_document_same,
                document_id: document_b,
                external_uri: format!("store:myb2/v1/{}", BlobId::now_v7()),
                external_size_bytes: Some(20),
                checksum: sha1.clone(),
                is_archived: false,
            },
            // 5. Collides with existing active destination-local row on document_b
            MigrateCandidateRow {
                file_id: f_collides_existing,
                document_id: document_b,
                external_uri: format!("store:myb2/v1/{}", BlobId::now_v7()),
                external_size_bytes: Some(30),
                checksum: sha2.clone(),
                is_archived: false,
            },
            // 6. Clean active row with no conflict
            MigrateCandidateRow {
                file_id: f_clean,
                document_id: document_b,
                external_uri: format!("store:myb2/v1/{}", BlobId::now_v7()),
                external_size_bytes: Some(40),
                checksum: sha3,
                is_archived: false,
            },
        ];

        let existing_active_local =
            vec![(f_existing_local, document_b, format!("blob:sha256/{sha2}"))];

        let conflicts = check_local_destination_preflight(&candidates, &existing_active_local);
        assert_eq!(conflicts.len(), 3);
        assert!(
            conflicts.contains(&LocalPreflightConflict::InvalidChecksum {
                file_id: f_bad_sha,
                document_id: document_a,
                checksum: "not-hex".to_string(),
            })
        );
        assert!(
            conflicts.contains(&LocalPreflightConflict::DuplicateActiveSource {
                document_id: document_a,
                target_uri: format!("blob:sha256/{sha1}"),
                file_ids: vec![f_dup_1, f_dup_2],
            })
        );
        assert!(
            conflicts.contains(&LocalPreflightConflict::ExistingActiveLocalCollision {
                document_id: document_b,
                target_uri: format!("blob:sha256/{sha2}"),
                source_file_id: f_collides_existing,
                existing_file_id: f_existing_local,
            })
        );

        let msg = format_local_preflight_conflicts(&conflicts);
        assert!(msg.contains(&f_bad_sha.to_string()));
        assert!(msg.contains(&f_dup_1.to_string()));
        assert!(msg.contains(&f_dup_2.to_string()));
        assert!(msg.contains(&f_collides_existing.to_string()));
        assert!(msg.contains(&f_existing_local.to_string()));
        assert!(!msg.contains(&f_archived_same.to_string()));
        assert!(!msg.contains(&f_other_document_same.to_string()));
        assert!(!msg.contains(&f_clean.to_string()));
    }

    #[test]
    fn preflight_local_passes_when_only_archived_rows_share_checksum_or_distinct_documents() {
        let document_a = DocumentUuid::now_v7();
        let document_b = DocumentUuid::now_v7();
        let sha = "d".repeat(64);
        let candidates = vec![
            MigrateCandidateRow {
                file_id: FileUuid::now_v7(),
                document_id: document_a,
                external_uri: format!("store:myb2/v1/{}", BlobId::now_v7()),
                external_size_bytes: Some(12),
                checksum: sha.clone(),
                is_archived: false,
            },
            MigrateCandidateRow {
                file_id: FileUuid::now_v7(),
                document_id: document_a,
                external_uri: format!("store:myb2/v1/{}", BlobId::now_v7()),
                external_size_bytes: Some(12),
                checksum: sha.clone(),
                is_archived: true,
            },
            MigrateCandidateRow {
                file_id: FileUuid::now_v7(),
                document_id: document_b,
                external_uri: format!("store:myb2/v1/{}", BlobId::now_v7()),
                external_size_bytes: Some(12),
                checksum: sha,
                is_archived: false,
            },
        ];
        // Existing active local row on document_a has a different hash -> no collision
        let existing = vec![(
            FileUuid::now_v7(),
            document_a,
            format!("blob:sha256/{}", "e".repeat(64)),
        )];
        let conflicts = check_local_destination_preflight(&candidates, &existing);
        assert!(conflicts.is_empty());
    }

    #[tokio::test]
    async fn copy_and_verify_supports_local_to_s3_s3_to_s3_s3_to_local_with_zero_cross_user_dedup()
    -> Result<()> {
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

        // Seed identical plaintext in local store (representing two separate vault.files rows)
        let payload = b"%PDF-1.7 identical family tax document bytes".to_vec();
        let local_put = registry
            .put_to_store(&local_name, Box::pin(Cursor::new(payload.clone())), 4096)
            .await?;

        // 1. local -> s3_a TWICE (two separate rows sharing local content):
        //    MUST allocate TWO distinct BlobIds and distinct ciphertexts (zero cross-user dedup!).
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
            "S3 migration MUST allocate a fresh BlobId per row (zero cross-user dedup)"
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
            .get_raw_object(&s3_a.store_config().blob_object_key(id1))
            .context("row1 ciphertext missing")?;
        let ct2 = mock_a
            .get_raw_object(&s3_a.store_config().blob_object_key(id2))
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
                .get_raw_object(&s3_b.store_config().blob_object_key(id_b))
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
        let cas_cfg = StoreConfig::LocalPlaintext(myctx_core::config::LocalPlaintextConfig {
            blob_dir: local_root.path().to_path_buf(),
        });
        let enc_cfg = StoreConfig::LocalEncrypted(Box::new(enc_a_fx.config));
        let s3_cfg = StoreConfig::S3Encrypted(Box::new(s3_store.store_config().clone()));
        let default_opts = MigrateBlobsOptions::new(local_name.clone(), enc_a_name.clone());
        assert!(default_opts.resolve_verify(&cas_cfg, &enc_cfg));
        assert!(default_opts.resolve_verify(&cas_cfg, &s3_cfg));
        assert!(
            default_opts.resolve_verify(&enc_cfg, &cas_cfg),
            "reverse migration local_enc -> local CAS must default verify to true"
        );
        assert!(
            default_opts.resolve_verify(&s3_cfg, &cas_cfg),
            "reverse migration s3 -> local CAS must default verify to true"
        );
        assert!(!default_opts.resolve_verify(&enc_cfg, &s3_cfg));
        let no_verify_opts = MigrateBlobsOptions {
            verify: Some(false),
            ..default_opts.clone()
        };
        assert!(!no_verify_opts.resolve_verify(&cas_cfg, &enc_cfg));
        assert!(!no_verify_opts.resolve_verify(&enc_cfg, &cas_cfg));

        let payload = b"%PDF-1.7 full 3x3 migration matrix verification payload!".to_vec();
        let cas_put = registry
            .put_to_store(&local_name, Box::pin(Cursor::new(payload.clone())), 4096)
            .await?;

        // 1. local_plaintext -> local_enc_a TWICE (zero cross-user dedup: distinct BlobIds)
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

        // 6. Reverse migration local_enc_a -> local_plaintext with damaged existing CAS file MUST fail
        //    closed on AlreadyExists dedup (even when verify == false AND when verify == true).
        let cas_file_path = local_root
            .join("sha256")
            .join(&cas_put.sha256_hex[0..2])
            .join(&cas_put.sha256_hex[2..4])
            .join(cas_put.sha256_hex.as_str());
        let mut damaged = payload.clone();
        damaged[0] ^= 0xFF;
        fs::write(&cas_file_path, &damaged)?;

        assert!(
            copy_and_verify_single_blob(
                &registry,
                &back_enc.blob_ref,
                &local_name,
                Some(back_enc.size_bytes),
                Some(&back_enc.sha256_hex),
                false,
            )
            .await
            .is_err(),
            "reverse migration to local CAS must reject damaged existing CAS file even with verify=false"
        );
        assert!(
            copy_and_verify_single_blob(
                &registry,
                &back_enc.blob_ref,
                &local_name,
                Some(back_enc.size_bytes),
                Some(&back_enc.sha256_hex),
                true,
            )
            .await
            .is_err(),
            "reverse migration to local CAS must reject damaged existing CAS file with verify=true"
        );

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

        let toml = myctx_blobs::test_helpers::test_config_toml(&format!(
            "[files]\ndefault_store = \"local_enc\"\n\n\
             [files.stores.local]\ntype = \"local\"\nblob_dir = {:?}\n\n{}",
            local_root.path().display().to_string(),
            enc_fx.toml_block(),
        ));
        let mut store_secrets = HashMap::new();
        store_secrets.insert(enc_name.clone(), enc_fx.store_secrets());
        let cfg = Config::from_toml_and_secrets(
            &toml,
            myctx_blobs::test_helpers::test_runtime_secrets(store_secrets),
        )?;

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
