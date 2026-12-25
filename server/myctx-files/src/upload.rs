use std::sync::Arc;

use jiff::Timestamp;
use myctx_blobs::BlobStore;
use myctx_blobs::registry::StoreRegistry;
use myctx_core::config::FilesConfig;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::{AppError, McpErrorCode, UploadErrorCode};
use myctx_core::types::{AuthUser, BlobRef, FileLinkInfo, FileStorageKind};
use myctx_core::validated::{
    AuditReason, DocumentUuid, FileUuid, Sha256Hex, ShortDescription, UploadFilename,
};
use myctx_core::{RowEntityUuid, RowTimestamp};
use serde::Serialize;
use sqlx::Row;
use uuid::Uuid;

use crate::security::{extract_and_validate_filename, format_bytes, resolve_upload_mime};

/// Max PostgreSQL inline `BYTEA` size enforced by `vault.files` schema (`25 MiB`).
pub const MAX_INLINE_BYTEA_BYTES: u64 = 26_214_400;

/// Staged file payload ready to be committed into `vault.files`.
pub enum StagedUpload {
    Blob {
        blob_ref: BlobRef,
        sha256_hex: Sha256Hex,
        size_bytes: u64,
    },
    Inline {
        bytes: Vec<u8>,
        size_bytes: u64,
    },
}

/// Input parameters for a direct in-memory MCP file upload (`upload_file` tool).
#[derive(Debug, Clone)]
pub struct DirectUploadRequest {
    pub document_id: DocumentUuid,
    pub filename: String,
    pub bytes: Vec<u8>,
    pub mime_type: Option<String>,
    pub is_text: bool,
    pub description: String,
    pub replace_file_id: Option<FileUuid>,
    pub reason: String,
}

/// Metadata returned after a file has been stored and committed to `vault.files`.
/// Used directly as the `201 Created` JSON payload of `PUT /u/{tok}/raw` and by MCP `upload_file`.
#[derive(Debug, Clone, Serialize)]
pub struct UploadedFileResult {
    pub file_id: FileUuid,
    pub document_id: DocumentUuid,
    pub space: String,
    pub filename: String,
    pub description: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub checksum: String,
    pub storage: FileStorageKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaced_file_id: Option<FileUuid>,
    pub created_by: String,
    pub created_at: Timestamp,
}

impl UploadedFileResult {
    /// Convert this upload result into the shared `FileLinkInfo` metadata summary.
    pub fn to_file_link_info(&self) -> FileLinkInfo {
        FileLinkInfo {
            id: self.file_id,
            document_id: self.document_id,
            filename: self.filename.clone(),
            description: self.description.clone(),
            mime_type: self.mime_type.clone(),
            storage: self.storage,
            size_bytes: Some(self.size_bytes),
            checksum: self.checksum.clone(),
            external_uri: self.external_uri.clone(),
            created_by: self.created_by.clone(),
            created_at: self.created_at,
        }
    }
}

/// Controls how `verify_upload_preflight` reports a missing or already-archived `replace_file_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaceMissingBehavior {
    /// HTTP upload links (`/u/{tok}`): the file existed at mint time, so disappearance is a `409 Conflict`.
    Conflict,
    /// Direct MCP `upload_file`: caller supplied `replace_file_id` directly, so missing target is `NOT_FOUND`.
    NotFound,
}

/// Verify active parent document visibility, document-level write access (`access_level >= 2`),
/// `vault` schema `USAGE`, `vault:write` scope, `vault.files` `INSERT` (plus `UPDATE` when replacing)
/// privileges, and optional `replace_file_id` existence BEFORE rendering an upload page or writing
/// bytes to `BlobStore::put` (prevents orphan blobs on unauthorized/demoted/conflicting uploads).
///
/// Uses `context.vault_parent_document_meta(document_id, true)` so `vault:read` + `vault:write` tokens work
/// without holding `context:read`.
pub async fn verify_upload_preflight(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    document_id: DocumentUuid,
    replace_file_id: Option<FileUuid>,
    replace_missing: ReplaceMissingBehavior,
) -> Result<(), AppError> {
    let allowed: bool = sqlx::query_scalar(
        "SELECT pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
            AND pg_catalog.has_table_privilege(current_user, 'vault.files', 'INSERT')
            AND (NOT $1 OR pg_catalog.has_table_privilege(current_user, 'vault.files', 'UPDATE'))
            AND context.has_scope('vault:write')",
    )
    .bind(replace_file_id.is_some())
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    if !allowed {
        return Err(AppError::tool(
            McpErrorCode::VaultAccessDenied,
            "Token lacks required vault write scope or permission to attach files.",
        ));
    }

    let archived = sqlx::query_scalar::<_, bool>(
        "SELECT archived_at IS NOT NULL FROM context.vault_parent_document_meta($1, true)",
    )
    .bind(document_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(archived) = archived else {
        // Distinguish read-only access (403) from missing/inaccessible document (404).
        let readable = sqlx::query("SELECT 1 FROM context.vault_parent_document_meta($1, false)")
            .bind(document_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;
        if readable.is_some() {
            return Err(AppError::tool(
                McpErrorCode::WriteAccessDenied,
                "You have read-only access to this document and cannot attach files.",
            ));
        }
        return Err(AppError::NotFound(
            "Target document is archived or not accessible.".to_string(),
        ));
    };

    if archived {
        return Err(AppError::tool(
            McpErrorCode::DocumentArchived,
            "Cannot attach files to an archived document.",
        ));
    }

    if let Some(old_id) = replace_file_id {
        let old_exists =
            sqlx::query("SELECT 1 FROM vault.active_files WHERE id = $1 AND document_id = $2")
                .bind(old_id.as_uuid())
                .bind(document_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
        if old_exists.is_none() {
            return Err(match replace_missing {
                ReplaceMissingBehavior::Conflict => AppError::Conflict(
                    "The file being replaced was already archived or not found.".to_string(),
                ),
                ReplaceMissingBehavior::NotFound => AppError::tool(
                    McpErrorCode::NotFound,
                    "Replacement target `replace_file_id` was not found on this document.",
                ),
            });
        }
    }

    Ok(())
}

/// Confirm the target document is active and writable (`access_level >= 2`) via
/// `context.vault_parent_document_meta(document_id, true)` before acquiring `FOR SHARE` (when
/// `context:write` is also held, since PostgreSQL evaluates `FOR UPDATE` RLS policies on
/// `FOR SHARE`), returning the document's current `space`.
///
/// Works for both full-context callers and `vault:read` + `vault:write` tokens without `context:write`.
pub async fn lock_active_writable_document(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    document_id: DocumentUuid,
) -> Result<String, AppError> {
    let check_meta =
        async |tx: &mut sqlx::Transaction<'_, sqlx::Postgres>| -> Result<(String, bool), AppError> {
            let row = sqlx::query(
                "SELECT
               space,
               archived_at IS NOT NULL AS is_archived,
               context.has_scope('context:write') AS has_context_write
             FROM context.vault_parent_document_meta($1, true)",
            )
            .bind(document_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;

            let Some(row) = row else {
                let readable =
                    sqlx::query("SELECT 1 FROM context.vault_parent_document_meta($1, false)")
                        .bind(document_id.as_uuid())
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                if readable.is_some() {
                    return Err(AppError::tool(
                        McpErrorCode::WriteAccessDenied,
                        "You have read-only access to this document and cannot attach files.",
                    ));
                }
                return Err(AppError::NotFound(
                    "Target document was archived or moved before upload finished.".to_string(),
                ));
            };
            if row.get::<bool, _>("is_archived") {
                return Err(AppError::tool(
                    McpErrorCode::DocumentArchived,
                    "Target document was archived before upload finished.",
                ));
            }
            Ok((row.get("space"), row.get("has_context_write")))
        };

    let (space, has_context_write) = check_meta(tx).await?;
    if !has_context_write {
        return Ok(space);
    }

    let locked = sqlx::query(
        "SELECT space FROM context.documents WHERE id = $1 AND archived_at IS NULL FOR SHARE",
    )
    .bind(document_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(locked_row) = locked else {
        // Re-check via vault_parent_document_meta in case access was concurrently demoted to `read`
        // or the document was archived between the initial check and `FOR SHARE`.
        let _ = check_meta(tx).await?;
        return Err(AppError::NotFound(
            "Target document was archived or moved before upload finished.".to_string(),
        ));
    };

    Ok(locked_row.get("space"))
}

/// A new personal document and its first attachment must commit together.
#[derive(Clone, Copy)]
pub enum UploadDestination {
    Existing(DocumentUuid),
    NewPrivate,
}

impl UploadDestination {
    /// Check an existing attachment target before reading bytes. A new private
    /// document is created together with its first file in the write transaction.
    pub async fn preflight(
        self,
        pools: &DbPools,
        ctx: &TxContext,
        replace_file_id: Option<FileUuid>,
        missing: ReplaceMissingBehavior,
    ) -> Result<(), AppError> {
        let Self::Existing(id) = self else {
            return Ok(());
        };
        pools
            .with_user_tx(ctx, move |tx| {
                Box::pin(verify_upload_preflight(tx, id, replace_file_id, missing))
            })
            .await
    }

    async fn resolve(
        self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        filename: &str,
    ) -> Result<(DocumentUuid, String), AppError> {
        match self {
            Self::Existing(id) => Ok((id, lock_active_writable_document(tx, id).await?)),
            Self::NewPrivate => {
                let (raw_id, space): (Uuid, String) = sqlx::query_as(
                    "INSERT INTO context.documents (space, title, body)
                     VALUES (context.acting_user(), $1, '') RETURNING id, space",
                )
                .bind(filename)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                Ok((
                    DocumentUuid::from_non_nil(raw_id)
                        .map_err(|err| AppError::Internal(err.into()))?,
                    space,
                ))
            }
        }
    }
}

/// Parameters for committing a staged upload into `vault.files`.
pub struct CommitUploadParams {
    pub is_secret: bool,
    pub destination: UploadDestination,
    pub filename: String,
    pub description: String,
    pub mime_type: String,
    /// When `true` and storing inline `BYTEA`, pass empty `mime_type` so `trg_vault_files_before_write`
    /// double-checks magic bytes on the DB side (only safe for the 5 DB-auto-detectable magic formats).
    pub allow_db_mime_autodetect: bool,
    pub replace_file_id: Option<FileUuid>,
}

/// Atomically lock the parent document, soft-archive any replaced file, and insert the new
/// `vault.files` row inside a `ReadWrite` user transaction (`SET LOCAL ROLE` + audit context).
pub async fn commit_staged_upload(
    pools: &DbPools,
    write_ctx: &TxContext,
    params: CommitUploadParams,
    staged: StagedUpload,
) -> Result<UploadedFileResult, AppError> {
    commit_staged_upload_with_file_id(pools, write_ctx, params, staged, None).await
}

/// Atomically lock the parent document, soft-archive any replaced file, and insert the new
/// `vault.files` row inside a `ReadWrite` user transaction (`SET LOCAL ROLE` + audit context).
///
/// When `preallocated_file_id` is `Some(file_id)` (Phase 2 resumable multipart uploads),
/// acquires `pg_advisory_xact_lock(hashtextextended('myctx:blob_upload:' || file_id, 0))`
/// and verifies `context.assert_upload_publishable(file_id, external_uri)` inside the same
/// transaction BEFORE inserting `vault.files` with explicit `id = file_id`, holding the lock
/// through `COMMIT` so sweeper abort/delete and publication are mutually exclusive.
pub async fn commit_staged_upload_with_file_id(
    pools: &DbPools,
    write_ctx: &TxContext,
    params: CommitUploadParams,
    staged: StagedUpload,
    preallocated_file_id: Option<FileUuid>,
) -> Result<UploadedFileResult, AppError> {
    let origin = preallocated_file_id.map_or(UploadOrigin::Direct, UploadOrigin::Multipart);
    commit_upload(pools, write_ctx, params, staged, origin).await
}

pub(crate) enum UploadOrigin {
    Direct,
    Multipart(FileUuid),
    Link(Uuid),
}

pub(crate) async fn commit_upload(
    pools: &DbPools,
    write_ctx: &TxContext,
    params: CommitUploadParams,
    staged: StagedUpload,
    origin: UploadOrigin,
) -> Result<UploadedFileResult, AppError> {
    if matches!(params.destination, UploadDestination::NewPrivate)
        && (params.replace_file_id.is_some() || !matches!(origin, UploadOrigin::Direct))
    {
        return Err(AppError::Conflict(
            "New documents cannot replace a file or resume an upload.".into(),
        ));
    }

    // Keep large BYTEA writes on the dedicated pool. Both paths publish
    // through the same transaction so replacements always inherit protection.
    let published = match staged {
        StagedUpload::Inline { .. } => {
            pools
                .with_file_user_tx(write_ctx, move |tx| {
                    Box::pin(publish_upload(tx, params, staged, origin))
                })
                .await
        }
        StagedUpload::Blob { .. } => {
            pools
                .with_user_tx(write_ctx, move |tx| {
                    Box::pin(publish_upload(tx, params, staged, origin))
                })
                .await
        }
    }?;
    pools.wake_file_indexing();
    Ok(published)
}

async fn publish_upload(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    params: CommitUploadParams,
    staged: StagedUpload,
    origin: UploadOrigin,
) -> Result<UploadedFileResult, AppError> {
    let preallocated_file_id = match origin {
        UploadOrigin::Direct => None,
        UploadOrigin::Multipart(id) => Some(id),
        UploadOrigin::Link(attempt) => {
            let UploadDestination::Existing(doc) = &params.destination else {
                return Err(AppError::Conflict(
                    "Upload links require an existing document.".into(),
                ));
            };
            crate::capability::spend(tx, doc.as_uuid(), Some(attempt), None).await?;
            None
        }
    };
    let CommitUploadParams {
        destination,
        filename,
        description,
        mut mime_type,
        allow_db_mime_autodetect,
        replace_file_id,
        is_secret,
    } = params;

    let (bytes, uri, checksum, size_bytes) = match staged {
        StagedUpload::Blob {
            blob_ref,
            sha256_hex,
            size_bytes,
        } => {
            let uri = blob_ref.to_uri();
            if let Some(file_id) = preallocated_file_id {
                sqlx::query(
                    "SELECT pg_advisory_xact_lock(
                       hashtextextended('myctx:blob_upload:' || $1::text, 0)
                     )",
                )
                .bind(file_id.to_string())
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let publishable: bool =
                    sqlx::query_scalar("SELECT context.assert_upload_publishable($1, $2)")
                        .bind(file_id.as_uuid())
                        .bind(&uri)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                if !publishable {
                    return Err(AppError::upload(
                        UploadErrorCode::UploadAborted,
                        "Upload session is no longer publishable.",
                    ));
                }
            }

            (None, Some(uri), sha256_hex.into_inner(), size_bytes)
        }
        StagedUpload::Inline { bytes, size_bytes } => {
            if preallocated_file_id.is_some() {
                return Err(AppError::Internal(anyhow::anyhow!(
                    "preallocated_file_id is only supported for external blob uploads"
                )));
            }
            if allow_db_mime_autodetect {
                mime_type.clear();
            }
            // The database derives the checksum from inline data.
            (Some(bytes), None, String::new(), size_bytes)
        }
    };
    let external_size = uri
        .as_ref()
        .map(|_| i64::try_from(size_bytes))
        .transpose()
        .map_err(|_out_of_range| {
            AppError::PayloadTooLarge("File size exceeds BIGINT maximum.".into())
        })?;
    let (document_id, space) = destination.resolve(tx, &filename).await?;
    let attachment = if let Some(old_id) = replace_file_id {
        let root: Uuid = sqlx::query_scalar(
            "UPDATE vault.files SET archived_at = now(), superseded = true
             WHERE id = $1 AND document_id = $2 AND archived_at IS NULL
             RETURNING coalesce(attachment_id, id)",
        )
        .bind(old_id.as_uuid())
        .bind(document_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?
        .ok_or_else(|| {
            AppError::Conflict("The file being replaced was already archived or not found.".into())
        })?;
        Some(root)
    } else {
        None
    };

    let row = sqlx::query(
        "INSERT INTO vault.files (id, document_id, filename, description, mime_type,
                                  data, external_uri, external_size_bytes, checksum, is_secret, attachment_id)
         VALUES (coalesce($1, uuidv7()), $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id, filename, description, mime_type, external_uri, checksum, created_by, created_at",
    )
    .bind(preallocated_file_id.map(FileUuid::into_uuid))
    .bind(document_id.as_uuid())
    .bind(filename)
    .bind(description)
    .bind(mime_type)
    .bind(bytes)
    .bind(&uri)
    .bind(external_size)
    .bind(checksum)
    .bind(is_secret)
    .bind(attachment)
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    Ok(UploadedFileResult {
        file_id: row.entity_uuid("id")?,
        document_id,
        space,
        filename: row.get("filename"),
        description: row.get("description"),
        mime_type: row.get("mime_type"),
        size_bytes,
        checksum: row.get("checksum"),
        storage: if uri.is_some() {
            FileStorageKind::Blob
        } else {
            FileStorageKind::Inline
        },
        external_uri: row.get("external_uri"),
        replaced_file_id: replace_file_id,
        created_by: row.get("created_by"),
        created_at: row.timestamp("created_at"),
    })
}

/// Store a direct (in-memory) file upload for the MCP `upload_file` tool.
///
/// Prefer [`store_direct_upload_with_registry`] whenever a [`StoreRegistry`] is available so
/// `LocalEncrypted` default stores hold the shared `.maintenance.lock` from staging through
/// PostgreSQL commit (RFC 0008 Section 5.5).
pub async fn store_direct_upload(
    pools: &DbPools,
    blobs: &Arc<dyn BlobStore>,
    files_config: &FilesConfig,
    auth: &AuthUser,
    req: DirectUploadRequest,
) -> Result<UploadedFileResult, AppError> {
    store_direct_upload_inner(pools, blobs, None, files_config, auth, req).await
}

/// Store a direct (in-memory) file upload using a concrete [`StoreRegistry`], holding the shared
/// `.maintenance.lock` on `LocalEncrypted` default stores from `BlobStore::put` through
/// PostgreSQL `vault.files` commit (RFC 0008 Section 5.5).
pub async fn store_direct_upload_with_registry(
    pools: &DbPools,
    registry: &Arc<StoreRegistry>,
    files_config: &FilesConfig,
    auth: &AuthUser,
    req: DirectUploadRequest,
) -> Result<UploadedFileResult, AppError> {
    let blobs: Arc<dyn BlobStore> = registry.clone();
    store_direct_upload_inner(
        pools,
        &blobs,
        Some(registry.as_ref()),
        files_config,
        auth,
        req,
    )
    .await
}

async fn store_direct_upload_inner(
    pools: &DbPools,
    blobs: &Arc<dyn BlobStore>,
    registry: Option<&StoreRegistry>,
    files_config: &FilesConfig,
    auth: &AuthUser,
    req: DirectUploadRequest,
) -> Result<UploadedFileResult, AppError> {
    let effective_max =
        (files_config.max_direct_upload_bytes as u64).min(files_config.max_blob_bytes);
    if req.bytes.is_empty() {
        return Err(AppError::BadRequest("Uploaded file is empty.".to_string()));
    }
    let size_bytes = req.bytes.len() as u64;
    if size_bytes > effective_max {
        return Err(AppError::PayloadTooLarge(format!(
            "File exceeds maximum allowed direct upload size of {}.",
            format_bytes(effective_max)
        )));
    }

    let filename = extract_and_validate_filename(&req.filename)?;
    let mime_type = resolve_upload_mime(req.mime_type.as_deref(), &req.bytes, req.is_text)?;
    let filename = UploadFilename::try_with_mime(&filename, &mime_type)?.into_inner();
    let description = ShortDescription::try_truncated(&req.description)?.into_inner();
    let reason = AuditReason::parse_or_default(Some(&req.reason), "MCP file upload")?;

    // Pre-flight RLS & privilege check BEFORE writing to BlobStore (zero orphan blobs)
    let preflight_ctx = TxContext::read_only(
        auth.user_id,
        auth.scopes.clone(),
        auth.actor.clone(),
        pools.default_statement_timeout(),
    )
    .with_credential_id(auth.credential_id.clone());
    let document_id = req.document_id;
    let replace_file_id = req.replace_file_id;
    UploadDestination::Existing(document_id)
        .preflight(
            pools,
            &preflight_ctx,
            replace_file_id,
            ReplaceMissingBehavior::NotFound,
        )
        .await?;

    pools.check_file_size(&preflight_ctx, size_bytes).await?;
    let inline_threshold = files_config
        .inline_threshold_bytes
        .min(MAX_INLINE_BYTEA_BYTES)
        .min(effective_max);

    let (staged, _write_lock) = if inline_threshold > 0 && size_bytes <= inline_threshold {
        (
            StagedUpload::Inline {
                bytes: req.bytes,
                size_bytes,
            },
            None,
        )
    } else {
        let write_lock = match registry {
            Some(reg) => reg.acquire_default_write_lock().await?,
            None => None,
        };
        let put = blobs
            .put(Box::pin(std::io::Cursor::new(req.bytes)), effective_max)
            .await?;
        (
            StagedUpload::Blob {
                blob_ref: put.blob_ref,
                sha256_hex: put.sha256_hex,
                size_bytes: put.size_bytes,
            },
            write_lock,
        )
    };

    let write_ctx = TxContext::read_write(
        auth.user_id,
        auth.scopes.clone(),
        auth.actor.clone(),
        Some(reason.into_inner()),
        pools.file_statement_timeout(),
    )
    .with_credential_id(auth.credential_id.clone());
    let result = commit_staged_upload(
        pools,
        &write_ctx,
        CommitUploadParams {
            is_secret: false,
            destination: crate::upload::UploadDestination::Existing(document_id),
            filename,
            description,
            mime_type,
            allow_db_mime_autodetect: false,
            replace_file_id,
        },
        staged,
    )
    .await?;

    tracing::info!(
        file_id = %result.file_id,
        document_id = %result.document_id,
        db_role = %auth.db_role,
        mime_type = %result.mime_type,
        size_bytes = result.size_bytes,
        storage = ?result.storage,
        "uploaded file via direct mcp helper"
    );

    Ok(result)
}

/// Resolve an attached file's byte length from SQL metadata or, as a fallback for managed blobs,
/// via [`BlobStore::stat`].
pub async fn resolve_file_size(
    blobs: &dyn BlobStore,
    sql_size_bytes: Option<i64>,
    external_size_bytes: Option<i64>,
    external_uri: Option<&str>,
) -> Option<u64> {
    if let Some(sz) = sql_size_bytes.or(external_size_bytes)
        && sz >= 0
    {
        return Some(sz as u64);
    }
    if let Some(blob_ref) = external_uri.and_then(BlobRef::parse)
        && let Ok(Some(meta)) = blobs.stat(&blob_ref).await
    {
        return Some(meta.size_bytes);
    }
    None
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use anyhow::Context as _;
    use myctx_blobs::LocalPlaintextBlobStore;
    use myctx_blobs::test_helpers::test_runtime_secrets;
    use myctx_core::config::{Config, DbRole};
    use myctx_core::validated::{AuthScope, EffectiveScopes};
    use sqlx::postgres::PgPoolOptions;

    use super::*;

    type DummyUploadEnv = (
        DbPools,
        Arc<LocalPlaintextBlobStore>,
        FilesConfig,
        AuthUser,
        myctx_blobs::test_helpers::TestTempDir,
    );

    fn dummy_env() -> anyhow::Result<DummyUploadEnv> {
        let main_pool =
            PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:5432/context")?;
        let file_pool =
            PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:5432/context")?;
        let pools = DbPools::from_pools(
            main_pool,
            file_pool,
            std::time::Duration::from_secs(10),
            std::time::Duration::from_secs(30),
        );
        let root = myctx_blobs::test_helpers::TestTempDir::uncreated("upload-test");
        let blobs = Arc::new(LocalPlaintextBlobStore::open(root.path().to_path_buf())?);
        let toml = format!(
            r#"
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

[files]
blob_dir = "{}"
max_blob_bytes = 1048576
max_direct_upload_bytes = 1024
"#,
            root.path().display()
        );
        let secrets = test_runtime_secrets(HashMap::new());
        let files_config = Config::from_toml_and_secrets(&toml, secrets)?.files;
        let auth = AuthUser {
            user_id: myctx_core::validated::UserId::from_non_nil(Uuid::now_v7())?,
            subject: myctx_core::validated::OidcSubject::try_new("sub-alice")?,
            issuer: myctx_core::validated::StoredOidcIssuer::try_new(
                "https://id.ts.example.com/auth/v1",
            )?,
            db_role: DbRole::parse("alice")?,
            client_id: "claude-myctx".to_string(),
            secret_client: None,
            actor: "claude-mcp".to_string(),
            scopes: EffectiveScopes::from_scopes([AuthScope::VaultRead, AuthScope::VaultWrite])?,
            credential_id: None,
        };
        Ok((pools, blobs, files_config, auth, root))
    }

    #[tokio::test]
    async fn store_direct_upload_validates_inputs_before_touching_db_or_blobs() -> anyhow::Result<()>
    {
        let (pools, local_blobs, cfg, auth, _root) = dummy_env()?;
        let blobs: Arc<dyn BlobStore> = local_blobs.clone();

        // 1. Empty bytes -> 400 BadRequest
        let err = store_direct_upload(
            &pools,
            &blobs,
            &cfg,
            &auth,
            DirectUploadRequest {
                document_id: DocumentUuid::now_v7(),
                filename: "note.txt".to_string(),
                bytes: Vec::new(),
                mime_type: None,
                is_text: true,
                description: String::new(),
                replace_file_id: None,
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("empty upload must fail")?;
        assert!(matches!(err, AppError::BadRequest(_)));

        // 2. Oversized bytes (> max_direct_upload_bytes) -> 413 PayloadTooLarge
        let err = store_direct_upload(
            &pools,
            &blobs,
            &cfg,
            &auth,
            DirectUploadRequest {
                document_id: DocumentUuid::now_v7(),
                filename: "big.bin".to_string(),
                bytes: vec![b'x'; 2048],
                mime_type: None,
                is_text: false,
                description: String::new(),
                replace_file_id: None,
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("oversized upload must fail")?;
        assert!(matches!(err, AppError::PayloadTooLarge(_)));

        // 3. Traversal-only / empty filename -> 400 BadRequest
        let err = store_direct_upload(
            &pools,
            &blobs,
            &cfg,
            &auth,
            DirectUploadRequest {
                document_id: DocumentUuid::now_v7(),
                filename: "../../..".to_string(),
                bytes: b"hello".to_vec(),
                mime_type: None,
                is_text: true,
                description: String::new(),
                replace_file_id: None,
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("traversal filename must fail")?;
        assert!(matches!(err, AppError::Validation(_)));

        // 4. Invalid explicit MIME type -> 400 BadRequest
        let err = store_direct_upload(
            &pools,
            &blobs,
            &cfg,
            &auth,
            DirectUploadRequest {
                document_id: DocumentUuid::now_v7(),
                filename: "note.txt".to_string(),
                bytes: b"hello".to_vec(),
                mime_type: Some("bad mime".to_string()),
                is_text: true,
                description: String::new(),
                replace_file_id: None,
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("invalid mime_type must fail")?;
        assert!(matches!(err, AppError::BadRequest(_)));

        let result = store_direct_upload(
            &pools,
            &blobs,
            &cfg,
            &auth,
            DirectUploadRequest {
                document_id: DocumentUuid::now_v7(),
                filename: "note.txt".into(),
                bytes: b"hello".to_vec(),
                mime_type: None,
                is_text: true,
                description: String::new(),
                replace_file_id: None,
                reason: "two\nlines".into(),
            },
        )
        .await;
        assert!(matches!(result, Err(AppError::Validation(_))));

        // Confirm zero blobs were written to disk
        assert!(local_blobs.list_all_local().await?.is_empty());
        Ok(())
    }
}
