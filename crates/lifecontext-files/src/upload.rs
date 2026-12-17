use std::error::Error as StdError;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use axum::extract::Multipart;
use axum::extract::multipart::{Field, MultipartError, MultipartRejection};
use axum::http::StatusCode;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use lifecontext_blobs::BlobStore;
use lifecontext_blobs::registry::StoreRegistry;
use lifecontext_blobs::safe_fs::StoreLockGuard;
use lifecontext_core::config::FilesConfig;
use lifecontext_core::db::{DbPools, TxContext, UploadBudget};
use lifecontext_core::error::{AppError, McpErrorCode};
use lifecontext_core::types::{AuthUser, BlobRef, FileLinkInfo, FileStorageKind};
use serde::Serialize;
use sqlx::Row;
use tokio::io::{AsyncRead, ReadBuf};
use uuid::Uuid;

use crate::security::{
    enforce_mime_extension, extract_and_validate_filename, format_bytes,
    resolve_and_enforce_upload_policy, resolve_upload_mime, sanitize_filename, sniff_mime,
};

/// Max PostgreSQL inline `BYTEA` size enforced by `vault.files` schema (`25 MiB`).
pub const MAX_INLINE_BYTEA_BYTES: u64 = 26_214_400;

/// Maximum length for an uploaded file description (in Unicode scalar values).
pub const MAX_DESCRIPTION_CHARS: usize = 500;

/// Hard byte cap when reading the `description` form field or `X-Description` header (`4 KiB`).
pub const MAX_DESCRIPTION_BYTES: usize = 4 * 1024;

/// Maximum length for an optional multipart `reason` form field (in Unicode scalar values).
const MAX_UPLOAD_REASON_CHARS: usize = 500;

/// Verified active target item metadata returned by `verify_upload_preflight`.
#[derive(Debug, Clone)]
pub struct UploadTargetInfo {
    /// Item title when caller also holds `context:read`; `None` for vault-only tokens.
    pub title: Option<String>,
    pub space: String,
}

/// Staged file payload ready to be committed into `vault.files`.
pub enum StagedUpload {
    Blob {
        blob_ref: BlobRef,
        sha256_hex: String,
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
    pub item_id: Uuid,
    pub filename: String,
    pub bytes: Vec<u8>,
    pub mime_type: Option<String>,
    pub is_text: bool,
    pub description: String,
    pub replace_file_id: Option<Uuid>,
    pub reason: String,
}

/// Metadata returned after a file has been stored and committed to `vault.files`.
/// Used directly as the `201 Created` JSON payload of `PUT /u/{tok}/raw` and by MCP `upload_file`.
#[derive(Debug, Clone, Serialize)]
pub struct UploadedFileResult {
    pub file_id: Uuid,
    pub item_id: Uuid,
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
    pub replaced_file_id: Option<Uuid>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

impl UploadedFileResult {
    /// Convert this upload result into the shared `FileLinkInfo` metadata summary.
    pub fn to_file_link_info(&self) -> FileLinkInfo {
        FileLinkInfo {
            id: self.file_id,
            item_id: self.item_id,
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

/// Verify active parent item visibility, item-level write access (`access_level >= 2`),
/// `vault` schema `USAGE`, `vault:write` scope, `vault.files` `INSERT` (plus `UPDATE` when replacing)
/// privileges, and optional `replace_file_id` existence BEFORE rendering an upload page or writing
/// bytes to `BlobStore::put` (prevents orphan blobs on unauthorized/demoted/conflicting uploads).
///
/// Uses `context.vault_parent_item_meta(item_id, true)` so `vault:read` + `vault:write` tokens work
/// without holding `context:read`.
pub async fn verify_upload_preflight(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    item_id: Uuid,
    replace_file_id: Option<Uuid>,
    replace_missing: ReplaceMissingBehavior,
) -> Result<UploadTargetInfo, AppError> {
    let privs = sqlx::query(
        "SELECT
           pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS has_vault,
           pg_catalog.has_table_privilege(current_user, 'vault.files', 'INSERT') AS can_insert,
           pg_catalog.has_table_privilege(current_user, 'vault.files', 'UPDATE') AS can_update,
           context.has_scope('vault:write') AS has_vault_write,
           context.has_scope('context:read') AS has_context_read",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let has_vault: bool = privs.get("has_vault");
    let can_insert: bool = privs.get("can_insert");
    let can_update: bool = privs.get("can_update");
    let has_vault_write: bool = privs.get("has_vault_write");
    let has_context_read: bool = privs.get("has_context_read");
    if !has_vault || !has_vault_write || !can_insert || (replace_file_id.is_some() && !can_update) {
        return Err(AppError::tool(
            McpErrorCode::VaultAccessDenied,
            "Token lacks required vault write scope or permission to attach files.",
        ));
    }

    let row = sqlx::query(
        "SELECT
           space,
           archived_at IS NOT NULL AS is_archived
         FROM context.vault_parent_item_meta($1, true)",
    )
    .bind(item_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(row) = row else {
        // Distinguish read-only access (403) from missing/inaccessible item (404).
        let readable = sqlx::query("SELECT 1 FROM context.vault_parent_item_meta($1, false)")
            .bind(item_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;
        if readable.is_some() {
            return Err(AppError::tool(
                McpErrorCode::WriteAccessDenied,
                "You have read-only access to this item and cannot attach files.",
            ));
        }
        return Err(AppError::NotFound(
            "Target item is archived or not accessible.".to_string(),
        ));
    };

    if row.get::<bool, _>("is_archived") {
        return Err(AppError::tool(
            McpErrorCode::ItemArchived,
            "Cannot attach files to an archived item.",
        ));
    }

    let space: String = row.get("space");
    let title: Option<String> = if has_context_read {
        sqlx::query_scalar("SELECT title FROM context.items WHERE id = $1")
            .bind(item_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?
    } else {
        None
    };

    if let Some(old_id) = replace_file_id {
        let old_exists =
            sqlx::query("SELECT 1 FROM vault.active_files WHERE id = $1 AND item_id = $2")
                .bind(old_id)
                .bind(item_id)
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
                    "Replacement target `replace_file_id` was not found on this item.",
                ),
            });
        }
    }

    Ok(UploadTargetInfo { title, space })
}

/// Confirm the target item is active and writable (`access_level >= 2`) via
/// `context.vault_parent_item_meta(item_id, true)` before acquiring `FOR SHARE` (when
/// `context:write` is also held, since PostgreSQL evaluates `FOR UPDATE` RLS policies on
/// `FOR SHARE`), returning the item's current `space`.
///
/// Works for both full-context callers and `vault:read` + `vault:write` tokens without `context:write`.
pub async fn lock_active_writable_item(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    item_id: Uuid,
) -> Result<String, AppError> {
    let check_meta =
        async |tx: &mut sqlx::Transaction<'_, sqlx::Postgres>| -> Result<(String, bool), AppError> {
            let row = sqlx::query(
                "SELECT
               space,
               archived_at IS NOT NULL AS is_archived,
               context.has_scope('context:write') AS has_context_write
             FROM context.vault_parent_item_meta($1, true)",
            )
            .bind(item_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;

            let Some(row) = row else {
                let readable =
                    sqlx::query("SELECT 1 FROM context.vault_parent_item_meta($1, false)")
                        .bind(item_id)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                if readable.is_some() {
                    return Err(AppError::tool(
                        McpErrorCode::WriteAccessDenied,
                        "You have read-only access to this item and cannot attach files.",
                    ));
                }
                return Err(AppError::NotFound(
                    "Target item was archived or moved before upload finished.".to_string(),
                ));
            };
            if row.get::<bool, _>("is_archived") {
                return Err(AppError::tool(
                    McpErrorCode::ItemArchived,
                    "Target item was archived before upload finished.",
                ));
            }
            Ok((row.get("space"), row.get("has_context_write")))
        };

    let (space, has_context_write) = check_meta(tx).await?;
    if !has_context_write {
        return Ok(space);
    }

    let locked = sqlx::query(
        "SELECT space FROM context.items WHERE id = $1 AND archived_at IS NULL FOR SHARE",
    )
    .bind(item_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(locked_row) = locked else {
        // Re-check via vault_parent_item_meta in case access was concurrently demoted to `read`
        // or the item was archived between the initial check and `FOR SHARE`.
        let _ = check_meta(tx).await?;
        return Err(AppError::NotFound(
            "Target item was archived or moved before upload finished.".to_string(),
        ));
    };

    Ok(locked_row.get("space"))
}

/// A new personal document and its first attachment must commit together.
#[derive(Clone, Copy)]
pub enum UploadDestination {
    Existing(Uuid),
    NewPrivate,
}

impl UploadDestination {
    async fn resolve(
        self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        filename: &str,
    ) -> Result<(Uuid, String), AppError> {
        match self {
            Self::Existing(id) => Ok((id, lock_active_writable_item(tx, id).await?)),
            Self::NewPrivate => sqlx::query_as(
                "INSERT INTO context.items (space, title, body)
                 VALUES (context.acting_user(), $1, '') RETURNING id, space",
            )
            .bind(filename)
            .fetch_one(&mut **tx)
            .await
            .map_err(AppError::from_sqlx),
        }
    }
}

/// Parameters for committing a staged upload into `vault.files`.
pub struct CommitUploadParams {
    pub destination: UploadDestination,
    pub filename: String,
    pub description: String,
    pub mime_type: String,
    /// When `true` and storing inline `BYTEA`, pass empty `mime_type` so `trg_vault_files_before_write`
    /// double-checks magic bytes on the DB side (only safe for the 5 DB-auto-detectable magic formats).
    pub allow_db_mime_autodetect: bool,
    pub replace_file_id: Option<Uuid>,
}

/// Atomically lock the parent item, soft-archive any replaced file, and insert the new
/// `vault.files` row inside a `ReadWrite` user transaction (`SET LOCAL ROLE` + audit context).
pub async fn commit_staged_upload(
    pools: &DbPools,
    write_ctx: &TxContext,
    params: CommitUploadParams,
    staged: StagedUpload,
) -> Result<UploadedFileResult, AppError> {
    commit_staged_upload_with_file_id(pools, write_ctx, params, staged, None).await
}

/// Atomically lock the parent item, soft-archive any replaced file, and insert the new
/// `vault.files` row inside a `ReadWrite` user transaction (`SET LOCAL ROLE` + audit context).
///
/// When `preallocated_file_id` is `Some(file_id)` (Phase 2 resumable multipart uploads),
/// acquires `pg_advisory_xact_lock(hashtextextended('lifecontext:blob_upload:' || file_id, 0))`
/// and verifies `context.assert_upload_publishable(file_id, external_uri)` inside the same
/// transaction BEFORE inserting `vault.files` with explicit `id = file_id`, holding the lock
/// through `COMMIT` so sweeper abort/delete and publication are mutually exclusive.
pub async fn commit_staged_upload_with_file_id(
    pools: &DbPools,
    write_ctx: &TxContext,
    params: CommitUploadParams,
    staged: StagedUpload,
    preallocated_file_id: Option<Uuid>,
) -> Result<UploadedFileResult, AppError> {
    let CommitUploadParams {
        destination,
        filename,
        description,
        mime_type,
        allow_db_mime_autodetect,
        replace_file_id,
    } = params;

    if matches!(destination, UploadDestination::NewPrivate)
        && (replace_file_id.is_some() || preallocated_file_id.is_some())
    {
        return Err(AppError::Conflict(
            "New documents cannot replace a file or resume an upload.".into(),
        ));
    }

    match staged {
        StagedUpload::Blob {
            blob_ref,
            sha256_hex,
            size_bytes,
        } => {
            let uri = blob_ref.to_uri();
            let external_size_i64 = i64::try_from(size_bytes).map_err(|_| {
                AppError::PayloadTooLarge("File size exceeds BIGINT maximum.".to_string())
            })?;
            pools
                .with_user_tx(write_ctx, move |tx| {
                    Box::pin(async move {
                        if let Some(file_id) = preallocated_file_id {
                            sqlx::query(
                                "SELECT pg_advisory_xact_lock(
                                   hashtextextended('lifecontext:blob_upload:' || $1::text, 0)
                                 )",
                            )
                            .bind(file_id.to_string())
                            .execute(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?;

                            let publishable: bool = sqlx::query_scalar(
                                "SELECT context.assert_upload_publishable($1, $2)",
                            )
                            .bind(file_id)
                            .bind(&uri)
                            .fetch_one(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?;
                            if !publishable {
                                return Err(AppError::conflict_code(
                                    "UPLOAD_ABORTED",
                                    "Upload session is no longer publishable.",
                                ));
                            }
                        }

                        let (item_id, space) = destination.resolve(tx, &filename).await?;

                        if let Some(old_id) = replace_file_id {
                            let archived = sqlx::query(
                                "UPDATE vault.files
                                 SET archived_at = now()
                                 WHERE id = $1 AND item_id = $2 AND archived_at IS NULL
                                 RETURNING id",
                            )
                            .bind(old_id)
                            .bind(item_id)
                            .fetch_optional(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?;
                            if archived.is_none() {
                                return Err(AppError::Conflict(
                                    "The file being replaced was already archived or not found."
                                        .to_string(),
                                ));
                            }
                        }

                        let row = if let Some(file_id) = preallocated_file_id {
                            sqlx::query(
                                "INSERT INTO vault.files (id, item_id, filename, description, mime_type, external_uri, external_size_bytes, checksum)
                                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                                 RETURNING id, filename, description, mime_type, external_uri, checksum, created_by, created_at",
                            )
                            .bind(file_id)
                            .bind(item_id)
                            .bind(&filename)
                            .bind(&description)
                            .bind(&mime_type)
                            .bind(&uri)
                            .bind(external_size_i64)
                            .bind(&sha256_hex)
                            .fetch_one(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?
                        } else {
                            sqlx::query(
                                "INSERT INTO vault.files (item_id, filename, description, mime_type, external_uri, external_size_bytes, checksum)
                                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                                 RETURNING id, filename, description, mime_type, external_uri, checksum, created_by, created_at",
                            )
                            .bind(item_id)
                            .bind(&filename)
                            .bind(&description)
                            .bind(&mime_type)
                            .bind(&uri)
                            .bind(external_size_i64)
                            .bind(&sha256_hex)
                            .fetch_one(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?
                        };

                        Ok(UploadedFileResult {
                            file_id: row.get("id"),
                            item_id,
                            space,
                            filename: row.get("filename"),
                            description: row.get("description"),
                            mime_type: row.get("mime_type"),
                            size_bytes,
                            checksum: row.get("checksum"),
                            storage: FileStorageKind::Blob,
                            external_uri: row.get("external_uri"),
                            replaced_file_id: replace_file_id,
                            created_by: row.get("created_by"),
                            created_at: row.get("created_at"),
                        })
                    })
                })
                .await
        }
        StagedUpload::Inline { bytes, size_bytes } => {
            if preallocated_file_id.is_some() {
                return Err(AppError::Internal(anyhow::anyhow!(
                    "preallocated_file_id is only supported for external blob uploads"
                )));
            }
            let mime_arg = if allow_db_mime_autodetect {
                String::new()
            } else {
                mime_type
            };

            pools
                .with_file_user_tx(write_ctx, move |tx| {
                    Box::pin(async move {
                        let (item_id, space) = destination.resolve(tx, &filename).await?;

                        if let Some(old_id) = replace_file_id {
                            let archived = sqlx::query(
                                "UPDATE vault.files
                                 SET archived_at = now()
                                 WHERE id = $1 AND item_id = $2 AND archived_at IS NULL
                                 RETURNING id",
                            )
                            .bind(old_id)
                            .bind(item_id)
                            .fetch_optional(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?;
                            if archived.is_none() {
                                return Err(AppError::Conflict(
                                    "The file being replaced was already archived or not found."
                                        .to_string(),
                                ));
                            }
                        }

                        let row = sqlx::query(
                            "INSERT INTO vault.files (item_id, filename, description, mime_type, data)
                             VALUES ($1, $2, $3, $4, $5)
                             RETURNING id, filename, description, mime_type, external_uri, checksum, created_by, created_at",
                        )
                        .bind(item_id)
                        .bind(&filename)
                        .bind(&description)
                        .bind(&mime_arg)
                        .bind(&bytes)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        Ok(UploadedFileResult {
                            file_id: row.get("id"),
                            item_id,
                            space,
                            filename: row.get("filename"),
                            description: row.get("description"),
                            mime_type: row.get("mime_type"),
                            size_bytes,
                            checksum: row.get("checksum"),
                            storage: FileStorageKind::Inline,
                            external_uri: row.get("external_uri"),
                            replaced_file_id: replace_file_id,
                            created_by: row.get("created_by"),
                            created_at: row.get("created_at"),
                        })
                    })
                })
                .await
        }
    }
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
    let filename = enforce_mime_extension(&filename, &mime_type);
    let description: String = req
        .description
        .trim()
        .chars()
        .take(MAX_DESCRIPTION_CHARS)
        .collect();
    let reason = if req.reason.trim().is_empty() {
        "MCP file upload".to_string()
    } else {
        req.reason.trim().to_string()
    };

    // Pre-flight RLS & privilege check BEFORE writing to BlobStore (zero orphan blobs)
    let preflight_ctx = TxContext::read_only(
        auth.user_id,
        auth.scopes.clone(),
        auth.actor.clone(),
        pools.default_statement_timeout_ms(),
    )
    .with_credential_id(auth.credential_id.clone());
    let item_id = req.item_id;
    let replace_file_id = req.replace_file_id;
    pools
        .with_user_tx(&preflight_ctx, move |tx| {
            Box::pin(async move {
                let _ = verify_upload_preflight(
                    tx,
                    item_id,
                    replace_file_id,
                    ReplaceMissingBehavior::NotFound,
                )
                .await?;
                Ok(())
            })
        })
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
        Some(reason),
        pools.file_statement_timeout_ms(),
    )
    .with_credential_id(auth.credential_id.clone());
    let result = commit_staged_upload(
        pools,
        &write_ctx,
        CommitUploadParams {
            destination: crate::upload::UploadDestination::Existing(item_id),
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
        item_id = %result.item_id,
        db_role = %auth.db_role,
        mime_type = %result.mime_type,
        size_bytes = result.size_bytes,
        storage = ?result.storage,
        "uploaded file via direct mcp helper"
    );

    Ok(result)
}

fn is_length_limit_error(err: &(dyn StdError + 'static)) -> bool {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        let msg = e.to_string();
        if msg.contains("length limit exceeded") || msg.contains("LengthLimitError") {
            return true;
        }
        cur = e.source();
    }
    false
}

/// Map an Axum `MultipartRejection` into a bounded `AppError` (preserving `413 Payload Too Large`).
pub fn map_multipart_rejection(rej: MultipartRejection, max_bytes: u64) -> AppError {
    if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return AppError::PayloadTooLarge(format!(
            "File exceeds maximum allowed size of {}.",
            format_bytes(max_bytes)
        ));
    }
    AppError::BadRequest(format!(
        "Invalid multipart upload request: {}",
        rej.body_text()
    ))
}

/// Map an Axum `MultipartError` into a bounded `AppError` (preserving `413 Payload Too Large`
/// including nested `http_body_util::LengthLimitError` causes).
pub fn map_multipart_error(err: MultipartError, max_bytes: u64) -> AppError {
    if err.status() == StatusCode::PAYLOAD_TOO_LARGE || is_length_limit_error(&err) {
        return AppError::PayloadTooLarge(format!(
            "File exceeds maximum allowed size of {}.",
            format_bytes(max_bytes)
        ));
    }
    AppError::BadRequest(format!(
        "Invalid multipart upload stream: {}",
        err.body_text()
    ))
}

/// Read a small multipart text field chunk-by-chunk with a hard byte cap, rejecting file parts,
/// invalid UTF-8, NUL bytes, and oversized payloads (mapping framing length-limit errors to `413`).
pub async fn read_bounded_multipart_text_field(
    mut field: Field<'_>,
    field_name: &str,
    max_field_bytes: usize,
    max_body_bytes: u64,
) -> Result<String, AppError> {
    if field.file_name().is_some() {
        return Err(AppError::BadRequest(format!(
            "Field `{field_name}` must be a text field, not a file."
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = field
        .chunk()
        .await
        .map_err(|err| map_multipart_error(err, max_body_bytes))?
    {
        if buf.len().saturating_add(chunk.len()) > max_field_bytes {
            return Err(AppError::PayloadTooLarge(format!(
                "Field `{field_name}` exceeds maximum allowed size of {max_field_bytes} bytes."
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    let text = String::from_utf8(buf)
        .map_err(|_| AppError::BadRequest(format!("Field `{field_name}` must be valid UTF-8.")))?;
    if text.contains('\0') {
        return Err(AppError::BadRequest(format!(
            "Field `{field_name}` contains invalid NUL characters."
        )));
    }
    Ok(text)
}

/// Accumulate at least `min_prefix_bytes` across fragmented multipart chunks (or until EOF) to
/// sniff magic bytes while enforcing the exact `max_bytes` cap.
pub async fn read_multipart_file_prefix(
    field: &mut Field<'_>,
    min_prefix_bytes: usize,
    max_bytes: u64,
) -> Result<(Vec<u8>, bool), AppError> {
    let mut prefix = Vec::with_capacity(min_prefix_bytes.max(64));
    let mut hit_eof = false;
    while prefix.len() < min_prefix_bytes {
        match field.chunk().await {
            Ok(Some(chunk)) => {
                let next_len = (prefix.len() as u64).checked_add(chunk.len() as u64);
                if next_len.is_none_or(|n| n > max_bytes) {
                    return Err(AppError::PayloadTooLarge(format!(
                        "File exceeds maximum allowed size of {}.",
                        format_bytes(max_bytes)
                    )));
                }
                prefix.extend_from_slice(&chunk);
            }
            Ok(None) => {
                hit_eof = true;
                break;
            }
            Err(err) => return Err(map_multipart_error(err, max_bytes)),
        }
    }
    Ok((prefix, hit_eof))
}

struct ChannelReader {
    rx: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
    current: Bytes,
}

impl AsyncRead for ChannelReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.current.is_empty() {
                let to_copy = buf.remaining().min(self.current.len());
                let chunk = self.current.split_to(to_copy);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(err)),
                Poll::Ready(Some(Ok(bytes))) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    self.current = bytes;
                }
            }
        }
    }
}

/// Stream a multipart file field into either `BlobStore::put` (O(1) RAM via a bounded channel
/// with stalled-pump abort on consumer close) or an inline `Vec<u8>` buffer when
/// `inline_threshold` is `Some(t)` (`t > 0`) and the total size stays within `t`.
///
/// Pass `inline_threshold = None` to always stream straight to `BlobStore::put` (e.g. encrypted
/// stores or Console single-shot uploads that must bypass `inline_threshold_bytes`).
pub async fn stage_multipart_file_field(
    blobs: &Arc<dyn BlobStore>,
    mut prefix: Vec<u8>,
    hit_eof: bool,
    mut field: Field<'_>,
    inline_threshold: Option<u64>,
    max_bytes: u64,
) -> Result<StagedUpload, AppError> {
    if let Some(threshold) = inline_threshold
        && threshold > 0
        && (prefix.len() as u64) <= threshold
    {
        if hit_eof {
            let size_bytes = prefix.len() as u64;
            return Ok(StagedUpload::Inline {
                bytes: prefix,
                size_bytes,
            });
        }
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    let next_len = (prefix.len() as u64).checked_add(chunk.len() as u64);
                    let Some(next_len) = next_len.filter(|&n| n <= max_bytes) else {
                        return Err(AppError::PayloadTooLarge(format!(
                            "File exceeds maximum allowed size of {}.",
                            format_bytes(max_bytes)
                        )));
                    };
                    if next_len <= threshold {
                        prefix.extend_from_slice(&chunk);
                    } else {
                        return spill_multipart_file_to_blob_store(
                            blobs,
                            prefix,
                            Some(chunk),
                            field,
                            max_bytes,
                        )
                        .await;
                    }
                }
                Ok(None) => {
                    let size_bytes = prefix.len() as u64;
                    return Ok(StagedUpload::Inline {
                        bytes: prefix,
                        size_bytes,
                    });
                }
                Err(err) => return Err(map_multipart_error(err, max_bytes)),
            }
        }
    }

    if hit_eof {
        let put = blobs
            .put(Box::pin(std::io::Cursor::new(prefix)), max_bytes)
            .await?;
        return Ok(StagedUpload::Blob {
            blob_ref: put.blob_ref,
            sha256_hex: put.sha256_hex,
            size_bytes: put.size_bytes,
        });
    }

    spill_multipart_file_to_blob_store(blobs, prefix, None, field, max_bytes).await
}

async fn spill_multipart_file_to_blob_store(
    blobs: &Arc<dyn BlobStore>,
    prefix: Vec<u8>,
    extra_chunk: Option<Bytes>,
    mut field: Field<'_>,
    max_bytes: u64,
) -> Result<StagedUpload, AppError> {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let reader = ChannelReader {
        rx,
        current: Bytes::new(),
    };
    let put_fut = blobs.put(Box::pin(reader), max_bytes);

    let pump_fut = async move {
        let mut streamed_bytes = prefix.len() as u64;
        if tx.send(Ok(Bytes::from(prefix))).await.is_err() {
            return Ok::<(), AppError>(());
        }
        if let Some(chunk) = extra_chunk {
            streamed_bytes = streamed_bytes.saturating_add(chunk.len() as u64);
            if tx.send(Ok(chunk)).await.is_err() {
                return Ok(());
            }
        }
        loop {
            let next_chunk = tokio::select! {
                biased;
                () = tx.closed() => break,
                chunk = field.chunk() => chunk,
            };
            match next_chunk {
                Ok(Some(chunk)) => {
                    if chunk.is_empty() {
                        if tx.is_closed() {
                            break;
                        }
                        continue;
                    }
                    let next_len = streamed_bytes.checked_add(chunk.len() as u64);
                    let Some(total) = next_len.filter(|&n| n <= max_bytes) else {
                        let err = AppError::PayloadTooLarge(format!(
                            "File exceeds maximum allowed size of {}.",
                            format_bytes(max_bytes)
                        ));
                        let _ = tx
                            .send(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                err.to_string(),
                            )))
                            .await;
                        return Err(err);
                    };
                    streamed_bytes = total;
                    if tx.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(mp_err) => {
                    let err = map_multipart_error(mp_err, max_bytes);
                    let kind = match &err {
                        AppError::PayloadTooLarge(_) => std::io::ErrorKind::InvalidData,
                        _ => std::io::ErrorKind::BrokenPipe,
                    };
                    let _ = tx
                        .send(Err(std::io::Error::new(kind, err.to_string())))
                        .await;
                    return Err(err);
                }
            }
        }
        drop(tx);
        Ok(())
    };

    let (pump_res, put_res) = tokio::join!(pump_fut, put_fut);
    pump_res?;
    let put = put_res?;
    Ok(StagedUpload::Blob {
        blob_ref: put.blob_ref,
        sha256_hex: put.sha256_hex,
        size_bytes: put.size_bytes,
    })
}

/// Filename and MIME resolution policy applied to the multipart `file` field.
#[derive(Debug, Clone, Copy)]
pub enum UploadMimePolicy {
    /// Magic-byte sniff against the safe allowlist only (`415` otherwise); the client filename is
    /// sanitized and its extension forced to match the sniffed type (share-link `/u/{tok}`).
    SniffedAllowlist,
    /// Require a valid client filename, then resolve the MIME type from the declared part
    /// `Content-Type`, extension, and magic bytes via [`resolve_and_enforce_upload_policy`].
    Declared { strict_allowlist: bool },
}

/// Caller policy for [`parse_and_stage_multipart_upload`].
pub struct MultipartUploadOpts<'a> {
    pub blobs: &'a Arc<dyn BlobStore>,
    pub registry: Option<&'a Arc<StoreRegistry>>,
    pub budget: UploadBudget,
    pub max_bytes: u64,
    /// `Some(t)` stages files of at most `t` bytes inline (see [`stage_multipart_file_field`]).
    pub inline_threshold: Option<u64>,
    pub mime_policy: UploadMimePolicy,
    /// Maximum number of form parts accepted before rejecting the request.
    pub max_fields: Option<usize>,
    /// Reject parts without a field name as malformed instead of as unexpected fields.
    pub reject_unnamed_fields: bool,
    /// Accept an optional `reason` text field.
    pub allow_reason: bool,
    /// `400` body returned when a second `file` part arrives.
    pub duplicate_file_message: &'static str,
    /// Delete an already staged `StoreV1` blob when a later part fails before any commit.
    pub delete_staged_blob_on_error: bool,
}

/// Parsed and staged multipart upload, ready for [`commit_staged_upload`].
pub struct ParsedMultipartUpload {
    pub filename: String,
    pub mime_type: String,
    pub allow_db_mime_autodetect: bool,
    pub description: Option<String>,
    pub reason: Option<String>,
    pub staged: StagedUpload,
    /// Shared store write lock that must stay held until the staged upload is committed.
    pub write_lock: Option<StoreLockGuard>,
}

async fn read_unique_text_field(
    slot: &mut Option<String>,
    field: Field<'_>,
    field_name: &str,
    max_chars: usize,
    max_body_bytes: u64,
) -> Result<(), AppError> {
    if slot.is_some() {
        return Err(AppError::BadRequest(format!(
            "Duplicate {field_name} field in upload."
        )));
    }
    let text =
        read_bounded_multipart_text_field(field, field_name, MAX_DESCRIPTION_BYTES, max_body_bytes)
            .await?;
    *slot = Some(text.trim().chars().take(max_chars).collect());
    Ok(())
}

fn resolve_multipart_file_type(
    policy: UploadMimePolicy,
    raw_filename: &str,
    declared_mime: Option<&str>,
    prefix: &[u8],
) -> Result<(String, String, bool), AppError> {
    match policy {
        UploadMimePolicy::SniffedAllowlist => {
            let Some(sniffed) = sniff_mime(prefix) else {
                return Err(AppError::UnsupportedMediaType(
                    "Unsupported file type. Allowed formats: PDF, JPEG, PNG, GIF, WebP, HEIC."
                        .to_string(),
                ));
            };
            let filename = enforce_mime_extension(
                &sanitize_filename(raw_filename, sniffed.mime),
                sniffed.mime,
            );
            Ok((
                filename,
                sniffed.mime.to_string(),
                sniffed.db_auto_detectable,
            ))
        }
        UploadMimePolicy::Declared { strict_allowlist } => {
            let (filename, mime_type) = resolve_and_enforce_upload_policy(
                raw_filename,
                declared_mime,
                prefix,
                strict_allowlist,
            )?;
            Ok((filename, mime_type, false))
        }
    }
}

/// Parse a `multipart/form-data` upload with exactly 1 `file` part plus optional `description`
/// (and, when allowed, `reason`) text parts: sniff the file prefix, enforce the MIME policy,
/// acquire the shared store write lock, and stage the bytes without committing them.
pub async fn parse_and_stage_multipart_upload(
    opts: MultipartUploadOpts<'_>,
    mut multipart: Multipart,
) -> Result<ParsedMultipartUpload, AppError> {
    let max_bytes = opts.budget.file_limit(opts.max_bytes);
    let mut field_count: usize = 0;
    let mut description: Option<String> = None;
    let mut reason: Option<String> = None;
    let mut file: Option<ParsedMultipartUpload> = None;

    let loop_res: Result<(), AppError> = async {
        loop {
            let next_field = match multipart.next_field().await {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(err) => return Err(map_multipart_error(err, max_bytes)),
            };

            field_count += 1;
            if let Some(max_fields) = opts.max_fields
                && field_count > max_fields
            {
                return Err(AppError::BadRequest(format!(
                    "Too many multipart fields in upload (maximum {max_fields})."
                )));
            }

            let field_name = next_field.name().unwrap_or("").to_string();
            if field_name.is_empty() && opts.reject_unnamed_fields {
                return Err(AppError::BadRequest(
                    "Malformed multipart field: missing field name.".to_string(),
                ));
            }

            match field_name.as_str() {
                "description" => {
                    read_unique_text_field(
                        &mut description,
                        next_field,
                        "description",
                        MAX_DESCRIPTION_CHARS,
                        max_bytes,
                    )
                    .await?;
                }
                "reason" if opts.allow_reason => {
                    read_unique_text_field(
                        &mut reason,
                        next_field,
                        "reason",
                        MAX_UPLOAD_REASON_CHARS,
                        max_bytes,
                    )
                    .await?;
                }
                "file" => {
                    if file.is_some() {
                        return Err(AppError::BadRequest(
                            opts.duplicate_file_message.to_string(),
                        ));
                    }

                    let raw_filename = next_field.file_name().unwrap_or("").to_string();
                    if let UploadMimePolicy::Declared { .. } = opts.mime_policy {
                        let _ = extract_and_validate_filename(&raw_filename)?;
                    }
                    let declared_mime = next_field.content_type().map(str::to_string);
                    let mut field = next_field;

                    // Accumulate >= 12 bytes across fragmented chunks to sniff magic bytes
                    // and enforce the exact `max_bytes` cap before staging.
                    let (prefix, hit_eof) =
                        read_multipart_file_prefix(&mut field, 12, max_bytes).await?;

                    if prefix.is_empty() {
                        return Err(AppError::BadRequest("Uploaded file is empty.".to_string()));
                    }

                    let (filename, mime_type, allow_db_mime_autodetect) =
                        resolve_multipart_file_type(
                            opts.mime_policy,
                            &raw_filename,
                            declared_mime.as_deref(),
                            &prefix,
                        )?;

                    opts.budget.check_content(&filename, "")?;
                    let write_lock = match opts.registry {
                        Some(reg) => reg.acquire_default_write_lock().await?,
                        None => None,
                    };

                    let staged = stage_multipart_file_field(
                        opts.blobs,
                        prefix,
                        hit_eof,
                        field,
                        opts.inline_threshold,
                        max_bytes,
                    )
                    .await?;

                    file = Some(ParsedMultipartUpload {
                        filename,
                        mime_type,
                        allow_db_mime_autodetect,
                        description: None,
                        reason: None,
                        staged,
                        write_lock,
                    });
                }
                _ => {
                    return Err(AppError::BadRequest(
                        "Unexpected form field in upload.".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }
    .await;

    if let Err(err) = loop_res {
        if opts.delete_staged_blob_on_error
            && let Some(ParsedMultipartUpload {
                staged:
                    StagedUpload::Blob {
                        blob_ref: blob_ref @ BlobRef::StoreV1 { .. },
                        ..
                    },
                ..
            }) = &file
        {
            let _ = opts.blobs.delete(blob_ref).await;
        }
        return Err(opts.budget.stream_error(opts.max_bytes, err));
    }

    let Some(file) = file else {
        return Err(AppError::BadRequest(
            "No file was included in the upload.".to_string(),
        ));
    };

    Ok(ParsedMultipartUpload {
        description,
        reason,
        ..file
    })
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
    use lifecontext_blobs::LocalFsBlobStore;
    use lifecontext_blobs::test_helpers::test_runtime_secrets;
    use lifecontext_core::config::{Config, DbRole};
    use lifecontext_core::validated::{AuthScope, EffectiveScopes};
    use sqlx::postgres::PgPoolOptions;

    use super::*;

    type DummyUploadEnv = (
        DbPools,
        Arc<LocalFsBlobStore>,
        FilesConfig,
        AuthUser,
        lifecontext_blobs::test_helpers::TestTempDir,
    );

    fn dummy_env() -> anyhow::Result<DummyUploadEnv> {
        let main_pool = PgPoolOptions::new()
            .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
        let file_pool = PgPoolOptions::new()
            .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
        let pools = DbPools::from_pools(main_pool, file_pool, 10_000, 30_000);
        let root = lifecontext_blobs::test_helpers::TestTempDir::uncreated("upload-test");
        let blobs = Arc::new(LocalFsBlobStore::open(root.path().to_path_buf())?);
        let toml = format!(
            r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "lifecontext-console"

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
            user_id: lifecontext_core::validated::UserId::from_non_nil(Uuid::now_v7())?,
            subject: "sub-alice".to_string(),
            issuer: "https://id.ts.example.com/auth/v1".to_string(),
            db_role: DbRole::parse("alice")?,
            client_id: "claude-lifecontext".to_string(),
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
                item_id: Uuid::now_v7(),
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
                item_id: Uuid::now_v7(),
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
                item_id: Uuid::now_v7(),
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
        assert!(matches!(err, AppError::BadRequest(_)));

        // 4. Invalid explicit MIME type -> 400 BadRequest
        let err = store_direct_upload(
            &pools,
            &blobs,
            &cfg,
            &auth,
            DirectUploadRequest {
                item_id: Uuid::now_v7(),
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

        // Confirm zero blobs were written to disk
        assert!(local_blobs.list_all_local().await?.is_empty());
        Ok(())
    }
}
