use std::sync::Arc;

use chrono::{DateTime, Utc};
use lifecontext_core::config::FilesConfig;
use lifecontext_core::db::{DbPools, TxContext};
use lifecontext_core::error::{AppError, McpErrorCode};
use lifecontext_core::types::{AuthUser, BlobRef, BlobStore, FileLinkInfo, FileStorageKind};
use serde::Serialize;
use sqlx::Row;
use uuid::Uuid;

use crate::security::{
    enforce_mime_extension, extract_and_validate_filename, format_bytes, resolve_upload_mime,
};

/// Max PostgreSQL inline `BYTEA` size enforced by `vault.files` schema (`25 MiB`).
pub const MAX_INLINE_BYTEA_BYTES: u64 = 26_214_400;

/// Maximum length for an uploaded file description (in Unicode scalar values).
pub const MAX_DESCRIPTION_CHARS: usize = 500;

/// Hard byte cap when reading the `description` form field or `X-Description` header (`4 KiB`).
pub const MAX_DESCRIPTION_BYTES: usize = 4 * 1024;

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

/// Parameters for committing a staged upload into `vault.files`.
pub struct CommitUploadParams {
    pub item_id: Uuid,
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
        item_id,
        filename,
        description,
        mime_type,
        allow_db_mime_autodetect,
        replace_file_id,
    } = params;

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

                        let space = lock_active_writable_item(tx, item_id).await?;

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
                        let space = lock_active_writable_item(tx, item_id).await?;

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
/// Enforces non-empty bytes, `<= min(files_config.max_direct_upload_bytes, files_config.max_blob_bytes)`,
/// valid filename and MIME type, and `verify_upload_preflight` (`my_item_access >= 2`, `vault` USAGE,
/// `vault.files` INSERT/UPDATE, active item, optional `replace_file_id`) BEFORE writing any bytes
/// to `BlobStore::put`, then commits atomically into `vault.files`.
pub async fn store_direct_upload(
    pools: &DbPools,
    blobs: &Arc<dyn BlobStore>,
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

    let inline_threshold = files_config
        .inline_threshold_bytes
        .min(MAX_INLINE_BYTEA_BYTES)
        .min(effective_max);

    let staged = if inline_threshold > 0 && size_bytes <= inline_threshold {
        StagedUpload::Inline {
            bytes: req.bytes,
            size_bytes,
        }
    } else {
        let put = blobs
            .put(Box::pin(std::io::Cursor::new(req.bytes)), effective_max)
            .await?;
        StagedUpload::Blob {
            blob_ref: put.blob_ref,
            sha256_hex: put.sha256_hex,
            size_bytes: put.size_bytes,
        }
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
            item_id,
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

#[cfg(test)]
mod tests {
    use anyhow::Context as _;
    use lifecontext_core::config::{Config, DbRole, RuntimeSecrets};
    use lifecontext_core::validated::{AuthScope, EffectiveScopes};
    use sqlx::postgres::PgPoolOptions;

    use super::*;
    use crate::LocalFsBlobStore;

    type DummyUploadEnv = (
        DbPools,
        Arc<LocalFsBlobStore>,
        FilesConfig,
        AuthUser,
        std::path::PathBuf,
    );

    fn dummy_env() -> anyhow::Result<DummyUploadEnv> {
        let main_pool = PgPoolOptions::new()
            .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
        let file_pool = PgPoolOptions::new()
            .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
        let pools = DbPools::from_pools(main_pool, file_pool, 10_000, 30_000);
        let root = std::env::temp_dir().join(format!("lifecontext-upload-test-{}", Uuid::now_v7()));
        let blobs = Arc::new(LocalFsBlobStore::open(root.clone())?);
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
            root.display()
        );
        let secrets = RuntimeSecrets::empty_for_db_url(
            "postgres://lifecontext_mcp:pw@127.0.0.1:5432/context",
        );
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
        let (pools, local_blobs, cfg, auth, root) = dummy_env()?;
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
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }
}
