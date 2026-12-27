//! Archive, restore and upload-target queries on files under the caller's
//! RLS policies.
use jiff::Timestamp;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated};
use myctx_types::{DocumentUuid, FileUuid, SpaceName};
use sqlx::Row;

use crate::{lock_active_document_for_share, require_vault_read};

#[derive(Debug)]
pub struct ArchivedFile {
    pub id: FileUuid,
    pub document_id: DocumentUuid,
    pub filename: String,
    pub archived_at: Timestamp,
    pub changed: bool,
}

#[derive(Debug)]
pub struct RestoredFile {
    pub id: FileUuid,
    pub document_id: DocumentUuid,
    pub filename: String,
    pub changed: bool,
}

/// The active file an upload will replace.
#[derive(Debug)]
pub struct ReplacedFile {
    pub id: FileUuid,
    pub filename: String,
    pub mime_type: String,
}

#[derive(Debug)]
pub struct UploadDocument {
    pub space: SpaceName,
    /// Only with `context:read`.
    pub title: Option<String>,
    pub replacing: Option<ReplacedFile>,
}

/// Archive an active file, optionally only if it belongs to `document_id`.
pub async fn archive_file(
    pools: &DbPools,
    ctx: &TxContext,
    file_id: FileUuid,
    document_id: Option<DocumentUuid>,
) -> Result<ArchivedFile, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                require_vault_read(
                    tx,
                    "Your account does not have vault access to archive files.",
                )
                .await?;

                let updated = sqlx::query(
                    "UPDATE vault.entries e
                     SET archived_at = now()
                     -- The lock waits for a new version that is being saved.
                     FROM (SELECT v.id, v.entry_id, v.filename FROM vault.file_versions v
                           WHERE v.id = $1::uuid AND v.replaced_at IS NULL FOR SHARE) f
                     WHERE f.entry_id = e.id
                       AND ($2::uuid IS NULL OR e.document_id = $2::uuid)
                       AND e.archived_at IS NULL
                     RETURNING f.id, e.document_id, f.filename, e.archived_at",
                )
                .bind(file_id.as_uuid())
                .bind(document_id.map(DocumentUuid::into_uuid))
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if let Some(row) = updated {
                    return Ok(ArchivedFile {
                        id: row.entity_uuid("id")?,
                        document_id: row.entity_uuid("document_id")?,
                        filename: row.get("filename"),
                        archived_at: row.timestamp("archived_at"),
                        changed: true,
                    });
                }

                let existing = sqlx::query(
                    "SELECT f.id, e.document_id, f.filename, coalesce(f.replaced_at, e.archived_at) AS archived_at,
                            context.my_document_access(e.document_id) AS my_access
                     FROM vault.file_versions f JOIN vault.entries e ON e.id = f.entry_id
                     WHERE f.id = $1::uuid
                       AND ($2::uuid IS NULL OR e.document_id = $2::uuid)",
                )
                .bind(file_id.as_uuid())
                .bind(document_id.map(DocumentUuid::into_uuid))
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                match existing {
                    Some(row) => {
                        let my_access: i16 = row.get("my_access");
                        if my_access < 2 {
                            return Err(AppError::tool(
                                ErrorCode::WriteAccessDenied,
                                "You only have read access to this document and cannot archive its files.",
                            ));
                        }
                        let archived_at: Option<Timestamp> = row.opt_timestamp("archived_at");
                        if let Some(archived_at) = archived_at {
                            Ok(ArchivedFile {
                                id: row.entity_uuid("id")?,
                                document_id: row.entity_uuid("document_id")?,
                                filename: row.get("filename"),
                                archived_at,
                                changed: false,
                            })
                        } else {
                            Err(AppError::tool(ErrorCode::NotFound, "File not found."))
                        }
                    }
                    None => Err(AppError::tool(ErrorCode::NotFound, "File not found.")),
                }
            })
        })
        .await
}

/// Restore an archived file of an active document. Superseded versions stay hidden.
pub async fn restore_file(
    pools: &DbPools,
    ctx: &TxContext,
    file_id: FileUuid,
) -> Result<RestoredFile, AppError> {
    let out = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                require_vault_read(
                    tx,
                    "Your account does not have vault access to restore files.",
                )
                .await?;

                // Plain SELECT first so read-only callers get WriteAccessDenied instead of NotFound.
                let existing = sqlx::query(
                    "SELECT f.id, e.document_id, f.filename, e.archived_at,
                            (i.archived_at IS NOT NULL) AS document_archived,
                            context.my_document_access(e.document_id) AS my_access
                     FROM vault.file_versions f JOIN vault.entries e ON e.id = f.entry_id
                     JOIN context.documents i ON i.id = e.document_id
                     WHERE f.id = $1::uuid AND f.replaced_at IS NULL",
                )
                .bind(file_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(ErrorCode::NotFound, "File not found."))?;

                let my_access: i16 = existing.get("my_access");
                if my_access < 2 {
                    return Err(AppError::tool(
                        ErrorCode::WriteAccessDenied,
                        "You only have read access to this document and cannot restore its files.",
                    ));
                }
                let document_archived: bool = existing.get("document_archived");
                if document_archived {
                    return Err(AppError::tool(
                        ErrorCode::DocumentArchived,
                        "Cannot restore a file while its parent document is archived; restore the document first.",
                    ));
                }

                let document_id: DocumentUuid = existing.entity_uuid("document_id")?;
                let unchanged = RestoredFile {
                    id: file_id,
                    document_id,
                    filename: existing.get("filename"),
                    changed: false,
                };
                if existing.opt_timestamp("archived_at").is_none() {
                    return Ok(unchanged);
                }

                // Lock parent document FOR SHARE (write access confirmed) to serialize against concurrent document archive.
                lock_active_document_for_share(
                    tx,
                    document_id,
                    "Cannot restore a file while its parent document is archived; restore the document first.",
                )
                .await?;

                let updated = sqlx::query(
                    "UPDATE vault.entries e
                     SET archived_at = NULL
                     FROM vault.file_versions f
                     WHERE f.id = $1::uuid AND f.entry_id = e.id AND f.replaced_at IS NULL
                       AND e.archived_at IS NOT NULL
                     RETURNING f.id, e.document_id, f.filename",
                )
                .bind(file_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                match updated {
                    Some(row) => Ok(RestoredFile {
                        id: row.entity_uuid("id")?,
                        document_id: row.entity_uuid("document_id")?,
                        filename: row.get("filename"),
                        changed: true,
                    }),
                    None => Ok(unchanged),
                }
            })
        })
        .await?;
    if out.changed {
        pools.wake_file_indexing();
    }
    Ok(out)
}

/// Check that the caller may attach a file to this active document, or replace `replace_file_id`
/// on it, before minting an upload link.
pub async fn check_upload_document(
    pools: &DbPools,
    ctx: &TxContext,
    document_id: DocumentUuid,
    replace_file_id: Option<FileUuid>,
) -> Result<UploadDocument, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let priv_row = sqlx::query(
                    "SELECT
                       context.has_scope('vault:write') AS has_vault_write,
                       context.has_scope('context:read') AS has_context_read",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let has_vault_write: bool = priv_row.get("has_vault_write");
                let has_context_read: bool = priv_row.get("has_context_read");
                if !has_vault_write {
                    return Err(AppError::tool(
                        ErrorCode::VaultAccessDenied,
                        "This access does not include adding files. It needs the scope `vault:write`.",
                    ));
                }

                // Q2: Verify active parent document & write access via `context.vault_parent_document_meta`
                // so `vault:read` + `vault:write` tokens work without `context:read`.
                let meta_row = sqlx::query(
                    "SELECT space, archived_at IS NOT NULL AS is_archived
                     FROM context.vault_parent_document_meta($1::uuid, true)",
                )
                .bind(document_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let Some(meta_row) = meta_row else {
                    let readable = sqlx::query(
                        "SELECT 1 FROM context.vault_parent_document_meta($1::uuid, false)",
                    )
                    .bind(document_id.as_uuid())
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    if readable.is_some() {
                        return Err(AppError::tool(
                            ErrorCode::WriteAccessDenied,
                            "You only have read access to this document and cannot upload files to it.",
                        ));
                    }
                    return Err(AppError::tool(
                        ErrorCode::NotFound,
                        "Active document not found.",
                    ));
                };

                if meta_row.get::<bool, _>("is_archived") {
                    return Err(AppError::tool(
                        ErrorCode::NotFound,
                        "Active document not found.",
                    ));
                }

                let space: SpaceName = meta_row.validated("space")?;
                let title: Option<String> = if has_context_read {
                    sqlx::query_scalar("SELECT title FROM context.documents WHERE id = $1::uuid")
                        .bind(document_id.as_uuid())
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                } else {
                    None
                };

                // Q3: Optional replacement target must be an active file on the exact same document
                let replacing = if let Some(rep_id) = replace_file_id {
                    let rf = sqlx::query(
                        "SELECT f.id, f.filename, f.mime_type
                         FROM vault.file_versions f JOIN vault.entries e ON e.id = f.entry_id
                         WHERE f.id = $1::uuid AND e.document_id = $2::uuid
                           AND f.replaced_at IS NULL AND e.archived_at IS NULL",
                    )
                    .bind(rep_id.as_uuid())
                    .bind(document_id.as_uuid())
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .ok_or_else(|| {
                        AppError::tool(
                            ErrorCode::NotFound,
                            "Replacement target `replace_file_id` was not found on this document.",
                        )
                    })?;

                    Some(ReplacedFile {
                        id: rf.entity_uuid("id")?,
                        filename: rf.get("filename"),
                        mime_type: rf.get("mime_type"),
                    })
                } else {
                    None
                };

                Ok(UploadDocument {
                    space,
                    title,
                    replacing,
                })
            })
        })
        .await
}
