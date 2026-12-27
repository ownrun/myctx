//! Queries and changes of files under the caller's RLS policies.
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated};
use myctx_types::{
    DocumentUuid, FILE_EXTRACTOR_VERSION, FileKind, FileStorageKind, FileUuid, PageNumber,
    SpaceName,
};
use sqlx::{Postgres, Row, Transaction};

use crate::{can_read_vault, lock_active_document_for_share, require_vault_read};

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

/// Metadata for a visible, active attachment.
#[derive(Debug, Clone)]
pub struct RawFileRow {
    pub revision: i32,
    pub is_secret: bool,
    pub id: FileUuid,
    pub document_id: DocumentUuid,
    pub filename: String,
    pub description: String,
    pub mime_type: String,
    /// A link to another system, such as `paperless:doc/142`.
    pub external_uri: Option<String>,
    size_bytes: Option<i64>,
    /// Empty for a link without stored contents.
    pub checksum: String,
    pub created_by: String,
    pub created_at: Timestamp,
}

impl RawFileRow {
    pub fn storage(&self) -> FileStorageKind {
        if self.checksum.is_empty() {
            FileStorageKind::External
        } else {
            FileStorageKind::Blob
        }
    }

    pub fn size_bytes(&self) -> Option<u64> {
        self.size_bytes.and_then(|size| u64::try_from(size).ok())
    }
}

/// Active file metadata joined with parent document summary.
#[derive(Debug, Clone)]
pub struct ActiveFileMeta {
    pub raw: RawFileRow,
    pub space: SpaceName,
    /// Parent document title when caller also holds `context:read`; `None` for vault-only tokens.
    pub document_title: Option<String>,
    pub document_archived: bool,
}

fn map_raw_file_row(r: &sqlx::postgres::PgRow) -> Result<RawFileRow, AppError> {
    Ok(RawFileRow {
        revision: r.get("revision"),
        is_secret: r.get("is_secret"),
        id: r.entity_uuid("id")?,
        document_id: r.entity_uuid("document_id")?,
        filename: r.get("filename"),
        description: r.get("description"),
        mime_type: r.get("mime_type"),
        external_uri: r.get("external_uri"),
        size_bytes: r.get("size_bytes"),
        checksum: r.get::<Option<String>, _>("checksum").unwrap_or_default(),
        created_by: r.get("created_by"),
        created_at: r.timestamp("created_at"),
    })
}

pub struct FileMatch {
    pub file: RawFileRow,
    pub title: Option<String>,
    pub space: SpaceName,
    pub page: Option<PageNumber>,
    pub excerpt: Option<String>,
}

pub struct FilePage {
    pub files: Vec<FileMatch>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FileSearchError {
    #[error("Invalid file page size.")]
    PageSize,
    #[error("Invalid file type filter.")]
    FileType,
    #[error("File search is too long.")]
    QueryTooLong,
    #[error("Invalid file cursor.")]
    Cursor,
}

pub struct FileSearch {
    query: Option<String>,
    kind: Option<FileKind>,
    space: Option<String>,
    before: Option<(Timestamp, FileUuid)>,
    limit: i64,
}

impl FileSearch {
    pub fn new(
        query: Option<String>,
        kind: Option<FileKind>,
        space: Option<String>,
        cursor: Option<String>,
        limit: i64,
    ) -> Result<Self, FileSearchError> {
        if !(1..=50).contains(&limit) {
            return Err(FileSearchError::PageSize);
        }
        if query
            .as_ref()
            .is_some_and(|q| q.chars().count() > myctx_types::MAX_QUERY_CHARS)
        {
            return Err(FileSearchError::QueryTooLong);
        }
        let before = cursor
            .map(|s| {
                s.split_once(',')
                    .and_then(|(ts, id)| {
                        Some((ts.parse::<Timestamp>().ok()?, id.parse::<FileUuid>().ok()?))
                    })
                    .ok_or(FileSearchError::Cursor)
            })
            .transpose()?;
        Ok(Self {
            query,
            kind,
            space,
            before,
            limit,
        })
    }

    pub fn parse_kind(raw: Option<String>) -> Result<Option<FileKind>, FileSearchError> {
        raw.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| FileKind::parse_case_insensitive(s).ok_or(FileSearchError::FileType))
            .transpose()
    }
}

// Keep the three attachment queries on one RLS-filtered metadata projection.
// A listing never needs to know where the contents are.
macro_rules! active_files_sql {
    ($sql:literal $(,)?) => {
        active_files_sql!("f.replaced_at IS NULL", $sql)
    };
    ($filter:literal, $sql:literal $(,)?) => {
        concat!(
            "WITH active_files AS (
                SELECT f.id, e.document_id, f.revision, f.filename, f.description, f.mime_type, f.external_uri,
                       f.size_bytes, f.checksum,
                       context.person_name(f.created_by) AS created_by, f.created_at, e.is_secret
                  FROM vault.entries e JOIN vault.file_versions f ON f.entry_id = e.id
                 WHERE e.archived_at IS NULL AND ",
            $filter,
            ") ",
            $sql
        )
    };
}

/// Query only metadata and the first matching page. A vault-only client can see
/// the restricted parent metadata but cannot search or retrieve document titles.
pub async fn browse_files(
    tx: &mut Transaction<'_, Postgres>,
    search: FileSearch,
) -> Result<FilePage, AppError> {
    if !can_read_vault(tx).await? {
        return Err(AppError::tool(
            ErrorCode::VaultAccessDenied,
            "Vault access required.",
        ));
    }
    // Resolve the caller's documents once. Otherwise the page policy repeats the
    // access check for every page. It has no effect without context:read.
    sqlx::query("SELECT set_config('myctx.keyword_search','on',true)")
        .execute(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
    let (created_at, id) = search.before.unzip();
    let mut rows = sqlx::query(active_files_sql!(
        "SELECT f.*, i.title, m.space, hit.page_no, context.page_excerpt(hit.body, $1, hit.sections) AS excerpt
         FROM active_files f
         CROSS JOIN (SELECT nullif(context.search_norm($1), '') AS needle OFFSET 0) q
         CROSS JOIN LATERAL context.vault_parent_document_meta(f.document_id, false) m
         LEFT JOIN context.documents i ON i.id = f.document_id AND context.has_scope('context:read')
         LEFT JOIN LATERAL (
             SELECT CASE WHEN p.extractor=$7 THEN p.page_no END AS page_no, p.body, p.sections
             FROM vault.file_pages p
             WHERE $1::text IS NOT NULL AND NOT f.is_secret AND p.file_id = f.id AND p.checksum = f.checksum
               AND p.extractor IN ($7,$8) AND p.terms @@ (SELECT context.page_query($1))
             ORDER BY p.page_no LIMIT 1
         ) hit ON true
         WHERE m.archived_at IS NULL
           AND ($1::text IS NULL OR strpos(context.search_norm(f.filename), q.needle) > 0
                OR (NOT f.is_secret AND strpos(context.search_norm(f.description), q.needle) > 0)
                OR strpos(context.search_norm(i.title), q.needle) > 0 OR hit.body IS NOT NULL)
           AND ($2::text IS NULL OR $2 = CASE
                WHEN lower(f.mime_type) = 'application/pdf' THEN 'pdf'
                WHEN lower(f.mime_type) LIKE 'image/%' THEN 'image'
                WHEN lower(f.mime_type) LIKE 'text/%' THEN 'text'
                ELSE 'other' END)
           AND ($3::text IS NULL OR m.space = $3)
           AND ($4::timestamptz IS NULL OR (f.created_at, f.id) < ($4, $5::uuid))
         ORDER BY f.created_at DESC, f.id DESC LIMIT $6",
    ))
    .bind(search.query.as_deref().map(str::trim).filter(|q| !q.is_empty()))
    .bind(search.kind.map(FileKind::as_str))
    .bind(search.space)
    .bind(created_at.map(ToSqlx::to_sqlx))
    .bind(id.map(FileUuid::into_uuid))
    .bind(search.limit + 1)
    .bind(FILE_EXTRACTOR_VERSION)
    .bind(myctx_types::IMPORTED_OCR_VERSION)
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    let more = rows.len() > search.limit as usize;
    rows.truncate(search.limit as usize);
    let files: Vec<_> = rows
        .iter()
        .map(|r| {
            Ok(FileMatch {
                file: map_raw_file_row(r)?,
                title: r.get("title"),
                space: r.validated("space")?,
                page: r
                    .get::<Option<i32>, _>("page_no")
                    .map(PageNumber::try_new)
                    .transpose()
                    .map_err(|e| AppError::Internal(e.into()))?,
                excerpt: r.get("excerpt"),
            })
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    let next_cursor = files
        .last()
        .filter(|_| more)
        .map(|r| format!("{},{}", r.file.created_at, r.file.id));
    Ok(FilePage { files, next_cursor })
}

/// Load active file attachments for a document. Callers MUST confirm `can_access_vault` first.
pub async fn load_document_files(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
    newest_first: bool,
    focus_file: Option<FileUuid>,
) -> Result<Vec<RawFileRow>, AppError> {
    const MAX_DETAIL_FILES: i64 = 50;
    let sql = if newest_first {
        active_files_sql!(
            "SELECT * FROM active_files WHERE document_id = $1 ORDER BY (id = $3::uuid) DESC, created_at DESC, id DESC LIMIT $2"
        )
    } else {
        active_files_sql!(
            "SELECT * FROM active_files WHERE document_id = $1 ORDER BY (id = $3::uuid) DESC, created_at, id LIMIT $2"
        )
    };
    let rows = sqlx::query(sql)
        .bind(document_id.as_uuid())
        .bind(MAX_DETAIL_FILES)
        .bind(focus_file.map(FileUuid::into_uuid))
        .fetch_all(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
    rows.iter().map(map_raw_file_row).collect()
}

pub const FILE_HISTORY_PAGE_SIZE: usize = 50;

/// Only reachable through the authenticated Console. Both the current row
/// and earlier versions are filtered by the caller's RLS policies.
pub async fn file_history(
    tx: &mut Transaction<'_, Postgres>,
    current: FileUuid,
    version_id: Option<FileUuid>,
    before: Option<i32>,
) -> Result<Vec<RawFileRow>, AppError> {
    if !can_read_vault(tx).await? {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(active_files_sql!(
        "f.replaced_at IS NOT NULL AND context.has_scope('console:full')
         AND f.entry_id = (
             SELECT h.entry_id FROM vault.file_versions h
             WHERE h.id=$1 AND h.replaced_at IS NULL
         )",
        "SELECT * FROM active_files
         WHERE ($2::uuid IS NULL OR id=$2) AND ($3::integer IS NULL OR revision<$3)
         ORDER BY revision DESC LIMIT $4"
    ))
    .bind(current.as_uuid())
    .bind(version_id.map(FileUuid::into_uuid))
    .bind(before)
    .bind(FILE_HISTORY_PAGE_SIZE as i64 + 1)
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    rows.iter().map(map_raw_file_row).collect()
}

/// Copy a visible older version, replacing exactly the version the user reviewed.
pub async fn restore_file_revision(
    tx: &mut Transaction<'_, Postgres>,
    current: FileUuid,
    source: FileUuid,
) -> Result<FileUuid, AppError> {
    let conflict =
        || AppError::Conflict("File changed or version unavailable. Refresh and retry.".into());
    let document: DocumentUuid = sqlx::query(
        "SELECT e.document_id FROM vault.file_versions f JOIN vault.entries e ON e.id=f.entry_id
          WHERE f.id=$1 AND f.replaced_at IS NULL AND e.archived_at IS NULL
            AND context.has_scope('console:full') AND context.my_document_access(e.document_id)>=2",
    )
    .bind(current.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(conflict)?
    .entity_uuid("document_id")?;
    lock_active_document_for_share(tx, document, "Restore the document first.").await?;
    sqlx::query(
        "SELECT vault.save_file($1, old.filename, old.mime_type, old.checksum, false, old.description,
                                old.external_uri, p_replaces => new.id) AS id
           FROM vault.file_versions old JOIN vault.file_versions new USING (entry_id)
          WHERE old.id=$2 AND old.replaced_at IS NOT NULL AND new.id=$3",
    )
    .bind(document.as_uuid())
    .bind(source.as_uuid())
    .bind(current.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(conflict)?
    .entity_uuid("id")
}

/// Load metadata for a single active file (checks vault USAGE + `vault:read` first; returns `Ok(None)` when absent or no vault access).
/// Uses `context.vault_parent_document_meta(f.document_id, false)` so `vault:read`-only callers work without `context:read`.
pub async fn load_active_file_meta(
    tx: &mut Transaction<'_, Postgres>,
    file_id: FileUuid,
    require_vault_error: Option<&'static str>,
) -> Result<Option<ActiveFileMeta>, AppError> {
    if !can_read_vault(tx).await? {
        if let Some(msg) = require_vault_error {
            return Err(AppError::tool(ErrorCode::VaultAccessDenied, msg));
        }
        return Ok(None);
    }

    let row = sqlx::query(active_files_sql!(
        "SELECT f.*, m.space, (m.archived_at IS NOT NULL) AS document_archived,
                context.has_scope('context:read') AS has_context_read
         FROM active_files f
         CROSS JOIN LATERAL context.vault_parent_document_meta(f.document_id, false) m
         WHERE f.id = $1::uuid",
    ))
    .bind(file_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(r) = row else {
        return Ok(None);
    };

    let raw = map_raw_file_row(&r)?;
    let has_context_read: bool = r.get("has_context_read");
    let document_title = if has_context_read {
        sqlx::query_scalar::<_, String>("SELECT title FROM context.documents WHERE id = $1::uuid")
            .bind(raw.document_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?
    } else {
        None
    };

    Ok(Some(ActiveFileMeta {
        raw,
        space: r.validated("space")?,
        document_title,
        document_archived: r.get("document_archived"),
    }))
}

/// Only an owner may make an existing attachment available to ordinary file clients.
pub async fn protect_file(
    pools: &DbPools,
    ctx: &TxContext,
    id: FileUuid,
    secret: bool,
) -> Result<(), AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                // Uploads lock the document first too, so the two never wait for each other. A stronger
                // lock would also stop a removal of the file that queues the document for indexing.
                sqlx::query(
                    "SELECT FROM context.documents WHERE id = (
                       SELECT e.document_id FROM vault.file_versions v JOIN vault.entries e ON e.id = v.entry_id
                       WHERE v.id = $1) FOR NO KEY UPDATE",
                )
                .bind(id.as_uuid())
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                let changed = sqlx::query(
                    "UPDATE vault.entries e SET is_secret = $2
                     -- The lock waits for a new version that is being saved.
                     FROM (SELECT v.entry_id, v.checksum FROM vault.file_versions v
                           WHERE v.id = $1 AND v.replaced_at IS NULL FOR SHARE) f
                     WHERE f.entry_id = e.id
                       AND e.archived_at IS NULL AND e.is_secret <> $2
                       AND context.has_scope('console:full') AND context.my_document_access(e.document_id) >= 3
                       AND EXISTS (SELECT FROM context.documents i WHERE i.id = e.document_id
                                   AND i.archived_at IS NULL)
                       AND f.checksum IS NOT NULL",
                )
                .bind(id.as_uuid())
                .bind(secret)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if changed.rows_affected() != 1 {
                    return Err(AppError::Conflict(
                        "File changed or unavailable. Only document owners can change protection.".into(),
                    ));
                }
                Ok(())
            })
        })
        .await?;
    if !secret {
        pools.wake_file_indexing();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_search_errors_identify_the_invalid_input() {
        let bad_limit = FileSearch::new(None, None, None, None, 0);
        assert!(matches!(bad_limit, Err(FileSearchError::PageSize)));
        let bad_kind = FileSearch::parse_kind(Some("unknown".into()));
        assert!(matches!(bad_kind, Err(FileSearchError::FileType)));
        assert_eq!(
            FileSearch::parse_kind(Some("pdf".into())),
            Ok(Some(FileKind::Pdf))
        );
        let bad_cursor = FileSearch::new(None, None, None, Some("broken".into()), 1);
        assert!(matches!(bad_cursor, Err(FileSearchError::Cursor)));
    }
}
