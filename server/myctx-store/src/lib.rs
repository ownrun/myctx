pub mod agents;
pub mod circles;
pub mod documents;
pub mod embeddings;
pub mod files;
pub mod secrets;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::types::{AclRole, CircleAccess, FileKind, FileStorageKind, is_managed_blob_uri};
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated};
use myctx_types::{CircleName, DocumentUuid, FileUuid, SpaceName, Username};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

/// Ordering strategy for member lists (`circle_members` and `document_members`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberOrder {
    /// `owner`, `write`, `read`, then username ascending (Console UI).
    RoleThenUsername,
    /// Username ascending (MCP tools).
    UsernameAsc,
    /// Role alphabetical then username ascending (Console document relations).
    RoleAlphaThenUsername,
}

pub(crate) fn parse_acl_role(raw: &str) -> Result<AclRole, AppError> {
    raw.parse::<AclRole>().map_err(|err| {
        AppError::Internal(anyhow::anyhow!("unexpected ACL role from database: {err}"))
    })
}

pub(crate) fn parse_circle_access(raw: &str) -> Result<CircleAccess, AppError> {
    raw.parse::<CircleAccess>().map_err(|err| {
        AppError::Internal(anyhow::anyhow!(
            "unexpected circle access from database: {err}"
        ))
    })
}

pub fn access_role(level: i16) -> AclRole {
    AclRole::from_level(level).unwrap_or(AclRole::Read)
}

/// Caller identity from `context.whoami()`.
#[derive(Debug, Clone)]
pub struct WhoamiRow {
    pub user_id: Option<Uuid>,
    pub username: String,
    pub allowed_spaces: Vec<SpaceName>,
}

/// Active circle membership summary from `context.my_circles()`.
#[derive(Debug, Clone, Serialize)]
pub struct MyCircleRow {
    pub circle: CircleName,
    pub role: AclRole,
    pub auto_co_own: bool,
    pub description: String,
    pub member_count: i64,
    pub document_count: i64,
}

/// Direct user membership row on a document (`context.document_members`).
/// Shared Console and MCP response. Keep internal data out of this type.
#[derive(Debug, Clone, Serialize)]
pub struct DocumentMemberRow {
    pub member: Username,
    pub role: AclRole,
    pub from_version: i32,
}

/// Linked circle row on a document (`context.document_circles`).
/// Shared Console and MCP response. Keep internal data out of this type.
#[derive(Debug, Clone, Serialize)]
pub struct DocumentCircleRow {
    pub circle: CircleName,
    pub access: CircleAccess,
    pub from_version: i32,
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
    pub external_uri: Option<String>,
    pub has_data: bool,
    pub size_bytes: Option<i64>,
    pub external_size_bytes: Option<i64>,
    pub checksum: String,
    pub created_by: String,
    pub created_at: Timestamp,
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

/// Vault table privileges checked AFTER confirming schema USAGE.
#[derive(Debug, Clone, Copy, Default)]
pub struct VaultSecretPrivileges {
    pub can_select_secrets: bool,
    pub can_select_versions: bool,
    pub can_write_secrets: bool,
}

/// Structured optimistic-lock conflict details returned by versioned document mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionConflictDetails {
    pub expected_version: i32,
    pub current_version: i32,
    pub updated_by: String,
    pub updated_at: Timestamp,
}

impl VersionConflictDetails {
    pub fn to_json(&self) -> Value {
        json!({
            "expected_version": self.expected_version,
            "current_version": self.current_version,
            "updated_by": self.updated_by,
            "updated_at": self.updated_at,
        })
    }

    pub fn into_app_error(&self, recovery_guidance: Option<&str>) -> AppError {
        let message = match recovery_guidance {
            Some(hint) if !hint.is_empty() => format!(
                "Document was modified concurrently (expected v{}, current v{}). {hint}",
                self.expected_version, self.current_version
            ),
            _ => format!(
                "Document was modified concurrently (expected v{}, current v{}).",
                self.expected_version, self.current_version
            ),
        };
        AppError::tool_with_details(ErrorCode::VersionConflict, message, self.to_json())
    }

    pub fn from_app_error(err: &AppError) -> Option<Self> {
        match err {
            AppError::Tool {
                code: ErrorCode::VersionConflict,
                details: Some(details),
                ..
            } => serde_json::from_value(details.clone()).ok(),
            _ => None,
        }
    }
}

/// Error returned by optimistic-locked domain mutations so each adapter (MCP vs Console)
/// formats recovery guidance appropriate for its surface while preserving structured details.
#[derive(Debug, thiserror::Error)]
pub enum VersionedMutationError {
    #[error("Document version conflict")]
    VersionConflict(VersionConflictDetails),
    #[error("{0}")]
    Other(#[source] AppError),
}

impl VersionedMutationError {
    pub fn from_tx_error(err: AppError) -> Self {
        match VersionConflictDetails::from_app_error(&err) {
            Some(details) => Self::VersionConflict(details),
            None => Self::Other(err),
        }
    }

    pub fn into_app_error(self, conflict_guidance: &str) -> AppError {
        match self {
            Self::VersionConflict(details) => details.into_app_error(Some(conflict_guidance)),
            Self::Other(err) => err,
        }
    }
}

pub fn classify_file_storage(has_data: bool, external_uri: Option<&str>) -> FileStorageKind {
    if external_uri.is_some_and(is_managed_blob_uri) {
        FileStorageKind::Blob
    } else if has_data {
        FileStorageKind::Inline
    } else {
        FileStorageKind::External
    }
}

pub fn compute_body_pagination(
    body_offset: i32,
    body_total_chars: i32,
    returned_chars: usize,
) -> (i64, i64, bool, Option<i64>) {
    let total = i64::from(body_total_chars.max(0));
    let offset = i64::from(body_offset.max(0));
    let next_pos = offset.saturating_add(i64::try_from(returned_chars).unwrap_or(i64::MAX));
    let truncated = next_pos < total;
    (total, offset, truncated, truncated.then_some(next_pos))
}

/// Check whether the current transaction's effective scope set includes `scope`.
pub async fn has_scope(tx: &mut Transaction<'_, Postgres>, scope: &str) -> Result<bool, AppError> {
    sqlx::query_scalar("SELECT context.has_scope($1)")
        .bind(scope)
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)
}

/// Check schema USAGE on `vault` inside the current RLS transaction before touching any `vault.*` table.
pub async fn has_vault_usage(tx: &mut Transaction<'_, Postgres>) -> Result<bool, AppError> {
    sqlx::query_scalar("SELECT pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')")
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)
}

/// Check both schema USAGE on `vault` and `vault:read` scope inside the current RLS transaction.
pub async fn can_read_vault(tx: &mut Transaction<'_, Postgres>) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
                AND context.has_scope('vault:read')",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)
}

/// Fail closed with `VaultAccessDenied` when caller lacks schema USAGE on `vault`.
pub async fn require_vault_usage(
    tx: &mut Transaction<'_, Postgres>,
    err_msg: &'static str,
) -> Result<(), AppError> {
    if !has_vault_usage(tx).await? {
        return Err(AppError::tool(ErrorCode::VaultAccessDenied, err_msg));
    }
    Ok(())
}

/// Check `vault.secrets` / `vault.secret_versions` table privileges AND Console access.
/// Callers MUST confirm `has_vault_usage(tx)` is true first to avoid plan-time 42501 errors.
pub async fn vault_secret_privileges(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<VaultSecretPrivileges, AppError> {
    let row = sqlx::query(
        "SELECT
           (
             pg_catalog.has_table_privilege(current_user, 'vault.secrets', 'SELECT')
             AND context.has_scope('console:full')
           ) AS can_select_secrets,
           (
             pg_catalog.has_table_privilege(current_user, 'vault.secret_versions', 'SELECT')
             AND context.has_scope('console:full')
           ) AS can_select_versions,
           (
             pg_catalog.has_table_privilege(current_user, 'vault.secrets', 'SELECT')
             AND pg_catalog.has_table_privilege(current_user, 'vault.secrets', 'INSERT')
             AND pg_catalog.has_table_privilege(current_user, 'vault.secrets', 'UPDATE')
             AND context.has_scope('console:full')
           ) AS can_write_secrets",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    Ok(VaultSecretPrivileges {
        can_select_secrets: row.get("can_select_secrets"),
        can_select_versions: row.get("can_select_versions"),
        can_write_secrets: row.get("can_write_secrets"),
    })
}

/// Existence-only check for an attached vault secret via `context.document_has_secret(uuid)`.
/// Works for any caller with read access to the document even without `vault:read` scope,
/// and never touches `vault.secrets.data`.
pub async fn check_document_has_secret(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
) -> Result<Option<bool>, AppError> {
    let exists: bool = sqlx::query_scalar("SELECT context.document_has_secret($1::uuid)")
        .bind(document_id.as_uuid())
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
    Ok(Some(exists))
}

/// Fail-closed existence check for sharing/move confirmation gates via `context.document_has_secret(uuid)`.
pub async fn check_document_has_secret_strict(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
) -> Result<Option<bool>, AppError> {
    check_document_has_secret(tx, document_id).await
}

/// Lock a document row `FOR SHARE` (after write access is confirmed) to serialize against concurrent
/// archive or space move. Fails closed with `DocumentArchived` if archived or `WriteAccessDenied` if vanished.
pub async fn lock_active_document_for_share(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
    archived_msg: &'static str,
) -> Result<(), AppError> {
    let locked_active: Option<bool> = sqlx::query_scalar(
        "SELECT archived_at IS NULL FROM context.documents WHERE id = $1::uuid FOR SHARE",
    )
    .bind(document_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    match locked_active {
        Some(true) => Ok(()),
        Some(false) => Err(AppError::tool(ErrorCode::DocumentArchived, archived_msg)),
        None => Err(AppError::tool(
            ErrorCode::WriteAccessDenied,
            "Write access to this document is no longer available.",
        )),
    }
}

/// Resolve an enabled user's UUID by username via `context.resolve_user_id($1)`.
pub async fn resolve_enabled_user_id(
    tx: &mut Transaction<'_, Postgres>,
    member: &str,
    not_found_msg: &'static str,
) -> Result<Uuid, AppError> {
    let user_id: Option<Uuid> = sqlx::query_scalar("SELECT context.resolve_user_id($1)")
        .bind(member)
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
    user_id.ok_or_else(|| AppError::tool(ErrorCode::InvalidInput, not_found_msg))
}

/// Load `context.whoami()` inside an active RLS user transaction.
/// Fails closed with `UserDisabled` when `username` is `NULL` (e.g. account disabled concurrently under `READ COMMITTED`).
pub async fn load_whoami(tx: &mut Transaction<'_, Postgres>) -> Result<WhoamiRow, AppError> {
    let row = sqlx::query("SELECT user_id, username, allowed_spaces FROM context.whoami()")
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
    let username: Option<String> = row.try_get("username").map_err(AppError::from_sqlx)?;
    let Some(username) = username else {
        return Err(AppError::tool(
            ErrorCode::UserDisabled,
            "User account is disabled.",
        ));
    };
    Ok(WhoamiRow {
        user_id: row.try_get("user_id").map_err(AppError::from_sqlx)?,
        username,
        allowed_spaces: row.validated_vec("allowed_spaces")?,
    })
}

/// Load active circle memberships from `context.my_circles()`.
pub async fn load_my_circles(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Vec<MyCircleRow>, AppError> {
    let rows = sqlx::query(
        "SELECT circle, role, auto_co_own, description, member_count, document_count
         FROM context.my_circles()",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    rows.into_iter()
        .map(|r| {
            let raw_role: String = r.get("role");
            Ok(MyCircleRow {
                circle: r.validated("circle")?,
                role: parse_acl_role(&raw_role)?,
                auto_co_own: r.get("auto_co_own"),
                description: r.get("description"),
                member_count: r.get("member_count"),
                document_count: r.get("document_count"),
            })
        })
        .collect()
}

/// Load direct member and circle ACL rows for a document (strictly omits `from_secret_version`).
pub async fn load_document_acl_rows(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
    order: MemberOrder,
) -> Result<(Vec<DocumentMemberRow>, Vec<DocumentCircleRow>), AppError> {
    let mut members: Vec<DocumentMemberRow> = sqlx::query(
        "SELECT u.username AS member, im.role, im.from_version
         FROM context.document_members im
         JOIN context.user_directory u ON u.id = im.user_id
         WHERE im.document_id = $1::uuid
         ORDER BY u.username ASC",
    )
    .bind(document_id.as_uuid())
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .into_iter()
    .map(|r| {
        let raw_role: String = r.get("role");
        Ok(DocumentMemberRow {
            member: r.validated("member")?,
            role: parse_acl_role(&raw_role)?,
            from_version: r.get("from_version"),
        })
    })
    .collect::<Result<Vec<_>, AppError>>()?;

    match order {
        MemberOrder::RoleThenUsername => {
            members.sort_by(|a, b| b.role.cmp(&a.role).then_with(|| a.member.cmp(&b.member)))
        }
        MemberOrder::RoleAlphaThenUsername => {
            members.sort_by(|a, b| {
                a.role
                    .as_str()
                    .cmp(b.role.as_str())
                    .then_with(|| a.member.cmp(&b.member))
            });
        }
        MemberOrder::UsernameAsc => {}
    }

    // Do NOT inner-join `context.circles` so linked circles the viewer is not a member of remain visible.
    let circles = sqlx::query(
        "SELECT circle, access, from_version
         FROM context.document_circles
         WHERE document_id = $1::uuid
         ORDER BY circle ASC",
    )
    .bind(document_id.as_uuid())
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .into_iter()
    .map(|r| {
        let raw_access: String = r.get("access");
        Ok(DocumentCircleRow {
            circle: r.validated("circle")?,
            access: parse_circle_access(&raw_access)?,
            from_version: r.get("from_version"),
        })
    })
    .collect::<Result<Vec<_>, AppError>>()?;

    Ok((members, circles))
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
        has_data: r.get("has_data"),
        size_bytes: r.get("size_bytes"),
        external_size_bytes: r.get("external_size_bytes"),
        checksum: r.get("checksum"),
        created_by: r.get("created_by"),
        created_at: r.timestamp("created_at"),
    })
}

pub use myctx_core::types::FILE_EXTRACTOR_VERSION;

pub struct FileMatch {
    pub file: RawFileRow,
    pub title: Option<String>,
    pub space: SpaceName,
    pub page: Option<i32>,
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
            .is_some_and(|q| q.chars().count() > myctx_core::types::MAX_QUERY_CHARS)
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
// Only test the presence of inline data. Never return the bytes to a listing.
macro_rules! active_files_sql {
    ($sql:literal $(,)?) => {
        active_files_sql!("archived_at IS NULL", $sql)
    };
    ($filter:literal, $sql:literal $(,)?) => {
        concat!(
            "WITH active_files AS (
                SELECT id, document_id, revision, filename, description, mime_type, external_uri,
                       data IS NOT NULL AS has_data, size_bytes::bigint AS size_bytes,
                       external_size_bytes, checksum,
                       context.person_name(created_by) AS created_by, created_at, is_secret
                  FROM vault.files WHERE ",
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
    .bind(myctx_core::types::IMPORTED_OCR_VERSION)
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
                page: r.get("page_no"),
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
        "superseded AND context.has_scope('console:full')
         AND coalesce(attachment_id,id) = (
             SELECT coalesce(h.attachment_id,h.id) FROM vault.files h
             WHERE h.id=$1 AND h.archived_at IS NULL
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

/// Copy a visible older version, retiring exactly the head the user reviewed.
/// An inaccessible version or failed quota charge rolls back the retirement.
pub async fn restore_file_revision(
    tx: &mut Transaction<'_, Postgres>,
    current: FileUuid,
    source: FileUuid,
) -> Result<FileUuid, AppError> {
    let conflict =
        || AppError::Conflict("File changed or version unavailable. Refresh and retry.".into());
    let raw_document: Uuid = sqlx::query_scalar(
        "SELECT document_id FROM vault.files WHERE id=$1 AND archived_at IS NULL
           AND context.has_scope('console:full') AND context.my_document_access(document_id)>=2",
    )
    .bind(current.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(conflict)?;
    let document =
        DocumentUuid::from_non_nil(raw_document).map_err(|err| AppError::Internal(err.into()))?;
    lock_active_document_for_share(tx, document, "Restore the document first.").await?;
    let root: Uuid = sqlx::query_scalar(
        "UPDATE vault.files SET archived_at=now(), superseded=true
          WHERE id=$1 AND archived_at IS NULL RETURNING coalesce(attachment_id,id)",
    )
    .bind(current.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(conflict)?;
    let restored: Uuid = sqlx::query_scalar(
        "INSERT INTO vault.files (attachment_id,document_id,filename,description,mime_type,
                                  data,external_uri,external_size_bytes,checksum)
         SELECT $1,document_id,filename,description,mime_type,data,external_uri,external_size_bytes,checksum
           FROM vault.files WHERE id=$2 AND id<>$3 AND superseded
             AND coalesce(attachment_id,id)=$1 AND document_id=$4
         RETURNING id",
    )
    .bind(root)
    .bind(source.as_uuid())
    .bind(current.as_uuid())
    .bind(document.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(conflict)?;
    FileUuid::from_non_nil(restored).map_err(|err| AppError::Internal(err.into()))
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

#[cfg(test)]
mod tests {
    use anyhow::Context as _;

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

    #[test]
    fn access_level_mapping_matches_sql_semantics() {
        assert_eq!(AclRole::from_level(3), Some(AclRole::Owner));
        assert_eq!(AclRole::from_level(2), Some(AclRole::Write));
        assert_eq!(AclRole::from_level(1), Some(AclRole::Read));
        assert_eq!(AclRole::from_level(0), None);
        assert_eq!(AclRole::from_level(-1), None);

        assert_eq!(access_role(3), AclRole::Owner);
        assert_eq!(access_role(2), AclRole::Write);
        assert_eq!(access_role(1), AclRole::Read);
        assert_eq!(access_role(0), AclRole::Read);
    }

    #[test]
    fn parse_db_acl_and_circle_access_fail_closed_on_unknown_values() -> anyhow::Result<()> {
        assert_eq!(parse_acl_role("read")?, AclRole::Read);
        assert_eq!(parse_acl_role("write")?, AclRole::Write);
        assert_eq!(parse_acl_role("owner")?, AclRole::Owner);
        assert!(matches!(
            parse_acl_role("superadmin"),
            Err(AppError::Internal(_))
        ));

        assert_eq!(parse_circle_access("read")?, CircleAccess::Read);
        assert_eq!(parse_circle_access("write")?, CircleAccess::Write);
        assert!(matches!(
            parse_circle_access("owner"),
            Err(AppError::Internal(_))
        ));
        Ok(())
    }

    #[test]
    fn version_conflict_details_roundtrip_and_adapter_messages() -> anyhow::Result<()> {
        let updated_at = "2026-12-15T00:00:00Z".parse::<Timestamp>()?;
        let details = VersionConflictDetails {
            expected_version: 2,
            current_version: 5,
            updated_by: "alice".to_string(),
            updated_at,
        };

        let neutral = details.into_app_error(None);
        assert_eq!(
            VersionConflictDetails::from_app_error(&neutral),
            Some(details.clone())
        );

        let wrapped = VersionedMutationError::from_tx_error(neutral);
        let console_err = wrapped.into_app_error("Reload and try again.");
        let console_payload = console_err.mcp_error_payload();
        assert_eq!(console_payload.error.code, ErrorCode::VersionConflict);
        assert_eq!(
            console_payload.error.message,
            "Document was modified concurrently (expected v2, current v5). Reload and try again."
        );
        assert!(!console_payload.error.message.contains("get_document"));
        assert_eq!(
            console_payload
                .error
                .details
                .as_ref()
                .context("missing version conflict details")?["current_version"],
            5
        );

        let mcp_err = VersionedMutationError::VersionConflict(details).into_app_error(
            "Call `get_document(include_archived=true)` to reload before retrying.",
        );
        assert!(
            mcp_err
                .mcp_error_payload()
                .error
                .message
                .contains("get_document(include_archived=true)")
        );
        Ok(())
    }

    #[test]
    fn classify_file_storage_recognizes_local_and_store_blobs() {
        let sha_uri = format!("blob:sha256/{}", "a".repeat(64));
        let store_uri = format!("store:myb2/v1/{}", Uuid::now_v7());
        assert_eq!(
            classify_file_storage(false, Some(&sha_uri)),
            FileStorageKind::Blob
        );
        assert_eq!(
            classify_file_storage(false, Some(&store_uri)),
            FileStorageKind::Blob
        );
        assert_eq!(
            classify_file_storage(false, Some("store:malformed/bad")),
            FileStorageKind::External
        );
        assert_eq!(classify_file_storage(true, None), FileStorageKind::Inline);
        assert_eq!(
            classify_file_storage(false, Some("paperless:doc/42")),
            FileStorageKind::External
        );
    }
}
