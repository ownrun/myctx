mod documents;
mod files;
mod secrets;
mod sharing;
mod sources;
#[cfg(test)]
mod tests;

use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use myctx_core::error::{AppError, McpErrorCode};
pub use myctx_core::types::MAX_QUERY_CHARS;
use myctx_core::validated::{
    ExternalKey, LinkRelation, MAX_EXTERNAL_KEY_CHARS as CORE_MAX_EXTERNAL_KEY_CHARS,
    MAX_SHORT_DESCRIPTION_CHARS as CORE_MAX_SHORT_DESCRIPTION_CHARS, McpAuditReason, SpaceName,
    Tag, Username,
};
use uuid::Uuid;

pub use self::documents::{
    ArchiveDocumentInput, ArchiveDocumentOutput, BulkArchiveOutput, CatalogEntry, ClearableField,
    DEFAULT_GET_BODY_CHARS, DocumentLinkEntry, DocumentLinks, ExpiringDocumentSummary,
    GetDocumentInput, GetDocumentOutput, MAX_BODY_CHARS, MAX_BULK_ARCHIVE_IDS, MAX_CREATE_CIRCLES,
    MAX_CREATE_CO_OWNERS, MAX_GET_BODY_CHARS, MAX_SEARCH_TAGS_COUNT, MAX_TAG_CHARS, MAX_TAGS_COUNT,
    MAX_TITLE_CHARS, MIN_GET_BODY_CHARS, ManageDocumentAction, ManageDocumentInput,
    MoveDocumentSpaceInput, MoveDocumentSpaceOutput, OrientInput, OrientOutput,
    OrientSourceSummary, RecentDocumentSummary, RestoreDocumentInput, RestoreDocumentOutput,
    SaveDocumentCircleLink, SaveDocumentInput, SaveDocumentOutput, SearchDocumentsInput,
    SearchDocumentsOutput, SearchHit, normalize_search_aliases, validate_body_offset,
};
pub use self::files::{
    ACCEPTED_UPLOAD_MIME_TYPES, CreateUploadLinkInput, CreateUploadLinkOutput, GetFileInput,
    GetFileOutput, INLINE_IMAGE_MIME_TYPES, MAX_FILENAME_CHARS, ReplacingFileInfo,
    SearchFilesInput, UploadFileInput, UploadFileOutput, decode_upload_content,
    validate_upload_filename,
};
pub use self::secrets::GetSecretInput;
pub use self::sharing::{
    AclRole, CircleLinkAccess, CircleMemberSummary, CircleSummary, DocumentCircleInfo,
    DocumentMemberInfo, MAX_LINK_NOTE_CHARS, MAX_LINK_RELATION_CHARS, ManageCircleAction,
    ManageCircleInput, ManageCircleListOutput, ManageCircleOutput, ManageDocumentAccessAction,
    ManageDocumentAccessInput, ManageDocumentAccessOutput, ManageDocumentLinksAction,
    ManageDocumentLinksInput, ManageDocumentLinksOutput,
};
pub use self::sources::{
    EmailAttachmentSummary, EmailSearchThreadMember, GetSourceDocumentInput,
    GetSourceDocumentOutput, ImportSourceDocumentInput, ImportSourceDocumentOutput,
    ImportThreadMessageInput, ManageSourceAction, ManageSourceInput, ManageSourceSetupLinkOutput,
    ManageSourceSyncOutput, ManageSourceTriageOutput, ManageSourceUpdateOutput, SearchSourceStatus,
    SearchSourcesInput, SearchSourcesOutput, SourceSearchHit, parse_email_status_filter,
    parse_imap_date_filter, parse_opt_imap_date_filter, validate_imap_folder,
    validate_imap_search_term,
};

pub const MAX_DESCRIPTION_CHARS: usize = CORE_MAX_SHORT_DESCRIPTION_CHARS;
pub const MAX_EXTERNAL_KEY_CHARS: usize = CORE_MAX_EXTERNAL_KEY_CHARS;

// ============================================================================
// Shared Validation & Normalization Helpers
// ============================================================================

/// Validate and normalize a space name (`^[a-z][a-z0-9_-]*$`, max 63 chars).
pub fn normalize_space(raw: &str) -> Result<String, AppError> {
    SpaceName::try_new(raw)
        .map(SpaceName::into_inner)
        .map_err(AppError::from)
}

/// Normalize optional space filter.
pub fn normalize_opt_space(raw: Option<&str>) -> Result<Option<String>, AppError> {
    match raw {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => Ok(Some(normalize_space(s)?)),
    }
}

/// Normalize tag list to sorted, deduplicated lowercase strings.
pub fn normalize_tags(tags: &[String], max_count: usize) -> Result<Vec<String>, AppError> {
    if tags.len() > max_count {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("Too many tags: maximum is {max_count}."),
        ));
    }
    let mut out = Vec::with_capacity(tags.len());
    for raw in tags {
        if raw.trim().is_empty() {
            continue;
        }
        out.push(Tag::try_new(raw)?.into_inner());
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Validate a required non-empty audit reason (`1..=200` chars).
pub fn validate_reason(raw: &str) -> Result<String, AppError> {
    McpAuditReason::try_new(raw)
        .map(McpAuditReason::into_inner)
        .map_err(AppError::from)
}

/// Validate an optional audit reason (`<= 200` chars).
pub fn validate_opt_reason(raw: Option<&str>) -> Result<String, AppError> {
    match raw {
        None => Ok(String::new()),
        Some(s) if s.trim().is_empty() => Ok(String::new()),
        Some(s) => McpAuditReason::try_new(s)
            .map(McpAuditReason::into_inner)
            .map_err(AppError::from),
    }
}

/// Parse ISO-8601 date (`YYYY-MM-DD` -> UTC midnight `00:00:00Z`) or RFC 3339 timestamp.
pub fn parse_iso_timestamp(raw: &str, field_name: &str) -> Result<DateTime<Utc>, AppError> {
    let trimmed = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(dt.with_timezone(&Utc));
    }
    if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        let naive_midnight = date.and_hms_opt(0, 0, 0).ok_or_else(|| {
            AppError::tool(
                McpErrorCode::InvalidInput,
                format!("Invalid date for `{field_name}`."),
            )
        })?;
        return Ok(Utc.from_utc_datetime(&naive_midnight));
    }
    Err(AppError::tool(
        McpErrorCode::InvalidInput,
        format!(
            "Invalid `{field_name}`: expected ISO-8601 date (`YYYY-MM-DD`) or RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ`)."
        ),
    ))
}

pub fn parse_opt_timestamp(
    raw: Option<&str>,
    field_name: &str,
) -> Result<Option<DateTime<Utc>>, AppError> {
    match raw {
        None => Ok(None),
        Some(s) => Ok(Some(parse_iso_timestamp(s, field_name)?)),
    }
}

pub fn validate_external_key(raw: &str) -> Result<String, AppError> {
    ExternalKey::try_new(raw)
        .map(ExternalKey::into_inner)
        .map_err(AppError::from)
}

pub fn parse_uuid(raw: &str, field_name: &str) -> Result<Uuid, AppError> {
    Uuid::parse_str(raw.trim()).map_err(|_| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            format!("Invalid UUID for `{field_name}`."),
        )
    })
}

pub fn parse_opt_uuid(raw: Option<&str>, field_name: &str) -> Result<Option<Uuid>, AppError> {
    match raw {
        None => Ok(None),
        Some(s) => Ok(Some(parse_uuid(s, field_name)?)),
    }
}

/// Normalize a target member role name (reuses `Username` rules: lowercase identifier, never system or `space_*` role).
pub fn normalize_member_role(raw: &str, field_name: &str) -> Result<String, AppError> {
    Username::parse_normalized(raw)
        .map(Username::into_inner)
        .map_err(|err| {
            AppError::tool(
                McpErrorCode::InvalidInput,
                format!("Invalid `{field_name}`: {err}."),
            )
        })
}

/// Normalize and validate a typed document-link relation slug (`^[a-z][a-z0-9_]{0,31}$`).
pub fn normalize_link_relation(raw: &str) -> Result<String, AppError> {
    LinkRelation::try_new(raw)
        .map(LinkRelation::into_inner)
        .map_err(AppError::from)
}
