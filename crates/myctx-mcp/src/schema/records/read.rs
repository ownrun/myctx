use jiff::Timestamp;
use myctx_database::access::{DocumentCircleRow, DocumentMemberRow};
use myctx_database::records::documents::VersionOrigin;
use myctx_database::{ErrorCode, ServiceError};
use myctx_transfers::text::NoText;
use myctx_types::{AclRole, RecordKind, RecordPrefix, RecordText, RecordUuid, TextOf};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::schema::records::files::{DownloadInfo, FileContentsInfo, FileLinkInfo, NoPicture};

pub(crate) const DEFAULT_GET_TEXT_CHARS: u32 = 12_000;

pub(crate) const MIN_GET_TEXT_CHARS: u32 = 200;

pub(crate) const MAX_GET_TEXT_CHARS: u32 = 40_000;

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct GetRecordInput {
    /// Pass `id`, or `space` + `external_key`.
    pub id: Option<String>,
    pub space: Option<String>,
    pub external_key: Option<String>,
    pub version: Option<i32>,
    /// Of a file. Without it, the contents if there is a text, else the description. For a scan, only the current
    /// version has the text of its contents.
    pub text_of: Option<TextOf>,
    pub text_offset: Option<u32>,
    /// 200..=40000 (default 12000).
    pub max_text_chars: Option<u32>,
    /// `image`: see a JPEG, PNG, GIF or WebP file. `download`: get links to a file.
    pub file_as: Option<FileAs>,
    pub include_versions: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub(crate) enum FileAs {
    Image,
    Download,
}

#[derive(Debug, Serialize)]
pub(crate) struct RecordLinkEntry {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub title: String,
    pub space: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<Timestamp>,
    pub relation: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct RecordLinks {
    pub outgoing: Vec<RecordLinkEntry>,
    pub incoming: Vec<RecordLinkEntry>,
}

/// One page of a text. Positions count characters.
#[derive(Debug, Serialize)]
pub(crate) struct TextPage {
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    pub text: RecordText,
    /// Which text of a file it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_of: Option<TextOf>,
    pub text_offset: u32,
    pub text_total_chars: i32,
    /// Missing at the end.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_text_offset: Option<i32>,
}

/// The version that is shown. Withheld with its text from an assistant that must ask first.
#[derive(Debug, Serialize)]
pub(crate) struct ShownVersion {
    pub version: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_version: Option<i32>,
    pub is_historical: bool,
    /// Only for the current version, and not after an approval.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_aliases: Option<Vec<String>>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub change: Option<VersionOrigin>,
}

#[derive(Debug, Serialize)]
pub(crate) struct VersionEntry {
    pub version: i32,
    pub title: String,
    pub changed_at: Timestamp,
    pub changed_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_reason: Option<String>,
    pub changed_fields: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Versions {
    pub versions: Vec<VersionEntry>,
    pub versions_has_more: bool,
    /// There are versions from before the person got access.
    pub hidden_earlier_versions: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct GetRecordOutput {
    pub id: RecordUuid,
    /// The page for the person.
    pub console_url: String,
    /// Where the person sees who opened it. Only for something sensitive that they own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_url: Option<String>,
    pub kind: RecordKind,
    pub space: String,
    pub prefix: RecordPrefix,
    pub my_access: AclRole,
    pub title: String,
    pub sensitive: bool,
    /// True without `text`, `version` and `contents`.
    pub needs_approval: bool,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub version: Option<ShownVersion>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub text: Option<TextPage>,
    /// Why the contents of a file are not the `text`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_skipped_reason: Option<NoText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<&'static str>,
    /// What a file holds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contents: Option<FileContentsInfo>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub download: Option<DownloadInfo>,
    /// Why there is no picture for `file_as: image`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_skipped_reason: Option<NoPicture>,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_on: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_on: Option<Timestamp>,
    pub revision: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<Timestamp>,
    pub created_by: String,
    pub updated_by: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub files: Vec<FileLinkInfo>,
    /// Get all with `search` and `document_id`.
    pub files_has_more: bool,
    /// Newest first. Missing if the assistant may not read the record without an approval.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub versions: Option<Versions>,
    /// Missing without `context:read`, like `circles` and `links`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub members: Option<Vec<DocumentMemberRow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub circles: Option<Vec<DocumentCircleRow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub links: Option<RecordLinks>,
}

/// Convert `get_record.text_offset` to a PostgreSQL `INTEGER`. One less than the largest leaves room for the
/// first character, which PostgreSQL counts as 1.
pub(crate) fn validate_text_offset(text_offset: u32) -> Result<i32, ServiceError> {
    i32::try_from(text_offset)
        .ok()
        .filter(|offset| *offset < i32::MAX)
        .ok_or_else(|| {
            ServiceError::tool(
                ErrorCode::InvalidInput,
                format!(
                    "`text_offset` must be between 0 and {}, not {text_offset}.",
                    i32::MAX - 1
                ),
            )
        })
}
