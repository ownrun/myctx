use jiff::Timestamp;
use myctx_records::files::{FileContents, FileRow};
use myctx_search::text::NoText;
use myctx_types::{
    AclRole, FileKind, FileStorageKind, PageNumber, RecordPrefix, RecordUuid, Sha256Hex,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const INLINE_IMAGE_MIME_TYPES: &[&str] =
    &["image/jpeg", "image/png", "image/gif", "image/webp"];

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchFilesInput {
    pub query: Option<String>,
    pub kind: Option<FileKind>,
    pub space: Option<String>,
    pub prefix: Option<String>,
    /// Only files on this document.
    pub document_id: Option<String>,
    /// False: on no document that you can find.
    pub attached: Option<bool>,
    /// Only archived ones.
    pub archived: Option<bool>,
    pub cursor: Option<String>,
    /// 1..=50 (default 10).
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetFileInput {
    pub id: String,
    pub inline_image: Option<bool>,
    /// 0 reads the text of a text file or, if current, an imported scan. Then `next_text_offset`.
    pub text_offset: Option<u32>,
    /// Earlier version.
    pub version: Option<i32>,
}

#[derive(Debug, Serialize)]
pub struct AttachedDocument {
    pub id: RecordUuid,
    pub title: String,
}

/// What a version of a file holds. Withheld from an assistant that must ask first.
#[derive(Debug, Serialize)]
pub struct FileContentsInfo {
    pub version: i32,
    pub is_current: bool,
    /// Not in `get_record`, where it is the `body`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Only the start of it. The rest is the `body` in `get_record`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub description_truncated: bool,
    pub mime_type: String,
    pub storage: FileStorageKind,
    pub size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum: Option<Sha256Hex>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_uri: Option<String>,
    pub created_by: String,
    pub created_at: Timestamp,
}

/// Metadata of a file, never its bytes.
#[derive(Debug, Serialize)]
pub struct FileDetails {
    pub filename: String,
    pub space: String,
    pub prefix: RecordPrefix,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_on: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_on: Option<Timestamp>,
    pub my_access: AclRole,
    pub revision: i32,
    pub sensitive: bool,
    /// True without `description`, `mime_type` and the rest of the contents.
    pub needs_approval: bool,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub contents: Option<FileContentsInfo>,
    pub updated_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<Timestamp>,
}

impl From<FileContents> for FileContentsInfo {
    fn from(contents: FileContents) -> Self {
        Self {
            version: contents.version,
            is_current: contents.is_current,
            storage: contents.storage(),
            size_bytes: contents.size_bytes(),
            description: Some(contents.description),
            description_truncated: false,
            mime_type: contents.mime_type,
            checksum: contents.checksum,
            external_uri: contents.external_uri,
            created_by: contents.created_by,
            created_at: contents.created_at,
        }
    }
}

impl From<FileRow> for FileDetails {
    fn from(file: FileRow) -> Self {
        Self {
            filename: file.filename,
            space: file.space.into_inner(),
            prefix: file.prefix,
            tags: file.tags,
            starts_on: file.starts_on,
            ends_on: file.ends_on,
            my_access: file.my_access,
            revision: file.revision,
            sensitive: file.sensitive,
            needs_approval: file.contents.is_none(),
            contents: file.contents.map(Into::into),
            updated_at: file.updated_at,
            archived_at: file.archived_at,
        }
    }
}

impl FileDetails {
    const SHOWN_DESCRIPTION: usize = 300;

    /// For lists. A description can hold the whole text of a scan.
    pub fn shortened(mut self) -> Self {
        if let Some(contents) = &mut self.contents
            && let Some(description) = &mut contents.description
            && let Some((end, _)) = description.char_indices().nth(Self::SHOWN_DESCRIPTION)
        {
            description.truncate(end);
            contents.description_truncated = true;
        }
        self
    }
}

/// A file in the details of its document.
#[derive(Debug, Serialize)]
pub struct FileLinkInfo {
    pub id: RecordUuid,
    #[serde(flatten)]
    pub file: FileDetails,
}

/// A file in the results of `search_files`.
#[derive(Debug, Serialize)]
pub struct FileHit {
    pub id: RecordUuid,
    pub attached_to: Vec<AttachedDocument>,
    #[serde(flatten)]
    pub file: FileDetails,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<PageNumber>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SearchFilesOutput {
    pub files: Vec<FileHit>,
    pub next_cursor: Option<String>,
}

/// A link to the contents. Empty if they are in another system.
#[derive(Debug, Serialize)]
pub struct DownloadInfo {
    /// For a person. Holds no token, so it needs a sign-in and access to the file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_url: Option<String>,
    /// For programs, with `raw_download_header` until `download_expires_at`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_download_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_download_header: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_expires_at: Option<Timestamp>,
    pub inline_image_included: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inline_image_skipped_reason: Option<&'static str>,
}

/// A part of the text of a file, for `text_offset`. Positions count characters.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum FileTextOutput {
    Text {
        text: String,
        text_offset: u32,
        text_total_chars: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        next_text_offset: Option<usize>,
    },
    Skipped {
        text_skipped_reason: NoText,
        #[serde(skip_serializing_if = "Option::is_none")]
        next_step: Option<&'static str>,
    },
}

#[derive(Debug, Serialize)]
pub struct GetFileOutput {
    pub id: RecordUuid,
    /// The page for the person.
    pub console_url: String,
    pub attached_to: Vec<AttachedDocument>,
    #[serde(flatten)]
    pub file: FileDetails,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub download: Option<DownloadInfo>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub text: Option<FileTextOutput>,
}
