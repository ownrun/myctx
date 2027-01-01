use jiff::Timestamp;
use myctx_database::records::files::{FileContents, FileRow};
use myctx_secret::SecretText;
use myctx_types::{AclRole, FileStorageKind, RecordPrefix, RecordText, RecordUuid, Sha256Hex};
use nutype::nutype;
use serde::Serialize;

pub(crate) const INLINE_IMAGE_MIME_TYPES: &[&str] =
    &["image/jpeg", "image/png", "image/gif", "image/webp"];

/// Why there is no picture to show.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NoPicture {
    DisabledByConfig,
    MimeNotInlineable,
    ExceedsInlineImageLimit,
    ExternalUriOnly,
    /// The store is down or lost the contents.
    Unreadable,
}

#[derive(Debug, Serialize)]
pub(crate) struct AttachedDocument {
    pub id: RecordUuid,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<Timestamp>,
}

/// What a version of a file holds. Withheld from an assistant that must ask first.
#[derive(Debug, Serialize)]
pub(crate) struct FileContentsInfo {
    pub version: i32,
    pub is_current: bool,
    /// Missing where it is the `text`, and in a list if the file is sensitive.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "myctx_secret::expose_option_in_json"
    )]
    pub description: Option<RecordText>,
    /// Only the start of it. All of it is the `text` of `get_record` with `text_of: description`.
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
pub(crate) struct FileDetails {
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

const SHOWN_DESCRIPTION: i32 = 300;

impl From<FileContents> for FileContentsInfo {
    fn from(contents: FileContents) -> Self {
        // It can hold the whole text of a scan.
        let (description, total) = contents
            .description
            .as_ref()
            .map(|text| text.page(0..SHOWN_DESCRIPTION as usize))
            .unzip();
        Self {
            version: contents.version,
            is_current: contents.is_current,
            storage: contents.storage(),
            size_bytes: contents.size_bytes(),
            description,
            description_truncated: total.is_some_and(|total| total > SHOWN_DESCRIPTION),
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

/// A file in the details of its document.
#[derive(Debug, Serialize)]
pub(crate) struct FileLinkInfo {
    pub id: RecordUuid,
    #[serde(flatten)]
    pub file: FileDetails,
}

/// It has the token that opens the file.
#[nutype(constructor(visibility = pub(crate)), derive(Debug, AsRef))]
pub(crate) struct DownloadHeader(SecretText);

/// Links to the contents, for `file_as: download`.
#[derive(Debug, Serialize)]
pub(crate) struct DownloadInfo {
    /// For a person. Holds no token, so it needs a sign-in and access to the file.
    pub download_url: String,
    /// For programs, with `raw_download_header` until `download_expires_at`.
    pub raw_download_url: String,
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    pub raw_download_header: DownloadHeader,
    pub download_expires_at: Timestamp,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_answer_shows_the_token_of_a_download() -> anyhow::Result<()> {
        let info = DownloadInfo {
            download_url: "https://example.com/files/1".to_owned(),
            raw_download_url: "https://example.com/f/raw".to_owned(),
            raw_download_header: DownloadHeader::new("Authorization: Bearer secret".into()),
            download_expires_at: Timestamp::UNIX_EPOCH,
        };
        let text = format!("{info:?}");
        assert!(!text.contains("secret"), "{text}");
        let json = serde_json::to_value(&info)?;
        assert_eq!(json["raw_download_header"], "Authorization: Bearer secret");
        Ok(())
    }
}
