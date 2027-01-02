use std::fmt;

use base64::Engine as _;
use jiff::Timestamp;
use myctx_database::{ErrorCode, ServiceError};
use myctx_secret::SecretText;
use myctx_types::{FileStorageKind, RecordPrefix, RecordText, RecordUuid, Sha256Hex, VersionUuid};
use nutype::nutype;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::schema::access::sharing::CannotSeeOutput;

/// Without `Debug`, because the description can be sensitive.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateUploadLinkInput {
    /// Attach to it. Sensitive if it is.
    pub document_id: Option<String>,
    /// New file only. Later reads need approval.
    pub sensitive: Option<bool>,
    pub space: Option<String>,
    pub prefix: Option<String>,
    /// The description of a new file.
    pub text: Option<String>,
    /// Without it, the file name.
    pub title: Option<String>,
    pub tags: Option<Vec<String>>,
    pub starts_on: Option<String>,
    pub ends_on: Option<String>,
    pub search_aliases: Option<Vec<String>>,
    /// Add a version (needs `expected_revision`). Change the `text` with `save_record`.
    pub replace_file_id: Option<String>,
    pub expected_revision: Option<i32>,
    pub reason: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct UploadFileInput {
    /// Attach to it. Sensitive if it is.
    pub document_id: Option<String>,
    /// New file only. Later reads need approval.
    pub sensitive: Option<bool>,
    pub space: Option<String>,
    pub prefix: Option<String>,
    pub filename: String,
    /// UTF-8 text (or `content_base64`).
    pub content_text: Option<String>,
    pub content_base64: Option<String>,
    pub mime_type: Option<String>,
    /// The description. For a PDF or scan, what it says, so that a search finds it.
    pub text: Option<String>,
    /// Without it, `filename`.
    pub title: Option<String>,
    pub tags: Option<Vec<String>>,
    pub starts_on: Option<String>,
    pub ends_on: Option<String>,
    pub search_aliases: Option<Vec<String>>,
    /// Add a version (needs `expected_revision`). Change the `text` with `save_record`.
    pub replace_file_id: Option<String>,
    pub expected_revision: Option<i32>,
    pub reason: String,
}

impl fmt::Debug for UploadFileInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadFileInput")
            .field("document_id", &self.document_id)
            .field("sensitive", &self.sensitive)
            .field("space", &self.space)
            .field("prefix", &self.prefix)
            .field("filename", &self.filename)
            .field(
                "content_text_bytes",
                &self.content_text.as_ref().map(String::len),
            )
            .field(
                "content_base64_len",
                &self.content_base64.as_ref().map(String::len),
            )
            .field("mime_type", &self.mime_type)
            .field("text_bytes", &self.text.as_ref().map(String::len))
            .field("title", &self.title)
            .field("tags", &self.tags)
            .field("starts_on", &self.starts_on)
            .field("ends_on", &self.ends_on)
            .field("search_aliases", &self.search_aliases)
            .field("replace_file_id", &self.replace_file_id)
            .field("expected_revision", &self.expected_revision)
            .field("reason", &self.reason)
            .finish()
    }
}

/// Whoever has it can upload.
#[nutype(constructor(visibility = pub(crate)), derive(Debug, AsRef))]
pub(crate) struct UploadUrl(SecretText);

#[derive(Debug, Serialize)]
pub(crate) struct CreateUploadLinkOutput {
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    pub upload_url: UploadUrl,
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    pub raw_upload_url: UploadUrl,
    pub expires_at: Timestamp,
    pub ttl_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_id: Option<RecordUuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replace_file_id: Option<RecordUuid>,
    /// Where a new file goes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<RecordPrefix>,
    /// The program that uploads does not learn this.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cannot_see: Option<CannotSeeOutput>,
    pub max_bytes: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct UploadFileOutput {
    pub id: RecordUuid,
    pub version_id: VersionUuid,
    /// Missing if the person lets the assistant change the file, but not read it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<i32>,
    pub revision: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_id: Option<RecordUuid>,
    pub space: String,
    pub prefix: RecordPrefix,
    /// True without asking if it was attached to a sensitive document.
    pub sensitive: bool,
    pub filename: String,
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    pub description: RecordText,
    pub mime_type: String,
    pub storage: FileStorageKind,
    pub size_bytes: u64,
    pub checksum: Sha256Hex,
    pub created_by: String,
    pub created_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cannot_see: Option<CannotSeeOutput>,
}

/// Decode and bound mutually exclusive `content_text` / `content_base64` for direct MCP file uploads.
/// Returns `(raw_bytes, is_text)` where `is_text` is `true` when `content_text` was supplied.
pub(crate) fn decode_upload_content(
    content_text: Option<&str>,
    content_base64: Option<&str>,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), ServiceError> {
    match (content_text, content_base64) {
        (Some(_), Some(_)) => Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "Provide either `content_text` or `content_base64`, not both.",
        )),
        (None, None) => Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "Provide either `content_text` or `content_base64`.",
        )),
        (Some(text), None) => {
            if text.is_empty() {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`content_text` must not be empty.",
                ));
            }
            if text.len() > max_bytes {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    format!(
                        "File content ({} bytes) exceeds direct upload limit of {max_bytes} bytes; call `create_upload_link` and stream to `raw_upload_url` instead.",
                        text.len()
                    ),
                ));
            }
            Ok((text.as_bytes().to_vec(), true))
        }
        (None, Some(b64)) => {
            let cleaned: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            if cleaned.is_empty() {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`content_base64` must not be empty.",
                ));
            }
            let max_b64_len = max_bytes.div_ceil(3).saturating_mul(4).saturating_add(4);
            if cleaned.len() > max_b64_len {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    format!(
                        "`content_base64` ({} encoded bytes) exceeds direct upload limit of {max_bytes} bytes; call `create_upload_link` and stream to `raw_upload_url` instead.",
                        cleaned.len()
                    ),
                ));
            }
            let decoded = [
                &base64::engine::general_purpose::STANDARD,
                &base64::engine::general_purpose::STANDARD_NO_PAD,
                &base64::engine::general_purpose::URL_SAFE,
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            ]
            .into_iter()
            .find_map(|engine| engine.decode(&cleaned).ok())
            .ok_or_else(|| {
                ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "Invalid `content_base64`: expected valid standard or URL-safe base64.",
                )
            })?;
            if decoded.is_empty() {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "Decoded `content_base64` must not be empty.",
                ));
            }
            if decoded.len() > max_bytes {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    format!(
                        "Decoded file ({} bytes) exceeds direct upload limit of {max_bytes} bytes; call `create_upload_link` and stream to `raw_upload_url` instead.",
                        decoded.len()
                    ),
                ));
            }
            Ok((decoded, false))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_answer_shows_an_upload_link() -> anyhow::Result<()> {
        let output = CreateUploadLinkOutput {
            upload_url: UploadUrl::new("https://example.com/u/secret".into()),
            raw_upload_url: UploadUrl::new("https://example.com/u/secret/raw".into()),
            expires_at: Timestamp::UNIX_EPOCH,
            ttl_secs: 60,
            document_id: None,
            replace_file_id: None,
            space: None,
            prefix: None,
            cannot_see: None,
            max_bytes: 1,
        };
        let text = format!("{output:?}");
        assert!(!text.contains("secret"), "{text}");
        let json = serde_json::to_value(&output)?;
        assert_eq!(json["upload_url"], "https://example.com/u/secret");
        assert_eq!(json["raw_upload_url"], "https://example.com/u/secret/raw");
        Ok(())
    }
}
