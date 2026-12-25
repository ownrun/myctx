use std::fmt;

use base64::Engine as _;
use jiff::Timestamp;
use myctx_core::error::{AppError, McpErrorCode};
use myctx_core::types::{FileKind, FileStorageKind};
use myctx_core::validated::{DocumentUuid, FileUuid};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const ACCEPTED_UPLOAD_MIME_TYPES: &[&str] = &[
    "application/pdf",
    "image/jpeg",
    "image/png",
    "image/gif",
    "image/webp",
    "image/heic",
];

pub const INLINE_IMAGE_MIME_TYPES: &[&str] =
    &["image/jpeg", "image/png", "image/gif", "image/webp"];

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchFilesInput {
    pub query: Option<String>,
    pub kind: Option<FileKind>,
    pub space: Option<String>,
    pub cursor: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetFileInput {
    pub file_id: String,
    /// Return MCP image block for small raster images.
    pub inline_image: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateUploadLinkInput {
    pub document_id: String,
    pub description: Option<String>,
    /// File UUID to archive on upload.
    pub replace_file_id: Option<String>,
    pub reason: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UploadFileInput {
    pub document_id: String,
    pub filename: String,
    /// UTF-8 text (exclusive with `content_base64`).
    pub content_text: Option<String>,
    /// Base64 binary (exclusive with `content_text`).
    pub content_base64: Option<String>,
    pub mime_type: Option<String>,
    pub description: Option<String>,
    pub replace_file_id: Option<String>,
    pub reason: String,
}

impl fmt::Debug for UploadFileInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadFileInput")
            .field("document_id", &self.document_id)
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
            .field("description", &self.description)
            .field("replace_file_id", &self.replace_file_id)
            .field("reason", &self.reason)
            .finish()
    }
}

/// Safe metadata summary for a file attached to a `context.documents` row (never contains raw bytes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileLinkInfo {
    pub id: FileUuid,
    pub document_id: DocumentUuid,
    pub filename: String,
    pub description: String,
    pub mime_type: String,
    pub storage: FileStorageKind,
    pub size_bytes: Option<u64>,
    pub checksum: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_uri: Option<String>,
    pub created_by: String,
    pub created_at: Timestamp,
}

#[derive(Debug, Serialize)]
pub struct GetFileOutput {
    #[serde(flatten)]
    pub file: FileLinkInfo,
    pub space: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_title: Option<String>,
    pub document_archived: bool,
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

#[derive(Debug, Serialize)]
pub struct ReplacingFileInfo {
    pub id: FileUuid,
    pub filename: String,
    pub mime_type: String,
}

#[derive(Debug, Serialize)]
pub struct CreateUploadLinkOutput {
    pub upload_url: String,
    pub raw_upload_url: String,
    pub expires_at: Timestamp,
    pub ttl_secs: u64,
    pub document_id: DocumentUuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_title: Option<String>,
    pub space: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replacing_file: Option<ReplacingFileInfo>,
    pub max_bytes: u64,
    pub accepted_types: &'static [&'static str],
}

#[derive(Debug, Serialize)]
pub struct UploadFileOutput {
    #[serde(flatten)]
    pub file: FileLinkInfo,
    pub space: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaced_file_id: Option<FileUuid>,
}

/// Decode and bound mutually exclusive `content_text` / `content_base64` for direct MCP file uploads.
/// Returns `(raw_bytes, is_text)` where `is_text` is `true` when `content_text` was supplied.
pub fn decode_upload_content(
    content_text: Option<&str>,
    content_base64: Option<&str>,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), AppError> {
    match (content_text, content_base64) {
        (Some(_), Some(_)) => Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Provide either `content_text` or `content_base64`, not both.",
        )),
        (None, None) => Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Provide either `content_text` or `content_base64`.",
        )),
        (Some(text), None) => {
            if text.is_empty() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`content_text` must not be empty.",
                ));
            }
            if text.len() > max_bytes {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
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
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`content_base64` must not be empty.",
                ));
            }
            let max_b64_len = max_bytes.div_ceil(3).saturating_mul(4).saturating_add(4);
            if cleaned.len() > max_b64_len {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    format!(
                        "Encoded `content_base64` exceeds direct upload limit of {max_bytes} bytes; call `create_upload_link` and stream to `raw_upload_url` instead."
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
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "Invalid `content_base64`: expected valid standard or URL-safe base64.",
                )
            })?;
            if decoded.is_empty() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "Decoded `content_base64` must not be empty.",
                ));
            }
            if decoded.len() > max_bytes {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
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
