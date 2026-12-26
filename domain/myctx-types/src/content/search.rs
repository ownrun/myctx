use nutype::nutype;
use serde::{Deserialize, Serialize};

use crate::ids::FileUuid;

/// Longest search text that MCP and the console accept, in characters.
pub const MAX_QUERY_CHARS: usize = 500;

/// Shared file page format for local extraction and imported OCR.
pub const FILE_EXTRACTOR_VERSION: i32 = 1;
/// Unpaginated fallback, retired by the first real PDF page in PostgreSQL.
pub const IMPORTED_OCR_VERSION: i32 = 2;

/// Page of a file with extracted text. The server reads no more pages than this.
#[nutype(
    validate(greater_or_equal = 1, less_or_equal = 100),
    derive(
        Debug,
        Clone,
        Copy,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        Display,
        TryFrom,
        Serialize,
        Deserialize,
    )
)]
pub struct PageNumber(i32);

/// Structured hit explaining why a document matched a search query (attachment, secret file,
/// or secret field key). Never contains secret values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SearchMatch {
    SecretField {
        key: String,
    },
    SecretFile {
        file_id: FileUuid,
        filename: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        page: Option<PageNumber>,
    },
    File {
        file_id: FileUuid,
        filename: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        page: Option<PageNumber>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        excerpt: Option<String>,
    },
}

impl SearchMatch {
    pub fn label(&self) -> String {
        match self {
            Self::SecretField { key } => format!("Secret field: {key}"),
            Self::SecretFile { filename, page, .. } => match page {
                Some(p) => format!("Secret file: {filename} (page {p})"),
                None => format!("Secret file: {filename}"),
            },
            Self::File { filename, page, .. } => match page {
                Some(p) => format!("File: {filename} (page {p})"),
                None => format!("File: {filename}"),
            },
        }
    }

    pub fn unique_key(&self) -> String {
        match self {
            Self::SecretField { key } => format!("key:{key}"),
            Self::SecretFile { file_id, page, .. } => match page {
                Some(p) => format!("sfile:{file_id}:{p}"),
                None => format!("sfile:{file_id}"),
            },
            Self::File { file_id, page, .. } => match page {
                Some(p) => format!("file:{file_id}:{p}"),
                None => format!("file:{file_id}"),
            },
        }
    }

    pub fn filename(&self) -> Option<&str> {
        match self {
            Self::File { filename, .. } | Self::SecretFile { filename, .. } => {
                Some(filename.as_str())
            }
            Self::SecretField { .. } => None,
        }
    }

    pub fn page(&self) -> Option<PageNumber> {
        match self {
            Self::File { page, .. } | Self::SecretFile { page, .. } => *page,
            Self::SecretField { .. } => None,
        }
    }

    pub fn excerpt(&self) -> Option<&str> {
        match self {
            Self::File { excerpt, .. } => excerpt.as_deref().filter(|s| !s.trim().is_empty()),
            Self::SecretField { .. } | Self::SecretFile { .. } => None,
        }
    }

    pub fn file_id(&self) -> Option<FileUuid> {
        match self {
            Self::File { file_id, .. } | Self::SecretFile { file_id, .. } => Some(*file_id),
            Self::SecretField { .. } => None,
        }
    }

    pub fn is_secret_field(&self) -> bool {
        matches!(self, Self::SecretField { .. })
    }
}

/// Protected file reference returned by `context.secret_file_names(doc)` and `get_document`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFileRef {
    pub file_id: FileUuid,
    pub filename: String,
}
