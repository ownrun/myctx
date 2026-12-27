use jiff::Timestamp;
use myctx_types::RecordUuid;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::sharing::AttachedFilesOutput;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum ManageDocumentAction {
    Archive,
    Restore,
    MoveSpace,
    MarkSensitive,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageDocumentInput {
    pub action: ManageDocumentAction,
    pub id: Option<String>,
    /// Bulk `archive` (1..=100 UUIDs).
    pub ids: Option<Vec<String>>,
    pub expected_revision: Option<i32>,
    pub target_space: Option<String>,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct MoveDocumentSpaceOutput {
    pub id: RecordUuid,
    pub title: String,
    pub from_space: String,
    pub to_space: String,
    pub revision: i32,
    pub changed: bool,
    pub sensitive: bool,
    pub updated_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_not_shared: Option<AttachedFilesOutput>,
}

/// A document or file after `mark_sensitive`.
#[derive(Debug, Serialize)]
pub struct MarkSensitiveOutput {
    pub id: RecordUuid,
    pub revision: i32,
    pub sensitive: bool,
    /// Attached files that are still ordinary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_not_sensitive: Option<AttachedFilesOutput>,
}

/// A document or file after `archive` or `restore`.
#[derive(Debug, Serialize)]
pub struct ArchiveDocumentOutput {
    pub id: RecordUuid,
    pub space: String,
    pub title: String,
    pub revision: i32,
    pub archived: bool,
    pub changed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<Timestamp>,
    /// Attached files that did not come back with the document.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_archived: Option<AttachedFilesOutput>,
}

#[derive(Debug, Serialize)]
pub struct BulkArchiveOutput {
    pub outcome: &'static str,
    pub archived_ids: Vec<RecordUuid>,
    pub already_archived_ids: Vec<RecordUuid>,
    pub skipped_ids: Vec<RecordUuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<&'static str>,
}
