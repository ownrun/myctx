use jiff::Timestamp;
use myctx_types::RecordUuid;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::sharing::AttachedFilesOutput;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum ManageRecordAction {
    Archive,
    Restore,
    RestoreVersion,
    MoveSpace,
    MarkSensitive,
    MarkOrdinary,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageRecordInput {
    pub action: ManageRecordAction,
    pub id: Option<String>,
    /// Instead of `id`: `archive` or `mark_sensitive` 1..=100.
    pub ids: Option<Vec<String>>,
    /// Files on the document `id` that change too.
    pub file_ids: Option<Vec<String>>,
    /// Required with `id`.
    pub expected_revision: Option<i32>,
    /// `restore_version` only.
    pub version: Option<i32>,
    pub target_space: Option<String>,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct MoveRecordSpaceOutput {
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

/// A document or file after `mark_sensitive` or `mark_ordinary`.
#[derive(Debug, Serialize)]
pub struct MarkSensitiveOutput {
    pub id: RecordUuid,
    pub revision: i32,
    pub sensitive: bool,
    /// Attached files that are still ordinary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_not_sensitive: Option<AttachedFilesOutput>,
}

/// Documents and files after `mark_sensitive` with `ids`.
#[derive(Debug, Serialize)]
pub struct MarkManySensitiveOutput {
    pub sensitive: bool,
    pub marked_ids: Vec<RecordUuid>,
    pub already_sensitive_ids: Vec<RecordUuid>,
}

/// A document or file after `restore_version`.
#[derive(Debug, Serialize)]
pub struct RestoreVersionOutput {
    pub id: RecordUuid,
    pub revision: i32,
    /// False if the version holds the same as the current one.
    pub changed: bool,
}

/// A document or file after `archive` or `restore`.
#[derive(Debug, Serialize)]
pub struct ArchiveRecordOutput {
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
    /// Attached files that stay.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_not_archived: Option<AttachedFilesOutput>,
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
