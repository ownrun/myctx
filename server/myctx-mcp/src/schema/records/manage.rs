use myctx_types::RecordUuid;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::schema::access::sharing::AttachedFilesOutput;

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
    Delete,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageRecordInput {
    pub action: ManageRecordAction,
    /// All or none, 1..=100. Not for `restore_version`.
    pub ids: Option<Vec<String>>,
    /// `restore_version` only, with `expected_revision` and `version`.
    pub id: Option<String>,
    pub expected_revision: Option<i32>,
    /// With `delete`, only this earlier version goes.
    pub version: Option<i32>,
    pub target_space: Option<String>,
    pub reason: String,
    /// Only get the result.
    pub request_id: Option<String>,
}

/// The documents and files of one call. The files are on them, but the call did not name them.
#[derive(Debug, Default, Serialize)]
pub struct ChangedRecordsOutput {
    pub records: Vec<ChangedRecordOutput>,
    /// After `archive`: these stay.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_not_archived: Option<AttachedFilesOutput>,
    /// After `restore`: these did not come back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_archived: Option<AttachedFilesOutput>,
    /// After `move_space`: the circle cannot see these.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_not_shared: Option<AttachedFilesOutput>,
    /// After `mark_sensitive`: these are still ordinary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_not_sensitive: Option<AttachedFilesOutput>,
}

#[derive(Debug, Serialize)]
pub struct ChangedRecordOutput {
    pub id: RecordUuid,
    pub revision: i32,
    /// False if it was like this already.
    pub changed: bool,
}

/// A document or file after `restore_version`.
#[derive(Debug, Serialize)]
pub struct RestoreVersionOutput {
    pub id: RecordUuid,
    pub revision: i32,
    /// False if the version holds the same as the current one.
    pub changed: bool,
}
