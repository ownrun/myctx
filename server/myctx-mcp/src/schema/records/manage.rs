use schemars::JsonSchema;
use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub(crate) enum ManageRecordAction {
    Archive,
    Restore,
    RestoreVersion,
    MarkSensitive,
    MarkOrdinary,
    Delete,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManageRecordInput {
    pub action: ManageRecordAction,
    /// All or none, 1..=100. Not for `restore_version`.
    pub ids: Option<Vec<String>>,
    /// `restore_version` only, with `expected_revision` and `version`.
    pub id: Option<String>,
    pub expected_revision: Option<i32>,
    /// With `delete`, only this earlier version goes.
    pub version: Option<i32>,
    pub reason: String,
    /// Only get the result.
    pub request_id: Option<String>,
}
