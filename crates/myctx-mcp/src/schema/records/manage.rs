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
    /// 1..=100, all or none except restore_version.
    pub ids: Option<Vec<String>>,
    /// Only restore_version. Add expected_revision and version.
    pub id: Option<String>,
    pub expected_revision: Option<i32>,
    /// On delete, only this past version.
    pub version: Option<i32>,
    pub reason: String,
    /// Result only.
    pub request_id: Option<String>,
}
