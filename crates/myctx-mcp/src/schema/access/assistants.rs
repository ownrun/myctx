use myctx_types::RecordLevel;
use schemars::JsonSchema;
use serde::Deserialize;

/// What the assistant that calls may do. What is left out stays.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManageAssistantInput {
    /// Includes lower levels.
    pub level: Option<RecordLevel>,
    /// Giving circles or record_ids enables this and replaces that list.
    pub selected_only: Option<bool>,
    pub circles: Option<Vec<String>>,
    pub record_ids: Option<Vec<String>>,
    /// One account set to `ask`. Use alone.
    pub use_account: Option<String>,
    /// Shown to the person.
    pub reason: String,
    /// Result only.
    pub request_id: Option<String>,
}
