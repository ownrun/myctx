use myctx_types::RecordLevel;
use schemars::JsonSchema;
use serde::Deserialize;

/// What the assistant that calls may do. What is left out stays.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageAssistantInput {
    pub level: Option<RecordLevel>,
    /// Only `circles` and `record_ids`. Naming some turns it on and replaces the old ones.
    pub selected_only: Option<bool>,
    pub circles: Option<Vec<String>>,
    pub record_ids: Option<Vec<String>>,
    /// The ID of one connected account that is set to `ask`. Goes alone.
    pub use_account: Option<String>,
    /// Why, shown to the person.
    pub reason: String,
    /// Only get the result.
    pub request_id: Option<String>,
}
