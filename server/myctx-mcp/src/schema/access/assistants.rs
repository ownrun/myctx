use myctx_types::RecordLevel;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum ManageAssistantAction {
    List,
    SetAccess,
    EndApprovals,
    ListReads,
    ListSignIns,
    SignOut,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageAssistantInput {
    pub action: ManageAssistantAction,
    /// ID or name (default: you).
    pub assistant: Option<String>,
    /// Only for `list_reads`.
    pub record_id: Option<String>,
    /// `set_access`: what is left out stays.
    pub level: Option<RecordLevel>,
    /// Only `circles` and `record_ids`. Naming some turns it on and replaces the old ones.
    pub selected_only: Option<bool>,
    pub circles: Option<Vec<String>>,
    pub record_ids: Option<Vec<String>>,
    /// Why, shown to the person.
    pub reason: String,
    /// Only get the result.
    pub request_id: Option<String>,
}

/// Where the person does it themselves.
#[derive(Debug, Serialize)]
pub struct LinkOutput {
    pub console_url: String,
    pub next_step: &'static str,
}
