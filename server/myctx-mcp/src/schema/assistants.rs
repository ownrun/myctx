use jiff::Timestamp;
use myctx_types::{AgentId, CircleName, RecordLevel, RecordUuid};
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
    /// ID from `list` (default: you).
    pub assistant: Option<String>,
    /// For `list_reads`, `end_approvals` (default: all).
    pub record_id: Option<String>,
    /// `set_access`: what is left out stays.
    pub document_level: Option<RecordLevel>,
    pub file_level: Option<RecordLevel>,
    /// Only `circles` and `record_ids`. Naming some turns it on and replaces the old ones.
    pub selected_only: Option<bool>,
    pub circles: Option<Vec<String>>,
    pub record_ids: Option<Vec<String>>,
    /// Why, shown to the person.
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct AssistantsOutput {
    pub assistants: Vec<AssistantOutput>,
}

#[derive(Debug, Serialize)]
pub struct AssistantOutput {
    pub id: AgentId,
    pub name: String,
    /// The one that asks.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub you: bool,
    pub last_seen: Timestamp,
    pub document_level: RecordLevel,
    pub file_level: RecordLevel,
    pub selected_only: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub circles: Vec<CircleName>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub record_ids: Vec<RecordUuid>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub approvals: Vec<ApprovalOutput>,
    /// Without the limit of the list.
    pub approvals_total: i64,
}

#[derive(Debug, Serialize)]
pub struct ApprovalOutput {
    pub id: RecordUuid,
    pub title: String,
    pub level: RecordLevel,
    /// Missing if it has no end.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<Timestamp>,
}

#[derive(Debug, Serialize)]
pub struct ReadsOutput {
    pub reads: Vec<ReadOutput>,
}

#[derive(Debug, Serialize)]
pub struct ReadOutput {
    pub read_at: Timestamp,
    pub member: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<i32>,
    /// Missing if they opened it in the console.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assistant: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SignInsOutput {
    pub sign_ins: Vec<SignInOutput>,
}

#[derive(Debug, Serialize)]
pub struct SignInOutput {
    pub at: Timestamp,
    pub event: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SignOutOutput {
    pub console_url: String,
    pub next_step: &'static str,
}
