use jiff::Timestamp;
use myctx_database::access::approvals::AskStatus;
use myctx_types::{RecordLevel, RecordUuid};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateApprovalLinkInput {
    /// 1..=20 together with `edit_ids`.
    pub read_ids: Option<Vec<String>>,
    pub edit_ids: Option<Vec<String>>,
    /// Why, shown to the person.
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct AskedRecordOutput {
    pub id: RecordUuid,
    pub status: AskStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<RecordLevel>,
    /// The end of the approval, of the question or of the denial.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<Timestamp>,
}

#[derive(Debug, Serialize)]
pub(crate) struct CreateApprovalLinkOutput {
    /// For the person. One link for all records that are `pending`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_url: Option<String>,
    pub records: Vec<AskedRecordOutput>,
}
