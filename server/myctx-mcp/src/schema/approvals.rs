use jiff::Timestamp;
use myctx_types::{AskStatus, RecordLevel, RecordUuid};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateApprovalLinkInput {
    /// Documents or files to read.
    pub read_ids: Option<Vec<String>>,
    /// Documents or files to read and change.
    pub edit_ids: Option<Vec<String>>,
    /// Why, shown to the person.
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct AskedRecordOutput {
    pub id: RecordUuid,
    pub status: AskStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<RecordLevel>,
    /// The end of the approval, of the question or of the denial.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<Timestamp>,
}

#[derive(Debug, Serialize)]
pub struct CreateApprovalLinkOutput {
    /// For the person. One link for all records that are `pending`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_url: Option<String>,
    pub records: Vec<AskedRecordOutput>,
}
