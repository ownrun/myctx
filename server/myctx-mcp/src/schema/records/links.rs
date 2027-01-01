use myctx_types::RecordUuid;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use strum::IntoStaticStr;

use crate::schema::access::sharing::CannotSeeOutput;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema, IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
#[schemars(inline)]
pub(crate) enum ManageRecordLinksAction {
    Link,
    Unlink,
}

impl ManageRecordLinksAction {
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManageRecordLinksInput {
    pub action: ManageRecordLinksAction,
    pub from_id: String,
    pub to_id: String,
    /// `attachment` (from a document to a file), `part_of`, `evidence_for`, `supersedes`, `related_to`.
    pub relation: String,
    /// Readable by all who see the link.
    pub note: Option<String>,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct ManageRecordLinksOutput {
    pub action: &'static str,
    pub from_id: RecordUuid,
    pub to_id: RecordUuid,
    pub relation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub changed: bool,
    /// Who sees the document but not the attached file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cannot_see: Option<CannotSeeOutput>,
}
