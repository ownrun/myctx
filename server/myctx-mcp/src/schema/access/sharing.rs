use jiff::Timestamp;
use myctx_database::access::requests::RequestedRecord;
use myctx_database::access::sharing::{CannotSee, FileLeftOut};
use myctx_database::changes::AccessChanged;
use myctx_types::{AclRole, CircleName, MAX_BULK_ARCHIVE_IDS, RecordUuid, Username};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use strum::IntoStaticStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema, IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
#[schemars(inline)]
pub enum ManageCircleAction {
    Create,
    Update,
    Archive,
    Restore,
    AddMember,
    SetRole,
    RemoveMember,
    Leave,
}

impl ManageCircleAction {
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageCircleInput {
    pub action: ManageCircleAction,
    pub circle: String,
    pub description: Option<String>,
    /// Owners of the circle also own what is shared with it for writing.
    pub joint_ownership: Option<bool>,
    /// Username, also one not in `known_users`.
    pub member: Option<String>,
    pub role: Option<AclRole>,
    pub reason: String,
    /// Only get the result.
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema, IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
#[schemars(inline)]
pub enum ManageRecordAccessAction {
    Share,
    SetRole,
    Unshare,
    Leave,
    Move,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageRecordAccessInput {
    /// `share` gives at least `role`, `set_role` exactly it. `leave` is for the person.
    pub action: ManageRecordAccessAction,
    /// All or none, 1..=100.
    pub ids: Vec<String>,
    /// Username, also one not in `known_users`.
    pub member: Option<String>,
    /// Instead of `member`.
    pub circle: Option<String>,
    /// `read` or `write` for a circle.
    pub role: Option<AclRole>,
    /// Where to `move`.
    pub space: Option<String>,
    pub reason: String,
    /// Only get the result.
    pub request_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CircleMemberSummary {
    pub member: String,
    pub role: AclRole,
}

#[derive(Debug, Serialize)]
pub struct CircleSummary {
    pub name: String,
    pub description: String,
    pub my_role: AclRole,
    pub joint_ownership: bool,
    pub member_count: i64,
    pub document_count: i64,
    pub file_count: i64,
    pub members: Vec<CircleMemberSummary>,
}

#[derive(Debug, Serialize)]
pub struct ManageCircleOutput {
    pub circle: String,
    pub action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub joint_ownership: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub my_role: Option<AclRole>,
    pub members: Vec<CircleMemberSummary>,
}

/// What a change did.
#[derive(Debug, Serialize)]
pub struct ChangeOutput {
    pub records: Vec<RequestedRecord>,
    /// Sentences for the person: who can do more or less now, or what is gone. Only with a change at once, because the page for a click
    /// has shown them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub effects: Vec<String>,
    /// Records where a higher role stays.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<RecordUuid>,
    /// Attached files that the call did not name, the first ones.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub files_left_out: Vec<FileLeftOut>,
    /// How many more there are.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub more_files_left_out: Option<usize>,
}

impl ChangeOutput {
    /// As many as one call can change.
    const FILES: usize = MAX_BULK_ARCHIVE_IDS;

    pub fn new(records: Vec<RequestedRecord>, mut files_left_out: Vec<FileLeftOut>) -> Self {
        let more = files_left_out.len().saturating_sub(Self::FILES);
        files_left_out.truncate(Self::FILES);
        Self {
            records,
            effects: Vec::new(),
            kept: Vec::new(),
            files_left_out,
            more_files_left_out: (more > 0).then_some(more),
        }
    }
}

impl From<AccessChanged> for ChangeOutput {
    fn from(done: AccessChanged) -> Self {
        Self {
            effects: done.effects,
            kept: done.kept,
            ..Self::new(done.records, done.files_left_out)
        }
    }
}

/// People and circles that can see the document but not the file on it.
#[derive(Debug, Serialize)]
pub struct CannotSeeOutput {
    pub members: Vec<Username>,
    pub circles: Vec<CircleName>,
}

impl CannotSeeOutput {
    /// `None` if everybody can see it.
    pub fn new(row: CannotSee) -> Option<Self> {
        (!row.members.is_empty() || !row.circles.is_empty()).then_some(Self {
            members: row.members,
            circles: row.circles,
        })
    }
}
