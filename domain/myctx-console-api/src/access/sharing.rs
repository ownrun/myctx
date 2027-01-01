use std::collections::BTreeMap;

use jiff::Timestamp;
use myctx_types::{
    AclRole, AgentId, AgentName, AuditReason, CircleAccess, CircleName, RecordKind, RecordLevel,
    RecordUuid, Sha256Hex, SpaceName, Username,
};
use serde::{Deserialize, Serialize};

use crate::access::ChangeView;
use crate::deserialize_opt_blank_as_none;

/// A document or file by name, where the rest does not matter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordRef {
    pub id: RecordUuid,
    pub title: String,
    pub sensitive: bool,
}

/// Who sees a document but not the file that was just attached to it. Only for somebody who may share the file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CannotSee {
    pub members: Vec<Username>,
    pub circles: Vec<CircleName>,
}

impl CannotSee {
    pub fn is_empty(&self) -> bool {
        self.members.is_empty() && self.circles.is_empty()
    }
}

/// How a person opened a record. An app chooses its own name, so the other cases are not names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordReader {
    Console,
    Agent(AgentName),
    RemovedAgent,
    UnidentifiedApp,
}

/// One time that somebody opened a sensitive record, for its owners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordReadView {
    pub read_at: Timestamp,
    pub person: Username,
    /// Missing once the version is gone.
    pub version: Option<i32>,
    pub reader: RecordReader,
}

/// Which assistants of the person can open a record, and how.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordAgentView {
    pub id: AgentId,
    pub name: String,
    pub level: RecordLevel,
    /// The person approved this record for it. Otherwise its general level allows it.
    pub approved: bool,
    /// Only for an approval that ends by itself.
    pub ends_at: Option<Timestamp>,
}

/// Who has the records of one call. The address says what changes, for all of them or none.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeAccessRequest {
    pub ids: Vec<RecordUuid>,
    /// As in [`ChangeRecordsRequest`](crate::records::ChangeRecordsRequest).
    #[serde(default)]
    pub expected_revisions: BTreeMap<RecordUuid, i32>,
    /// Name either a member or a circle.
    #[serde(default)]
    pub member: Option<Username>,
    #[serde(default)]
    pub circle: Option<CircleName>,
    /// Not to stop sharing. A circle cannot be an owner.
    #[serde(default)]
    pub role: Option<AclRole>,
    /// From [`ConfirmView`], after the person confirmed it.
    #[serde(default)]
    pub seen: Option<Sha256Hex>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

/// Give up the own access of the person.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaveRecordsRequest {
    pub ids: Vec<RecordUuid>,
    #[serde(default)]
    pub expected_revisions: BTreeMap<RecordUuid, i32>,
    #[serde(default)]
    pub seen: Option<Sha256Hex>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoveRecordsRequest {
    pub ids: Vec<RecordUuid>,
    #[serde(default)]
    pub expected_revisions: BTreeMap<RecordUuid, i32>,
    pub space: SpaceName,
    #[serde(default)]
    pub seen: Option<Sha256Hex>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

/// What a change of access did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessChangedResponse {
    pub records: Vec<AccessRecordView>,
    /// Who can do more or less now, as sentences.
    pub effects: Vec<String>,
    /// Records where somebody keeps a higher role.
    pub kept: Vec<RecordUuid>,
    pub files_left_out: Vec<FileLeftOutView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRecordView {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub title: String,
    /// Missing if the person lost the record.
    pub revision: Option<i32>,
    /// False if it was like this already.
    pub changed: bool,
}

/// An attached file that the call did not name. After a share the other one cannot open it, after an unshare they still
/// can.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileLeftOutView {
    #[serde(flatten)]
    pub file: RecordRef,
    pub archived_at: Option<Timestamp>,
    /// It is not theirs, or the other one keeps it as an owner or through a circle.
    pub cannot_change: bool,
}

/// The `details` of `PERSON_REQUIRED`: nothing changed, because the person has to look at this first. The same call with
/// `seen` makes exactly this change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmView {
    #[serde(flatten)]
    pub change: ChangeView,
    pub files_left_out: Vec<FileLeftOutView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentAccessSummary {
    pub members: Vec<DocumentMemberView>,
    pub circles: Vec<DocumentCircleView>,
}

/// Portable document member ACL entry serialized across Console responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentMemberView {
    pub member: Username,
    pub role: AclRole,
    /// They see what was current then, and everything after that.
    pub added_at: Timestamp,
}

/// Portable linked circle entry on a document serialized across Console responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentCircleView {
    pub circle: CircleName,
    pub access: CircleAccess,
    /// They see what was current then, and everything after that.
    pub added_at: Timestamp,
}
