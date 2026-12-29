use jiff::Timestamp;
use myctx_types::{
    AclRole, AgentId, AgentName, AuditReason, CircleAccess, CircleName, RecordLevel, RecordUuid,
    Username,
};
use serde::{Deserialize, Serialize};

use crate::deserialize_opt_blank_as_none;

/// Name one of the two.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsharedFilesQuery {
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub member: Option<Username>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub circle: Option<CircleName>,
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsharedFileView {
    #[serde(flatten)]
    pub file: RecordRef,
    /// The person or circle can see the file already.
    pub shared: bool,
    /// Without their own share they would no longer see it. Not so for an owner, or if a circle shows it too.
    pub can_stop: bool,
}

/// The attached files that the person may share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsharedFilesResponse {
    pub files: Vec<UnsharedFileView>,
}

/// Share records with one person (`member` and `role`) or one circle (`circle` and `access`), all or none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareRecordsRequest {
    pub ids: Vec<RecordUuid>,
    #[serde(default)]
    pub member: Option<Username>,
    #[serde(default)]
    pub role: Option<AclRole>,
    #[serde(default)]
    pub circle: Option<CircleName>,
    #[serde(default)]
    pub access: Option<CircleAccess>,
    #[serde(default)]
    pub confirm_share_sensitive: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

/// Take records away from one person or one circle, all or none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnshareRecordsRequest {
    pub ids: Vec<RecordUuid>,
    #[serde(default)]
    pub member: Option<Username>,
    #[serde(default)]
    pub circle: Option<CircleName>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentNameRequest {
    pub name: AgentName,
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
