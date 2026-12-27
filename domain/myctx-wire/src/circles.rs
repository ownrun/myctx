use jiff::Timestamp;
pub use myctx_types::{AclRole, CircleAccess};
use myctx_types::{AuditReason, CircleName, RecordUuid, ShortDescription, SpaceName, Username};
use serde::{Deserialize, Serialize};

use crate::content::{AttachedRecordChange, RecordRef};
use crate::{
    DocumentCircleView, DocumentMemberView, deserialize_opt_blank_as_none,
    deserialize_opt_query_bool,
};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CirclesListQuery {
    #[serde(default, deserialize_with = "deserialize_opt_query_bool")]
    pub include_archived: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CirclesListResponse {
    pub circles: Vec<CircleView>,
    pub known_users: Vec<Username>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircleEnvelope {
    pub circle: CircleView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircleMemberView {
    pub member: Username,
    pub role: AclRole,
    pub joined_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircleView {
    pub name: CircleName,
    pub description: String,
    pub auto_co_own: bool,
    pub my_role: AclRole,
    pub document_count: i64,
    pub file_count: i64,
    pub members: Vec<CircleMemberView>,
    pub created_at: Timestamp,
    pub archived_at: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCircleRequest {
    pub name: CircleName,
    #[serde(default)]
    pub description: Option<ShortDescription>,
    #[serde(default)]
    pub auto_co_own: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateCircleRequest {
    #[serde(default)]
    pub description: Option<ShortDescription>,
    #[serde(default)]
    pub auto_co_own: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionalReasonRequest {
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreCircleRequest {
    #[serde(default)]
    pub confirm_share_sensitive: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteCircleMemberRequest {
    pub member: Username,
    pub role: AclRole,
    #[serde(default)]
    pub confirm_share_sensitive: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetRoleRequest {
    pub role: AclRole,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveCircleMemberResponse {
    pub removed: bool,
    pub detached_document_count: i64,
    pub detached_file_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circle: Option<CircleView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddDocumentMemberRequest {
    pub member: Username,
    pub role: AclRole,
    #[serde(default)]
    pub confirm_share_sensitive: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkDocumentCircleRequest {
    pub circle: CircleName,
    #[serde(default)]
    pub access: Option<CircleAccess>,
    #[serde(default)]
    pub confirm_share_sensitive: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetCircleAccessRequest {
    pub access: CircleAccess,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentAclMutationResponse {
    pub record_id: RecordUuid,
    /// Missing once the caller lost the record.
    pub revision: Option<i32>,
    pub my_access: Option<AclRole>,
    pub members: Vec<DocumentMemberView>,
    pub circles: Vec<DocumentCircleView>,
    pub sensitive: bool,
    /// Attached files that the caller may share and the new person or circle cannot see.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files_not_shared: Vec<RecordRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoveDocumentSpaceRequest {
    pub space: SpaceName,
    pub expected_revision: i32,
    /// Attached files that move with the document.
    #[serde(default)]
    pub also: Vec<AttachedRecordChange>,
    #[serde(default)]
    pub confirm_share_sensitive: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveDocumentSpaceResponse {
    pub record_id: RecordUuid,
    pub space: SpaceName,
    pub revision: i32,
    pub updated_at: Timestamp,
    pub my_access: Option<AclRole>,
    pub members: Vec<DocumentMemberView>,
    pub circles: Vec<DocumentCircleView>,
    pub sensitive: bool,
    /// Attached files that the caller may share and the new person or circle cannot see.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files_not_shared: Vec<RecordRef>,
}
