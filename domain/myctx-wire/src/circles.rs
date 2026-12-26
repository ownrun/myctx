use jiff::Timestamp;
pub use myctx_types::{AclRole, CircleAccess};
use myctx_types::{AuditReason, CircleName, DocumentUuid, ShortDescription, SpaceName, Username};
use serde::{Deserialize, Serialize};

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
    pub confirm_share_secret: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteCircleMemberRequest {
    pub member: Username,
    pub role: AclRole,
    #[serde(default)]
    pub confirm_share_secret: Option<bool>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circle: Option<CircleView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddDocumentMemberRequest {
    pub member: Username,
    pub role: AclRole,
    #[serde(default)]
    pub confirm_share_secret: Option<bool>,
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
    pub confirm_share_secret: Option<bool>,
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
    pub document_id: DocumentUuid,
    pub my_access: Option<AclRole>,
    pub members: Vec<DocumentMemberView>,
    pub circles: Vec<DocumentCircleView>,
    pub has_secret: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoveDocumentSpaceRequest {
    pub space: SpaceName,
    #[serde(default)]
    pub confirm_share_secret: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveDocumentSpaceResponse {
    pub document_id: DocumentUuid,
    pub space: SpaceName,
    pub version: i32,
    pub updated_at: Timestamp,
    pub my_access: Option<AclRole>,
    pub members: Vec<DocumentMemberView>,
    pub circles: Vec<DocumentCircleView>,
    pub has_secret: bool,
}
