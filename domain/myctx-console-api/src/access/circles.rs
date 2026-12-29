use jiff::Timestamp;
pub use myctx_types::{AclRole, CircleAccess};
use myctx_types::{AuditReason, CircleName, Sha256Hex, ShortDescription, Username};
use serde::{Deserialize, Serialize};

use crate::{deserialize_opt_blank_as_none, deserialize_opt_query_bool};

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
    pub joint_ownership: bool,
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
    pub joint_ownership: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateCircleRequest {
    #[serde(default)]
    pub description: Option<ShortDescription>,
    #[serde(default)]
    pub joint_ownership: Option<bool>,
    /// From [`ConfirmView`](super::ConfirmView), after the person confirmed it.
    #[serde(default)]
    pub seen: Option<Sha256Hex>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionalReasonRequest {
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

/// Restore a circle, remove a member or leave.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmCircleRequest {
    /// From [`ConfirmView`](super::ConfirmView), after the person confirmed it.
    #[serde(default)]
    pub seen: Option<Sha256Hex>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteCircleMemberRequest {
    pub member: Username,
    pub role: AclRole,
    /// From [`ConfirmView`](super::ConfirmView), after the person confirmed it.
    #[serde(default)]
    pub seen: Option<Sha256Hex>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetRoleRequest {
    pub role: AclRole,
    /// From [`ConfirmView`](super::ConfirmView), after the person confirmed it.
    #[serde(default)]
    pub seen: Option<Sha256Hex>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveCircleMemberResponse {
    pub removed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circle: Option<CircleView>,
}
