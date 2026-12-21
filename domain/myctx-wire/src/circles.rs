use std::fmt;

use myctx_types::{CircleName, ShortDescription, SpaceName, Username};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{DocumentCircleView, DocumentMemberView};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AclRole {
    Read,
    Write,
    Owner,
}

impl AclRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Owner => "owner",
        }
    }

    pub fn parse_case_insensitive(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read" => Some(Self::Read),
            "write" => Some(Self::Write),
            "owner" => Some(Self::Owner),
            _ => None,
        }
    }
}

impl fmt::Display for AclRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CircleAccess {
    Read,
    Write,
}

impl CircleAccess {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }

    pub fn parse_case_insensitive(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read" => Some(Self::Read),
            "write" => Some(Self::Write),
            _ => None,
        }
    }
}

impl fmt::Display for CircleAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CirclesListQuery {
    #[serde(default)]
    pub include_archived: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CirclesListResponse {
    pub circles: Vec<CircleView>,
    pub known_users: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircleEnvelope {
    pub circle: CircleView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircleMemberView {
    pub member: String,
    pub role: String,
    pub joined_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircleView {
    pub name: String,
    pub description: String,
    pub auto_co_own: bool,
    pub my_role: String,
    pub document_count: i64,
    pub members: Vec<CircleMemberView>,
    pub created_at: String,
    pub archived_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCircleRequest {
    pub name: CircleName,
    #[serde(default)]
    pub description: Option<ShortDescription>,
    #[serde(default)]
    pub auto_co_own: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateCircleRequest {
    #[serde(default)]
    pub description: Option<ShortDescription>,
    #[serde(default)]
    pub auto_co_own: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionalReasonRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteCircleMemberRequest {
    pub member: Username,
    pub role: AclRole,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetRoleRequest {
    pub role: AclRole,
    #[serde(default)]
    pub reason: Option<String>,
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
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkDocumentCircleRequest {
    pub circle: CircleName,
    #[serde(default)]
    pub access: Option<CircleAccess>,
    #[serde(default)]
    pub confirm_share_secret: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetCircleAccessRequest {
    pub access: CircleAccess,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentAclMutationResponse {
    pub document_id: Uuid,
    pub my_access: Option<String>,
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
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveDocumentSpaceResponse {
    pub document_id: Uuid,
    pub space: String,
    pub version: i32,
    pub updated_at: String,
    pub my_access: Option<String>,
    pub members: Vec<DocumentMemberView>,
    pub circles: Vec<DocumentCircleView>,
    pub has_secret: bool,
}
