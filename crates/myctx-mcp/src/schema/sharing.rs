use chrono::{DateTime, Utc};
use myctx_core::validated::{
    MAX_LINK_RELATION_CHARS as CORE_MAX_LINK_RELATION_CHARS,
    MAX_SHORT_DESCRIPTION_CHARS as CORE_MAX_SHORT_DESCRIPTION_CHARS,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MAX_LINK_RELATION_CHARS: usize = CORE_MAX_LINK_RELATION_CHARS;
pub const MAX_LINK_NOTE_CHARS: usize = CORE_MAX_SHORT_DESCRIPTION_CHARS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum AclRole {
    Owner,
    Write,
    Read,
}

impl AclRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Write => "write",
            Self::Read => "read",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum CircleLinkAccess {
    Write,
    Read,
}

impl CircleLinkAccess {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Write => "write",
            Self::Read => "read",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum ManageCircleAction {
    List,
    Create,
    Update,
    Archive,
    Restore,
    Invite,
    SetRole,
    Remove,
    Leave,
}

impl ManageCircleAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Create => "create",
            Self::Update => "update",
            Self::Archive => "archive",
            Self::Restore => "restore",
            Self::Invite => "invite",
            Self::SetRole => "set_role",
            Self::Remove => "remove",
            Self::Leave => "leave",
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageCircleInput {
    pub action: ManageCircleAction,
    /// Required except `list`.
    pub circle: Option<String>,
    /// `list` only (default true).
    pub include_archived: Option<bool>,
    pub description: Option<String>,
    pub auto_co_own: Option<bool>,
    pub member: Option<String>,
    pub role: Option<AclRole>,
    /// Required except `list`.
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum ManageDocumentAccessAction {
    AddMember,
    SetMemberRole,
    RemoveMember,
    Leave,
    LinkCircle,
    SetCircleAccess,
    UnlinkCircle,
}

impl ManageDocumentAccessAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AddMember => "add_member",
            Self::SetMemberRole => "set_member_role",
            Self::RemoveMember => "remove_member",
            Self::Leave => "leave",
            Self::LinkCircle => "link_circle",
            Self::SetCircleAccess => "set_circle_access",
            Self::UnlinkCircle => "unlink_circle",
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageDocumentAccessInput {
    pub id: String,
    pub action: ManageDocumentAccessAction,
    pub member: Option<String>,
    pub role: Option<AclRole>,
    pub circle: Option<String>,
    pub access: Option<CircleLinkAccess>,
    pub confirm_share_secret: Option<bool>,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum ManageDocumentLinksAction {
    Link,
    Unlink,
}

impl ManageDocumentLinksAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Link => "link",
            Self::Unlink => "unlink",
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageDocumentLinksInput {
    pub action: ManageDocumentLinksAction,
    pub from_id: String,
    pub to_id: String,
    /// `part_of`, `evidence_for`, `supersedes`, `related_to`.
    pub relation: String,
    pub note: Option<String>,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct CircleMemberSummary {
    pub member: String,
    pub role: String,
}

#[derive(Debug, Serialize)]
pub struct CircleSummary {
    pub name: String,
    pub description: String,
    pub my_role: String,
    pub auto_co_own: bool,
    pub member_count: i64,
    pub document_count: i64,
    pub members: Vec<CircleMemberSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
pub struct DocumentMemberInfo {
    pub member: String,
    pub role: String,
    pub from_version: i32,
}

#[derive(Debug, Serialize)]
pub struct DocumentCircleInfo {
    pub circle: String,
    pub access: String,
    pub from_version: i32,
}

#[derive(Debug, Serialize)]
pub struct ManageCircleOutput {
    pub circle: String,
    pub action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_co_own: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub my_role: Option<String>,
    pub members: Vec<CircleMemberSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detached_document_count: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct ManageCircleListOutput {
    pub action: &'static str,
    pub circles: Vec<CircleSummary>,
    pub known_users: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ManageDocumentAccessOutput {
    pub document_id: Uuid,
    pub action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub my_access: Option<String>,
    pub members: Vec<DocumentMemberInfo>,
    pub circles: Vec<DocumentCircleInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_attached_secret: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct ManageDocumentLinksOutput {
    pub action: &'static str,
    pub from_id: Uuid,
    pub to_id: Uuid,
    pub relation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub changed: bool,
}
