use jiff::Timestamp;
use myctx_types::{
    AclRole, AgentId, ApprovalUuid, CircleName, ConnectionId, DocumentUuid, FileUuid,
    SecretFieldId, SpaceName, StoredOidcIssuer,
};
pub use myctx_types::{ApprovalDecision, AuthScope};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentTokenView {
    pub until: Timestamp,
    pub scopes: Vec<AuthScope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentView {
    pub id: AgentId,
    pub name: String,
    pub client: String,
    pub issuer: StoredOidcIssuer,
    pub seen: Timestamp,
    pub revision: i64,
    pub selected: bool,
    pub files: bool,
    #[serde(default)]
    pub documents: Vec<DocumentUuid>,
    #[serde(default)]
    pub circles: Vec<CircleName>,
    #[serde(default)]
    pub tokens: Vec<AgentTokenView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDocumentView {
    pub id: DocumentUuid,
    pub title: String,
    pub space: SpaceName,
    pub role: AclRole,
    pub archived: bool,
    pub has_secret: bool,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub circles: Vec<CircleName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDocumentsView {
    pub revision: i64,
    #[serde(default)]
    pub circles: Vec<CircleName>,
    #[serde(default)]
    pub documents: Vec<AgentDocumentView>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentDocumentsQuery {
    pub q: String,
    pub offset: u32,
    pub edit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentLimitsRequest {
    pub revision: i64,
    pub selected: bool,
    pub files: bool,
    pub documents: Vec<DocumentUuid>,
    pub circles: Vec<CircleName>,
}

/// Whether agents that connect for the first time start without access to any document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewAgentDefaults {
    pub limited: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InactiveAgentView {
    pub agent_id: AgentId,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretApprovalView {
    pub id: ApprovalUuid,
    pub document_id: DocumentUuid,
    pub title: Option<String>,
    pub space: Option<SpaceName>,
    pub key: String,
    #[serde(default)]
    pub file_id: Option<FileUuid>,
    pub issuer: StoredOidcIssuer,
    pub client_id: String,
    pub connection_id: ConnectionId,
    pub agent_id: AgentId,
    #[serde(default)]
    pub access_agent_id: Option<AgentId>,
    #[serde(default)]
    pub default_name: Option<String>,
    #[serde(default)]
    pub custom_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_name: Option<String>,
    pub field_id: SecretFieldId,
    pub can_remember: bool,
    pub decision: ApprovalDecision,
    pub requested_at: Timestamp,
    pub granted_at: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
    pub available: bool,
    #[serde(default)]
    pub nested: Option<bool>,
    /// The title when the secret was saved or shared with this person, if it changed since.
    #[serde(default)]
    pub earlier_title: Option<String>,
}
