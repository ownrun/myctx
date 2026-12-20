use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentTokenView {
    pub until: String,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentView {
    pub id: String,
    pub name: String,
    pub client: String,
    pub issuer: String,
    pub seen: String,
    pub revision: i64,
    pub selected: bool,
    pub files: bool,
    #[serde(default)]
    pub documents: Vec<Uuid>,
    #[serde(default)]
    pub circles: Vec<String>,
    #[serde(default)]
    pub tokens: Vec<AgentTokenView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDocumentView {
    pub id: Uuid,
    pub title: String,
    pub space: String,
    pub role: String,
    pub archived: bool,
    pub has_secret: bool,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub circles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDocumentsPage {
    pub revision: i64,
    #[serde(default)]
    pub circles: Vec<String>,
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
    pub documents: Vec<Uuid>,
    pub circles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InactiveAgentView {
    pub agent_id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretApprovalView {
    pub id: Uuid,
    pub document_id: Uuid,
    pub title: Option<String>,
    pub space: Option<String>,
    pub key: String,
    #[serde(default)]
    pub file_id: Option<Uuid>,
    pub issuer: String,
    pub client_id: String,
    pub connection_id: String,
    pub agent_id: String,
    #[serde(default)]
    pub access_agent_id: Option<String>,
    #[serde(default)]
    pub default_name: Option<String>,
    #[serde(default)]
    pub custom_name: Option<String>,
    #[serde(default)]
    pub reported_name: Option<String>,
    pub field_id: String,
    pub can_remember: bool,
    pub decision: String,
    pub requested_at: String,
    pub granted_at: Option<String>,
    pub expires_at: Option<String>,
    pub available: bool,
    #[serde(default)]
    pub nested: Option<bool>,
}
