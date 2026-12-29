use jiff::Timestamp;
use myctx_plugins::PasswordItemKind;
use myctx_types::{PluginName, PluginUuid};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchPasswordsInput {
    pub query: String,
}

#[derive(Debug, Serialize)]
pub struct SearchPasswordsOutput {
    pub items: Vec<PasswordHit>,
    /// How many items fit. `items` has only the first ones.
    pub found: usize,
    pub lists: Vec<PasswordListStatus>,
    /// The page where the person updates a list.
    pub update_page: String,
}

/// It names the secrets, but has none of them.
#[derive(Debug, Serialize)]
pub struct PasswordHit {
    pub plugin_id: PluginUuid,
    pub item_id: Uuid,
    pub kind: PasswordItemKind,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub websites: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub collections: Vec<String>,
    pub secrets: Vec<SecretHit>,
}

#[derive(Debug, Serialize)]
pub struct SecretHit {
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PasswordListStatus {
    pub plugin_id: PluginUuid,
    pub plugin_name: PluginName,
    /// `null` if nothing was read yet.
    pub read_at: Option<Timestamp>,
}
