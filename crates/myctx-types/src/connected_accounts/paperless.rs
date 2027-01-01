use myctx_secret::SecretText;
use nutype::nutype;
use serde::{Deserialize, Serialize};

use crate::connected_accounts::SyncMode;

/// The settings of one Paperless-ngx server, without its login. They are saved as JSON, so the names of the fields must
/// stay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaperlessSettings {
    pub base_url: String,
    #[serde(default = "default_tags")]
    pub default_tags: Vec<String>,
    #[serde(default)]
    pub include_tags: Vec<String>,
    #[serde(default)]
    pub save_pdf: bool,
    #[serde(default = "default_sync_mode")]
    pub sync_mode: SyncMode,
}

/// Empty if a person changes a connection and keeps its saved token.
#[nutype(
    sanitize(with = |token: SecretText| token.expose().trim().into()),
    derive(Debug, Clone, AsRef, Deserialize)
)]
pub struct PaperlessToken(SecretText);

/// The login of one Paperless-ngx server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaperlessLogin {
    // The console sends it to the server, and the server seals the login as JSON.
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    pub api_token: PaperlessToken,
}

fn default_tags() -> Vec<String> {
    vec!["paperless".to_string()]
}
fn default_sync_mode() -> SyncMode {
    SyncMode::Manual
}
