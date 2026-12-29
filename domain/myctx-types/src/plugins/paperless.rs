use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::SyncMode;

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

/// The login of one Paperless-ngx server. It is wiped, and the token is never shown.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PaperlessLogin {
    pub api_token: String,
}

impl fmt::Debug for PaperlessLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaperlessLogin")
            .field("api_token", &"[REDACTED]")
            .finish()
    }
}

fn default_tags() -> Vec<String> {
    vec!["paperless".to_string()]
}
fn default_sync_mode() -> SyncMode {
    SyncMode::Manual
}
