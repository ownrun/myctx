use myctx_plugin_api::{MAX_TAGS, PluginError};
use myctx_types::{SyncMode, Tag};
use serde::{Deserialize, Serialize};

use crate::client::validate_and_normalize_base_url;

/// The settings of one Paperless-ngx server, without its login. They are saved as JSON, so the names of the fields must
/// stay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaperlessSourceConfig {
    pub base_url: String,
    #[serde(default = "default_paperless_tags")]
    pub default_tags: Vec<String>,
    #[serde(default)]
    pub include_tags: Vec<String>,
    #[serde(default)]
    pub save_pdf: bool,
    #[serde(default = "default_paperless_sync_mode")]
    pub sync_mode: SyncMode,
}

fn default_paperless_tags() -> Vec<String> {
    vec!["paperless".to_string()]
}

fn default_paperless_sync_mode() -> SyncMode {
    SyncMode::Manual
}

impl PaperlessSourceConfig {
    /// Returns true if the Paperless-ngx server URL differs.
    pub fn endpoint_changed(&self, other: &Self) -> bool {
        self.base_url != other.base_url
    }

    pub fn validate_and_normalize(&mut self) -> Result<(), PluginError> {
        self.base_url = validate_and_normalize_base_url(&self.base_url)?;

        self.default_tags = Tag::merge_list(
            self.default_tags
                .iter()
                .map(String::as_str)
                .chain(["paperless"]),
            MAX_TAGS,
        )?;
        self.include_tags = Tag::merge_list(&self.include_tags, MAX_TAGS)?;
        Ok(())
    }
}
