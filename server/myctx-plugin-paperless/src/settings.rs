use std::time::Duration;

use myctx_plugin_api::{MAX_TAGS, PluginError, Settings};
use myctx_types::{SyncMode, Tag};
use serde::{Deserialize, Serialize};
use serde_json::Map;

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
    /// What everybody else needs to know of the settings.
    pub fn settings(&self) -> Result<Settings, PluginError> {
        Ok(Settings {
            saved: Settings::json(self)?,
            endpoint: format!("paperless:{}", self.base_url.trim().trim_end_matches('/')),
            sync_mode: self.sync_mode,
            // It never syncs on its own.
            sync_every: Duration::from_secs(300),
            parts: Vec::new(),
            saves_files: self.save_pdf,
            noted: Map::from_iter([
                ("base_url".to_owned(), self.base_url.as_str().into()),
                ("save_pdf".to_owned(), self.save_pdf.into()),
            ]),
        })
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
