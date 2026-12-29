use std::time::Duration;

use myctx_plugin_api::{MAX_TAGS, PluginError, Settings};
use myctx_types::{PaperlessSettings, PluginKind, Tag};
use serde_json::Map;

use crate::client::validate_and_normalize_base_url;

/// What everybody else needs to know of the settings.
pub fn settings_of(server: &PaperlessSettings) -> Result<Settings, PluginError> {
    Ok(Settings {
        saved: Settings::json(server)?,
        endpoint: format!("paperless:{}", server.base_url.trim().trim_end_matches('/')),
        sync_mode: server.sync_mode,
        // It never syncs on its own.
        sync_every: Duration::from_secs(300),
        parts: Vec::new(),
        saves_files: server.save_pdf,
        noted: Map::from_iter([
            ("base_url".to_owned(), server.base_url.as_str().into()),
            ("save_pdf".to_owned(), server.save_pdf.into()),
        ]),
    })
}

pub fn validate_and_normalize(server: &mut PaperlessSettings) -> Result<(), PluginError> {
    server.base_url = validate_and_normalize_base_url(&server.base_url)?;

    server.default_tags = Tag::merge_list(
        server
            .default_tags
            .iter()
            .map(String::as_str)
            .chain(PluginKind::Paperless.own_tag()),
        MAX_TAGS,
    )?;
    server.include_tags = Tag::merge_list(&server.include_tags, MAX_TAGS)?;
    Ok(())
}
