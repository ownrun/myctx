use std::time::Duration;

use myctx_connector_api::{ConnectorError, MAX_TAGS, Settings};
use myctx_net_guard::ServerAddress;
use myctx_types::{ConnectedAccountEndpoint, ConnectorKind, PaperlessSettings, Tag};
use serde_json::Map;

use crate::server::wrong_address;

/// What everybody else needs to know of the settings.
pub fn settings_of(server: &PaperlessSettings) -> Result<Settings, ConnectorError> {
    Ok(Settings {
        saved: Settings::json(server)?,
        endpoint: ConnectedAccountEndpoint::of(
            ConnectorKind::Paperless,
            server.base_url.trim().trim_end_matches('/'),
        ),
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

pub fn validate_and_normalize(server: &mut PaperlessSettings) -> Result<(), ConnectorError> {
    let address: ServerAddress = server.base_url.parse().map_err(wrong_address)?;
    server.base_url = address.as_str().to_owned();

    server.default_tags = Tag::merge_list(
        server
            .default_tags
            .iter()
            .map(String::as_str)
            .chain(["paperless"]),
        MAX_TAGS,
    )?;
    server.include_tags = Tag::merge_list(&server.include_tags, MAX_TAGS)?;
    Ok(())
}
