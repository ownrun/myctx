use anyhow::Context as _;
use myctx_caller::{ErrorCode, ServiceError};
use myctx_plugin_host::{Connections, DocumentDetails, Preview};
use myctx_types::{PluginKind, PluginName, SyncMode};
use serde_json::json;

use super::{CheckedAddress, Entered};
use crate::schema::plugins::{ScanHit, ScanItem};
use crate::tools::reject_if;

pub(super) const SECRET: &str = "API token";

pub(super) fn hit(title: String, document: DocumentDetails) -> ScanHit {
    ScanHit {
        title,
        correspondent: document.correspondent,
        document_type: document.document_type,
        paperless_tags: document.tags,
        original_file_name: document.original_file_name,
        external_uri: document.external_uri,
        archive_serial_number: document.archive_serial_number,
    }
}

pub(super) fn item(preview: Preview, default_save_files: bool) -> Result<ScanItem, ServiceError> {
    let document = preview
        .document
        .context("a scan has no details of its document")
        .map_err(ServiceError::Internal)?;
    Ok(ScanItem {
        title: preview.title,
        correspondent: document.correspondent,
        document_type: document.document_type,
        tags: document.tags,
        created: preview.date,
        archive_serial_number: document.archive_serial_number,
        original_file_name: document.original_file_name,
        external_uri: document.external_uri,
        default_save_files,
    })
}

/// A mailbox has a host, and only a Paperless server has an address like this.
pub(super) fn is_address(entered: &str) -> bool {
    ["https://", "http://", "HTTPS://", "HTTP://"]
        .iter()
        .any(|scheme| entered.starts_with(scheme))
}

/// The address of a server for a setup link.
pub(super) fn check(
    connections: &Connections,
    entered: &Entered<'_>,
) -> Result<CheckedAddress, ServiceError> {
    let base_url = entered
        .address
        .map(|address| {
            connections.check_settings(PluginKind::Paperless, json!({ "base_url": address }))
        })
        .transpose()?
        .and_then(|settings| settings.saved["base_url"].as_str().map(str::to_owned));
    reject_if(
        entered.username.is_some(),
        "`username` is only valid for IMAP plugins.",
    )?;
    reject_if(
        entered.sync_mode == Some(SyncMode::Auto),
        "Paperless servers operate on-demand (`manual`) only.",
    )?;
    Ok(CheckedAddress {
        base_url,
        ..CheckedAddress::default()
    })
}

pub(super) fn never_syncs(name: &PluginName) -> ServiceError {
    ServiceError::tool(
        ErrorCode::InvalidInput,
        format!(
            "Plugin '{name}' is a Paperless server and operates on-demand. Use `search_plugin_items`, `get_plugin_item`, and `import_plugin_items` instead."
        ),
    )
}
