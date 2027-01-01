use anyhow::Context as _;
use myctx_connector_host::{Connections, DocumentDetails, Preview};
use myctx_database::ServiceError;
use myctx_types::{ConnectorKind, SyncMode};
use serde_json::json;

use crate::schema::connected_accounts::{ScanHit, ScanItem};
use crate::tools::connected_accounts::errors::service_error;
use crate::tools::connected_accounts::setup::{CheckedAddress, Entered};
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
    entered.split_once("://").is_some_and(|(scheme, _)| {
        ["https", "http"]
            .iter()
            .any(|known| scheme.eq_ignore_ascii_case(known))
    })
}

/// The address of a server for a setup link.
pub(super) fn check(
    connections: &Connections,
    entered: &Entered<'_>,
) -> Result<CheckedAddress, ServiceError> {
    let base_url = entered
        .address
        .map(|address| {
            connections.check_settings(ConnectorKind::Paperless, json!({ "base_url": address }))
        })
        .transpose()
        .map_err(service_error)?
        .and_then(|settings| settings.saved["base_url"].as_str().map(str::to_owned));
    reject_if(
        entered.username.is_some(),
        "`username` is only valid for connected mailboxes.",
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

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::small("https://paperless.example", true)]
    #[case::mixed("Https://paperless.example", true)]
    #[case::without_tls("HTTP://paperless.example", true)]
    #[case::other_scheme("imap://mail.example", false)]
    #[case::a_host("https.example", false)]
    fn only_an_address_of_a_web_server_is_for_paperless(
        #[case] entered: &str,
        #[case] expected: bool,
    ) {
        assert_eq!(is_address(entered), expected);
    }
}
