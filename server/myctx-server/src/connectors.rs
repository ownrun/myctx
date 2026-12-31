use std::sync::Arc;

use myctx_connector_bitwarden::BitwardenConnector;
use myctx_connector_host::Connectors;
use myctx_connector_imap::{LiveImapTransport, MailConnector};
use myctx_connector_paperless::PaperlessConnector;

/// All systems that a person can connect to. No other crate has this list.
pub fn connectors() -> Connectors {
    Connectors::new([
        Arc::new(MailConnector::new(Arc::new(LiveImapTransport))) as _,
        Arc::new(PaperlessConnector) as _,
        Arc::new(BitwardenConnector) as _,
    ])
}
