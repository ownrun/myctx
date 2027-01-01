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

#[cfg(test)]
mod tests {
    use myctx_types::ConnectorKind;

    use super::*;

    fn is_missing(connectors: &Connectors, kind: ConnectorKind) -> bool {
        let read = connectors.read_settings(kind, serde_json::Value::Null);
        read.is_err_and(|error| {
            format!("{:#}", anyhow::Error::from(error)).contains("has no connector for")
        })
    }

    #[test]
    fn no_kind_is_missing() {
        ConnectorKind::VARIANTS.iter().for_each(|kind| {
            assert!(is_missing(&Connectors::new([]), *kind), "{kind:?}");
            assert!(!is_missing(&connectors(), *kind), "{kind:?}");
        });
    }
}
