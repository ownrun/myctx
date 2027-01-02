use std::sync::Arc;

use anyhow::Context as _;
use myctx_connector_api::{Connector, Settings};
use myctx_connector_imap::MailConnector;
use myctx_database::connected_accounts::record;
use myctx_types::{ConnectedAccountUuid, ConnectorKind, UserId};
use serde_json::Value;

use crate::accounts::ConnectedAccountRecord;
use crate::error::ConnectedAccountError;
use crate::sync::OutgoingAccount;

type Outgoing = dyn Fn(UserId, ConnectedAccountUuid) -> Option<OutgoingAccount> + Send + Sync;

/// The systems that this server can connect to. The program that starts the server makes the list.
#[derive(Clone)]
pub struct Connectors {
    systems: Arc<[Arc<dyn Connector>]>,
    /// The one of `systems` for mailboxes, for what no other system can do.
    mail: Option<Arc<MailConnector>>,
    pub(crate) outgoing: Option<Arc<Outgoing>>,
}

impl Connectors {
    /// Without mailboxes. They need [`Self::with_mail`], or nothing can sync them or read their threads.
    pub fn new(systems: impl IntoIterator<Item = Arc<dyn Connector>>) -> Self {
        Self {
            systems: systems.into_iter().collect(),
            mail: None,
            outgoing: None,
        }
    }

    /// The same with mailboxes.
    pub fn with_mail(self, mail: MailConnector) -> Self {
        let mail = Arc::new(mail);
        let others = self.systems.iter().cloned();
        Self {
            systems: others.chain([mail.clone() as _]).collect(),
            mail: Some(mail),
            outgoing: self.outgoing,
        }
    }

    /// The server can supply a separate local lookup of owner-configured outgoing accounts.
    /// It must never connect or sign in. No server installs a lookup by default.
    pub fn with_outgoing(
        mut self,
        lookup: impl Fn(UserId, ConnectedAccountUuid) -> Option<OutgoingAccount> + Send + Sync + 'static,
    ) -> Self {
        self.outgoing = Some(Arc::new(lookup));
        self
    }

    /// Read settings that are saved in the database.
    pub fn read_settings(
        &self,
        kind: ConnectorKind,
        saved: Value,
    ) -> Result<Settings, ConnectedAccountError> {
        Ok(self.get(kind)?.read_settings(saved)?)
    }

    /// A saved connected account with the settings that its connector reads.
    pub fn read_account(
        &self,
        saved: record::ConnectedAccountRecord<Value>,
    ) -> Result<ConnectedAccountRecord, ConnectedAccountError> {
        saved.with_settings(|kind, settings| self.read_settings(kind, settings))
    }

    pub(crate) fn get(&self, kind: ConnectorKind) -> Result<&dyn Connector, ConnectedAccountError> {
        self.systems
            .iter()
            .map(AsRef::as_ref)
            .find(|system| system.kind() == kind)
            .with_context(|| format!("this server has no connector for {}", kind.as_str()))
            .map_err(ConnectedAccountError::Internal)
    }

    /// For what only a mailbox can do. `None` for every other kind.
    pub(crate) fn mail(&self, kind: ConnectorKind) -> Option<&MailConnector> {
        self.mail.as_deref().filter(|mail| mail.kind() == kind)
    }

    /// See [`Items::key_prefixes`](myctx_connector_api::Items::key_prefixes).
    pub(crate) fn key_prefixes(&self) -> impl Iterator<Item = &'static str> {
        self.systems
            .iter()
            .filter_map(|system| system.items())
            .flat_map(|items| items.key_prefixes().iter().copied())
    }
}
