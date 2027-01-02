//! A separate opt-in for the outgoing approval test. No network or login.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use myctx_connector_host::Connectors;
use myctx_connector_host::sync::OutgoingAccount;
use myctx_connector_imap::submission::{
    Envelope, OutgoingSettings, SubmissionReply, SubmissionTransport,
};
use myctx_net_guard::{Host, Port};
use myctx_types::{BoxFuture, MailAddress, MailSetupUuid, RecordText, UserId};

use crate::mocks::mock_connectors;

pub static CHANGED: AtomicBool = AtomicBool::new(false);
pub static ATTEMPTS: AtomicUsize = AtomicUsize::new(0);

/// Only this test server installs the lookup. The default fixture remains unable to submit.
pub fn for_owner(owner: UserId, setup: MailSetupUuid) -> anyhow::Result<Connectors> {
    let host: Host = "outgoing.example.com".parse()?;
    let other: Host = "changed.example.com".parse()?;
    let port = Port::try_new(465)?;
    let from = MailAddress::try_new("alice@example.com")?;
    Ok(mock_connectors().with_outgoing(move |user, account| {
        let host = if CHANGED.load(Ordering::SeqCst) {
            other.clone()
        } else {
            host.clone()
        };
        (user == owner).then(|| {
            OutgoingAccount::new(
                OutgoingSettings {
                    account,
                    setup,
                    host,
                    port,
                    from: from.clone(),
                },
                Accept,
            )
        })
    }))
}

struct Accept;

impl SubmissionTransport for Accept {
    type Envelope = Self;

    fn begin(self, settings: &OutgoingSettings) -> BoxFuture<'_, Option<Self>> {
        Box::pin(async move {
            assert_eq!(settings.host.to_string(), "outgoing.example.com");
            Some(self)
        })
    }
}

impl Envelope for Accept {
    fn recipient<'a>(&'a mut self, address: &'a MailAddress) -> BoxFuture<'a, bool> {
        Box::pin(async move { address.as_ref() == "bob@example.com" })
    }

    fn data(self, message: RecordText) -> BoxFuture<'static, SubmissionReply> {
        Box::pin(async move {
            ATTEMPTS.fetch_add(1, Ordering::SeqCst);
            let body = message.as_ref().expose();
            assert!(body.contains("bob@example.com") && body.contains("Lunch tomorrow?"));
            SubmissionReply::Accepted
        })
    }
}
