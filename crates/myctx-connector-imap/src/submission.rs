//! Submit a reviewed message once. The only transport implementation here is a fixture.
//! A transport must use implicit TLS and its own login, with no fallback or retry.

use std::time::Duration;

use myctx_net_guard::{Host, Port};
use myctx_types::{
    BoxFuture, ConnectedAccountUuid, MAX_MAIL_ADDRESSES, MailAddress, MailChangeState,
    MailSetupUuid, RecordText,
};
use tokio::time::{Instant, timeout_at};

/// The owner supplies every field. No conversion from the settings for reading mail.
pub struct OutgoingSettings {
    pub account: ConnectedAccountUuid,
    pub setup: MailSetupUuid,
    pub host: Host,
    pub port: Port,
    pub from: MailAddress,
}

/// A single SMTP transaction. Start only after the owner approved the exact message.
/// Bind the separate login to this setup. Verify the server before disclosing the login or sender.
/// None means the envelope could not be started. Never include server replies in errors or logs.
pub trait SubmissionTransport: Send + 'static {
    type Envelope: Envelope;

    fn begin(self, settings: &OutgoingSettings) -> BoxFuture<'_, Option<Self::Envelope>>;
}

/// Dropping the envelope aborts the transaction. No bytes of the message may be sent
/// until every recipient has been accepted. A session can enter DATA only once.
pub trait Envelope: Send {
    fn recipient<'a>(&'a mut self, address: &'a MailAddress) -> BoxFuture<'a, bool>;

    /// Submit exactly these bytes, applying only the required transport framing.
    fn data(self, message: RecordText) -> BoxFuture<'static, SubmissionReply>;
}

pub enum SubmissionReply {
    /// The server accepted responsibility for the whole message.
    Accepted,
    /// A definite refusal. No delivery was accepted.
    Refused,
    /// No definitive final reply, including a disconnect or an invalid reply.
    Unknown,
}

/// The host passes the envelope and bytes from one committed claim. Spend one deadline on all stages.
pub async fn submit_once(
    transport: impl SubmissionTransport,
    settings: &OutgoingSettings,
    to: &[MailAddress],
    cc: &[MailAddress],
    message: RecordText,
    time: Duration,
) -> MailChangeState {
    if time.is_zero() || to.is_empty() || to.len() + cc.len() > MAX_MAIL_ADDRESSES {
        return MailChangeState::Failed;
    }
    let deadline = Instant::now() + time;
    let Ok(Some(mut session)) = timeout_at(deadline, transport.begin(settings)).await else {
        return MailChangeState::Failed;
    };
    for recipient in to.iter().chain(cc) {
        if Instant::now() >= deadline
            || !matches!(
                timeout_at(deadline, session.recipient(recipient)).await,
                Ok(true)
            )
        {
            return MailChangeState::Failed;
        }
    }
    if Instant::now() >= deadline {
        return MailChangeState::Failed;
    }
    match timeout_at(deadline, session.data(message)).await {
        Ok(SubmissionReply::Accepted) => MailChangeState::Done,
        Ok(SubmissionReply::Refused) => MailChangeState::Failed,
        Ok(SubmissionReply::Unknown) | Err(_) => MailChangeState::Unknown,
    }
}

#[cfg(test)]
mod tests;
