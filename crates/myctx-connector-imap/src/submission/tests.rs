use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::time::sleep;

use super::*;
use crate::compose::{WrittenMail, compose};

#[derive(Clone, Copy)]
enum Stop {
    BeforeEnvelope,
    RefuseCopy,
    SlowCopy,
    Accept,
    Refuse,
    Disconnect,
    NoReply,
}

struct Fixture {
    stop: Stop,
    expected: Vec<u8>,
    attempts: Arc<AtomicUsize>,
    recipients: Vec<String>,
}

impl SubmissionTransport for Fixture {
    type Envelope = Self;

    fn begin(self, settings: &OutgoingSettings) -> BoxFuture<'_, Option<Self>> {
        Box::pin(async move {
            assert_eq!(settings.host.to_string(), "outgoing.example.com");
            assert_eq!(settings.port.into_inner(), 465);
            assert_eq!(settings.from.as_ref(), "alice@example.com");
            (!matches!(self.stop, Stop::BeforeEnvelope)).then_some(self)
        })
    }
}

impl Envelope for Fixture {
    fn recipient<'a>(&'a mut self, address: &'a MailAddress) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            self.recipients.push(address.to_string());
            if matches!(self.stop, Stop::SlowCopy) {
                sleep(Duration::from_millis(600)).await;
            }
            !matches!(self.stop, Stop::RefuseCopy) || address.as_ref() != "copy@example.com"
        })
    }

    fn data(self, message: RecordText) -> BoxFuture<'static, SubmissionReply> {
        Box::pin(async move {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            assert_eq!(self.recipients, ["bob@example.com", "copy@example.com"]);
            assert_eq!(message.as_ref().expose().as_bytes(), self.expected);
            match self.stop {
                Stop::Accept => SubmissionReply::Accepted,
                Stop::Refuse => SubmissionReply::Refused,
                Stop::NoReply => std::future::pending().await,
                Stop::Disconnect | Stop::BeforeEnvelope | Stop::RefuseCopy | Stop::SlowCopy => {
                    SubmissionReply::Unknown
                }
            }
        })
    }
}

async fn attempt(stop: Stop, expected: MailChangeState, count: usize) -> anyhow::Result<()> {
    let settings = OutgoingSettings {
        account: ConnectedAccountUuid::now_v7(),
        setup: MailSetupUuid::now_v7(),
        host: "outgoing.example.com".parse()?,
        port: Port::try_new(465)?,
        from: MailAddress::try_new("alice@example.com")?,
    };
    let mail = WrittenMail {
        to: vec![MailAddress::try_new("bob@example.com")?],
        cc: vec![MailAddress::try_new("copy@example.com")?],
        subject: None,
        text: RecordText::try_entered("Café  tomorrow?\n.\n\n   Yes.\n")?,
        answers: None,
    };
    let raw = compose(&mail, Some(&settings.from), None)?.raw;
    let message = std::str::from_utf8(&raw)?.parse()?;
    let attempts = Arc::new(AtomicUsize::new(0));
    let transport = Fixture {
        stop,
        expected: raw,
        attempts: Arc::clone(&attempts),
        recipients: Vec::new(),
    };
    let state = submit_once(
        transport,
        &settings,
        &mail.to,
        &mail.cc,
        message,
        Duration::from_secs(1),
    )
    .await;
    assert_eq!(state, expected);
    assert_eq!(attempts.load(Ordering::SeqCst), count);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn no_message_if_any_recipient_failed_or_took_too_long() -> anyhow::Result<()> {
    attempt(Stop::BeforeEnvelope, MailChangeState::Failed, 0).await?;
    attempt(Stop::RefuseCopy, MailChangeState::Failed, 0).await?;
    attempt(Stop::SlowCopy, MailChangeState::Failed, 0).await
}

#[tokio::test(start_paused = true)]
async fn no_second_attempt_even_if_the_answer_is_lost() -> anyhow::Result<()> {
    attempt(Stop::Accept, MailChangeState::Done, 1).await?;
    attempt(Stop::Refuse, MailChangeState::Failed, 1).await?;
    attempt(Stop::Disconnect, MailChangeState::Unknown, 1).await?;
    attempt(Stop::NoReply, MailChangeState::Unknown, 1).await
}
