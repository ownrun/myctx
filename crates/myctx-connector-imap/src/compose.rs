//! Resolve a mail once, including addresses and threading supplied by the mail it answers.

use mail_builder::MessageBuilder;
use myctx_connector_api::{ConnectorError, ItemRef};
use myctx_email::{Headers, MAX_ADDRESS_CHARS, MAX_ADDRESSES_PER_HEADER, visible};
use myctx_types::{MailAddress, MailSubject, RecordText};
use uuid::Uuid;

/// A line of a mail has at most 998 bytes, and each ID can have its own.
pub(crate) const MAX_ID_BYTES: usize = 900;

/// A new mail that somebody wrote.
#[derive(Debug, Clone)]
pub struct WrittenMail {
    /// Empty only for an answer. Then it goes where the other mail says.
    pub to: Vec<MailAddress>,
    pub cc: Vec<MailAddress>,
    /// If it is missing in an answer, it comes from the other mail.
    pub subject: Option<MailSubject>,
    pub text: RecordText,
    pub answers: Option<ItemRef>,
}

/// The resolved fields and the bytes made from them. No Debug because the bytes include the text.
pub(crate) struct Composed {
    pub to: Vec<MailAddress>,
    pub subject: Option<MailSubject>,
    pub raw: Vec<u8>,
}

/// `answered` is what the other mail says. A stranger wrote it, so nothing of it is copied unchecked.
pub(crate) fn compose(
    mail: &WrittenMail,
    from: Option<&MailAddress>,
    answered: Option<&Headers>,
) -> Result<Composed, ConnectorError> {
    let to = match answered {
        Some(headers) if mail.to.is_empty() => addresses_for_answers(headers)?,
        _ => mail.to.clone(),
    };
    let subject = match (&mail.subject, answered) {
        (None, Some(headers)) => Some(subject_of_answer(headers)?),
        (subject, _) => subject.clone(),
    };
    let list = |addresses: &[MailAddress]| -> Vec<String> {
        addresses.iter().map(ToString::to_string).collect()
    };
    let domain = from.and_then(|from| from.as_ref().split_once('@'));
    let domain = domain.map_or("localhost", |(_, domain)| domain);
    let mut message = MessageBuilder::new()
        .message_id(format!("{}@{domain}", Uuid::now_v7()))
        .to(list(&to))
        .text_body(mail.text.as_ref().expose());
    if let Some(from) = from {
        message = message.from(from.to_string());
    }
    if !mail.cc.is_empty() {
        message = message.cc(list(&mail.cc));
    }
    if let Some(subject) = &subject {
        message = message.subject(subject.to_string());
    }
    if let Some(id) = answered.and_then(|headers| headers.message_id.as_ref()) {
        let id = id.as_ref();
        let earlier = answered.into_iter().flat_map(|headers| &headers.references);
        let earlier = earlier.map(AsRef::as_ref).filter(|one| *one != id);
        let references: Vec<_> = earlier.chain([id]).filter(|id| is_plain(id)).collect();
        if is_plain(id) {
            message = message.in_reply_to(id.to_owned());
        }
        if !references.is_empty() {
            message = message.references(references);
        }
    }
    let mut raw = Vec::new();
    message.serialize(&mut raw);
    Ok(Composed { to, subject, raw })
}

fn addresses_for_answers(headers: &Headers) -> Result<Vec<MailAddress>, ConnectorError> {
    let named = match headers.reply_to.is_empty() {
        true => &headers.from,
        false => &headers.reply_to,
    };
    let read = |one: &myctx_email::Address| {
        let address = one.address.as_ref()?;
        let is_whole = address.chars().count() < MAX_ADDRESS_CHARS;
        MailAddress::try_new(address.as_str())
            .ok()
            .filter(|_| is_whole)
    };
    // With only some of them, the person would not see that others are missing.
    let addresses: Option<Vec<_>> = named.iter().map(read).collect();
    addresses
        .filter(|addresses| (1..MAX_ADDRESSES_PER_HEADER).contains(&addresses.len()))
        .ok_or_else(|| {
            ConnectorError::Invalid(
                "This mail names no address for answers that myctx can use. Say it in `to`."
                    .to_owned(),
            )
        })
}

fn subject_of_answer(headers: &Headers) -> Result<MailSubject, ConnectorError> {
    let subject = visible(headers.subject.as_deref().unwrap_or_default());
    let is_answer = subject
        .get(..3)
        .is_some_and(|start| start.eq_ignore_ascii_case("re:"));
    let subject = match is_answer {
        true => subject,
        false => format!("Re: {subject}"),
    };
    MailSubject::try_new(subject).map_err(|_broken| {
        ConnectorError::Invalid(
            "myctx cannot use the subject of this mail for an answer. Say one in `subject`."
                .to_owned(),
        )
    })
}

/// Nothing in it can end the ID or the line.
fn is_plain(id: &str) -> bool {
    id.len() <= MAX_ID_BYTES
        && id
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'<' | b'>'))
}
