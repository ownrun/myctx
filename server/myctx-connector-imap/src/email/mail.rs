use jiff::Timestamp;
use myctx_connector_api::ConnectorError;
use myctx_email::{Address, Email, Headers, MessageId, clean_single_line, visible};
use myctx_types::DocumentTitle;

use crate::email::files::{Files, MailFile};

// Part of the format of the keys.
const KEY_TEXT_CHARS: usize = 256;
const MAX_ID_CHARS: usize = 180;

/// The headers of a mail as myctx shows, saves and compares them. A list and an import get them from here, so that
/// both know the same mail and conversation.
#[derive(Debug, Clone)]
pub struct MailHead {
    /// Not longer than the title of a document.
    pub subject: String,
    /// The same with hidden characters, only for the keys and the sender rules.
    pub raw_subject: String,
    pub from_display: String,
    pub reply_to_display: Option<String>,
    pub to_display: String,
    pub cc_display: Option<String>,
    /// What a sender rule searches: the addresses of the senders and the mailing list, in lower case. Also a part of
    /// the key of a mail without an ID.
    pub from_address_haystack: String,
    /// The same with their names.
    pub from_display_haystack: String,
    pub date: Option<Timestamp>,
    pub message_id: Option<MessageId>,
    pub in_reply_to: Vec<String>,
    pub references: Vec<String>,
    /// A guess, because only the whole mail shows it.
    pub has_attachments: bool,
}

/// A mail with what an import saves of it.
#[derive(Debug, Clone)]
pub struct Mail {
    pub head: MailHead,
    pub body_text: String,
    /// The start of the text with hidden characters, only for the key of a mail without an ID.
    pub key_text: String,
    pub attachments: Vec<MailFile>,
}

impl Mail {
    /// Fails if `files` names a file that the mail does not have.
    pub fn of(
        email: &Email<'_>,
        files: &Files,
        max_file_bytes: u64,
    ) -> Result<Self, ConnectorError> {
        let text = email.text();
        Ok(Self {
            attachments: files.read(email, max_file_bytes)?,
            head: email.headers().into(),
            body_text: visible(&text),
            key_text: text.chars().take(KEY_TEXT_CHARS).collect(),
        })
    }

    /// Its import key is right only if it has an ID.
    pub fn without_text(headers: Headers) -> Self {
        Self {
            head: headers.into(),
            body_text: String::new(),
            key_text: String::new(),
            attachments: Vec::new(),
        }
    }
}

impl From<Headers> for MailHead {
    fn from(headers: Headers) -> Self {
        let cut = |subject: Option<&str>| {
            let subject = subject.filter(|subject| !subject.is_empty());
            clean_single_line(subject.unwrap_or("(No subject)"), DocumentTitle::MAX_CHARS)
                .trim_end()
                .to_owned()
        };
        let raw_subject = headers.subject.as_deref();
        Self {
            subject: cut(raw_subject.map(visible).as_deref()),
            raw_subject: cut(raw_subject),
            from_display: shown(&headers.from).unwrap_or_else(|| "Unknown".to_owned()),
            reply_to_display: shown(&headers.reply_to),
            to_display: shown(&headers.to).unwrap_or_default(),
            cc_display: shown(&headers.cc),
            from_address_haystack: haystack(&headers, |one| one.address.as_ref()),
            from_display_haystack: haystack(&headers, |one| one.name.as_ref()),
            date: headers.date,
            in_reply_to: saved_ids(&headers.in_reply_to),
            references: saved_ids(&headers.references),
            message_id: headers.message_id,
            has_attachments: headers.is_multipart_mixed,
        }
    }
}

fn shown(list: &[Address]) -> Option<String> {
    let list: Vec<_> = list.iter().map(ToString::to_string).collect();
    (!list.is_empty()).then(|| list.join(", "))
}

fn haystack(headers: &Headers, part: fn(&Address) -> Option<&String>) -> String {
    let words = |list: &[Address]| {
        let words = list.iter().filter_map(part).map(|word| word.to_lowercase());
        words.collect::<Vec<_>>().join(" ")
    };
    let (senders, lists) = (words(&headers.from), words(&headers.list_id));
    if lists.is_empty() {
        senders
    } else {
        // Without a sender it starts with a space. The keys need that.
        format!("{senders} {lists}")
    }
}

/// A message ID as somebody sees it.
pub fn shown_id(id: &str) -> String {
    clean_single_line(&visible(id), MAX_ID_CHARS)
}

/// A message ID as the keys need it.
fn saved_id(id: &MessageId) -> String {
    clean_single_line(id.as_ref(), MAX_ID_CHARS)
}

fn saved_ids(ids: &[MessageId]) -> Vec<String> {
    ids.iter()
        .map(saved_id)
        .filter(|id| !id.is_empty())
        .collect()
}
