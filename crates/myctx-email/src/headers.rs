use std::fmt;

use jiff::Timestamp;
use mail_parser::{AddressList, Message, MessageParser, TextList};
use nutype::nutype;

use crate::html::{clean_single_line, normalize_single_line};
use crate::visible::{marked, visible};

/// A list that is this long can be a part of a longer one.
pub const MAX_ADDRESSES_PER_HEADER: usize = 50;
const MAX_NAME_CHARS: usize = 100;
/// An address that is this long can be a part of a longer one.
pub const MAX_ADDRESS_CHARS: usize = 180;
const MAX_IDS_PER_HEADER: usize = 100;

/// What stands above the text of an email. What is missing or cannot be read is `None` or empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Headers {
    /// On one line, in its full length.
    pub subject: Option<String>,
    pub date: Option<Timestamp>,
    pub from: Vec<Address>,
    pub reply_to: Vec<Address>,
    pub to: Vec<Address>,
    pub cc: Vec<Address>,
    /// The mailing list that sent it. Its ID is the address.
    pub list_id: Vec<Address>,
    pub message_id: Option<MessageId>,
    pub in_reply_to: Vec<MessageId>,
    /// The earlier messages of the conversation, the first one first.
    pub references: Vec<MessageId>,
    /// Mostly this means that there are attachments. Only the whole message shows whether there are.
    pub is_multipart_mixed: bool,
}

/// Somebody who sends or gets an email. It has a name, an address or both. Each is on one line, and a long one is cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub name: Option<String>,
    pub address: Option<String>,
}

/// The ID of a message as its sender wrote it, without the brackets around it.
#[nutype(
    sanitize(with = without_brackets),
    validate(not_empty),
    derive(Clone, Debug, PartialEq, Eq, AsRef, Display)
)]
pub struct MessageId(String);

fn without_brackets(id: String) -> String {
    id.trim_matches(|c: char| c.is_whitespace() || c == '<' || c == '>')
        .to_owned()
}

impl Headers {
    /// Reads the headers alone, without the text below them.
    pub fn parse(raw: &[u8]) -> Self {
        MessageParser::default()
            .parse_headers(raw)
            .map(|message| Self::of(&message))
            .unwrap_or_default()
    }

    pub(crate) fn of(message: &Message<'_>) -> Self {
        Self {
            subject: message
                .subject()
                .map(normalize_single_line)
                .filter(|subject| !subject.is_empty()),
            date: message
                .date()
                .and_then(|date| Timestamp::from_second(date.to_timestamp()).ok()),
            from: addresses(message.from()),
            reply_to: addresses(message.reply_to()),
            to: addresses(message.to()),
            cc: addresses(message.cc()),
            list_id: addresses(message.list_id()),
            message_id: message
                .message_id()
                .and_then(|id| MessageId::try_new(id).ok()),
            in_reply_to: message_ids(message.in_reply_to()),
            references: message_ids(message.references()),
            is_multipart_mixed: message.is_content_type("multipart", "mixed"),
        }
    }
}

/// Without hidden characters in the name, and with a sign for each one in the address.
impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = self.name.as_deref().map(visible);
        let name = name.filter(|name| !name.is_empty());
        match (name, self.address.as_deref().map(marked)) {
            (Some(name), Some(address)) => write!(f, "{name} <{address}>"),
            (Some(one), None) | (None, Some(one)) => f.write_str(&one),
            (None, None) => Ok(()),
        }
    }
}

fn addresses(list: Option<AddressList<'_>>) -> Vec<Address> {
    let on_one_line = |text: Option<&str>, max_chars| {
        text.map(|text| clean_single_line(text, max_chars))
            .filter(|text| !text.is_empty())
    };
    list.into_iter()
        .flat_map(|list| list.mailboxes())
        .map(|mailbox| Address {
            name: on_one_line(mailbox.name(), MAX_NAME_CHARS),
            address: on_one_line(mailbox.address(), MAX_ADDRESS_CHARS),
        })
        .filter(|one| one.name.is_some() || one.address.is_some())
        .take(MAX_ADDRESSES_PER_HEADER)
        .collect()
}

fn message_ids(list: Option<TextList<'_>>) -> Vec<MessageId> {
    list.iter()
        .flat_map(|list| list.iter())
        .filter_map(|id| MessageId::try_new(id).ok())
        .take(MAX_IDS_PER_HEADER)
        .collect()
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    fn ids(ids: &[MessageId]) -> Vec<&str> {
        ids.iter().map(AsRef::as_ref).collect()
    }

    #[test]
    fn reads_every_header() -> anyhow::Result<()> {
        let headers = Headers::parse(
            concat!(
                "From: \"Dr. Elena Rossi\" <Elena@Clinic.example>, office@clinic.example\r\n",
                "Reply-To: office@clinic.example\r\n",
                "To: Alice <alice@example.com>\r\n",
                "Cc: Bob <bob@example.com>\r\n",
                "List-Id: \"Clinic News\" <news.clinic.example>\r\n",
                "Subject: Re:  Annual\r\n Visit\r\n",
                "Date: Sat, 12 Dec 2026 14:15:00 +0100\r\n",
                "Message-ID: <Reply-03@Clinic.Example>\r\n",
                "In-Reply-To: <Reply-02@Clinic.Example>\r\n",
                "References: <Root@Clinic.Example> <Reply-02@Clinic.Example>\r\n",
                "Content-Type: multipart/mixed; boundary=B\r\n\r\n",
            )
            .as_bytes(),
        );
        let shown =
            |list: &[Address]| -> Vec<String> { list.iter().map(ToString::to_string).collect() };
        assert_eq!(
            shown(&headers.from),
            [
                "Dr. Elena Rossi <Elena@Clinic.example>",
                "office@clinic.example"
            ]
        );
        assert_eq!(shown(&headers.reply_to), ["office@clinic.example"]);
        assert_eq!(shown(&headers.to), ["Alice <alice@example.com>"]);
        assert_eq!(shown(&headers.cc), ["Bob <bob@example.com>"]);
        assert_eq!(
            shown(&headers.list_id),
            ["Clinic News <news.clinic.example>"]
        );
        assert_eq!(headers.subject.as_deref(), Some("Re: Annual Visit"));
        assert_eq!(headers.date, Some("2026-12-12T13:15:00Z".parse()?));
        assert_eq!(
            headers.message_id,
            Some(MessageId::try_new("Reply-03@Clinic.Example")?)
        );
        assert_eq!(ids(&headers.in_reply_to), ["Reply-02@Clinic.Example"]);
        assert_eq!(
            ids(&headers.references),
            ["Root@Clinic.Example", "Reply-02@Clinic.Example"]
        );
        assert!(headers.is_multipart_mixed);
        Ok(())
    }

    #[rstest]
    #[case::nothing("")]
    #[case::no_headers("Hello")]
    #[case::empty_headers(
        "From: \r\nSubject: \x07 \x08\r\nDate: soon\r\nMessage-ID: < >\r\nReferences: <>\r\n\r\n"
    )]
    fn what_is_missing_is_empty(#[case] raw: &str) {
        assert_eq!(Headers::parse(raw.as_bytes()), Headers::default());
    }

    #[test]
    fn long_lists_and_texts_are_cut() {
        let list = |one: &str| one.repeat(120);
        let long = "a".repeat(200);
        let headers = Headers::parse(
            format!(
                "From: {}\r\nTo: {long} <{long}@example.com>\r\nReferences: {}\r\n\r\n",
                list("bob@example.com, "),
                list("<a@example.com> ")
            )
            .as_bytes(),
        );
        assert_eq!(headers.from.len(), MAX_ADDRESSES_PER_HEADER);
        assert_eq!(headers.references.len(), MAX_IDS_PER_HEADER);
        let cut = Address {
            name: Some("a".repeat(MAX_NAME_CHARS)),
            address: Some("a".repeat(MAX_ADDRESS_CHARS)),
        };
        assert_eq!(headers.to, [cut]);
    }

    #[rstest]
    #[case::both(
        "Pay\u{200b}pal",
        "a@ex\u{ad}ample.com",
        "Paypal <a@ex\u{fffd}ample.com>"
    )]
    #[case::only_hidden_name("\u{202e}", "a@example.com", "a@example.com")]
    fn an_address_hides_nothing(#[case] name: &str, #[case] address: &str, #[case] shown: &str) {
        let address = Address {
            name: Some(name.to_owned()),
            address: Some(address.to_owned()),
        };
        assert_eq!(address.to_string(), shown);
    }

    #[rstest]
    #[case::brackets(" <Tax-2026@Example.COM> ", Some("Tax-2026@Example.COM"))]
    #[case::no_brackets("Tax-2026@Example.COM", Some("Tax-2026@Example.COM"))]
    #[case::spaces_inside("< a  b@example.com >", Some("a  b@example.com"))]
    #[case::nothing_inside("  <>  ", None)]
    fn an_id_has_no_brackets(#[case] raw: &str, #[case] expected: Option<&str>) {
        let id = MessageId::try_new(raw).ok();
        assert_eq!(id.as_ref().map(AsRef::as_ref), expected);
    }

    #[rstest]
    #[case::last("Thu, 30 Dec 9999 21:59:59 +0000", true)]
    #[case::too_late("Fri, 31 Dec 9999 23:59:59 +0000", false)]
    #[case::numbers_that_do_not_exist("99 Foo 2026 77:88:99 +9999", true)]
    fn a_date_beyond_the_limits_does_no_harm(#[case] date: &str, #[case] is_read: bool) {
        let headers = Headers::parse(format!("Date: {date}\r\n\r\n").as_bytes());
        assert_eq!(headers.date.is_some(), is_read);
    }
}
