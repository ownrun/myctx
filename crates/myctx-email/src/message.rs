use std::borrow::Cow;

use mail_parser::{Message, MessageParser, MessagePart, PartKind, PartRole, html_to_text};

use crate::headers::Headers;
use crate::html::{
    MAX_PARSE_PART_BYTES, html_to_plain_text, normalize_whitespace, truncate_utf8_bytes,
};
use crate::seen::{says_no_more, without_hidden};
use crate::visible::visible;

/// A whole message.
pub struct Email<'a>(Message<'a>);

/// A file in an email. Its bytes are only decoded when somebody asks for them.
pub struct Attachment<'a>(MessagePart<'a>);

impl<'a> Email<'a> {
    /// `None` if these bytes are not an email.
    pub fn parse(raw: &'a [u8]) -> Option<Self> {
        MessageParser::default().parse(raw).map(Self)
    }

    pub fn headers(&self) -> Headers {
        Headers::of(&self.0)
    }

    /// What a person reads, without HTML. A mail program shows the HTML of a message and not its plain text. So the
    /// plain text only counts if it says nothing more than the HTML shows. It is tidier and has the links.
    ///
    /// This is empty if the HTML has only pictures. Of each part of a message, only the first megabyte counts.
    pub fn text(&self) -> String {
        let all = visible(&self.all_text());
        let parts = self.0.html_body().filter_map(|part| match part.kind() {
            PartKind::Html => Some(html_to_text(&without_hidden(&part.text()?)).into()),
            PartKind::Text => part.text(),
            _ => None,
        });
        let seen = visible(&join(parts, normalize_whitespace));
        if says_no_more(&all, &seen) { all } else { seen }
    }

    /// Also what a mail program does not show, such as hidden characters. Nobody should read this, but it always stays
    /// the same for a message.
    pub fn all_text(&self) -> String {
        let texts = join(self.0.text_bodies(), normalize_whitespace);
        if !texts.is_empty() {
            return texts;
        }
        join(self.0.html_bodies(), html_to_plain_text)
    }

    /// Always in the same order, so that a caller can number them. Those of a forwarded message are there too.
    pub fn attachments(&self) -> impl Iterator<Item = Attachment<'_>> {
        self.0
            .parts()
            .filter(|part| matches!(part.role(), PartRole::Attachment | PartRole::MediaBody))
            .map(Attachment)
    }
}

impl<'a> Attachment<'a> {
    /// As the sender wrote it. It can have any characters, also those of a path.
    pub fn name(&self) -> Option<&'a str> {
        self.0.attachment_name()
    }

    /// What the sender says it is, such as `application/pdf`, in lower case.
    pub fn declared_type(&self) -> Option<String> {
        self.0.content_type().map(|declared| {
            match declared.subtype() {
                Some(subtype) => format!("{}/{subtype}", declared.ctype()),
                None => declared.ctype().to_owned(),
            }
            .to_ascii_lowercase()
        })
    }

    /// The number of decoded bytes. For damaged base64 this decodes them, so ask only once.
    pub fn size(&self) -> usize {
        self.0.decoded_len()
    }

    pub fn bytes(&self) -> Cow<'a, [u8]> {
        self.0.decoded()
    }

    /// Whether it belongs into the text, such as a logo in a signature. The sender can say so. If not, it is inline if
    /// it has an ID that the text can use.
    pub fn is_inline(&self) -> bool {
        if let Some(disposition) = self.0.content_disposition() {
            if disposition.is_inline() {
                return true;
            }
            if disposition.is_attachment() {
                return false;
            }
        }
        self.0.is_inline()
            || self
                .0
                .content_id()
                .is_some_and(|content_id| !content_id.trim().is_empty())
    }
}

fn join<'a>(parts: impl Iterator<Item = Cow<'a, str>>, clean: fn(&str) -> String) -> String {
    parts
        .map(|part| clean(truncate_utf8_bytes(&part, MAX_PARSE_PART_BYTES)))
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

#[cfg(test)]
mod tests;
