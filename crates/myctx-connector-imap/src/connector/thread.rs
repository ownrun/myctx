use std::time::Duration;

use myctx_connector_api::{Connection, ConnectorError, ItemRef, Preview};
use myctx_email::{Email, Headers};
use myctx_types::ConnectedAccountUuid;

use crate::connector::{MailConnector, open, parse_apart, preview_of};
use crate::conversation::FoundConversation;
use crate::email::{Files, Mail, list_files};
use crate::group::MailItem;
use crate::place::ImapMessageFetchRef;
use crate::session::FoundMail;

/// A conversation with the texts of its newest messages.
#[derive(Debug, Clone)]
pub struct Thread {
    /// Oldest first.
    pub messages: Vec<ThreadMessage>,
    /// False if a text is missing, or a message of the searched folders can be missing.
    pub complete: bool,
}

#[derive(Debug, Clone)]
pub struct ThreadMessage {
    pub item: ItemRef,
    /// If this is false, the text and the files of `preview` are empty.
    pub has_text: bool,
    pub preview: Preview,
}

impl MailConnector {
    /// The conversation of a message, wherever its messages are. Fails if `time` is over before it finds the message
    /// itself, and else returns what it has by then.
    pub async fn thread(
        &self,
        connection: &Connection<'_>,
        item: &ItemRef,
        time: Duration,
    ) -> Result<Thread, ConnectorError> {
        let (settings, login) = open(connection)?;
        let limits = connection.limits;
        let asked = item.read()?;
        let found = self
            .transport
            .find_conversation(
                &settings,
                &login,
                &asked,
                limits.max_item_bytes,
                time,
                &limits.allowed_private_hosts,
            )
            .await?;
        let (id, max_file_bytes) = (connection.id, limits.max_file_bytes);
        parse_apart(move || read_thread(id, &asked, found, max_file_bytes)).await
    }
}

fn read_thread(
    connected_account: ConnectedAccountUuid,
    asked: &ImapMessageFetchRef,
    found: FoundConversation,
    max_file_bytes: u64,
) -> Result<Thread, ConnectorError> {
    let count = found.mails.len();
    let messages = found.mails.into_iter().rev().filter_map(|mail| {
        let is_asked = mail.place == *asked;
        match thread_message(connected_account, mail, max_file_bytes).transpose() {
            None if is_asked => Some(Err(ConnectorError::Invalid(
                "This mail has no ID, and its text could not be read together with the others, so myctx cannot check it. Open it alone."
                    .to_owned(),
            ))),
            message => message,
        }
    });
    let messages = messages.collect::<Result<Vec<_>, _>>()?;
    Ok(Thread {
        complete: found.complete
            && messages.len() == count
            && messages.iter().all(|one| one.has_text),
        messages,
    })
}

/// `None` without an ID and a text. Its key needs one of them, so nobody can say if it is saved as sensitive or deleted.
pub(super) fn thread_message(
    connected_account: ConnectedAccountUuid,
    found: FoundMail,
    max_file_bytes: u64,
) -> Result<Option<ThreadMessage>, ConnectorError> {
    let email = found.raw.as_deref().and_then(Email::parse);
    let (mail, files) = match &email {
        Some(email) => (
            Mail::of(email, &Files::No, max_file_bytes)?,
            list_files(email, max_file_bytes),
        ),
        None => (
            Mail::without_text(Headers::parse(&found.raw_headers)),
            Vec::new(),
        ),
    };
    if email.is_none() && mail.head.message_id.is_none() {
        return Ok(None);
    }
    let preview = preview_of(connected_account, &found.place.folder, mail, files)?;
    Ok(Some(ThreadMessage {
        item: ItemRef::of(&MailItem::new(
            found.place,
            preview.message_id.is_some().then_some(&preview.key),
        ))?,
        has_text: email.is_some(),
        preview,
    }))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use anyhow::{Context as _, Result};
    use myctx_connector_api::Items as _;

    use super::*;
    use crate::LiveImapTransport;

    /// The rights need the same keys, whether the server sent the text or not.
    #[test]
    fn a_mail_of_a_thread_has_the_same_keys_without_its_text() -> Result<()> {
        let id = ConnectedAccountUuid::now_v7();
        let found = |uid: u32, raw: &str, with_text: bool| -> Result<_> {
            let (headers, _) = raw.split_once("\r\n\r\n").context("no text")?;
            Ok(FoundMail {
                place: ImapMessageFetchRef::try_new("INBOX", uid, 42)?,
                raw_headers: format!("{headers}\r\n\r\n").into_bytes(),
                raw: with_text.then(|| raw.as_bytes().to_vec()),
            })
        };
        let message = |mail| thread_message(id, mail, 1024)?.context("no message");
        let named = "From: bob@example.com\r\nSubject: Trip\r\nMessage-ID: <b@example.com>\r\n\
                     References: <a@example.com>\r\n\r\nHello";
        let (whole, headers) = (
            message(found(10, named, true)?)?,
            message(found(10, named, false)?)?,
        );
        assert_eq!((whole.has_text, headers.has_text), (true, false));
        assert_eq!(
            (whole.preview.text.trim(), headers.preview.text.as_str()),
            ("Hello", "")
        );
        assert_eq!(whole.item, headers.item);
        assert_eq!(whole.preview.key, headers.preview.key);
        assert_eq!(whole.preview.saved_keys, headers.preview.saved_keys);
        // An assistant can hide it without another question to the server.
        assert_eq!(
            MailConnector::new(Arc::new(LiveImapTransport)).key(id, &headers.item)?,
            Some(headers.preview.key)
        );

        // Without an ID, the key needs the text. Then the others still come, but not if somebody asked for this one.
        let unnamed = "From: bob@example.com\r\nReferences: <a@example.com>\r\n\r\nHello";
        let thread = |asked: u32, with_text: bool| -> Result<_> {
            let mails = vec![found(11, unnamed, with_text)?, found(10, named, true)?];
            let asked = ImapMessageFetchRef::try_new("INBOX", asked, 42)?;
            let complete = true;
            Ok(read_thread(
                id,
                &asked,
                FoundConversation { mails, complete },
                1024,
            ))
        };
        let whole = thread(10, true)??;
        assert_eq!((whole.messages.len(), whole.complete), (2, true));
        let part = thread(10, false)??;
        assert_eq!((part.messages.len(), part.complete), (1, false));
        assert_eq!(part.messages[0].item, headers.item);
        let unknown = thread(11, false)?;
        assert!(
            matches!(unknown, Err(ConnectorError::Invalid(_))),
            "{unknown:?}"
        );
        Ok(())
    }
}
