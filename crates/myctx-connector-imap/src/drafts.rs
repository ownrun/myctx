//! Writes a new mail and saves it as a draft. Nothing here can send it.

use std::fmt;

use async_imap::error::Error as ImapError;
use mail_builder::MessageBuilder;
use myctx_connector_api::{ConnectorError, ItemRef, Reason};
use myctx_email::{Headers, MAX_ADDRESS_CHARS, MAX_ADDRESSES_PER_HEADER, visible};
use myctx_types::{ImapFolder, MailAddress, MailSubject, RecordText, SyncPart, ValidationError};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;

use crate::fetch::{SEARCH_FIELDS, verify_uidvalidity};
use crate::library_error::without_answer;
use crate::place::{ImapMessageFetchRef, ImapUidValidity};
use crate::session::{
    Failed, FolderUse, FoundMail, MAX_HEADER_BYTES, can_name_use, fetch, list_folders, say_goodbye,
};

/// A line of a mail has at most 998 bytes, and each ID can have its own.
const MAX_ID_BYTES: usize = 900;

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

/// It has everything that the other system gets.
pub struct ReadyMail {
    pub folder: SyncPart,
    /// Missing if the login is no address.
    pub from: Option<MailAddress>,
    pub to: Vec<MailAddress>,
    pub cc: Vec<MailAddress>,
    pub subject: Option<MailSubject>,
    pub raw: Vec<u8>,
}

#[derive(Debug)]
pub enum SavedDraft {
    Done,
    /// There is no new draft.
    Failed(ConnectorError),
    /// Nobody knows if the server did it.
    Unknown,
}

#[derive(Debug, Clone)]
pub struct DraftPlace {
    pub folder: ImapFolder,
    /// The mail that the draft answers. It has its text only if it has no ID.
    pub answered: Option<FoundMail>,
}

/// Only reads.
pub(crate) async fn find_drafts<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    answers: Option<&ImapMessageFetchRef>,
    max_message_bytes: usize,
    deadline: Instant,
) -> Result<DraftPlace, ConnectorError> {
    let found = timeout_at(deadline, async {
        let capabilities = session.capabilities().await.map_err(Failed::at("CAPABILITY"))?;
        let folders = list_folders(session, can_name_use(&capabilities)).await?;
        let folder = folders
            .iter()
            .filter(|(_, uses)| uses.contains(&FolderUse::Drafts))
            .find_map(|(name, _)| ImapFolder::try_new(name.as_str()).ok())
            .ok_or_else(|| {
                ConnectorError::Refused(
                    "This mail server does not say which folder is for drafts, so nothing was saved."
                        .to_owned(),
                )
            })?;
        let answered = match answers {
            Some(place) => Some(read(session, place, max_message_bytes, deadline).await?),
            None => None,
        };
        Ok::<_, ConnectorError>(DraftPlace { folder, answered })
    })
    .await
    .map_err(|_elapsed| {
        ConnectorError::unavailable(Reason::TimedOut, "The mailbox did not answer in time.")
    })??;
    say_goodbye(session, deadline).await;
    Ok(found)
}

async fn read<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    place: &ImapMessageFetchRef,
    max_message_bytes: usize,
    deadline: Instant,
) -> Result<FoundMail, ConnectorError> {
    let too_large = || ConnectorError::TooLarge("This mail is too large to answer it.".to_owned());
    let mailbox = match session
        .examine(place.folder.as_str())
        .await
        .map_err(Failed::at("EXAMINE"))
    {
        Err(Failed::Refused(_)) => return Err(ConnectorError::NotFound),
        opened => opened?,
    };
    let uidvalidity = mailbox.uid_validity.and_then(ImapUidValidity::new);
    verify_uidvalidity(&place.folder, place.uidvalidity, uidvalidity)?;
    let is_it = |one: &&async_imap::types::Fetch| one.uid == Some(place.uid.get());
    let fetched = fetch(session, &[place.uid], SEARCH_FIELDS, deadline).await?;
    let mut found = fetched.iter().filter(is_it);
    let (raw_headers, size) = found
        .find_map(|one| Some((one.header()?, one.size.unwrap_or(0) as usize)))
        .ok_or(ConnectorError::NotFound)?;
    if raw_headers.len() > MAX_HEADER_BYTES {
        return Err(too_large());
    }
    // Without an ID, its import key comes from the text.
    let raw = match Headers::parse(raw_headers).message_id {
        Some(_) => None,
        None if size > max_message_bytes => return Err(too_large()),
        None => {
            let fetched = fetch(session, &[place.uid], "(UID BODY.PEEK[])", deadline).await?;
            let mut found = fetched.iter().filter(is_it);
            let text = found.find_map(|one| one.body());
            let text = text.ok_or(ConnectorError::NotFound)?;
            // The server can send more than it said.
            if text.len() > max_message_bytes {
                return Err(too_large());
            }
            Some(text.to_vec())
        }
    };
    Ok(FoundMail {
        place: place.clone(),
        raw_headers: raw_headers.to_vec(),
        raw,
    })
}

/// Asks the server once. Only if it says no, nothing was saved for sure.
pub(crate) async fn save_draft<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    folder: &ImapFolder,
    raw: &[u8],
    deadline: Instant,
) -> SavedDraft {
    let append = session.append(folder.as_str(), Some(r"(\Draft \Seen)"), None, raw);
    match timeout_at(deadline, append).await {
        Ok(Ok(())) => {
            say_goodbye(session, deadline).await;
            SavedDraft::Done
        }
        // `Append` means that the server did not ask for the text, so it never got it.
        Ok(Err(ImapError::No(_) | ImapError::Bad(_) | ImapError::Append)) => SavedDraft::Failed(
            ConnectorError::Refused("The mail server refused to save this draft.".to_owned()),
        ),
        Ok(Err(error)) => {
            let error = without_answer("APPEND")(error);
            tracing::warn!(%error, "a mailbox broke while it got a draft");
            SavedDraft::Unknown
        }
        Err(_elapsed) => {
            tracing::warn!("a mailbox did not say in time if it saved a draft");
            SavedDraft::Unknown
        }
    }
}

/// `answered` is what the other mail says. A stranger wrote it, so nothing of it is copied unchecked.
pub(crate) fn write(
    mail: &WrittenMail,
    from: Option<MailAddress>,
    folder: &ImapFolder,
    answered: Option<&Headers>,
) -> Result<ReadyMail, ConnectorError> {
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
    let domain = from.as_ref().and_then(|from| from.as_ref().split_once('@'));
    let domain = domain.map_or("localhost", |(_, domain)| domain);
    let mut message = MessageBuilder::new()
        .message_id(format!("{}@{domain}", Uuid::now_v7()))
        .to(list(&to))
        .text_body(mail.text.as_ref().expose());
    if let Some(from) = &from {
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
    Ok(ReadyMail {
        folder: folder.as_part().map_err(ValidationError::from)?,
        from,
        to,
        cc: mail.cc.clone(),
        subject,
        raw,
    })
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

#[cfg(test)]
mod tests;
