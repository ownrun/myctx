//! Writes a new mail and saves it as a draft. Nothing here can send it.

use std::fmt;

use async_imap::error::Error as ImapError;
use myctx_connector_api::{ConnectorError, Reason};
use myctx_email::Headers;
use myctx_types::{ImapFolder, MailAddress, MailSubject, SyncPart, ValidationError};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, timeout_at};

use crate::compose::{WrittenMail, compose};
use crate::fetch::{SEARCH_FIELDS, verify_uidvalidity};
use crate::library_error::without_answer;
use crate::place::{ImapMessageFetchRef, ImapUidValidity};
use crate::session::{
    Failed, FolderUse, FoundMail, MAX_HEADER_BYTES, can_name_use, fetch, list_folders, say_goodbye,
};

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

pub(crate) fn write(
    mail: &WrittenMail,
    from: Option<MailAddress>,
    folder: &ImapFolder,
    answered: Option<&Headers>,
) -> Result<ReadyMail, ConnectorError> {
    let composed = compose(mail, from.as_ref(), answered)?;
    Ok(ReadyMail {
        folder: folder.as_part().map_err(ValidationError::from)?,
        from,
        to: composed.to,
        cc: mail.cc.clone(),
        subject: composed.subject,
        raw: composed.raw,
    })
}

#[cfg(test)]
mod tests;
