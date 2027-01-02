//! What the search for a conversation, the moves and the drafts all do with a session.

use std::fmt;

use async_imap::error::Error as ImapError;
use async_imap::imap_proto::{MailboxDatum, NameAttribute, Response, Status as AnswerStatus};
use async_imap::types::Capabilities;
use myctx_connector_api::{ConnectorError, Reason};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, timeout_at};

use crate::connection::logout_best_effort;
use crate::fetch::{format_uid_seq_set, uid_fetch_bounded};
use crate::library_error::without_answer;
use crate::place::{ImapMessageFetchRef, ImapUid, ImapUidValidity};

/// Those of ordinary mails have a few kilobytes.
pub(crate) const MAX_HEADER_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct FoundMail {
    pub place: ImapMessageFetchRef,
    pub raw_headers: Vec<u8>,
    /// The whole mail, without one that is too big. In a conversation the newest ones and the one that somebody asked for
    /// have it, and for a move or a draft only a mail without an ID.
    pub raw: Option<Vec<u8>>,
}

/// Why a step brought nothing.
pub(crate) enum Failed {
    /// The server said no. The session still works.
    Refused(String),
    /// The session is of no more use.
    Broken(anyhow::Error),
}

impl Failed {
    /// For an error of the library.
    pub(crate) fn at<E: Into<ImapError>>(step: &str) -> impl FnOnce(E) -> Self {
        move |error| match without_answer(step)(error) {
            ImapError::No(why) | ImapError::Bad(why) => Self::Refused(why),
            error => Self::Broken(error.into()),
        }
    }
}

impl From<Failed> for ConnectorError {
    fn from(failed: Failed) -> Self {
        match failed {
            Failed::Refused(why) => Self::Refused(format!("The mail server refused: {why}")),
            Failed::Broken(error) => Self::unavailable(Reason::Other, error.to_string()),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FolderUse {
    All,
    Archive,
    Sent,
    /// Trash, spam, drafts, and a folder that cannot have mails.
    LeftOut,
    Drafts,
    /// A selectable folder that the server marks as trash.
    Trash,
}

impl FolderUse {
    fn of(attribute: &NameAttribute<'_>) -> Option<Self> {
        match attribute {
            NameAttribute::All => Some(Self::All),
            NameAttribute::Archive => Some(Self::Archive),
            NameAttribute::Sent => Some(Self::Sent),
            NameAttribute::Trash
            | NameAttribute::Junk
            | NameAttribute::Drafts
            | NameAttribute::NoSelect => Some(Self::LeftOut),
            _ => None,
        }
    }
}

/// RFC 6154: only then does a server have to know what to return.
pub(crate) fn can_name_use(capabilities: &Capabilities) -> bool {
    capabilities.has_str("SPECIAL-USE") && capabilities.has_str("LIST-EXTENDED")
}

/// All folders, and what the server says about each.
pub(crate) async fn list_folders<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    can_name_use: bool,
) -> Result<Vec<(String, Vec<FolderUse>)>, Failed> {
    let command = match can_name_use {
        true => r#"LIST "" "*" RETURN (SPECIAL-USE)"#,
        false => r#"LIST "" "*""#,
    };
    run(session, command, |answer| match answer {
        Response::MailboxData(MailboxDatum::List(folder)) => {
            let attributes = &folder.name_attributes;
            let drafts = attributes.contains(&NameAttribute::Drafts);
            let trash = attributes.contains(&NameAttribute::Trash)
                && !attributes.contains(&NameAttribute::NoSelect);
            let uses = attributes.iter().filter_map(FolderUse::of);
            let uses = uses.chain(drafts.then_some(FolderUse::Drafts));
            let uses = uses.chain(trash.then_some(FolderUse::Trash));
            Some((folder.name.to_string(), uses.collect()))
        }
        _ => None,
    })
    .await
}

/// `async-imap` does not say if the server refuses a search or a list. Then it looks as if there was nothing. `pick` also
/// sees the last answer, because it can say where a moved mail is.
pub(crate) async fn run<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug, T>(
    session: &mut async_imap::Session<S>,
    command: &str,
    pick: impl Fn(&Response<'_>) -> Option<T>,
) -> Result<Vec<T>, Failed> {
    let step = command.strip_prefix("UID ").unwrap_or(command);
    let step = step.split(' ').next().unwrap_or_default();
    let tag = session
        .run_command(command)
        .await
        .map_err(Failed::at(step))?;
    let mut picked = Vec::new();
    loop {
        let answer = session
            .read_response()
            .await
            .map_err(Failed::at(step))?
            .ok_or_else(|| Failed::Broken(ImapError::ConnectionLost.into()))?;
        match answer.parsed() {
            last @ Response::Done {
                tag: done,
                status,
                outcome,
            } if *done == tag => {
                return match status {
                    AnswerStatus::Ok => {
                        picked.extend(pick(last));
                        Ok(picked)
                    }
                    _ => {
                        // Its text can name a folder.
                        tracing::info!(code = ?outcome.code, "a mail server refused a command");
                        Err(Failed::Refused(format!("{outcome:?}")))
                    }
                };
            }
            other => picked.extend(pick(other)),
        }
    }
}

pub(crate) fn uidvalidity_of(
    mailbox: &async_imap::types::Mailbox,
) -> Result<ImapUidValidity, Failed> {
    mailbox
        .uid_validity
        .and_then(ImapUidValidity::new)
        .ok_or_else(|| Failed::Refused("no UIDVALIDITY".to_owned()))
}

pub(crate) async fn fetch<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    uids: &[ImapUid],
    fields: &str,
    deadline: Instant,
) -> Result<Vec<async_imap::types::Fetch>, Failed> {
    let set = format_uid_seq_set(uids);
    let (count, max) = (uids.len(), uids.len() * 2 + 16);
    uid_fetch_bounded(session, &set, fields, count, max, "IMAP fetch", deadline)
        .await
        .map_err(Failed::Broken)
}

/// A slow goodbye takes nothing away from the answer.
pub(crate) async fn say_goodbye<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    deadline: Instant,
) {
    if timeout_at(deadline, logout_best_effort(session))
        .await
        .is_err()
    {
        tracing::debug!("IMAP logout timed out");
    }
}
