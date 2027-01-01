use std::collections::HashSet;
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result};
use futures_util::{TryFutureExt, TryStreamExt};
use jiff::civil::Date;
use myctx_connector_api::{ConnectorError, FIND_NEW_TIMEOUT, Failure, Reason, SavedDraft};
use myctx_net_guard::{ConnectError, Host, Port, connect_tcp};
use myctx_types::{
    BoxFuture, ImapFolder, ImapMessageFetchRef, ImapTlsMode, ImapUid, ImapUidValidity, MailLogin,
    MailSettings, ValidationError,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant as TokioInstant, timeout, timeout_at};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{self, pki_types::ServerName};

use crate::conversation::{ConversationRequest, FoundConversation, find_conversation};
use crate::drafts::{DraftPlace, find_drafts, save_draft};
use crate::library_error::without_answer;
use crate::moves::{
    FindToMove, MailMove, MailMoved, MovableMail, find_to_move, move_mails, not_tried,
};
use crate::settings::ImapCursor;

/// `async-imap` logs passwords and emails at trace level, so `log/max_level_debug` compiles that out.
const _: () = assert!(!matches!(log::STATIC_MAX_LEVEL, log::LevelFilter::Trace));

/// For all steps to a session together: the connection, TLS and the sign-in.
const IMAP_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const IMAP_OP_TIMEOUT: Duration = Duration::from_secs(45);
const IMAP_SESSION_TIMEOUT: Duration = FIND_NEW_TIMEOUT;
const IMAP_FETCH_BATCH_SIZE: usize = 10;
const MAX_LIST_FOLDERS: usize = 500;
const MAX_SEARCH_LIMIT: usize = 50;
const DEFAULT_SEARCH_LIMIT: usize = 15;
const MAX_SEARCH_TERM_CHARS: usize = 500;
/// Hard per-session byte budget read from an IMAP socket (prevents OOM from malicious servers).
const MAX_IMAP_SESSION_READ_BYTES: u64 = 128 * 1024 * 1024;
/// Hard cumulative raw message byte cap buffered in one folder pass (fits cleanly under 512M MemoryMax).
pub(crate) const MAX_FOLDER_PASS_BYTES: usize = 64 * 1024 * 1024;

/// One raw RFC 5322 email fetched from an IMAP folder.
#[derive(Debug, Clone)]
pub struct FetchedMessage {
    pub uid: ImapUid,
    pub raw_rfc822: Vec<u8>,
}

/// Outcome of fetching incremental messages from one IMAP folder.
#[derive(Debug, Clone)]
pub struct FolderFetchResult {
    pub uidvalidity: Option<ImapUidValidity>,
    pub highest_seen_uid: Option<ImapUid>,
    pub messages: Vec<FetchedMessage>,
    pub skipped_oversized: u32,
}

/// Read-only on-demand IMAP search criteria.
#[derive(Debug, Clone, Default)]
pub struct ImapSearchRequest {
    /// Mailbox folder to open read-only via `EXAMINE` (defaults to `"INBOX"` when `None`).
    pub folder: Option<ImapFolder>,
    /// Full-text search (`IMAP TEXT`).
    pub query: Option<String>,
    /// Sender filter (`IMAP FROM`).
    pub from: Option<String>,
    /// Inclusive lower date bound (`IMAP SINCE DD-Mon-YYYY`).
    pub since: Option<Date>,
    /// Exclusive upper date bound (`IMAP BEFORE DD-Mon-YYYY`).
    pub before: Option<Date>,
    /// Only messages with a lower UID, to go on after a page. Pages are cut by UID, not by date.
    pub before_uid: Option<ImapUid>,
    /// Maximum newest matching messages to return (`1..=30`, default `15`).
    pub limit: usize,
}

/// One message with only its headers, returned by `ImapTransport::search_messages`.
#[derive(Debug, Clone)]
pub struct ImapSearchHit {
    pub uid: ImapUid,
    pub raw_headers: Vec<u8>,
    pub size_bytes: u32,
    pub unseen: bool,
}

/// Result of an on-demand read-only IMAP search.
#[derive(Debug, Clone)]
pub struct ImapSearchResult {
    pub folder: ImapFolder,
    pub uidvalidity: Option<ImapUidValidity>,
    pub total_matches: usize,
    pub messages: Vec<ImapSearchHit>,
}

/// One full RFC 5322 message fetched on-demand with `UIDVALIDITY` verification.
#[derive(Debug, Clone)]
pub struct FetchedSingleMessage {
    pub folder: ImapFolder,
    pub uid: ImapUid,
    pub uidvalidity: ImapUidValidity,
    pub size_bytes: usize,
    pub raw_rfc822: Vec<u8>,
}

/// Abstraction over IMAP network operations so unit & E2E tests can run deterministically offline.
pub trait ImapTransport: Send + Sync {
    fn test_and_list_folders<'a>(
        &'a self,
        cfg: &'a MailSettings,
        creds: &'a MailLogin,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<Vec<String>, ConnectorError>>;

    fn fetch_folder<'a>(
        &'a self,
        cfg: &'a MailSettings,
        creds: &'a MailLogin,
        folder: &'a ImapFolder,
        cursor: Option<&'a ImapCursor>,
        max_message_bytes: usize,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<FolderFetchResult, ConnectorError>>;

    fn search_messages<'a>(
        &'a self,
        _cfg: &'a MailSettings,
        _creds: &'a MailLogin,
        _req: &'a ImapSearchRequest,
        _allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<ImapSearchResult, ConnectorError>> {
        Box::pin(async {
            Err(ConnectorError::Other(anyhow::anyhow!(
                "search_messages is not implemented for this ImapTransport"
            )))
        })
    }

    fn fetch_single_message<'a>(
        &'a self,
        _cfg: &'a MailSettings,
        _creds: &'a MailLogin,
        _message: &'a ImapMessageFetchRef,
        _max_message_bytes: usize,
        _allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<FetchedSingleMessage, ConnectorError>> {
        Box::pin(async {
            Err(ConnectorError::Other(anyhow::anyhow!(
                "fetch_single_message is not implemented for this ImapTransport"
            )))
        })
    }

    /// Fetch multiple messages read-only (`EXAMINE` + `BODY.PEEK[]`) with `UIDVALIDITY` checks.
    /// Default implementation delegates to `fetch_single_message` so test mocks need no extra code.
    fn fetch_messages_by_uid<'a>(
        &'a self,
        cfg: &'a MailSettings,
        creds: &'a MailLogin,
        refs: &'a [ImapMessageFetchRef],
        max_message_bytes: usize,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<Vec<FetchedSingleMessage>, ConnectorError>> {
        Box::pin(async move {
            let mut out = Vec::with_capacity(refs.len());
            let mut total_bytes: usize = 0;
            for r in refs {
                let msg = self
                    .fetch_single_message(cfg, creds, r, max_message_bytes, allowed_private_hosts)
                    .await?;
                total_bytes = total_bytes.saturating_add(msg.raw_rfc822.len());
                if total_bytes > MAX_FOLDER_PASS_BYTES {
                    return Err(ConnectorError::TooLarge(format!(
                        "Combined email thread size exceeds maximum allowed budget ({MAX_FOLDER_PASS_BYTES} bytes)."
                    )));
                }
                out.push(msg);
            }
            Ok(out)
        })
    }

    /// The mails of one conversation in the folders where they usually are, in one session and only for reading. Fails
    /// if `time` is over before it finds `mail` itself, and else returns what it has by then.
    fn find_conversation<'a>(
        &'a self,
        _cfg: &'a MailSettings,
        _creds: &'a MailLogin,
        _mail: &'a ImapMessageFetchRef,
        _max_message_bytes: usize,
        _time: Duration,
        _allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<FoundConversation, ConnectorError>> {
        Box::pin(async {
            Err(ConnectorError::Other(anyhow::anyhow!(
                "find_conversation is not implemented for this ImapTransport"
            )))
        })
    }

    /// Only reads.
    fn find_drafts<'a>(
        &'a self,
        _cfg: &'a MailSettings,
        _creds: &'a MailLogin,
        _answers: Option<&'a ImapMessageFetchRef>,
        _max_message_bytes: usize,
        _deadline: TokioInstant,
        _allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<DraftPlace, ConnectorError>> {
        Box::pin(async {
            Err(ConnectorError::Other(anyhow::anyhow!(
                "find_drafts is not implemented for this ImapTransport"
            )))
        })
    }

    /// Saves it at most once.
    fn save_draft<'a>(
        &'a self,
        _cfg: &'a MailSettings,
        _creds: &'a MailLogin,
        _folder: &'a ImapFolder,
        _raw: &'a [u8],
        _deadline: TokioInstant,
        _allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, SavedDraft> {
        Box::pin(async {
            SavedDraft::Failed(ConnectorError::Other(anyhow::anyhow!(
                "save_draft is not implemented for this ImapTransport"
            )))
        })
    }

    /// Only reads. One result for each mail, in the same order.
    fn find_to_move<'a>(
        &'a self,
        _cfg: &'a MailSettings,
        _creds: &'a MailLogin,
        _request: &'a FindToMove<'a>,
        _allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<Vec<Result<MovableMail, ConnectorError>>, ConnectorError>> {
        Box::pin(async {
            Err(ConnectorError::Other(anyhow::anyhow!(
                "find_to_move is not implemented for this ImapTransport"
            )))
        })
    }

    /// Changes the mailbox. One result for each mail, in the same order.
    fn move_mails<'a>(
        &'a self,
        _cfg: &'a MailSettings,
        _creds: &'a MailLogin,
        moves: &'a [MailMove],
        _deadline: TokioInstant,
        _allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Vec<MailMoved>> {
        Box::pin(async { moves.iter().map(|_| not_tried()).collect() })
    }
}

/// Production IMAPS / STARTTLS client using `async-imap` + `tokio-rustls` + `webpki-roots`.
#[derive(Debug, Default)]
pub struct LiveImapTransport;

impl ImapTransport for LiveImapTransport {
    fn test_and_list_folders<'a>(
        &'a self,
        cfg: &'a MailSettings,
        creds: &'a MailLogin,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<Vec<String>, ConnectorError>> {
        Box::pin(async move {
            let mut session = connect_and_login(cfg, creds, allowed_private_hosts)
                .await
                .map_err(ConnectorError::Unavailable)?;
            let names: Vec<async_imap::types::Name> = timeout(IMAP_OP_TIMEOUT, async {
                let mut list_stream = session
                    .list(Some(""), Some("*"))
                    .await
                    .map_err(without_answer("LIST"))
                    .context("IMAP LIST failed")?;
                let mut collected = Vec::new();
                while let Some(name) = list_stream
                    .try_next()
                    .await
                    .map_err(without_answer("LIST"))
                    .context("failed reading IMAP folder list")?
                {
                    if collected.len() >= MAX_LIST_FOLDERS {
                        tracing::warn!(
                            host = %cfg.host,
                            limit = MAX_LIST_FOLDERS,
                            "IMAP LIST exceeded folder cap; truncating remaining folders"
                        );
                        break;
                    }
                    collected.push(name);
                }
                Ok::<_, anyhow::Error>(collected)
            })
            .await
            .map_err(|elapsed| {
                failure(
                    Reason::TimedOut,
                    anyhow::Error::from(elapsed).context("IMAP LIST timed out"),
                )
            })
            .and_then(|names| names.map_err(|error| failure(Reason::Other, error)))
            .map_err(ConnectorError::Unavailable)?;

            logout_best_effort(&mut session).await;

            let mut folders: Vec<String> =
                names.into_iter().map(|n| n.name().to_string()).collect();
            folders.sort();
            folders.dedup();
            Ok(folders)
        })
    }

    fn fetch_folder<'a>(
        &'a self,
        cfg: &'a MailSettings,
        creds: &'a MailLogin,
        folder: &'a ImapFolder,
        cursor: Option<&'a ImapCursor>,
        max_message_bytes: usize,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<FolderFetchResult, ConnectorError>> {
        Box::pin(async move {
            let session_deadline = TokioInstant::now() + IMAP_SESSION_TIMEOUT;
            Ok(timeout_at(session_deadline, async move {
                let mut session = connect_and_login(cfg, creds, allowed_private_hosts).await?;
                fetch_folder_on_session(
                    &mut session,
                    cfg,
                    folder,
                    cursor,
                    max_message_bytes,
                    session_deadline,
                )
                .await
            })
            .await
            .map_err(|_elapsed| {
                anyhow::anyhow!(
                    "IMAP folder sync session for {:?} exceeded {}s deadline",
                    folder.as_str(),
                    IMAP_SESSION_TIMEOUT.as_secs()
                )
            })??)
        })
    }

    fn search_messages<'a>(
        &'a self,
        cfg: &'a MailSettings,
        creds: &'a MailLogin,
        req: &'a ImapSearchRequest,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<ImapSearchResult, ConnectorError>> {
        Box::pin(async move {
            let folder = match &req.folder {
                Some(folder) => folder.clone(),
                None => ImapFolder::parse_or_inbox("").map_err(ValidationError::from)?,
            };
            let limit = if req.limit == 0 {
                DEFAULT_SEARCH_LIMIT
            } else {
                req.limit.clamp(1, MAX_SEARCH_LIMIT)
            };
            // Pre-validate search criteria before opening any network connection.
            let has_non_ascii = request_has_non_ascii_term(req)?;
            if !has_non_ascii {
                let _ = build_imap_search_query(req, false)?;
            }

            let mut session = connect_and_login_app(cfg, creds, allowed_private_hosts).await?;

            let supports_utf8_literal = if has_non_ascii {
                let caps = timeout(IMAP_OP_TIMEOUT, session.capabilities())
                    .await
                    .map_err(|_elapsed| {
                        ConnectorError::unavailable(Reason::TimedOut, "IMAP CAPABILITY timed out.")
                    })?
                    .map_err(|e| {
                        ConnectorError::unavailable(
                            Reason::Other,
                            format!(
                                "IMAP CAPABILITY failed: {}",
                                without_answer("CAPABILITY")(e)
                            ),
                        )
                    })?;
                caps.has_str("LITERAL+") || caps.has_str("LITERAL-")
            } else {
                false
            };

            let search_query = build_imap_search_query(req, supports_utf8_literal)?;

            // Read-only EXAMINE: never mutates \Seen flags in the user's mailbox.
            let session_deadline = TokioInstant::now() + IMAP_SESSION_TIMEOUT;
            let mailbox = examine_folder_app(&mut session, &folder, session_deadline).await?;

            let uidvalidity = mailbox.uid_validity.and_then(ImapUidValidity::new);
            if mailbox.exists == 0 {
                logout_best_effort(&mut session).await;
                return Ok(ImapSearchResult {
                    folder,
                    uidvalidity,
                    total_matches: 0,
                    messages: Vec::new(),
                });
            }

            let uid_set = timeout(IMAP_OP_TIMEOUT, session.uid_search(&search_query))
                .await
                .map_err(|_elapsed| {
                    ConnectorError::unavailable(Reason::TimedOut, "IMAP UID SEARCH timed out.")
                })?
                .map_err(|e| {
                    ConnectorError::unavailable(
                        Reason::Other,
                        format!("IMAP UID SEARCH failed: {}", without_answer("SEARCH")(e)),
                    )
                })?;

            let mut matched_uids: Vec<ImapUid> =
                uid_set.into_iter().filter_map(ImapUid::new).collect();
            matched_uids.retain(|uid| req.before_uid.is_none_or(|before| *uid < before));
            matched_uids.sort_unstable();
            matched_uids.reverse();
            let total_matches = matched_uids.len();
            matched_uids.truncate(limit);

            if matched_uids.is_empty() {
                logout_best_effort(&mut session).await;
                return Ok(ImapSearchResult {
                    folder,
                    uidvalidity,
                    total_matches: 0,
                    messages: Vec::new(),
                });
            }

            let seq_set = format_uid_seq_set(&matched_uids);
            let max_responses = matched_uids.len().saturating_mul(2).saturating_add(16);

            let fetches = uid_fetch_bounded_app(
                &mut session,
                &seq_set,
                SEARCH_FIELDS,
                matched_uids.len(),
                max_responses,
                "IMAP header fetch",
                session_deadline,
            )
            .await?;

            logout_best_effort(&mut session).await;

            Ok(ImapSearchResult {
                folder,
                uidvalidity,
                total_matches,
                messages: search_hits(&fetches, &matched_uids),
            })
        })
    }

    fn fetch_single_message<'a>(
        &'a self,
        cfg: &'a MailSettings,
        creds: &'a MailLogin,
        message: &'a ImapMessageFetchRef,
        max_message_bytes: usize,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<FetchedSingleMessage, ConnectorError>> {
        Box::pin(async move {
            let uid = message.uid;
            let mut fetched = fetch_messages_by_uid_inner(
                cfg,
                creds,
                std::slice::from_ref(message),
                max_message_bytes,
                allowed_private_hosts,
                false,
            )
            .await?;
            fetched.pop().ok_or_else(|| {
                tracing::info!(%uid, "the mail server did not send the text of a mail");
                ConnectorError::NotFound
            })
        })
    }

    fn fetch_messages_by_uid<'a>(
        &'a self,
        cfg: &'a MailSettings,
        creds: &'a MailLogin,
        refs: &'a [ImapMessageFetchRef],
        max_message_bytes: usize,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<Vec<FetchedSingleMessage>, ConnectorError>> {
        Box::pin(async move {
            fetch_messages_by_uid_inner(
                cfg,
                creds,
                refs,
                max_message_bytes,
                allowed_private_hosts,
                true,
            )
            .await
        })
    }

    fn find_conversation<'a>(
        &'a self,
        cfg: &'a MailSettings,
        creds: &'a MailLogin,
        mail: &'a ImapMessageFetchRef,
        max_message_bytes: usize,
        time: Duration,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<FoundConversation, ConnectorError>> {
        Box::pin(async move {
            let deadline = TokioInstant::now() + time;
            let mut session = connect_before(deadline, cfg, creds, allowed_private_hosts).await?;
            let request = ConversationRequest {
                mail,
                folders: &cfg.folders,
                max_message_bytes,
                deadline,
            };
            find_conversation(&mut session, &request).await
        })
    }

    fn find_drafts<'a>(
        &'a self,
        cfg: &'a MailSettings,
        creds: &'a MailLogin,
        answers: Option<&'a ImapMessageFetchRef>,
        max_message_bytes: usize,
        deadline: TokioInstant,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<DraftPlace, ConnectorError>> {
        Box::pin(async move {
            let mut session = connect_before(deadline, cfg, creds, allowed_private_hosts).await?;
            find_drafts(&mut session, answers, max_message_bytes, deadline).await
        })
    }

    fn save_draft<'a>(
        &'a self,
        cfg: &'a MailSettings,
        creds: &'a MailLogin,
        folder: &'a ImapFolder,
        raw: &'a [u8],
        deadline: TokioInstant,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, SavedDraft> {
        Box::pin(async move {
            match connect_before(deadline, cfg, creds, allowed_private_hosts).await {
                Ok(mut session) => save_draft(&mut session, folder, raw, deadline).await,
                Err(error) => SavedDraft::Failed(error),
            }
        })
    }

    fn find_to_move<'a>(
        &'a self,
        cfg: &'a MailSettings,
        creds: &'a MailLogin,
        request: &'a FindToMove<'a>,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<Vec<Result<MovableMail, ConnectorError>>, ConnectorError>> {
        Box::pin(async move {
            let mut session =
                connect_before(request.deadline, cfg, creds, allowed_private_hosts).await?;
            find_to_move(&mut session, request).await
        })
    }

    fn move_mails<'a>(
        &'a self,
        cfg: &'a MailSettings,
        creds: &'a MailLogin,
        moves: &'a [MailMove],
        deadline: TokioInstant,
        allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Vec<MailMoved>> {
        Box::pin(async move {
            match connect_before(deadline, cfg, creds, allowed_private_hosts).await {
                Ok(mut session) => move_mails(&mut session, moves, deadline).await,
                Err(error) => {
                    tracing::warn!(%error, "a mailbox could not be opened to move mails");
                    moves.iter().map(|_| not_tried()).collect()
                }
            }
        })
    }
}

async fn connect_before(
    deadline: TokioInstant,
    cfg: &MailSettings,
    creds: &MailLogin,
    allowed_private_hosts: &[Host],
) -> Result<ImapSession, ConnectorError> {
    let connect = connect_and_login_app(cfg, creds, allowed_private_hosts);
    timeout_at(deadline, connect).await.map_err(|_elapsed| {
        ConnectorError::unavailable(Reason::TimedOut, "The mailbox did not answer in time.")
    })?
}

pub(crate) const SEARCH_FIELDS: &str = "(UID FLAGS RFC822.SIZE BODY.PEEK[HEADER])";

/// Newest first. A response with only flags can come before the one with the header.
fn search_hits(fetches: &[async_imap::types::Fetch], wanted: &[ImapUid]) -> Vec<ImapSearchHit> {
    let mut seen_uids = HashSet::with_capacity(wanted.len());
    let mut hits: Vec<ImapSearchHit> = fetches
        .iter()
        .filter_map(|f| {
            let uid = f.uid.and_then(ImapUid::new)?;
            let raw_headers = f.header()?;
            if !wanted.contains(&uid) || !seen_uids.insert(uid) {
                return None;
            }
            let is_seen = f
                .flags()
                .any(|fl| matches!(fl, async_imap::types::Flag::Seen));
            Some(ImapSearchHit {
                uid,
                raw_headers: raw_headers.to_vec(),
                size_bytes: f.size.unwrap_or(0),
                unseen: !is_seen,
            })
        })
        .collect();
    hits.sort_by_key(|hit| std::cmp::Reverse(hit.uid));
    hits
}

pub(crate) fn format_uid_seq_set(uids: &[ImapUid]) -> String {
    uids.iter()
        .map(ImapUid::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn effective_op_deadline(op_timeout: Duration, session_deadline: TokioInstant) -> TokioInstant {
    (TokioInstant::now() + op_timeout).min(session_deadline)
}

pub(crate) async fn logout_best_effort<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
) {
    match timeout(Duration::from_secs(5), session.logout()).await {
        Ok(Ok(_)) => {}
        Ok(Err(_err)) => tracing::debug!("IMAP logout failed"),
        Err(_elapsed) => tracing::debug!("IMAP logout timed out"),
    }
}

async fn connect_and_login_app(
    cfg: &MailSettings,
    creds: &MailLogin,
    allowed_private_hosts: &[Host],
) -> Result<ImapSession, ConnectorError> {
    connect_and_login(cfg, creds, allowed_private_hosts)
        .await
        .map_err(|e| ConnectorError::unavailable(e.reason, format!("IMAP connection failed: {e}")))
}

async fn examine_folder_app<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    folder: &ImapFolder,
    session_deadline: TokioInstant,
) -> Result<async_imap::types::Mailbox, ConnectorError> {
    if TokioInstant::now() >= session_deadline {
        return Err(ConnectorError::unavailable(
            Reason::TimedOut,
            "IMAP session exceeded overall deadline.",
        ));
    }
    match timeout_at(
        effective_op_deadline(IMAP_OP_TIMEOUT, session_deadline),
        session.examine(folder.as_str()),
    )
    .await
    {
        Ok(Ok(mb)) => Ok(mb),
        Ok(Err(e)) => {
            logout_best_effort(session).await;
            Err(ConnectorError::Refused(format!(
                "Unable to open IMAP folder {:?}: {}",
                folder.as_str(),
                without_answer("EXAMINE")(e)
            )))
        }
        Err(_) => {
            if TokioInstant::now() >= session_deadline {
                return Err(ConnectorError::unavailable(
                    Reason::TimedOut,
                    "IMAP session exceeded overall deadline.",
                ));
            }
            logout_best_effort(session).await;
            Err(ConnectorError::unavailable(
                Reason::TimedOut,
                format!("IMAP EXAMINE {:?} timed out.", folder.as_str()),
            ))
        }
    }
}

async fn collect_uid_fetch_stream<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    seq_set: &str,
    query: &str,
    capacity: usize,
    max_responses: usize,
    op_label: &str,
) -> Result<Vec<async_imap::types::Fetch>> {
    let mut stream = session
        .uid_fetch(seq_set, query)
        .await
        .map_err(without_answer("FETCH"))
        .with_context(|| format!("{op_label} failed"))?;
    let mut collected = Vec::with_capacity(capacity);
    while let Some(item) = stream
        .try_next()
        .await
        .map_err(without_answer("FETCH"))
        .with_context(|| format!("failed reading {op_label} response"))?
    {
        if collected.len() >= max_responses {
            anyhow::bail!("{op_label} returned excessive responses (>{max_responses})");
        }
        collected.push(item);
    }
    Ok(collected)
}

pub(crate) async fn uid_fetch_bounded<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    seq_set: &str,
    query: &str,
    capacity: usize,
    max_responses: usize,
    op_label: &str,
    session_deadline: TokioInstant,
) -> Result<Vec<async_imap::types::Fetch>> {
    if TokioInstant::now() >= session_deadline {
        anyhow::bail!("IMAP session exceeded overall deadline during {op_label}");
    }
    timeout_at(
        effective_op_deadline(IMAP_OP_TIMEOUT, session_deadline),
        collect_uid_fetch_stream(session, seq_set, query, capacity, max_responses, op_label),
    )
    .await
    .map_err(|_elapsed| {
        if TokioInstant::now() >= session_deadline {
            anyhow::anyhow!("IMAP session exceeded overall deadline during {op_label}")
        } else {
            anyhow::anyhow!("{op_label} timed out")
        }
    })?
}

async fn uid_fetch_bounded_app<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    seq_set: &str,
    query: &str,
    capacity: usize,
    max_responses: usize,
    op_label: &str,
    session_deadline: TokioInstant,
) -> Result<Vec<async_imap::types::Fetch>, ConnectorError> {
    if TokioInstant::now() >= session_deadline {
        return Err(ConnectorError::unavailable(
            Reason::TimedOut,
            "IMAP session exceeded overall deadline.",
        ));
    }
    match timeout_at(
        effective_op_deadline(IMAP_OP_TIMEOUT, session_deadline),
        collect_uid_fetch_stream(session, seq_set, query, capacity, max_responses, op_label),
    )
    .await
    {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => {
            logout_best_effort(session).await;
            Err(ConnectorError::unavailable(
                Reason::Other,
                format!("{op_label} failed: {e}"),
            ))
        }
        Err(_) => {
            if TokioInstant::now() >= session_deadline {
                return Err(ConnectorError::unavailable(
                    Reason::TimedOut,
                    "IMAP session exceeded overall deadline.",
                ));
            }
            logout_best_effort(session).await;
            Err(ConnectorError::unavailable(
                Reason::TimedOut,
                format!("{op_label} timed out."),
            ))
        }
    }
}

pub(crate) async fn fetch_folder_on_session<
    S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug,
>(
    session: &mut async_imap::Session<S>,
    cfg: &MailSettings,
    folder: &ImapFolder,
    cursor: Option<&ImapCursor>,
    max_message_bytes: usize,
    session_deadline: TokioInstant,
) -> Result<FolderFetchResult> {
    let folder_name = folder.as_str();
    timeout_at(session_deadline, async move {
        // EXAMINE opens the mailbox read-only so we NEVER mutate \Seen flags in the user's inbox.
        let mailbox = timeout_at(
            effective_op_deadline(IMAP_OP_TIMEOUT, session_deadline),
            session.examine(folder_name),
        )
        .await
        .with_context(|| format!("IMAP EXAMINE {folder_name:?} timed out"))?
        .map_err(without_answer("EXAMINE"))
        .with_context(|| format!("IMAP EXAMINE {folder_name:?} failed"))?;

        let uidvalidity = mailbox.uid_validity.and_then(ImapUidValidity::new);
        let same_validity =
            cursor.is_some_and(|c| c.uidvalidity == uidvalidity && uidvalidity.is_some());
        let prev_last_uid = if same_validity {
            cursor.and_then(|c| c.last_uid)
        } else {
            None
        };

        if mailbox.exists == 0 {
            logout_best_effort(session).await;
            return Ok(FolderFetchResult {
                uidvalidity,
                highest_seen_uid: prev_last_uid,
                messages: Vec::new(),
                skipped_oversized: 0,
            });
        }

        let search_query = if same_validity
            && let Some(prev) = prev_last_uid
        {
            let start = prev.get().saturating_add(1);
            format!("UID {start}:*")
        } else {
            "ALL".to_string()
        };

        let uid_set = timeout_at(
            effective_op_deadline(IMAP_OP_TIMEOUT, session_deadline),
            session.uid_search(&search_query),
        )
        .await
        .with_context(|| format!("IMAP UID SEARCH in {folder_name:?} timed out"))?
        .map_err(without_answer("SEARCH"))
        .with_context(|| format!("IMAP UID SEARCH in {folder_name:?} failed"))?;

        let uids = select_uids_for_pass(
            uid_set,
            same_validity,
            prev_last_uid,
            cfg.max_initial_messages as usize,
        );

        let mut highest_seen_uid = prev_last_uid;
        let mut messages = Vec::new();
        let mut skipped_oversized = 0u32;
        let mut accumulated_bytes: usize = 0;
        // First failure of the pass. Messages gathered before it are still returned.
        let mut failure = None;

        'pass: for chunk in uids.chunks(IMAP_FETCH_BATCH_SIZE) {
            let max_responses_per_batch = chunk.len().saturating_mul(2).saturating_add(16);

            // 1. Check RFC822.SIZE first so oversized messages are skipped without buffering them.
            let size_fetches = match uid_fetch_bounded(
                session,
                &format_uid_seq_set(chunk),
                "(UID RFC822.SIZE)",
                chunk.len(),
                max_responses_per_batch,
                &format!("IMAP size check in {folder_name:?}"),
                session_deadline,
            )
            .await
            {
                Ok(fetches) => fetches,
                Err(err) => {
                    failure = Some(err);
                    break;
                }
            };

            let mut sized: Vec<(ImapUid, usize)> = size_fetches
                .iter()
                .filter_map(|f| Some((ImapUid::new(f.uid?)?, f.size? as usize)))
                .filter(|(uid, _)| chunk.binary_search(uid).is_ok())
                .collect();
            sized.sort_by_key(|&(uid, _)| uid);
            sized.dedup_by_key(|&mut (uid, _)| uid);

            if sized.is_empty() {
                failure = Some(anyhow::anyhow!(
                    "IMAP RFC822.SIZE in {folder_name:?} returned no responses for {} requested UID(s)",
                    chunk.len()
                ));
                break;
            }

            // 2. Fetch full RFC822 bytes with BODY.PEEK[] (non-mutating, bounded), one UID per
            // command in ascending order, so a failure never discards the messages before it.
            for (uid, size) in sized {
                if size > max_message_bytes {
                    skipped_oversized = skipped_oversized.saturating_add(1);
                    highest_seen_uid = highest_seen_uid.max(Some(uid));
                    continue;
                }
                if !messages.is_empty()
                    && accumulated_bytes.saturating_add(size) > MAX_FOLDER_PASS_BYTES
                {
                    tracing::warn!(
                        host = %cfg.host,
                        folder = %folder,
                        accumulated_bytes,
                        "IMAP folder pass reached cumulative byte cap; deferring remaining UIDs to next tick"
                    );
                    break 'pass;
                }
                let body_fetches = match uid_fetch_bounded(
                    session,
                    &uid.to_string(),
                    "(UID BODY.PEEK[])",
                    1,
                    max_responses_per_batch,
                    &format!("IMAP BODY.PEEK[] fetch of UID {uid} in {folder_name:?}"),
                    session_deadline,
                )
                .await
                {
                    Ok(fetches) => fetches,
                    Err(err) => {
                        failure = Some(err);
                        break 'pass;
                    }
                };
                // A flags-only response for the same UID may arrive before the one with the body.
                let Some(body) = body_fetches
                    .iter()
                    .filter(|f| f.uid == Some(uid.get()))
                    .find_map(|f| f.body())
                else {
                    failure = Some(anyhow::anyhow!(
                        "IMAP BODY.PEEK[] in {folder_name:?} returned no body for UID {uid}"
                    ));
                    break 'pass;
                };
                highest_seen_uid = highest_seen_uid.max(Some(uid));
                if body.len() > max_message_bytes {
                    skipped_oversized = skipped_oversized.saturating_add(1);
                    continue;
                }
                accumulated_bytes = accumulated_bytes.saturating_add(body.len());
                messages.push(FetchedMessage {
                    uid,
                    raw_rfc822: body.to_vec(),
                });
            }
        }

        match failure {
            Some(err) if messages.is_empty() => return Err(err),
            // Return without another await (no LOGOUT): the session deadline may have expired
            // with the failure, and the timeouts wrapping this pass expire at the same instant.
            Some(err) => tracing::warn!(
                host = %cfg.host,
                folder = %folder,
                error = %format!("{err:#}"),
                "IMAP folder pass stopped early; continuing next tick"
            ),
            None => logout_best_effort(session).await,
        }

        Ok(FolderFetchResult {
            uidvalidity,
            highest_seen_uid,
            messages,
            skipped_oversized,
        })
    })
    .await
    .map_err(|_elapsed| anyhow::anyhow!("IMAP folder sync session for {folder_name:?} exceeded overall deadline"))?
}

async fn fetch_messages_by_uid_inner(
    cfg: &MailSettings,
    creds: &MailLogin,
    refs: &[ImapMessageFetchRef],
    max_message_bytes: usize,
    allowed_private_hosts: &[Host],
    enforce_batch_budget: bool,
) -> Result<Vec<FetchedSingleMessage>, ConnectorError> {
    if refs.is_empty() {
        return Ok(Vec::new());
    }

    // Preserve first-seen order within each mailbox and validity period.
    let mut groups: Vec<(ImapFolder, ImapUidValidity, Vec<ImapUid>)> = Vec::new();
    refs.iter().for_each(|message| {
        if let Some((_, _, uids)) = groups
            .iter_mut()
            .find(|(f, uv, _)| f == &message.folder && *uv == message.uidvalidity)
        {
            if !uids.contains(&message.uid) {
                uids.push(message.uid);
            }
        } else {
            groups.push((
                message.folder.clone(),
                message.uidvalidity,
                vec![message.uid],
            ));
        }
    });

    let session_deadline = TokioInstant::now() + IMAP_SESSION_TIMEOUT;
    let initial_capacity = refs.len();
    timeout_at(session_deadline, async move {
        let mut session = connect_and_login_app(cfg, creds, allowed_private_hosts).await?;
        fetch_messages_by_uid_on_session(
            &mut session,
            groups,
            max_message_bytes,
            enforce_batch_budget,
            initial_capacity,
            session_deadline,
        )
        .await
    })
    .await
    .map_err(|_elapsed| {
        ConnectorError::unavailable(
            Reason::TimedOut,
            format!(
                "IMAP message fetch session exceeded {}s deadline.",
                IMAP_SESSION_TIMEOUT.as_secs()
            ),
        )
    })?
}

async fn fetch_messages_by_uid_on_session<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    groups: Vec<(ImapFolder, ImapUidValidity, Vec<ImapUid>)>,
    max_message_bytes: usize,
    enforce_batch_budget: bool,
    initial_capacity: usize,
    session_deadline: TokioInstant,
) -> Result<Vec<FetchedSingleMessage>, ConnectorError> {
    timeout_at(session_deadline, async move {
        let mut results = Vec::with_capacity(initial_capacity);
        let mut total_bytes: usize = 0;

        for (folder, expected_uidvalidity, uids) in groups {
            let mailbox = examine_folder_app(session, &folder, session_deadline).await?;

            let actual_uidvalidity = mailbox.uid_validity.and_then(ImapUidValidity::new);
            if let Err(err) = verify_uidvalidity(&folder, expected_uidvalidity, actual_uidvalidity)
            {
                logout_best_effort(session).await;
                return Err(err);
            }

            for chunk in uids.chunks(IMAP_FETCH_BATCH_SIZE) {
                if TokioInstant::now() >= session_deadline {
                    return Err(ConnectorError::unavailable(
            Reason::TimedOut,
            "IMAP message fetch session exceeded overall deadline.",
        ));
                }
                let seq_set = format_uid_seq_set(chunk);
                let wanted: HashSet<ImapUid> = chunk.iter().copied().collect();
                let max_responses = chunk.len().saturating_mul(2).saturating_add(16);

                // 1. Check RFC822.SIZE before buffering message bodies.
                let size_fetches = uid_fetch_bounded_app(
                    session,
                    &seq_set,
                    "(UID RFC822.SIZE)",
                    chunk.len(),
                    max_responses,
                    "IMAP size check",
                    session_deadline,
                )
                .await?;

                let mut seen_sizes = HashSet::with_capacity(chunk.len());
                for f in size_fetches {
                    let Some(uid) = f.uid.and_then(ImapUid::new) else {
                        continue;
                    };
                    let Some(size) = f.size else { continue };
                    if !wanted.contains(&uid) || !seen_sizes.insert(uid) {
                        continue;
                    }
                    if (size as usize) > max_message_bytes {
                        logout_best_effort(session).await;
                        return Err(ConnectorError::TooLarge(format!(
                            "Email UID {uid} ({size} bytes) exceeds maximum allowed message size ({max_message_bytes} bytes)."
                        )));
                    }
                }
                for &uid in chunk {
                    if !seen_sizes.contains(&uid) {
                        logout_best_effort(session).await;
                        return Err(ConnectorError::NotFound);
                    }
                }

                // 2. Fetch full RFC 5322 bytes with BODY.PEEK[] (non-mutating).
                let body_fetches = uid_fetch_bounded_app(
                    session,
                    &seq_set,
                    "(UID BODY.PEEK[])",
                    chunk.len(),
                    max_responses,
                    "IMAP message fetch",
                    session_deadline,
                )
                .await?;

                let mut seen_bodies = HashSet::with_capacity(chunk.len());
                for f in body_fetches {
                    let Some(uid) = f.uid.and_then(ImapUid::new) else {
                        continue;
                    };
                    // A response with only flags can come before the one with the body.
                    let Some(body) = f.body() else { continue };
                    if !wanted.contains(&uid) || !seen_bodies.insert(uid) {
                        continue;
                    }
                    if body.len() > max_message_bytes {
                        logout_best_effort(session).await;
                        return Err(ConnectorError::TooLarge(format!(
                            "Email UID {uid} ({} bytes) exceeds maximum allowed message size ({max_message_bytes} bytes).",
                            body.len()
                        )));
                    }
                    if enforce_batch_budget {
                        total_bytes = total_bytes.saturating_add(body.len());
                        if total_bytes > MAX_FOLDER_PASS_BYTES {
                            logout_best_effort(session).await;
                            return Err(ConnectorError::TooLarge(format!(
                                "Combined email thread size exceeds maximum allowed budget ({MAX_FOLDER_PASS_BYTES} bytes)."
                            )));
                        }
                    }
                    let raw = body.to_vec();
                    let size_bytes = raw.len();
                    results.push(FetchedSingleMessage {
                        folder: folder.clone(),
                        uid,
                        uidvalidity: expected_uidvalidity,
                        size_bytes,
                        raw_rfc822: raw,
                    });
                }
                for &uid in chunk {
                    if !seen_bodies.contains(&uid) {
                        logout_best_effort(session).await;
                        tracing::info!(%uid, "the mail server did not send the text of a mail");
                        return Err(ConnectorError::NotFound);
                    }
                }
            }
        }

        logout_best_effort(session).await;
        Ok(results)
    })
    .await
    .map_err(|_elapsed| {
        ConnectorError::unavailable(
            Reason::TimedOut,
            "IMAP message fetch session exceeded overall deadline.",
        )
    })?
}

/// Verify that a mailbox's `UIDVALIDITY` matches the expected value from a search.
/// Returns `ConnectorError::Changed` on mismatch or missing server `UIDVALIDITY`.
pub(crate) fn verify_uidvalidity(
    folder: &ImapFolder,
    expected: ImapUidValidity,
    actual: Option<ImapUidValidity>,
) -> Result<(), ConnectorError> {
    if actual != Some(expected) {
        let actual_raw = actual.map_or(0, ImapUidValidity::get);
        return Err(ConnectorError::Changed(format!(
            "Mailbox UIDVALIDITY changed for {:?} (expected {expected}, got {actual_raw}); search again.",
            folder.as_str()
        )));
    }
    Ok(())
}

/// Format a `Date` as RFC 3501 `date-text` (`DD-Mon-YYYY`, locale-independent English months).
pub fn format_imap_date(date: Date) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mon = MONTHS[usize::from(date.month().unsigned_abs() - 1).min(11)];
    format!("{:02}-{mon}-{:04}", date.day(), date.year())
}

fn validate_search_term<'a>(label: &str, raw: &'a str) -> Result<Option<&'a str>, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_SEARCH_TERM_CHARS {
        return Err(ConnectorError::Invalid(format!(
            "IMAP search {label} exceeds maximum length of {MAX_SEARCH_TERM_CHARS} characters."
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ConnectorError::Invalid(format!(
            "IMAP search {label} must not contain CR, LF, NUL, or control characters."
        )));
    }
    Ok(Some(trimmed))
}

fn request_has_non_ascii_term(req: &ImapSearchRequest) -> Result<bool, ConnectorError> {
    [
        ("query", req.query.as_deref()),
        ("from", req.from.as_deref()),
    ]
    .into_iter()
    .find_map(|(label, opt)| match validate_search_term(label, opt?) {
        Ok(Some(term)) if !term.is_ascii() => Some(Ok(true)),
        Ok(_) => None,
        Err(err) => Some(Err(err)),
    })
    .unwrap_or(Ok(false))
}

pub(crate) fn encode_imap_search_string(
    term: &str,
    supports_utf8_literal: bool,
) -> Result<String, ConnectorError> {
    if term.is_ascii() {
        let mut out = String::with_capacity(term.len() + 2);
        out.push('"');
        term.chars().for_each(|ch| {
            if matches!(ch, '"' | '\\') {
                out.push('\\');
            }
            out.push(ch);
        });
        out.push('"');
        Ok(out)
    } else if supports_utf8_literal {
        // Non-synchronizing RFC 7888 literal (`LITERAL+` / `LITERAL-`, safe because control chars
        // including CR/LF/NUL were already rejected and byte length is bounded <= 2000 bytes).
        Ok(format!("{{{}+}}\r\n{term}", term.len()))
    } else {
        Err(ConnectorError::Invalid(
            "This IMAP server does not advertise UTF-8 search literals (LITERAL+); use ASCII search terms or filter by sender/date."
                .to_string(),
        ))
    }
}

/// Build an injection-proof RFC 3501 IMAP `UID SEARCH` criteria string from `ImapSearchRequest`.
/// Rejects CR, LF, NUL, and all Unicode control characters; escapes ASCII strings as quoted
/// strings and non-ASCII UTF-8 strings via `CHARSET UTF-8` + non-synchronizing literals.
pub fn build_imap_search_query(
    req: &ImapSearchRequest,
    supports_utf8_literal: bool,
) -> Result<String, ConnectorError> {
    let mut parts: Vec<String> = Vec::new();
    let mut needs_utf8_charset = false;

    [
        ("FROM", "from", req.from.as_deref()),
        ("TEXT", "query", req.query.as_deref()),
    ]
    .into_iter()
    .try_for_each(|(keyword, label, opt)| {
        if let Some(raw) = opt
            && let Some(term) = validate_search_term(label, raw)?
        {
            if !term.is_ascii() {
                needs_utf8_charset = true;
            }
            let encoded = encode_imap_search_string(term, supports_utf8_literal)?;
            parts.push(format!("{keyword} {encoded}"));
        }
        Ok::<_, ConnectorError>(())
    })?;

    if let Some(since) = req.since {
        parts.push(format!("SINCE {}", format_imap_date(since)));
    }
    if let Some(before) = req.before {
        parts.push(format!("BEFORE {}", format_imap_date(before)));
    }

    if parts.is_empty() {
        return Ok("ALL".to_string());
    }
    if needs_utf8_charset {
        Ok(format!("CHARSET UTF-8 {}", parts.join(" ")))
    } else {
        Ok(parts.join(" "))
    }
}

fn select_uids_for_pass(
    uid_iter: impl IntoIterator<Item = u32>,
    same_validity: bool,
    prev_last_uid: Option<ImapUid>,
    per_pass_cap: usize,
) -> Vec<ImapUid> {
    let cap = per_pass_cap.max(1);
    let mut uids: Vec<ImapUid> = uid_iter
        .into_iter()
        .filter_map(ImapUid::new)
        .filter(|&uid| !same_validity || Some(uid) > prev_last_uid)
        .collect();
    uids.sort_unstable();
    uids.dedup();

    if uids.len() > cap {
        if !same_validity {
            // Initial sync (or UIDVALIDITY reset): keep the newest `cap` messages.
            let keep_from = uids.len() - cap;
            uids = uids.split_off(keep_from);
        } else {
            // Incremental sync: keep the oldest `cap` messages in ascending UID order so
            // backlogs drain safely in bounded RAM across ticks without skipping middle UIDs.
            uids.truncate(cap);
        }
    }
    uids
}

fn check_imap_greeting(
    resp: Option<&async_imap::imap_proto::Response<'_>>,
    context_label: &str,
) -> Result<()> {
    let Some(parsed) = resp else {
        anyhow::bail!("{context_label}: IMAP server closed connection before greeting");
    };
    if let async_imap::imap_proto::Response::Data {
        status: async_imap::imap_proto::Status::Bye,
        outcome,
    } = parsed
    {
        let info = outcome.information.as_deref().unwrap_or("server sent BYE");
        anyhow::bail!("{context_label}: IMAP server rejected connection with BYE ({info})");
    }
    Ok(())
}

/// Byte-budgeted `AsyncRead` + `AsyncWrite` wrapper preventing a malicious or compromised
/// IMAP server from causing OOM by streaming gigabytes of unsolicited data.
#[derive(Debug)]
struct BoundedStream<S> {
    inner: S,
    bytes_read: u64,
    max_read_bytes: u64,
}

impl<S> BoundedStream<S> {
    fn new(inner: S, max_read_bytes: u64) -> Self {
        Self {
            inner,
            bytes_read: 0,
            max_read_bytes,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for BoundedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let delta = (buf.filled().len().saturating_sub(before)) as u64;
                this.bytes_read = this.bytes_read.saturating_add(delta);
                if this.bytes_read > this.max_read_bytes {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::QuotaExceeded,
                        "IMAP session exceeded maximum allowed read byte budget",
                    )));
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BoundedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

type TlsImapStream = BoundedStream<tokio_rustls::client::TlsStream<TcpStream>>;
type ImapSession = async_imap::Session<TlsImapStream>;

fn failure(reason: Reason, error: impl Into<anyhow::Error>) -> Failure {
    Failure {
        reason,
        error: error.into(),
    }
}

/// One step on the way to a session. `deadline` is the same for all of them. `reason` is for a server that answers in
/// time, but not with a yes.
async fn step<T, E: Into<anyhow::Error>>(
    deadline: TokioInstant,
    reason: Reason,
    name: &str,
    failed: String,
    work: impl Future<Output = Result<T, E>>,
) -> Result<T, Failure> {
    timeout_at(deadline, work)
        .await
        .map_err(|elapsed| {
            failure(
                Reason::TimedOut,
                anyhow::Error::from(elapsed).context(format!("{name} timed out")),
            )
        })?
        .map_err(|error| failure(reason, error.into().context(failed)))
}

async fn connect_and_login(
    cfg: &MailSettings,
    creds: &MailLogin,
    allowed_private_hosts: &[Host],
) -> Result<ImapSession, Failure> {
    let deadline = TokioInstant::now() + IMAP_CONNECT_TIMEOUT;
    let host: Host = cfg
        .host
        .parse()
        .map_err(|error| failure(Reason::Other, error))?;
    let port = Port::try_new(cfg.port).map_err(|error| failure(Reason::Other, error))?;
    let tls_connector = build_tls_connector().map_err(|error| failure(Reason::Tls, error))?;
    let server_name = ServerName::try_from(host.to_string())
        .with_context(|| format!("invalid TLS server name {host}"))
        .map_err(|error| failure(Reason::Tls, error))?;

    let tcp = connect_tcp(&host, port, allowed_private_hosts, IMAP_CONNECT_TIMEOUT)
        .await
        .map_err(|error| {
            let reason = match error {
                ConnectError::TimedOut(_) => Reason::TimedOut,
                _ => Reason::Other,
            };
            failure(reason, error)
        })?;

    let client = match cfg.tls_mode {
        ImapTlsMode::Implicit => {
            let name = format!("TLS handshake with {}", cfg.host);
            let tls_stream = step(
                deadline,
                Reason::Tls,
                &name,
                format!("{name} failed"),
                tls_connector.connect(server_name, tcp),
            )
            .await?;

            let mut client = async_imap::Client::new(BoundedStream::new(
                tls_stream,
                MAX_IMAP_SESSION_READ_BYTES,
            ));
            let name = "IMAP greeting";
            let greeting = step(
                deadline,
                Reason::Other,
                name,
                format!("{name} read failed"),
                client.read_response().map_err(without_answer("greeting")),
            )
            .await?;
            check_imap_greeting(greeting.as_ref().map(|r| r.parsed()), name)
                .map_err(|error| failure(Reason::Other, error))?;
            client
        }
        ImapTlsMode::StartTls => {
            let mut plain_client = async_imap::Client::new(BoundedStream::new(tcp, 64 * 1024));
            let name = "IMAP STARTTLS greeting";
            let greeting = step(
                deadline,
                Reason::Tls,
                name,
                format!("{name} read failed"),
                plain_client
                    .read_response()
                    .map_err(without_answer("greeting")),
            )
            .await?;
            check_imap_greeting(greeting.as_ref().map(|r| r.parsed()), name)
                .map_err(|error| failure(Reason::Tls, error))?;

            step(
                deadline,
                Reason::Tls,
                "IMAP STARTTLS command",
                "IMAP server rejected STARTTLS upgrade".into(),
                plain_client
                    .run_command_and_check_ok("STARTTLS", None)
                    .map_err(without_answer("STARTTLS")),
            )
            .await?;

            let plain_tcp = plain_client.into_inner().inner;
            let name = format!("STARTTLS handshake with {}", cfg.host);
            let tls_stream = step(
                deadline,
                Reason::Tls,
                &name,
                format!("{name} failed"),
                tls_connector.connect(server_name, plain_tcp),
            )
            .await?;

            async_imap::Client::new(BoundedStream::new(tls_stream, MAX_IMAP_SESSION_READ_BYTES))
        }
    };

    timeout_at(
        deadline,
        client.login(&creds.username, creds.password.as_ref().expose()),
    )
    .await
    .context("IMAP LOGIN timed out")
    .map_err(|error| failure(Reason::TimedOut, error))?
    .map_err(|(err, _client)| {
        failure(
            Reason::LoginRefused,
            login_refused(
                &without_answer("LOGIN")(err).to_string(),
                creds.password.as_ref().expose(),
            ),
        )
    })
}

/// People see this text, so it must not repeat the password if the server did.
fn login_refused(answer: &str, password: &str) -> anyhow::Error {
    // The command puts a backslash before quotes, and the error does it again and escapes control characters.
    let plain = |text: &str| text.replace(['\\', '"'], "");
    let (shown, escaped) = (plain(answer), password.escape_debug().to_string());
    if [password, &escaped]
        .iter()
        .any(|text| shown.contains(&plain(text)))
    {
        anyhow::anyhow!("IMAP LOGIN failed")
    } else {
        anyhow::anyhow!("IMAP LOGIN failed: {answer}")
    }
}

fn build_tls_connector() -> Result<TlsConnector> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to initialize rustls TLS protocol versions")?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    Ok(TlsConnector::from(Arc::new(tls_config)))
}

#[cfg(test)]
mod tests {
    use myctx_types::MailPassword;
    use rstest::rstest;

    use super::*;

    #[test]
    fn imap_tls_supports_hybrid_key_exchange() -> anyhow::Result<()> {
        let connector = build_tls_connector()?;
        let provider = connector.config().crypto_provider();
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|group| group.name() == rustls::NamedGroup::X25519MLKEM768)
        );
        Ok(())
    }

    /// The TLS name must not have the brackets. Nothing listens on the port, so the connection fails after that.
    #[tokio::test]
    async fn an_ipv6_host_can_have_brackets() -> anyhow::Result<()> {
        let cfg: MailSettings = serde_json::from_str(r#"{"host":"[::1]","port":1}"#)?;
        let creds = MailLogin {
            username: "alice".into(),
            password: MailPassword::new("test".into()),
        };
        let Err(err) = connect_and_login(&cfg, &creds, &["::1".parse()?]).await else {
            anyhow::bail!("nothing listens there");
        };
        assert!(
            matches!(err.error.downcast_ref(), Some(ConnectError::Tcp { .. })),
            "{err}"
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn all_steps_share_one_time_limit() -> anyhow::Result<()> {
        let start = TokioInstant::now();
        let deadline = start + IMAP_CONNECT_TIMEOUT;
        let slow = async {
            tokio::time::sleep(IMAP_CONNECT_TIMEOUT / 2).await;
            anyhow::Ok(())
        };
        let answered = step(deadline, Reason::Tls, "greeting", String::new(), slow).await;
        assert!(answered.is_ok());
        let silent = std::future::pending::<anyhow::Result<()>>();
        let Err(late) = step(deadline, Reason::Tls, "sign-in", String::new(), silent).await else {
            anyhow::bail!("nobody answers");
        };
        assert!(matches!(late.reason, Reason::TimedOut));
        assert_eq!(late.to_string(), "sign-in timed out");
        assert_eq!(start.elapsed().as_secs(), IMAP_CONNECT_TIMEOUT.as_secs());
        Ok(())
    }

    #[tokio::test]
    async fn connect_refuses_private_hosts() -> anyhow::Result<()> {
        let cfg: MailSettings = serde_json::from_str(r#"{"host":"localhost"}"#)?;
        let creds = MailLogin {
            username: "alice".into(),
            password: MailPassword::new("test".into()),
        };
        let Err(err) = connect_and_login(&cfg, &creds, &[]).await else {
            anyhow::bail!("localhost must be refused when not allowlisted");
        };
        assert!(
            err.to_string().contains("private/reserved address"),
            "{err}"
        );
        Ok(())
    }

    #[rstest]
    #[case::initial_keeps_newest_ascending(vec![10, 50, 20, 40, 30], false, 0, 3, vec![30, 40, 50])]
    #[case::incremental_keeps_oldest_after_cursor(vec![5, 10, 11, 12, 13, 14, 15], true, 10, 3, vec![11, 12, 13])]
    #[case::incremental_all_already_seen(vec![1, 5, 10], true, 10, 5, vec![])]
    #[case::empty_uid_set(vec![], false, 0, 10, vec![])]
    #[case::cap_larger_than_available(vec![9, 3, 6], false, 0, 10, vec![3, 6, 9])]
    fn select_uids_for_pass_cases(
        #[case] input: Vec<u32>,
        #[case] same_validity: bool,
        #[case] prev_last_uid: u32,
        #[case] cap: usize,
        #[case] expected: Vec<u32>,
    ) {
        let actual: Vec<u32> =
            select_uids_for_pass(input, same_validity, ImapUid::new(prev_last_uid), cap)
                .into_iter()
                .map(ImapUid::get)
                .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn check_imap_greeting_rejects_eof_and_bye_and_accepts_ok() -> anyhow::Result<()> {
        use std::borrow::Cow;

        use async_imap::imap_proto::{Outcome, Response, Status};

        assert!(check_imap_greeting(None, "IMAP greeting").is_err());

        let bye = Response::Data {
            status: Status::Bye,
            outcome: Outcome {
                code: None,
                information: Some(Cow::Borrowed("Too many connections")),
            },
        };
        let Err(err) = check_imap_greeting(Some(&bye), "IMAP greeting") else {
            anyhow::bail!("expected error on BYE greeting");
        };
        assert!(err.to_string().contains("Too many connections"));

        let ok = Response::Data {
            status: Status::Ok,
            outcome: Outcome {
                code: None,
                information: Some(Cow::Borrowed("Dovecot ready.")),
            },
        };
        assert!(check_imap_greeting(Some(&ok), "IMAP greeting").is_ok());
        Ok(())
    }

    #[test]
    fn build_imap_search_query_quotes_escapes_dates_and_blocks_injection() -> anyhow::Result<()> {
        // 1. Empty criteria -> ALL
        assert_eq!(
            build_imap_search_query(&ImapSearchRequest::default(), false)?,
            "ALL"
        );

        // 2. Full ASCII query with quotes, backslashes and dates
        let req = ImapSearchRequest {
            folder: Some(ImapFolder::try_new("INBOX")?),
            query: Some(r#"quote "here" \ slash"#.to_string()),
            from: Some("billing@irs.gov".to_string()),
            since: Some(jiff::civil::date(2026, 1, 5)),
            before: Some(jiff::civil::date(2026, 12, 31)),
            before_uid: None,
            limit: 15,
        };
        assert_eq!(
            build_imap_search_query(&req, false)?,
            r#"FROM "billing@irs.gov" TEXT "quote \"here\" \\ slash" SINCE 05-Jan-2026 BEFORE 31-Dec-2026"#
        );

        // 3. UTF-8 non-ASCII query uses CHARSET UTF-8 + LITERAL+ when supported, errors when not
        let ru_req = ImapSearchRequest {
            query: Some("налоговая".to_string()),
            ..Default::default()
        };
        let ru_query = build_imap_search_query(&ru_req, true)?;
        assert_eq!(
            ru_query,
            format!("CHARSET UTF-8 TEXT {{{}+}}\r\nналоговая", "налоговая".len())
        );
        assert!(build_imap_search_query(&ru_req, false).is_err());

        // 4. IMAP command injection attempts (CR, LF, NUL, ESC) are strictly rejected
        [
            "foo\r\nA002 DELETE INBOX",
            "foo\nLOGOUT",
            "foo\rbar",
            "foo\0bar",
            "foo\x1bbar",
        ]
        .into_iter()
        .for_each(|bad| {
            let inj = ImapSearchRequest {
                query: Some(bad.to_string()),
                ..Default::default()
            };
            assert!(
                matches!(
                    build_imap_search_query(&inj, true),
                    Err(ConnectorError::Invalid(_))
                ),
                "injection payload must be rejected: {bad:?}"
            );
        });

        // 5. Folder normalization & injection guard
        assert_eq!(ImapFolder::parse_or_inbox("")?, "INBOX");
        assert_eq!(ImapFolder::parse_or_inbox("  inbox  ")?, "INBOX");
        assert_eq!(ImapFolder::parse_or_inbox("Archive/2026")?, "Archive/2026");
        assert!(ImapFolder::parse_or_inbox("INBOX\r\nLOGOUT").is_err());
        Ok(())
    }

    #[test]
    fn verify_uidvalidity_rejects_mismatch_and_missing() -> anyhow::Result<()> {
        let inbox = ImapFolder::try_new("INBOX")?;
        let uv42 = ImapUidValidity::try_new(42)?;
        let uv99 = ImapUidValidity::try_new(99)?;
        assert!(verify_uidvalidity(&inbox, uv42, Some(uv42)).is_ok());

        let Err(mismatch) = verify_uidvalidity(&inbox, uv42, Some(uv99)) else {
            anyhow::bail!("expected error on UIDVALIDITY mismatch");
        };
        assert!(
            matches!(mismatch, ConnectorError::Changed(ref msg) if msg.contains("expected 42, got 99")),
            "expected Conflict on UIDVALIDITY mismatch, got {mismatch:?}"
        );

        let Err(missing_actual) = verify_uidvalidity(&inbox, uv42, None) else {
            anyhow::bail!("expected error on missing actual UIDVALIDITY");
        };
        assert!(matches!(missing_actual, ConnectorError::Changed(_)));
        Ok(())
    }

    async fn spawn_mock_imap_session(
        uid_count: u32,
        per_fetch_delay: Duration,
        // The BODY fetch of this UID never gets a reply.
        stall_body_uid: Option<u32>,
        // RFC822.SIZE reported for every UID instead of the real body length.
        declared_size: Option<usize>,
        // A response with only flags comes before each one with a body or header.
        flags_first: bool,
    ) -> anyhow::Result<(
        async_imap::Session<BoundedStream<tokio::io::DuplexStream>>,
        tokio::task::JoinHandle<()>,
    )> {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let server_task = tokio::spawn(async move {
            let (read_half, mut write_half) = tokio::io::split(server_io);
            let mut reader = BufReader::new(read_half);
            let body_bytes = b"Subject: Hi\r\n\r\nHello world\r\n";

            if write_half
                .write_all(b"* OK Mock tarpit IMAP ready\r\n")
                .await
                .is_err()
            {
                return;
            }
            if write_half.flush().await.is_err() {
                return;
            }

            let mut line = String::new();
            loop {
                line.clear();
                let Ok(n) = reader.read_line(&mut line).await else {
                    break;
                };
                if n == 0 {
                    break;
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                let Some((tag, rest)) = trimmed.split_once(' ') else {
                    break;
                };
                let upper = rest.to_ascii_uppercase();
                if upper.starts_with("LOGIN ") {
                    let resp = format!("{tag} OK LOGIN completed\r\n");
                    if write_half.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                } else if upper.starts_with("EXAMINE ") {
                    let resp = format!(
                        "* {uid_count} EXISTS\r\n* OK [UIDVALIDITY 42] ok\r\n{tag} OK [READ-ONLY] EXAMINE completed\r\n"
                    );
                    if write_half.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                } else if upper.starts_with("UID SEARCH ") {
                    let uids_str = (1..=uid_count)
                        .map(|u| u.to_string())
                        .collect::<Vec<_>>()
                        .join(" ");
                    let resp = format!("* SEARCH {uids_str}\r\n{tag} OK UID SEARCH completed\r\n");
                    if write_half.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                } else if upper.starts_with("UID FETCH ") {
                    if !per_fetch_delay.is_zero() {
                        tokio::time::sleep(per_fetch_delay).await;
                    }
                    let after_fetch = &rest["UID FETCH ".len()..];
                    let Some((seq_set, query)) = after_fetch.split_once(' ') else {
                        break;
                    };
                    let mut out = Vec::new();
                    let is_size = query == "(UID RFC822.SIZE)";
                    let section = if query == SEARCH_FIELDS { "HEADER" } else { "" };
                    for raw_uid in seq_set.split(',') {
                        let Ok(uid) = raw_uid.trim().parse::<u32>() else {
                            continue;
                        };
                        if is_size {
                            out.extend_from_slice(
                                format!(
                                    "* {uid} FETCH (UID {uid} RFC822.SIZE {})\r\n",
                                    declared_size.unwrap_or(body_bytes.len())
                                )
                                .as_bytes(),
                            );
                        } else {
                            if stall_body_uid == Some(uid) {
                                std::future::pending::<()>().await;
                            }
                            if flags_first {
                                out.extend_from_slice(
                                    format!("* {uid} FETCH (UID {uid} FLAGS ())\r\n").as_bytes(),
                                );
                            }
                            out.extend_from_slice(
                                format!(
                                    "* {uid} FETCH (UID {uid} BODY[{section}] {{{}}}\r\n",
                                    body_bytes.len()
                                )
                                .as_bytes(),
                            );
                            out.extend_from_slice(body_bytes);
                            out.extend_from_slice(b")\r\n");
                        }
                    }
                    out.extend_from_slice(format!("{tag} OK UID FETCH completed\r\n").as_bytes());
                    if write_half.write_all(&out).await.is_err() {
                        break;
                    }
                } else if upper.starts_with("LOGOUT") {
                    let resp = format!("* BYE\r\n{tag} OK LOGOUT completed\r\n");
                    if write_half.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                    if write_half.flush().await.is_err() {
                        return;
                    }
                    break;
                } else {
                    let resp = format!("{tag} BAD unsupported command\r\n");
                    if write_half.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                }
                if write_half.flush().await.is_err() {
                    return;
                }
            }
        });

        let mut client =
            async_imap::Client::new(BoundedStream::new(client_io, MAX_IMAP_SESSION_READ_BYTES));
        let greeting = client
            .read_response()
            .await
            .context("mock IMAP greeting failed")?;
        check_imap_greeting(greeting.as_ref().map(|r| r.parsed()), "mock IMAP greeting")?;
        let session = client
            .login("alice", "secret")
            .await
            .map_err(|(e, _)| anyhow::anyhow!("mock IMAP login failed: {e}"))?;
        Ok((session, server_task))
    }

    #[tokio::test]
    async fn imap_session_deadline_bounds_tarpit_multi_batch_fetches() -> anyhow::Result<()> {
        let cfg = mock_folder_cfg()?;
        let inbox = ImapFolder::try_new("INBOX")?;

        // 1. fetch_folder_on_session: 25 UIDs at 60ms per fetch with a 100ms session deadline
        // (size check done at 60ms, first body not before 120ms) gathers nothing and must abort
        // cleanly at the session deadline even though each fetch is far below IMAP_OP_TIMEOUT (45s).
        let (mut session, server_task) =
            spawn_mock_imap_session(25, Duration::from_millis(60), None, None, false).await?;
        let started = TokioInstant::now();
        let deadline = started + Duration::from_millis(100);
        let Err(err) =
            fetch_folder_on_session(&mut session, &cfg, &inbox, None, 1024 * 1024, deadline).await
        else {
            anyhow::bail!("tarpitting fetch_folder_on_session must fail on session deadline");
        };
        assert!(
            err.to_string().contains("deadline"),
            "expected deadline error, got: {err:#}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "fetch_folder_on_session took too long: {:?}",
            started.elapsed()
        );
        server_task.abort();

        // 2. fetch_messages_by_uid_on_session: same tarpit across 25 UIDs must return
        // BadGateway when the session deadline expires.
        let (mut session2, server_task2) =
            spawn_mock_imap_session(25, Duration::from_millis(60), None, None, false).await?;
        let started2 = TokioInstant::now();
        let deadline2 = started2 + Duration::from_millis(150);
        let uids = (1u32..=25)
            .map(ImapUid::try_new)
            .collect::<Result<Vec<_>, _>>()?;
        let groups = vec![(inbox.clone(), ImapUidValidity::try_new(42)?, uids)];
        let Err(err2) = fetch_messages_by_uid_on_session(
            &mut session2,
            groups,
            1024 * 1024,
            true,
            25,
            deadline2,
        )
        .await
        else {
            anyhow::bail!(
                "tarpitting fetch_messages_by_uid_on_session must fail on session deadline"
            );
        };
        assert!(
            matches!(err2, ConnectorError::Unavailable(ref err) if err.reason == Reason::TimedOut),
            "expected BadGateway deadline error, got: {err2:?}"
        );
        assert!(
            started2.elapsed() < Duration::from_secs(2),
            "fetch_messages_by_uid_on_session took too long: {:?}",
            started2.elapsed()
        );
        server_task2.abort();

        // 3. Fast server within the session deadline succeeds and returns all 12 messages.
        let (mut session3, server_task3) =
            spawn_mock_imap_session(12, Duration::ZERO, None, None, false).await?;
        let ok_res = fetch_folder_on_session(
            &mut session3,
            &cfg,
            &inbox,
            None,
            1024 * 1024,
            TokioInstant::now() + Duration::from_secs(5),
        )
        .await?;
        assert_eq!(ok_res.uidvalidity, ImapUidValidity::new(42));
        assert_eq!(ok_res.messages.len(), 12);
        assert_eq!(ok_res.highest_seen_uid, ImapUid::new(12));
        server_task3.abort();
        Ok(())
    }

    #[tokio::test]
    async fn a_response_with_only_flags_does_not_hide_the_message() -> anyhow::Result<()> {
        let deadline = TokioInstant::now() + Duration::from_secs(5);
        let uids = [1, 2].map(ImapUid::try_new);
        let uids = uids.into_iter().collect::<Result<Vec<_>, _>>()?;
        let (mut session, server_task) =
            spawn_mock_imap_session(2, Duration::ZERO, None, None, true).await?;
        let label = "IMAP header fetch";
        let set = format_uid_seq_set(&uids);
        let headers =
            uid_fetch_bounded_app(&mut session, &set, SEARCH_FIELDS, 2, 20, label, deadline)
                .await?;
        let hits = search_hits(&headers, &uids);
        let subject = |raw: &[u8]| myctx_email::Headers::parse(raw).subject;
        let listed: Vec<_> = hits
            .iter()
            .map(|hit| (hit.uid.get(), subject(&hit.raw_headers)))
            .collect();
        let hi = Some("Hi".to_owned());
        assert_eq!(listed, [(2, hi.clone()), (1, hi)]);

        let groups = vec![(
            ImapFolder::try_new("INBOX")?,
            ImapUidValidity::try_new(42)?,
            uids,
        )];
        let messages =
            fetch_messages_by_uid_on_session(&mut session, groups, 1024, true, 2, deadline).await?;
        assert_eq!(messages.len(), 2);
        assert!(
            messages
                .iter()
                .all(|m| m.raw_rfc822.ends_with(b"Hello world\r\n"))
        );
        server_task.abort();
        Ok(())
    }

    #[test]
    fn an_answer_with_the_password_is_left_out() {
        [
            ("no such login: alice horse battery", "horse battery"),
            (
                r#"code: None, info: Some("LOGIN \"a\\\"b\\\\c\"")"#,
                r#"a"b\c"#,
            ),
            (
                r#"code: None, info: Some("LOGIN horse\tbattery")"#,
                "horse\tbattery",
            ),
        ]
        .into_iter()
        .for_each(|(answer, password)| {
            let shown = login_refused(answer, password).to_string();
            assert_eq!(shown, "IMAP LOGIN failed", "{answer}");
        });
        assert_eq!(
            login_refused("too many tries", "horse battery").to_string(),
            "IMAP LOGIN failed: too many tries"
        );
    }

    fn mock_folder_cfg() -> anyhow::Result<MailSettings> {
        Ok(MailSettings {
            host: "imap.example.com".to_string(),
            port: 993,
            tls_mode: ImapTlsMode::Implicit,
            folders: vec![ImapFolder::try_new("INBOX")?],
            default_tags: vec!["email".to_string()],
            sender_rules: Vec::new(),
            only_matching_rules: false,
            save_attachments: false,
            max_initial_messages: 25,
            poll_interval: Duration::from_secs(900),
            sync_mode: myctx_types::SyncMode::Auto,
        })
    }

    #[tokio::test]
    async fn fetch_folder_keeps_messages_gathered_before_a_stalled_body() -> anyhow::Result<()> {
        let cfg = mock_folder_cfg()?;
        let inbox = ImapFolder::try_new("INBOX")?;

        // The server never answers the body fetch of UID 2: the pass ends at the session deadline
        // and still succeeds with UID 1, so the cursor advances to 1.
        let (mut session, server_task) =
            spawn_mock_imap_session(12, Duration::ZERO, Some(2), None, false).await?;
        let res = fetch_folder_on_session(
            &mut session,
            &cfg,
            &inbox,
            None,
            1024 * 1024,
            TokioInstant::now() + Duration::from_millis(200),
        )
        .await?;
        assert_eq!(
            res.messages.iter().map(|m| m.uid.get()).collect::<Vec<_>>(),
            vec![1]
        );
        assert_eq!(res.highest_seen_uid, ImapUid::new(1));
        server_task.abort();

        // The next pass starts at UID 2, gathers nothing and reports the failure.
        let cursor = ImapCursor {
            uidvalidity: res.uidvalidity,
            last_uid: res.highest_seen_uid,
        };
        let (mut session2, server_task2) =
            spawn_mock_imap_session(12, Duration::ZERO, Some(2), None, false).await?;
        let Err(err) = fetch_folder_on_session(
            &mut session2,
            &cfg,
            &inbox,
            Some(&cursor),
            1024 * 1024,
            TokioInstant::now() + Duration::from_millis(200),
        )
        .await
        else {
            anyhow::bail!("a pass that gathered nothing must fail");
        };
        assert!(
            format!("{err:#}").contains("deadline"),
            "expected deadline error, got: {err:#}"
        );
        server_task2.abort();
        Ok(())
    }

    #[tokio::test]
    async fn fetch_folder_defers_message_whose_declared_size_exceeds_pass_cap() -> anyhow::Result<()>
    {
        // Every message declares more than the pass cap: the first is always fetched, and the second
        // would take the pass over MAX_FOLDER_PASS_BYTES, so it is deferred without being fetched.
        let declared = MAX_FOLDER_PASS_BYTES + 1;
        let inbox = ImapFolder::try_new("INBOX")?;
        let (mut session, server_task) =
            spawn_mock_imap_session(3, Duration::ZERO, None, Some(declared), false).await?;
        let res = fetch_folder_on_session(
            &mut session,
            &mock_folder_cfg()?,
            &inbox,
            None,
            declared,
            TokioInstant::now() + Duration::from_secs(5),
        )
        .await?;
        assert_eq!(res.messages.len(), 1);
        assert_eq!(res.highest_seen_uid, ImapUid::new(1));
        assert_eq!(res.skipped_oversized, 0);
        server_task.abort();
        Ok(())
    }
}
