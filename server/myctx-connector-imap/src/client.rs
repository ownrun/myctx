//! The mailbox as the rest of the crate uses it: one call for each thing that it can do.

use std::time::Duration;

use anyhow::Context as _;
use futures_util::TryStreamExt as _;
use myctx_connector_api::{ConnectorError, Reason, SavedDraft};
use myctx_net_guard::Host;
use myctx_types::{
    BoxFuture, ImapFolder, ImapMessageFetchRef, ImapUid, ImapUidValidity, MailLogin, MailSettings,
    ValidationError,
};
use tokio::time::{Instant as TokioInstant, timeout, timeout_at};

use crate::connection::{
    connect_and_login, connect_and_login_app, connect_before, failure, logout_best_effort,
};
use crate::conversation::{ConversationRequest, FoundConversation, find_conversation};
use crate::drafts::{DraftPlace, find_drafts, save_draft};
use crate::fetch::{
    FetchedSingleMessage, IMAP_OP_TIMEOUT, IMAP_SESSION_TIMEOUT, MAX_FOLDER_PASS_BYTES,
    SEARCH_FIELDS, examine_folder_app, fetch_messages_by_uid_inner, format_uid_seq_set,
    uid_fetch_bounded_app,
};
use crate::folder_pass::{FolderFetchResult, fetch_folder_on_session};
use crate::library_error::without_answer;
use crate::moves::{
    FindToMove, MailMove, MailMoved, MovableMail, find_to_move, move_mails, not_tried,
};
use crate::search::{
    DEFAULT_SEARCH_LIMIT, ImapSearchRequest, ImapSearchResult, MAX_SEARCH_LIMIT,
    build_imap_search_query, request_has_non_ascii_term, search_hits,
};
use crate::settings::ImapCursor;

const MAX_LIST_FOLDERS: usize = 500;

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
