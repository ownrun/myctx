use std::collections::HashSet;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result};
use futures_util::TryStreamExt;
use ipnet::{Ipv4Net, Ipv6Net};
use jiff::Timestamp;
use jiff::civil::Date;
use myctx_core::error::AppError;
use myctx_core::types::BoxFuture;
use myctx_core::validated::ImapFolder;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant as TokioInstant, timeout, timeout_at};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{self, pki_types::ServerName};

use crate::crypto::ImapCredentials;
use crate::email::parse_rfc5322_header_preview;
use crate::store::{ImapCursor, ImapSourceConfig, ImapTlsMode};

/// `async-imap` logs passwords and emails at trace level, so `log/max_level_debug` compiles that out.
const _: () = assert!(!matches!(log::STATIC_MAX_LEVEL, log::LevelFilter::Trace));

const IMAP_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const IMAP_OP_TIMEOUT: Duration = Duration::from_secs(45);
pub(crate) const IMAP_SESSION_TIMEOUT: Duration = Duration::from_secs(180);
const IMAP_FETCH_BATCH_SIZE: usize = 10;
const MAX_LIST_FOLDERS: usize = 500;
const MAX_SEARCH_LIMIT: usize = 50;
const DEFAULT_SEARCH_LIMIT: usize = 15;
const MAX_SEARCH_TERM_CHARS: usize = 500;
/// Hard per-session byte budget read from an IMAP socket (prevents OOM from malicious servers).
const MAX_IMAP_SESSION_READ_BYTES: u64 = 128 * 1024 * 1024;
/// Hard cumulative raw message byte cap buffered in one folder pass (fits cleanly under 512M MemoryMax).
const MAX_FOLDER_PASS_BYTES: usize = 64 * 1024 * 1024;

/// One raw RFC 5322 email fetched from an IMAP folder.
#[derive(Debug, Clone)]
pub struct FetchedMessage {
    pub uid: u32,
    pub raw_rfc822: Vec<u8>,
}

/// Outcome of fetching incremental messages from one IMAP folder.
#[derive(Debug, Clone)]
pub struct FolderFetchResult {
    pub uidvalidity: u32,
    pub highest_seen_uid: u32,
    pub messages: Vec<FetchedMessage>,
    pub skipped_oversized: u32,
}

/// Read-only on-demand IMAP search criteria (`search_emails`).
#[derive(Debug, Clone, Default)]
pub struct ImapSearchRequest {
    /// Mailbox folder to open read-only via `EXAMINE` (defaults to `"INBOX"` when empty).
    pub folder: String,
    /// Full-text search (`IMAP TEXT`).
    pub query: Option<String>,
    /// Sender filter (`IMAP FROM`).
    pub from: Option<String>,
    /// Subject filter (`IMAP SUBJECT`).
    pub subject: Option<String>,
    /// Inclusive lower date bound (`IMAP SINCE DD-Mon-YYYY`).
    pub since: Option<Date>,
    /// Exclusive upper date bound (`IMAP BEFORE DD-Mon-YYYY`).
    pub before: Option<Date>,
    /// Restrict to unread messages (`IMAP UNSEEN`).
    pub unseen_only: bool,
    /// Maximum newest matching messages to return (`1..=30`, default `15`).
    pub limit: usize,
}

/// Header-only preview for one message returned by `ImapTransport::search_messages`.
#[derive(Debug, Clone)]
pub struct ImapSearchHit {
    pub uid: u32,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub date: Option<Timestamp>,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub size_bytes: u32,
    pub unseen: bool,
    pub has_attachments: bool,
}

/// Target `(folder, uid, uidvalidity)` reference for batched read-only IMAP fetches.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ImapMessageFetchRef {
    pub folder: ImapFolder,
    pub uid: NonZeroU32,
    pub uidvalidity: NonZeroU32,
}

impl ImapMessageFetchRef {
    pub fn try_new(folder: &str, uid: u32, uidvalidity: u32) -> Result<Self, AppError> {
        Ok(Self {
            folder: ImapFolder::try_new(folder)?,
            uid: NonZeroU32::new(uid)
                .ok_or_else(|| AppError::BadRequest("UID must be positive.".into()))?,
            uidvalidity: NonZeroU32::new(uidvalidity)
                .ok_or_else(|| AppError::BadRequest("UIDVALIDITY must be positive.".into()))?,
        })
    }
}

/// Result of an on-demand read-only IMAP search.
#[derive(Debug, Clone)]
pub struct ImapSearchResult {
    pub folder: String,
    pub uidvalidity: u32,
    pub total_matches: usize,
    pub messages: Vec<ImapSearchHit>,
}

/// One full RFC 5322 message fetched on-demand with `UIDVALIDITY` verification.
#[derive(Debug, Clone)]
pub struct FetchedSingleMessage {
    pub folder: String,
    pub uid: u32,
    pub uidvalidity: u32,
    pub size_bytes: usize,
    pub raw_rfc822: Vec<u8>,
}

/// Abstraction over IMAP network operations so unit & E2E tests can run deterministically offline.
pub trait ImapTransport: Send + Sync {
    fn test_and_list_folders<'a>(
        &'a self,
        cfg: &'a ImapSourceConfig,
        creds: &'a ImapCredentials,
        allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<String>>>;

    fn fetch_folder<'a>(
        &'a self,
        cfg: &'a ImapSourceConfig,
        creds: &'a ImapCredentials,
        folder: &'a str,
        cursor: Option<&'a ImapCursor>,
        max_message_bytes: usize,
        allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<FolderFetchResult>>;

    fn search_messages<'a>(
        &'a self,
        _cfg: &'a ImapSourceConfig,
        _creds: &'a ImapCredentials,
        _req: &'a ImapSearchRequest,
        _allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<ImapSearchResult, AppError>> {
        Box::pin(async {
            Err(AppError::Internal(anyhow::anyhow!(
                "search_messages is not implemented for this ImapTransport"
            )))
        })
    }

    fn fetch_single_message<'a>(
        &'a self,
        _cfg: &'a ImapSourceConfig,
        _creds: &'a ImapCredentials,
        _message: &'a ImapMessageFetchRef,
        _max_message_bytes: usize,
        _allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<FetchedSingleMessage, AppError>> {
        Box::pin(async {
            Err(AppError::Internal(anyhow::anyhow!(
                "fetch_single_message is not implemented for this ImapTransport"
            )))
        })
    }

    /// Fetch multiple messages read-only (`EXAMINE` + `BODY.PEEK[]`) with `UIDVALIDITY` checks.
    /// Default implementation delegates to `fetch_single_message` so test mocks need no extra code.
    fn fetch_messages_by_uid<'a>(
        &'a self,
        cfg: &'a ImapSourceConfig,
        creds: &'a ImapCredentials,
        refs: &'a [ImapMessageFetchRef],
        max_message_bytes: usize,
        allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<FetchedSingleMessage>, AppError>> {
        Box::pin(async move {
            let mut out = Vec::with_capacity(refs.len());
            let mut total_bytes: usize = 0;
            for r in refs {
                let msg = self
                    .fetch_single_message(cfg, creds, r, max_message_bytes, allowed_private_hosts)
                    .await?;
                total_bytes = total_bytes.saturating_add(msg.raw_rfc822.len());
                if total_bytes > MAX_FOLDER_PASS_BYTES {
                    return Err(AppError::PayloadTooLarge(format!(
                        "Combined email thread size exceeds maximum allowed budget ({MAX_FOLDER_PASS_BYTES} bytes)."
                    )));
                }
                out.push(msg);
            }
            Ok(out)
        })
    }
}

/// Production IMAPS / STARTTLS client using `async-imap` + `tokio-rustls` + `webpki-roots`.
#[derive(Debug, Default)]
pub struct LiveImapTransport;

impl ImapTransport for LiveImapTransport {
    fn test_and_list_folders<'a>(
        &'a self,
        cfg: &'a ImapSourceConfig,
        creds: &'a ImapCredentials,
        allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<String>>> {
        Box::pin(async move {
            let mut session = connect_and_login(cfg, creds, allowed_private_hosts).await?;
            let names: Vec<async_imap::types::Name> = timeout(IMAP_OP_TIMEOUT, async {
                let mut list_stream = session
                    .list(Some(""), Some("*"))
                    .await
                    .context("IMAP LIST failed")?;
                let mut collected = Vec::new();
                while let Some(name) = list_stream
                    .try_next()
                    .await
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
            .context("IMAP LIST timed out")??;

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
        cfg: &'a ImapSourceConfig,
        creds: &'a ImapCredentials,
        folder: &'a str,
        cursor: Option<&'a ImapCursor>,
        max_message_bytes: usize,
        allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<FolderFetchResult>> {
        Box::pin(async move {
            let session_deadline = TokioInstant::now() + IMAP_SESSION_TIMEOUT;
            timeout_at(session_deadline, async move {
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
                    "IMAP folder sync session for {folder:?} exceeded {}s deadline",
                    IMAP_SESSION_TIMEOUT.as_secs()
                )
            })?
        })
    }

    fn search_messages<'a>(
        &'a self,
        cfg: &'a ImapSourceConfig,
        creds: &'a ImapCredentials,
        req: &'a ImapSearchRequest,
        allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<ImapSearchResult, AppError>> {
        Box::pin(async move {
            let folder = normalize_imap_folder(&req.folder)?;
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
                    .map_err(|_elapsed| AppError::BadGateway("IMAP CAPABILITY timed out.".into()))?
                    .map_err(|e| AppError::BadGateway(format!("IMAP CAPABILITY failed: {e}")))?;
                caps.has_str("LITERAL+") || caps.has_str("LITERAL-")
            } else {
                false
            };

            let search_query = build_imap_search_query(req, supports_utf8_literal)?;

            // Read-only EXAMINE: never mutates \Seen flags in the user's mailbox.
            let session_deadline = TokioInstant::now() + IMAP_SESSION_TIMEOUT;
            let mailbox = examine_folder_app(&mut session, &folder, session_deadline).await?;

            let uidvalidity = mailbox.uid_validity.unwrap_or(0);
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
                .map_err(|_elapsed| AppError::BadGateway("IMAP UID SEARCH timed out.".into()))?
                .map_err(|e| AppError::BadGateway(format!("IMAP UID SEARCH failed: {e}")))?;

            let mut matched_uids: Vec<u32> = uid_set.into_iter().collect();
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

            let wanted_set: HashSet<u32> = matched_uids.iter().copied().collect();
            let seq_set = format_uid_seq_set(&matched_uids);
            let max_responses = matched_uids.len().saturating_mul(2).saturating_add(16);

            let fetches = uid_fetch_bounded_app(
                &mut session,
                &seq_set,
                "(UID FLAGS RFC822.SIZE BODY.PEEK[HEADER])",
                matched_uids.len(),
                max_responses,
                "IMAP header fetch",
                session_deadline,
            )
            .await?;

            logout_best_effort(&mut session).await;

            let mut seen_uids = HashSet::with_capacity(matched_uids.len());
            let mut hits = Vec::with_capacity(matched_uids.len());
            fetches.into_iter().for_each(|f| {
                let Some(uid) = f.uid else { return };
                if !wanted_set.contains(&uid) || !seen_uids.insert(uid) {
                    return;
                }
                let is_seen = f
                    .flags()
                    .any(|fl| matches!(fl, async_imap::types::Flag::Seen));
                let size_bytes = f.size.unwrap_or(0);
                let preview = f
                    .header()
                    .map(parse_rfc5322_header_preview)
                    .unwrap_or_else(|| parse_rfc5322_header_preview(b""));
                hits.push(ImapSearchHit {
                    uid,
                    from: preview.from,
                    to: preview.to,
                    subject: preview.subject,
                    date: preview.date,
                    message_id: preview.message_id,
                    in_reply_to: preview.in_reply_to,
                    references: preview.references,
                    size_bytes,
                    unseen: !is_seen,
                    has_attachments: preview.has_attachments,
                });
            });

            // Return newest UIDs first so agents see the most recent matching mail at the top.
            hits.sort_by_key(|a| std::cmp::Reverse(a.uid));

            Ok(ImapSearchResult {
                folder,
                uidvalidity,
                total_matches,
                messages: hits,
            })
        })
    }

    fn fetch_single_message<'a>(
        &'a self,
        cfg: &'a ImapSourceConfig,
        creds: &'a ImapCredentials,
        message: &'a ImapMessageFetchRef,
        max_message_bytes: usize,
        allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<FetchedSingleMessage, AppError>> {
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
                AppError::NotFound(format!(
                    "Email UID {uid} body was not returned by IMAP server."
                ))
            })
        })
    }

    fn fetch_messages_by_uid<'a>(
        &'a self,
        cfg: &'a ImapSourceConfig,
        creds: &'a ImapCredentials,
        refs: &'a [ImapMessageFetchRef],
        max_message_bytes: usize,
        allowed_private_hosts: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<FetchedSingleMessage>, AppError>> {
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
}

fn format_uid_seq_set(uids: &[u32]) -> String {
    uids.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn effective_op_deadline(op_timeout: Duration, session_deadline: TokioInstant) -> TokioInstant {
    (TokioInstant::now() + op_timeout).min(session_deadline)
}

async fn logout_best_effort<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
) {
    match timeout(Duration::from_secs(5), session.logout()).await {
        Ok(Ok(_)) => {}
        Ok(Err(_err)) => tracing::debug!("IMAP logout failed"),
        Err(_elapsed) => tracing::debug!("IMAP logout timed out"),
    }
}

async fn connect_and_login_app(
    cfg: &ImapSourceConfig,
    creds: &ImapCredentials,
    allowed_private_hosts: &[String],
) -> Result<ImapSession, AppError> {
    connect_and_login(cfg, creds, allowed_private_hosts)
        .await
        .map_err(|e| AppError::BadGateway(format!("IMAP connection failed: {e}")))
}

async fn examine_folder_app<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    folder: &str,
    session_deadline: TokioInstant,
) -> Result<async_imap::types::Mailbox, AppError> {
    if TokioInstant::now() >= session_deadline {
        return Err(AppError::BadGateway(
            "IMAP session exceeded overall deadline.".into(),
        ));
    }
    match timeout_at(
        effective_op_deadline(IMAP_OP_TIMEOUT, session_deadline),
        session.examine(folder),
    )
    .await
    {
        Ok(Ok(mb)) => Ok(mb),
        Ok(Err(e)) => {
            logout_best_effort(session).await;
            Err(AppError::BadRequest(format!(
                "Unable to open IMAP folder {folder:?}: {e}"
            )))
        }
        Err(_) => {
            if TokioInstant::now() >= session_deadline {
                return Err(AppError::BadGateway(
                    "IMAP session exceeded overall deadline.".into(),
                ));
            }
            logout_best_effort(session).await;
            Err(AppError::BadGateway(format!(
                "IMAP EXAMINE {folder:?} timed out."
            )))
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
        .with_context(|| format!("{op_label} failed"))?;
    let mut collected = Vec::with_capacity(capacity);
    while let Some(item) = stream
        .try_next()
        .await
        .with_context(|| format!("failed reading {op_label} response"))?
    {
        if collected.len() >= max_responses {
            anyhow::bail!("{op_label} returned excessive responses (>{max_responses})");
        }
        collected.push(item);
    }
    Ok(collected)
}

async fn uid_fetch_bounded<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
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
) -> Result<Vec<async_imap::types::Fetch>, AppError> {
    if TokioInstant::now() >= session_deadline {
        return Err(AppError::BadGateway(
            "IMAP session exceeded overall deadline.".into(),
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
            Err(AppError::BadGateway(format!("{op_label} failed: {e}")))
        }
        Err(_) => {
            if TokioInstant::now() >= session_deadline {
                return Err(AppError::BadGateway(
                    "IMAP session exceeded overall deadline.".into(),
                ));
            }
            logout_best_effort(session).await;
            Err(AppError::BadGateway(format!("{op_label} timed out.")))
        }
    }
}

async fn fetch_folder_on_session<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    cfg: &ImapSourceConfig,
    folder: &str,
    cursor: Option<&ImapCursor>,
    max_message_bytes: usize,
    session_deadline: TokioInstant,
) -> Result<FolderFetchResult> {
    timeout_at(session_deadline, async move {
        // EXAMINE opens the mailbox read-only so we NEVER mutate \Seen flags in the user's inbox.
        let mailbox = timeout_at(
            effective_op_deadline(IMAP_OP_TIMEOUT, session_deadline),
            session.examine(folder),
        )
        .await
        .with_context(|| format!("IMAP EXAMINE {folder:?} timed out"))?
        .with_context(|| format!("IMAP EXAMINE {folder:?} failed"))?;

        let uidvalidity = mailbox.uid_validity.unwrap_or(0);
        let same_validity =
            cursor.is_some_and(|c| c.uidvalidity == uidvalidity && uidvalidity > 0);
        let prev_last_uid = if same_validity {
            cursor.map(|c| c.last_uid).unwrap_or(0)
        } else {
            0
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

        let search_query = if same_validity && prev_last_uid > 0 {
            let start = prev_last_uid.saturating_add(1);
            format!("UID {start}:*")
        } else {
            "ALL".to_string()
        };

        let uid_set = timeout_at(
            effective_op_deadline(IMAP_OP_TIMEOUT, session_deadline),
            session.uid_search(&search_query),
        )
        .await
        .with_context(|| format!("IMAP UID SEARCH in {folder:?} timed out"))?
        .with_context(|| format!("IMAP UID SEARCH in {folder:?} failed"))?;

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
                &format!("IMAP size check in {folder:?}"),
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

            let mut sized: Vec<(u32, usize)> = size_fetches
                .iter()
                .filter_map(|f| Some((f.uid?, f.size? as usize)))
                .filter(|(uid, _)| chunk.binary_search(uid).is_ok())
                .collect();
            sized.sort_by_key(|&(uid, _)| uid);
            sized.dedup_by_key(|&mut (uid, _)| uid);

            if sized.is_empty() {
                failure = Some(anyhow::anyhow!(
                    "IMAP RFC822.SIZE in {folder:?} returned no responses for {} requested UID(s)",
                    chunk.len()
                ));
                break;
            }

            // 2. Fetch full RFC822 bytes with BODY.PEEK[] (non-mutating, bounded), one UID per
            // command in ascending order, so a failure never discards the messages before it.
            for (uid, size) in sized {
                if size > max_message_bytes {
                    skipped_oversized = skipped_oversized.saturating_add(1);
                    highest_seen_uid = highest_seen_uid.max(uid);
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
                    &format!("IMAP BODY.PEEK[] fetch of UID {uid} in {folder:?}"),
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
                    .filter(|f| f.uid == Some(uid))
                    .find_map(|f| f.body())
                else {
                    failure = Some(anyhow::anyhow!(
                        "IMAP BODY.PEEK[] in {folder:?} returned no body for UID {uid}"
                    ));
                    break 'pass;
                };
                highest_seen_uid = highest_seen_uid.max(uid);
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
    .map_err(|_elapsed| anyhow::anyhow!("IMAP folder sync session for {folder:?} exceeded overall deadline"))?
}

async fn fetch_messages_by_uid_inner(
    cfg: &ImapSourceConfig,
    creds: &ImapCredentials,
    refs: &[ImapMessageFetchRef],
    max_message_bytes: usize,
    allowed_private_hosts: &[String],
    enforce_batch_budget: bool,
) -> Result<Vec<FetchedSingleMessage>, AppError> {
    if refs.is_empty() {
        return Ok(Vec::new());
    }

    // Preserve first-seen order within each mailbox and validity period.
    let mut groups: Vec<(String, u32, Vec<u32>)> = Vec::new();
    refs.iter().for_each(|message| {
        let folder = message.folder.as_str();
        let uid = message.uid.get();
        let validity = message.uidvalidity.get();
        if let Some((_, _, uids)) = groups
            .iter_mut()
            .find(|(f, uv, _)| f == folder && *uv == validity)
        {
            if !uids.contains(&uid) {
                uids.push(uid);
            }
        } else {
            groups.push((folder.to_owned(), validity, vec![uid]));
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
        AppError::BadGateway(format!(
            "IMAP message fetch session exceeded {}s deadline.",
            IMAP_SESSION_TIMEOUT.as_secs()
        ))
    })?
}

async fn fetch_messages_by_uid_on_session<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    groups: Vec<(String, u32, Vec<u32>)>,
    max_message_bytes: usize,
    enforce_batch_budget: bool,
    initial_capacity: usize,
    session_deadline: TokioInstant,
) -> Result<Vec<FetchedSingleMessage>, AppError> {
    timeout_at(session_deadline, async move {
        let mut results = Vec::with_capacity(initial_capacity);
        let mut total_bytes: usize = 0;

        for (folder, expected_uidvalidity, uids) in groups {
            let mailbox = examine_folder_app(session, &folder, session_deadline).await?;

            let actual_uidvalidity = mailbox.uid_validity.unwrap_or(0);
            if let Err(err) = verify_uidvalidity(&folder, expected_uidvalidity, actual_uidvalidity)
            {
                logout_best_effort(session).await;
                return Err(err);
            }

            for chunk in uids.chunks(IMAP_FETCH_BATCH_SIZE) {
                if TokioInstant::now() >= session_deadline {
                    return Err(AppError::BadGateway(
                        "IMAP message fetch session exceeded overall deadline.".into(),
                    ));
                }
                let seq_set = format_uid_seq_set(chunk);
                let wanted: HashSet<u32> = chunk.iter().copied().collect();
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
                    let Some(uid) = f.uid else { continue };
                    let Some(size) = f.size else { continue };
                    if !wanted.contains(&uid) || !seen_sizes.insert(uid) {
                        continue;
                    }
                    if (size as usize) > max_message_bytes {
                        logout_best_effort(session).await;
                        return Err(AppError::PayloadTooLarge(format!(
                            "Email UID {uid} ({size} bytes) exceeds maximum allowed message size ({max_message_bytes} bytes)."
                        )));
                    }
                }
                for &uid in chunk {
                    if !seen_sizes.contains(&uid) {
                        logout_best_effort(session).await;
                        return Err(AppError::NotFound(format!(
                            "Email UID {uid} was not found in folder {folder:?}."
                        )));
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
                    let Some(uid) = f.uid else { continue };
                    if !wanted.contains(&uid) || !seen_bodies.insert(uid) {
                        continue;
                    }
                    let Some(body) = f.body() else { continue };
                    if body.len() > max_message_bytes {
                        logout_best_effort(session).await;
                        return Err(AppError::PayloadTooLarge(format!(
                            "Email UID {uid} ({} bytes) exceeds maximum allowed message size ({max_message_bytes} bytes).",
                            body.len()
                        )));
                    }
                    if enforce_batch_budget {
                        total_bytes = total_bytes.saturating_add(body.len());
                        if total_bytes > MAX_FOLDER_PASS_BYTES {
                            logout_best_effort(session).await;
                            return Err(AppError::PayloadTooLarge(format!(
                                "Combined email thread size exceeds maximum allowed budget ({MAX_FOLDER_PASS_BYTES} bytes)."
                            )));
                        }
                    }
                    let raw = body.to_vec();
                    let size_bytes = raw.len();
                    results.push(FetchedSingleMessage {
                        folder: folder.clone(),
                        uid,
                        uidvalidity: actual_uidvalidity,
                        size_bytes,
                        raw_rfc822: raw,
                    });
                }
                for &uid in chunk {
                    if !seen_bodies.contains(&uid) {
                        logout_best_effort(session).await;
                        return Err(AppError::NotFound(format!(
                            "Email UID {uid} body was not returned by IMAP server."
                        )));
                    }
                }
            }
        }

        logout_best_effort(session).await;
        Ok(results)
    })
    .await
    .map_err(|_elapsed| {
        AppError::BadGateway("IMAP message fetch session exceeded overall deadline.".into())
    })?
}

/// Validate and normalize an IMAP folder name (defaults empty to `"INBOX"`, canonicalizes
/// `"inbox"` case-insensitively per RFC 3501, rejects control chars & > 200 chars).
pub fn normalize_imap_folder(raw: &str) -> Result<String, AppError> {
    ImapFolder::parse_or_inbox(raw)
        .map(ImapFolder::into_inner)
        .map_err(AppError::from)
}

/// Verify that a mailbox's `UIDVALIDITY` matches the expected value from `search_emails`.
/// Returns `AppError::BadRequest` if `expected == 0` and `AppError::Conflict` on mismatch.
fn verify_uidvalidity(folder: &str, expected: u32, actual: u32) -> Result<(), AppError> {
    if expected == 0 {
        return Err(AppError::BadRequest(
            "IMAP uidvalidity must be >= 1 (pass the uidvalidity returned by search_emails)."
                .into(),
        ));
    }
    if actual != expected {
        return Err(AppError::Conflict(format!(
            "Mailbox UIDVALIDITY changed for {folder:?} (expected {expected}, got {actual}); re-run search_emails to refresh UIDs."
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

fn validate_search_term<'a>(label: &str, raw: &'a str) -> Result<Option<&'a str>, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_SEARCH_TERM_CHARS {
        return Err(AppError::BadRequest(format!(
            "IMAP search {label} exceeds maximum length of {MAX_SEARCH_TERM_CHARS} characters."
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(AppError::BadRequest(format!(
            "IMAP search {label} must not contain CR, LF, NUL, or control characters."
        )));
    }
    Ok(Some(trimmed))
}

fn request_has_non_ascii_term(req: &ImapSearchRequest) -> Result<bool, AppError> {
    [
        ("query", req.query.as_deref()),
        ("from", req.from.as_deref()),
        ("subject", req.subject.as_deref()),
    ]
    .into_iter()
    .find_map(|(label, opt)| match validate_search_term(label, opt?) {
        Ok(Some(term)) if !term.is_ascii() => Some(Ok(true)),
        Ok(_) => None,
        Err(err) => Some(Err(err)),
    })
    .unwrap_or(Ok(false))
}

fn encode_imap_search_string(term: &str, supports_utf8_literal: bool) -> Result<String, AppError> {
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
        Err(AppError::BadRequest(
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
) -> Result<String, AppError> {
    let mut parts: Vec<String> = Vec::new();
    let mut needs_utf8_charset = false;

    [
        ("FROM", "from", req.from.as_deref()),
        ("SUBJECT", "subject", req.subject.as_deref()),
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
        Ok::<_, AppError>(())
    })?;

    if let Some(since) = req.since {
        parts.push(format!("SINCE {}", format_imap_date(since)));
    }
    if let Some(before) = req.before {
        parts.push(format!("BEFORE {}", format_imap_date(before)));
    }
    if req.unseen_only {
        parts.push("UNSEEN".to_string());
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
    prev_last_uid: u32,
    per_pass_cap: usize,
) -> Vec<u32> {
    let cap = per_pass_cap.max(1);
    let mut uids: Vec<u32> = uid_iter
        .into_iter()
        .filter(|&uid| !same_validity || uid > prev_last_uid)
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
                    return Poll::Ready(Err(io::Error::other(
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

async fn connect_and_login(
    cfg: &ImapSourceConfig,
    creds: &ImapCredentials,
    allowed_private_hosts: &[String],
) -> Result<ImapSession> {
    let addrs = resolve_and_validate_imap_addr(&cfg.host, cfg.port, allowed_private_hosts).await?;
    let tls_connector = build_tls_connector()?;
    let server_name = ServerName::try_from(cfg.host.clone())
        .with_context(|| format!("invalid TLS server name {:?}", cfg.host))?;

    let tcp = timeout(IMAP_CONNECT_TIMEOUT, TcpStream::connect(&addrs[..]))
        .await
        .with_context(|| format!("TCP connect to {}:{} timed out", cfg.host, cfg.port))?
        .with_context(|| format!("TCP connect to {}:{} failed", cfg.host, cfg.port))?;

    let client = match cfg.tls_mode {
        ImapTlsMode::Implicit => {
            let tls_stream = timeout(
                IMAP_CONNECT_TIMEOUT,
                tls_connector.connect(server_name, tcp),
            )
            .await
            .with_context(|| format!("TLS handshake with {} timed out", cfg.host))?
            .with_context(|| format!("TLS handshake with {} failed", cfg.host))?;

            let mut client = async_imap::Client::new(BoundedStream::new(
                tls_stream,
                MAX_IMAP_SESSION_READ_BYTES,
            ));
            let greeting = timeout(IMAP_CONNECT_TIMEOUT, client.read_response())
                .await
                .context("IMAP greeting timed out")?
                .context("IMAP greeting read failed")?;
            check_imap_greeting(greeting.as_ref().map(|r| r.parsed()), "IMAP greeting")?;
            client
        }
        ImapTlsMode::StartTls => {
            let mut plain_client = async_imap::Client::new(BoundedStream::new(tcp, 64 * 1024));
            let greeting = timeout(IMAP_CONNECT_TIMEOUT, plain_client.read_response())
                .await
                .context("IMAP STARTTLS greeting timed out")?
                .context("IMAP STARTTLS greeting read failed")?;
            check_imap_greeting(
                greeting.as_ref().map(|r| r.parsed()),
                "IMAP STARTTLS greeting",
            )?;

            timeout(
                IMAP_CONNECT_TIMEOUT,
                plain_client.run_command_and_check_ok("STARTTLS", None),
            )
            .await
            .context("IMAP STARTTLS command timed out")?
            .context("IMAP server rejected STARTTLS upgrade")?;

            let plain_tcp = plain_client.into_inner().inner;
            let tls_stream = timeout(
                IMAP_CONNECT_TIMEOUT,
                tls_connector.connect(server_name, plain_tcp),
            )
            .await
            .with_context(|| format!("STARTTLS handshake with {} timed out", cfg.host))?
            .with_context(|| format!("STARTTLS handshake with {} failed", cfg.host))?;

            async_imap::Client::new(BoundedStream::new(tls_stream, MAX_IMAP_SESSION_READ_BYTES))
        }
    };

    let session = timeout(
        IMAP_CONNECT_TIMEOUT,
        client.login(&creds.username, &creds.password),
    )
    .await
    .context("IMAP LOGIN timed out")?
    .map_err(|(err, _client)| anyhow::anyhow!("IMAP LOGIN failed: {err}"))?;

    Ok(session)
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

/// Resolve `host:port` and verify that every resolved IP is not a private/loopback/Tailscale
/// or RFC 6890 special-purpose address (SSRF protection), unless the host is explicitly
/// allowlisted in `allowed_private_hosts`. Returns all validated addresses for IPv4/IPv6 fallback.
pub async fn resolve_and_validate_imap_addr(
    host: &str,
    port: u16,
    allowed_private_hosts: &[String],
) -> Result<Vec<SocketAddr>> {
    let normalized = host.trim().to_ascii_lowercase();
    let allow_private = allowed_private_hosts
        .iter()
        .any(|h| h.trim().eq_ignore_ascii_case(&normalized));

    let addrs: Vec<SocketAddr> = timeout(
        IMAP_CONNECT_TIMEOUT,
        tokio::net::lookup_host((normalized.as_str(), port)),
    )
    .await
    .with_context(|| format!("DNS resolution for {normalized} timed out"))?
    .with_context(|| format!("DNS resolution for {normalized} failed"))?
    .collect();

    if addrs.is_empty() {
        anyhow::bail!("DNS resolution for {normalized} returned no addresses");
    }

    addrs.iter().try_for_each(|addr| {
        if !allow_private && is_disallowed_ip(addr.ip()) {
            tracing::warn!(
                host = %normalized,
                resolved_ip = %addr.ip(),
                "refusing IMAP connection to disallowed private/reserved IP"
            );
            anyhow::bail!(
                "refusing IMAP connection to private/reserved address for host {normalized:?} (add to sources.allowed_private_hosts if this is an intentional local mail server)",
            );
        }
        anyhow::Ok(())
    })?;

    Ok(addrs)
}

/// Check whether an IP address is loopback, private, link-local, Tailscale/CGNAT (`100.64.0.0/10`),
/// RFC 6890 special-purpose, multicast, broadcast, or unspecified.
pub fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_ipv4(v4),
        IpAddr::V6(v6) => is_disallowed_ipv6(v6),
    }
}

const DISALLOWED_IPV4_NETS: &[Ipv4Net] = &[
    // 0.0.0.0/8 ("this network", includes unspecified 0.0.0.0)
    Ipv4Net::new_assert(Ipv4Addr::new(0, 0, 0, 0), 8),
    // 10.0.0.0/8 (RFC 1918 private)
    Ipv4Net::new_assert(Ipv4Addr::new(10, 0, 0, 0), 8),
    // 100.64.0.0/10 (Carrier-Grade NAT & Tailscale, RFC 6598)
    Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10),
    // 127.0.0.0/8 (loopback)
    Ipv4Net::new_assert(Ipv4Addr::new(127, 0, 0, 0), 8),
    // 169.254.0.0/16 (link-local)
    Ipv4Net::new_assert(Ipv4Addr::new(169, 254, 0, 0), 16),
    // 172.16.0.0/12 (RFC 1918 private)
    Ipv4Net::new_assert(Ipv4Addr::new(172, 16, 0, 0), 12),
    // 192.0.0.0/24 (IETF protocol assignments, RFC 6890)
    Ipv4Net::new_assert(Ipv4Addr::new(192, 0, 0, 0), 24),
    // 192.0.2.0/24 (TEST-NET-1 documentation, RFC 5737)
    Ipv4Net::new_assert(Ipv4Addr::new(192, 0, 2, 0), 24),
    // 192.88.99.0/24 (6to4 relay anycast, RFC 6890)
    Ipv4Net::new_assert(Ipv4Addr::new(192, 88, 99, 0), 24),
    // 192.168.0.0/16 (RFC 1918 private)
    Ipv4Net::new_assert(Ipv4Addr::new(192, 168, 0, 0), 16),
    // 198.18.0.0/15 (benchmarking, RFC 2544)
    Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 0), 15),
    // 198.51.100.0/24 (TEST-NET-2 documentation, RFC 5737)
    Ipv4Net::new_assert(Ipv4Addr::new(198, 51, 100, 0), 24),
    // 203.0.113.0/24 (TEST-NET-3 documentation, RFC 5737)
    Ipv4Net::new_assert(Ipv4Addr::new(203, 0, 113, 0), 24),
    // 224.0.0.0/4 (multicast)
    Ipv4Net::new_assert(Ipv4Addr::new(224, 0, 0, 0), 4),
    // 240.0.0.0/4 (reserved + limited broadcast 255.255.255.255)
    Ipv4Net::new_assert(Ipv4Addr::new(240, 0, 0, 0), 4),
];

const DISALLOWED_IPV6_NETS: &[Ipv6Net] = &[
    // ::/96 (deprecated IPv4-compatible, includes unspecified :: and loopback ::1)
    Ipv6Net::new_assert(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 96),
    // ::ffff:0:0:0/96 (IPv4-translated addresses, RFC 2765)
    Ipv6Net::new_assert(Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0, 0), 96),
    // 64:ff9b::/96 (NAT64 well-known prefix, RFC 6052)
    Ipv6Net::new_assert(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
    // 64:ff9b:1::/48 (NAT64 local-use prefix, RFC 8215)
    Ipv6Net::new_assert(Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0), 48),
    // 100::/64 (discard-only prefix, RFC 6666)
    Ipv6Net::new_assert(Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 64),
    // 2001::/32 (Teredo tunneling, RFC 4380)
    Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32),
    // 2001:2::/48 (benchmarking, RFC 5180)
    Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0x0002, 0, 0, 0, 0, 0, 0), 48),
    // 2001:db8::/32 (documentation, RFC 3849)
    Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), 32),
    // 2002::/16 (6to4 tunneling, RFC 3056)
    Ipv6Net::new_assert(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    // fc00::/7 (Unique Local)
    Ipv6Net::new_assert(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    // fe80::/10 (Link-Local)
    Ipv6Net::new_assert(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    // fec0::/10 (Deprecated Site-Local)
    Ipv6Net::new_assert(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
    // ff00::/8 (Multicast)
    Ipv6Net::new_assert(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
];

fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    DISALLOWED_IPV4_NETS.iter().any(|net| net.contains(&ip))
}

fn is_disallowed_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_disallowed_ipv4(v4);
    }
    DISALLOWED_IPV6_NETS.iter().any(|net| net.contains(&ip))
}

#[cfg(test)]
mod tests {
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

    #[rstest]
    // Private / loopback / link-local IPv4
    #[case::v4_loopback("127.0.0.1", true)]
    #[case::v4_rfc1918_10("10.0.0.5", true)]
    #[case::v4_rfc1918_172("172.16.0.1", true)]
    #[case::v4_rfc1918_192("192.168.1.10", true)]
    #[case::v4_link_local("169.254.169.254", true)]
    // 100.64.0.0/10 boundaries (CGNAT / Tailscale)
    #[case::v4_below_cgnat("100.63.255.255", false)]
    #[case::v4_cgnat_start("100.64.0.0", true)]
    #[case::v4_cgnat_mid("100.64.0.10", true)]
    #[case::v4_cgnat_end("100.127.255.255", true)]
    #[case::v4_above_cgnat("100.128.0.0", false)]
    // RFC 6890 IPv4 special-purpose prefixes
    #[case::v4_ietf_protocol("192.0.0.1", true)]
    #[case::v4_6to4_relay("192.88.99.1", true)]
    #[case::v4_benchmark("198.18.0.1", true)]
    #[case::v4_reserved("240.0.0.1", true)]
    // RFC 6890 IPv6 special-purpose prefixes
    #[case::v6_loopback("::1", true)]
    #[case::v6_ula("fc00::1", true)]
    #[case::v6_link_local("fe80::1", true)]
    #[case::v6_site_local("fec0::1", true)]
    #[case::v6_mapped_loopback("::ffff:127.0.0.1", true)]
    #[case::v6_v4compat_private("::10.0.0.1", true)]
    #[case::v6_nat64_well_known("64:ff9b::127.0.0.1", true)]
    #[case::v6_nat64_local("64:ff9b:1::1", true)]
    #[case::v6_discard("100::1", true)]
    #[case::v6_teredo("2001::1", true)]
    #[case::v6_documentation("2001:db8::1", true)]
    #[case::v6_6to4("2002:7f00:1::1", true)]
    // Public IPs (e.g. Gmail / Fastmail / Google IPv6)
    #[case::v4_public_gmail("142.250.185.109", false)]
    #[case::v4_public_fastmail("66.111.4.130", false)]
    #[case::v6_public_gmail("2607:f8b0:4005:80b::2005", false)]
    #[case::v6_public_google_dns("2001:4860:4860::8888", false)]
    fn ssrf_guard_ip_cases(#[case] ip: &str, #[case] disallowed: bool) -> anyhow::Result<()> {
        let addr: IpAddr = ip.parse().context("valid IP literal")?;
        assert_eq!(is_disallowed_ip(addr), disallowed);
        Ok(())
    }

    #[tokio::test]
    async fn resolve_and_validate_imap_addr_respects_allowlist_and_omits_ip_in_error()
    -> anyhow::Result<()> {
        let Err(err) = resolve_and_validate_imap_addr("127.0.0.1", 993, &[]).await else {
            anyhow::bail!("loopback should be denied when not allowlisted");
        };
        let msg = err.to_string();
        assert!(
            msg.contains("private/reserved address"),
            "unexpected error: {msg}"
        );
        // Must not disclose resolved IP via raw addr.ip() formatting beyond the user-supplied host;
        // verify with `localhost` (hostname, not IP literal) so any resolved IP leakage is caught.
        let Err(localhost_err) = resolve_and_validate_imap_addr("localhost", 993, &[]).await else {
            anyhow::bail!("localhost should be denied when not allowlisted");
        };
        let localhost_msg = localhost_err.to_string();
        assert!(
            !localhost_msg.contains("127.0.0.1"),
            "leaked IPv4: {localhost_msg}"
        );
        assert!(
            !localhost_msg.contains("::1"),
            "leaked IPv6: {localhost_msg}"
        );

        let allowed = resolve_and_validate_imap_addr("127.0.0.1", 1143, &["127.0.0.1".to_string()])
            .await
            .context("allowlisted private host should succeed")?;
        assert_eq!(allowed, vec![SocketAddr::from(([127, 0, 0, 1], 1143))]);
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
        assert_eq!(
            select_uids_for_pass(input, same_validity, prev_last_uid, cap),
            expected
        );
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

        // 2. Full ASCII query with quotes, backslashes, dates, and UNSEEN
        let req = ImapSearchRequest {
            folder: "INBOX".to_string(),
            query: Some(r#"quote "here" \ slash"#.to_string()),
            from: Some("billing@irs.gov".to_string()),
            subject: Some("Tax Notice".to_string()),
            since: Some(jiff::civil::date(2026, 1, 5)),
            before: Some(jiff::civil::date(2026, 12, 31)),
            unseen_only: true,
            limit: 15,
        };
        assert_eq!(
            build_imap_search_query(&req, false)?,
            r#"FROM "billing@irs.gov" SUBJECT "Tax Notice" TEXT "quote \"here\" \\ slash" SINCE 05-Jan-2026 BEFORE 31-Dec-2026 UNSEEN"#
        );

        // 3. UTF-8 non-ASCII query uses CHARSET UTF-8 + LITERAL+ when supported, errors when not
        let ru_req = ImapSearchRequest {
            subject: Some("налоговая".to_string()),
            ..Default::default()
        };
        let ru_query = build_imap_search_query(&ru_req, true)?;
        assert_eq!(
            ru_query,
            format!(
                "CHARSET UTF-8 SUBJECT {{{}+}}\r\nналоговая",
                "налоговая".len()
            )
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
                    Err(AppError::BadRequest(_))
                ),
                "injection payload must be rejected: {bad:?}"
            );
        });

        // 5. Folder normalization & injection guard
        assert_eq!(normalize_imap_folder("")?, "INBOX");
        assert_eq!(normalize_imap_folder("  inbox  ")?, "INBOX");
        assert_eq!(normalize_imap_folder("Archive/2026")?, "Archive/2026");
        assert!(normalize_imap_folder("INBOX\r\nLOGOUT").is_err());
        Ok(())
    }

    #[test]
    fn verify_uidvalidity_rejects_mismatch_and_zero() -> anyhow::Result<()> {
        assert!(verify_uidvalidity("INBOX", 42, 42).is_ok());

        let Err(mismatch) = verify_uidvalidity("INBOX", 42, 99) else {
            anyhow::bail!("expected error on UIDVALIDITY mismatch");
        };
        assert!(
            matches!(mismatch, AppError::Conflict(ref msg) if msg.contains("expected 42, got 99")),
            "expected Conflict on UIDVALIDITY mismatch, got {mismatch:?}"
        );

        let Err(zero_actual) = verify_uidvalidity("INBOX", 42, 0) else {
            anyhow::bail!("expected error on zero actual UIDVALIDITY");
        };
        assert!(matches!(zero_actual, AppError::Conflict(_)));

        let Err(zero_expected) = verify_uidvalidity("INBOX", 0, 42) else {
            anyhow::bail!("expected error on zero expected UIDVALIDITY");
        };
        assert!(matches!(zero_expected, AppError::BadRequest(_)));
        Ok(())
    }

    async fn spawn_mock_imap_session(
        uid_count: u32,
        per_fetch_delay: Duration,
        // The BODY fetch of this UID never gets a reply.
        stall_body_uid: Option<u32>,
        // RFC822.SIZE reported for every UID instead of the real body length.
        declared_size: Option<usize>,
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
                    let is_size = query.to_ascii_uppercase().contains("RFC822.SIZE");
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
                            out.extend_from_slice(
                                format!(
                                    "* {uid} FETCH (UID {uid} BODY[] {{{}}}\r\n",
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
        let cfg = mock_folder_cfg();

        // 1. fetch_folder_on_session: 25 UIDs at 60ms per fetch with a 100ms session deadline
        // (size check done at 60ms, first body not before 120ms) gathers nothing and must abort
        // cleanly at the session deadline even though each fetch is far below IMAP_OP_TIMEOUT (45s).
        let (mut session, server_task) =
            spawn_mock_imap_session(25, Duration::from_millis(60), None, None).await?;
        let started = TokioInstant::now();
        let deadline = started + Duration::from_millis(100);
        let Err(err) =
            fetch_folder_on_session(&mut session, &cfg, "INBOX", None, 1024 * 1024, deadline).await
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
            spawn_mock_imap_session(25, Duration::from_millis(60), None, None).await?;
        let started2 = TokioInstant::now();
        let deadline2 = started2 + Duration::from_millis(150);
        let groups = vec![("INBOX".to_string(), 42u32, (1u32..=25).collect::<Vec<_>>())];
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
            matches!(err2, AppError::BadGateway(ref msg) if msg.contains("deadline")),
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
            spawn_mock_imap_session(12, Duration::ZERO, None, None).await?;
        let ok_res = fetch_folder_on_session(
            &mut session3,
            &cfg,
            "INBOX",
            None,
            1024 * 1024,
            TokioInstant::now() + Duration::from_secs(5),
        )
        .await?;
        assert_eq!(ok_res.uidvalidity, 42);
        assert_eq!(ok_res.messages.len(), 12);
        assert_eq!(ok_res.highest_seen_uid, 12);
        server_task3.abort();
        Ok(())
    }

    fn mock_folder_cfg() -> ImapSourceConfig {
        ImapSourceConfig {
            host: "imap.example.com".to_string(),
            port: 993,
            tls_mode: ImapTlsMode::Implicit,
            folders: vec!["INBOX".to_string()],
            default_tags: vec!["email".to_string()],
            sender_rules: Vec::new(),
            only_matching_rules: false,
            save_attachments: false,
            max_initial_messages: 25,
            poll_interval: Duration::from_secs(900),
            sync_mode: crate::store::SyncMode::Auto,
        }
    }

    #[tokio::test]
    async fn fetch_folder_keeps_messages_gathered_before_a_stalled_body() -> anyhow::Result<()> {
        let cfg = mock_folder_cfg();

        // The server never answers the body fetch of UID 2: the pass ends at the session deadline
        // and still succeeds with UID 1, so the cursor advances to 1.
        let (mut session, server_task) =
            spawn_mock_imap_session(12, Duration::ZERO, Some(2), None).await?;
        let res = fetch_folder_on_session(
            &mut session,
            &cfg,
            "INBOX",
            None,
            1024 * 1024,
            TokioInstant::now() + Duration::from_millis(200),
        )
        .await?;
        assert_eq!(
            res.messages.iter().map(|m| m.uid).collect::<Vec<_>>(),
            vec![1]
        );
        assert_eq!(res.highest_seen_uid, 1);
        server_task.abort();

        // The next pass starts at UID 2, gathers nothing and reports the failure.
        let cursor = ImapCursor {
            source_id: myctx_core::validated::SourceUuid::now_v7(),
            folder: "INBOX".to_string(),
            uidvalidity: res.uidvalidity,
            last_uid: res.highest_seen_uid,
        };
        let (mut session2, server_task2) =
            spawn_mock_imap_session(12, Duration::ZERO, Some(2), None).await?;
        let Err(err) = fetch_folder_on_session(
            &mut session2,
            &cfg,
            "INBOX",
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
        let (mut session, server_task) =
            spawn_mock_imap_session(3, Duration::ZERO, None, Some(declared)).await?;
        let res = fetch_folder_on_session(
            &mut session,
            &mock_folder_cfg(),
            "INBOX",
            None,
            declared,
            TokioInstant::now() + Duration::from_secs(5),
        )
        .await?;
        assert_eq!(res.messages.len(), 1);
        assert_eq!(res.highest_seen_uid, 1);
        assert_eq!(res.skipped_oversized, 0);
        server_task.abort();
        Ok(())
    }
}
