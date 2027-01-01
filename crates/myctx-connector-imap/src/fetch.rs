//! Reads mails by their UID.

use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

use anyhow::{Context as _, Result};
use futures_util::TryStreamExt as _;
use myctx_connector_api::{ConnectorError, Reason};
use myctx_net_guard::Host;
use myctx_types::{ImapFolder, MailLogin, MailSettings};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant as TokioInstant, timeout_at};

use crate::connection::{connect_and_login_app, logout_best_effort};
use crate::connector::news::FIND_NEW_TIMEOUT;
use crate::library_error::without_answer;
use crate::place::{ImapMessageFetchRef, ImapUid, ImapUidValidity};

pub(crate) const IMAP_OP_TIMEOUT: Duration = Duration::from_secs(45);

pub(crate) const IMAP_SESSION_TIMEOUT: Duration = FIND_NEW_TIMEOUT;

pub(crate) const IMAP_FETCH_BATCH_SIZE: usize = 10;

/// Hard cumulative raw message byte cap buffered in one folder pass (fits cleanly under 512M MemoryMax).
pub(crate) const MAX_FOLDER_PASS_BYTES: usize = 64 * 1024 * 1024;

pub(crate) const SEARCH_FIELDS: &str = "(UID FLAGS RFC822.SIZE BODY.PEEK[HEADER])";

/// One full RFC 5322 message fetched on-demand with `UIDVALIDITY` verification.
#[derive(Debug, Clone)]
pub struct FetchedSingleMessage {
    pub folder: ImapFolder,
    pub uid: ImapUid,
    pub uidvalidity: ImapUidValidity,
    pub size_bytes: usize,
    pub raw_rfc822: Vec<u8>,
}

pub(crate) async fn fetch_messages_by_uid_inner(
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

pub(crate) async fn examine_folder_app<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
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

pub(crate) async fn uid_fetch_bounded_app<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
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

pub(crate) fn effective_op_deadline(
    op_timeout: Duration,
    session_deadline: TokioInstant,
) -> TokioInstant {
    (TokioInstant::now() + op_timeout).min(session_deadline)
}

pub(crate) fn format_uid_seq_set(uids: &[ImapUid]) -> String {
    uids.iter()
        .map(ImapUid::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake_server::{mock_folder_cfg, spawn_mock_imap_session};
    use crate::folder_pass::fetch_folder_on_session;
    use crate::search::search_hits;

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
            "expected Changed on UIDVALIDITY mismatch, got {mismatch:?}"
        );

        let Err(missing_actual) = verify_uidvalidity(&inbox, uv42, None) else {
            anyhow::bail!("expected error on missing actual UIDVALIDITY");
        };
        assert!(matches!(missing_actual, ConnectorError::Changed(_)));
        Ok(())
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
        // a timeout when the session deadline expires.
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
            "expected a timeout, got: {err2:?}"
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
}
