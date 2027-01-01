//! Reads the new mails of one folder, for the sync.

use std::fmt;

use anyhow::{Context as _, Result};
use myctx_types::{ImapFolder, ImapUid, ImapUidValidity, MailSettings};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant as TokioInstant, timeout_at};

use crate::connection::logout_best_effort;
use crate::fetch::{
    IMAP_FETCH_BATCH_SIZE, IMAP_OP_TIMEOUT, MAX_FOLDER_PASS_BYTES, effective_op_deadline,
    format_uid_seq_set, uid_fetch_bounded,
};
use crate::library_error::without_answer;
use crate::settings::ImapCursor;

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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rstest::rstest;

    use super::*;
    use crate::fake_server::{mock_folder_cfg, spawn_mock_imap_session};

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
