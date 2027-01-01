//! A mail server that never connects to anything, for the tests of a pass through a folder.

use std::time::Duration;

use anyhow::Context as _;
use myctx_types::{ImapFolder, ImapTlsMode, MailSettings};

use crate::connection::{BoundedStream, MAX_IMAP_SESSION_READ_BYTES, check_imap_greeting};
use crate::fetch::SEARCH_FIELDS;

pub(crate) async fn spawn_mock_imap_session(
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

pub(crate) fn mock_folder_cfg() -> anyhow::Result<MailSettings> {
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
