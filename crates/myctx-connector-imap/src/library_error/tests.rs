use std::fmt::Debug;
use std::io::Read as _;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use myctx_connector_api::ConnectorError;
use myctx_types::{ImapFolder, ImapTlsMode, MailLogin, MailPassword, MailSettings};
use rstest::rstest;
use tokio::io::{
    AsyncBufReadExt as _, AsyncRead, AsyncWrite, AsyncWriteExt as _, BufReader, DuplexStream,
};
use tokio::net::TcpListener;
use tokio::time::Instant;

use super::*;
use crate::drafts::{find_drafts, save_draft};
use crate::folder_pass::fetch_folder_on_session;
use crate::moves::move_mails;
use crate::place::ImapMessageFetchRef;
use crate::{ImapTransport as _, LiveImapTransport, MailMove};

/// A mail where the length of the text is missing.
const BROKEN: &str = "* 2 FETCH (UID 2 BODY[] Subject: SECRET)\r\n";
const MAIL: &str = "Subject: Hi\r\n\r\n";

/// A mail server that answers the command `breaks_at` with `BROKEN`.
async fn serve(stream: impl AsyncRead + AsyncWrite + Unpin, breaks_at: &str) -> Result<()> {
    let mut stream = BufReader::new(stream);
    let greeting = match breaks_at {
        "greeting" => BROKEN,
        _ => "* OK ready\r\n",
    };
    stream.write_all(greeting.as_bytes()).await?;
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        let (tag, command) = line.trim_end().split_once(' ').context("no tag")?;
        let answer = match command {
            _ if command.starts_with(breaks_at) => BROKEN.to_owned(),
            "CAPABILITY" => "* CAPABILITY IMAP4rev1 MOVE UIDPLUS\r\n".to_owned(),
            _ if command.starts_with("LIST") => "* LIST (\\Drafts) \"/\" Drafts\r\n".to_owned(),
            _ if command.starts_with("EXAMINE") || command.starts_with("SELECT") => {
                "* 2 EXISTS\r\n* OK [UIDVALIDITY 42] ok\r\n".to_owned()
            }
            _ if command.starts_with("UID SEARCH") => "* SEARCH 1 2\r\n".to_owned(),
            _ if command.starts_with("UID FETCH") => {
                let size = MAIL.len();
                let mail = |uid| {
                    format!(
                        "* {uid} FETCH (UID {uid} RFC822.SIZE {size} BODY[] {{{size}}}\r\n{MAIL})\r\n"
                    )
                };
                [1, 2].map(mail).concat()
            }
            _ => String::new(),
        };
        let answer = format!("{answer}{tag} OK done\r\n");
        stream.write_all(answer.as_bytes()).await?;
    }
}

async fn session(breaks_at: &'static str) -> Result<async_imap::Session<DuplexStream>> {
    let (client, server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move { serve(server, breaks_at).await });
    let mut client = async_imap::Client::new(client);
    client.read_response().await?.context("no greeting")?;
    Ok(client
        .login("alice", "password")
        .await
        .map_err(|(error, _)| error)?)
}

/// What `work` returned and what it logged.
async fn seen<T: Debug>(work: impl Future<Output = T>) -> Result<(T, String)> {
    // With a single subscriber, a parallel test that logs first can disable the log line.
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
    let (mut logs, writer) = io::pipe()?;
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(Arc::new(writer))
        .finish();
    let logging = tracing::subscriber::set_default(subscriber);
    let result = work.await;
    drop(logging);
    let mut logged = String::new();
    logs.read_to_string(&mut logged)?;
    assert!(!logged.contains("SECRET"), "{logged}");
    let debug = format!("{result:?}");
    assert!(!debug.contains("SECRET"), "{debug}");
    Ok((result, logged))
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

fn settings() -> Result<MailSettings> {
    Ok(serde_json::from_value(
        serde_json::json!({"host": "127.0.0.1", "folders": ["INBOX"]}),
    )?)
}

#[tokio::test]
async fn the_library_itself_repeats_the_mail() -> Result<()> {
    let error = session("EXAMINE").await?.examine("INBOX").await.err();
    let error = error.context("it read the answer")?;
    assert!(error.to_string().contains("SECRET"), "{error}");
    let error = without_answer("EXAMINE")(error);
    assert_eq!(
        error.to_string(),
        "io: the mail server gave no usable answer (EXAMINE)"
    );
    Ok(())
}

#[rstest]
#[case::said_no(Error::No("full".to_owned()), "no response: full")]
#[case::said_bad(Error::Bad("what?".to_owned()), "bad response: what?")]
#[case::lost(Error::ConnectionLost, "connection lost")]
#[case::network(io::Error::new(io::ErrorKind::TimedOut, "slow").into(), "io: slow")]
#[case::text(
    Error::Parse(async_imap::error::ParseError::Unexpected("SECRET".to_owned())),
    "io: the mail server gave no usable answer (FETCH)"
)]
fn what_the_server_says_stays(#[case] error: Error, #[case] shown: &str) {
    assert_eq!(without_answer("FETCH")(error).to_string(), shown);
}

#[rstest]
#[case::open("EXAMINE", "no usable answer (EXAMINE)")]
#[case::search("UID SEARCH", "no usable answer (SEARCH)")]
#[case::sizes("UID FETCH 1,2 ", "no usable answer (FETCH)")]
#[tokio::test]
async fn a_sync_that_fails_names_no_mail(
    #[case] breaks_at: &'static str,
    #[case] expected: &str,
) -> Result<()> {
    let (cfg, inbox) = (settings()?, ImapFolder::try_new("INBOX")?);
    let mut session = session(breaks_at).await?;
    let work = fetch_folder_on_session(&mut session, &cfg, &inbox, None, 1_000, soon());
    let error = seen(work).await?.0.err().context("it read the answer")?;
    assert!(format!("{error:#}").ends_with(expected), "{error:#}");
    Ok(())
}

#[tokio::test]
async fn a_sync_that_stops_early_logs_no_mail() -> Result<()> {
    let (cfg, inbox) = (settings()?, ImapFolder::try_new("INBOX")?);
    let mut session = session("UID FETCH 2 ").await?;
    let work = fetch_folder_on_session(&mut session, &cfg, &inbox, None, 1_000, soon());
    let (found, logged) = seen(work).await?;
    assert_eq!(found?.messages.len(), 1);
    assert!(logged.contains("no usable answer (FETCH)"), "{logged}");
    Ok(())
}

#[rstest]
#[case("CAPABILITY")]
#[case("LIST")]
#[case("EXAMINE")]
#[case("UID FETCH")]
#[tokio::test]
async fn looking_for_a_mail_names_no_other(#[case] breaks_at: &'static str) -> Result<()> {
    let place = ImapMessageFetchRef::try_new("INBOX", 1, 42)?;
    let mut session = session(breaks_at).await?;
    let work = find_drafts(&mut session, Some(&place), 1_000, soon());
    let (found, _) = seen(work).await?;
    assert!(matches!(found, Err(ConnectorError::Unavailable(_))));
    Ok(())
}

#[rstest]
#[case("SELECT")]
#[case("UID MOVE")]
#[tokio::test]
async fn a_move_logs_no_mail(#[case] breaks_at: &'static str) -> Result<()> {
    let moves = [MailMove {
        is_gmail: false,
        place: ImapMessageFetchRef::try_new("INBOX", 1, 42)?,
        to: ImapFolder::try_new("Archive")?,
        action: myctx_types::MoveAction::Archive,
        stays: false,
    }];
    let mut session = session(breaks_at).await?;
    let (_, logged) = seen(move_mails(&mut session, &moves, soon())).await?;
    assert!(logged.contains("no usable answer"), "{logged}");
    Ok(())
}

#[tokio::test]
async fn saving_a_draft_logs_no_mail() -> Result<()> {
    let folder = ImapFolder::try_new("Drafts")?;
    let mut session = session("APPEND").await?;
    let work = save_draft(&mut session, &folder, MAIL.as_bytes(), soon());
    let (_, logged) = seen(work).await?;
    assert!(logged.contains("no usable answer (APPEND)"), "{logged}");
    Ok(())
}

#[rstest]
#[case("greeting", "no usable answer (greeting)")]
#[case("STARTTLS", "no usable answer (STARTTLS)")]
#[tokio::test]
async fn connecting_names_no_mail(
    #[case] breaks_at: &'static str,
    #[case] expected: &str,
) -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let cfg = MailSettings {
        port: listener.local_addr()?.port(),
        tls_mode: ImapTlsMode::StartTls,
        ..settings()?
    };
    tokio::spawn(async move { serve(listener.accept().await?.0, breaks_at).await });
    let login = MailLogin {
        username: "alice".to_owned(),
        password: MailPassword::new("password".into()),
    };
    let hosts = ["127.0.0.1".parse()?];
    let work = LiveImapTransport.test_and_list_folders(&cfg, &login, &hosts);
    let Err(ConnectorError::Unavailable(failed)) = seen(work).await?.0 else {
        anyhow::bail!("it read the answer");
    };
    let error = format!("{:#}", failed.error);
    assert!(error.ends_with(expected), "{error}");
    Ok(())
}
