use std::time::Duration;

use anyhow::{Context as _, Result};
use myctx_types::RecordText;
use rstest::rstest;
use tokio::io::{
    AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader, DuplexStream,
};
use tokio::task::JoinHandle;

use super::*;

/// What a mail server does when it gets a draft.
#[derive(Clone, Copy, PartialEq)]
enum Append {
    Saves,
    RefusesAtOnce,
    RefusesTheText,
    /// It takes the text and closes the connection.
    Breaks,
    /// It takes the text and never answers.
    Hangs,
}

struct FakeServer {
    drafts: &'static str,
    mail: &'static str,
    /// What it says about the size of the mail, if that is wrong.
    said: Option<usize>,
    append: Append,
}

const MARKED: FakeServer = FakeServer {
    drafts: r"\Drafts",
    mail: "From: Bob <bob@example.com>\r\nMessage-ID: <one@example.com>\r\n\r\n",
    said: None,
    append: Append::Saves,
};

type Task = JoinHandle<Result<(Vec<String>, Vec<String>)>>;

impl FakeServer {
    /// The session, and at the end all commands and all texts that the server got.
    async fn start(self) -> Result<(async_imap::Session<DuplexStream>, Task)> {
        let (client, server) = tokio::io::duplex(1024 * 1024);
        let task = tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(server);
            let mut read = BufReader::new(read);
            let (mut commands, mut texts) = (Vec::new(), Vec::new());
            loop {
                let mut line = String::new();
                if read.read_line(&mut line).await? == 0 {
                    return Ok((commands, texts));
                }
                let (tag, command) = line.trim_end().split_once(' ').context("no tag")?;
                commands.push(command.to_owned());
                let lines = match command {
                    "CAPABILITY" => "* CAPABILITY IMAP4rev1\r\n".to_owned(),
                    _ if command.starts_with("LIST") => format!(
                        "* LIST () \"/\" INBOX\r\n* LIST ({}) \"/\" \"Entw&APw-rfe\"\r\n",
                        self.drafts
                    ),
                    _ if command.starts_with("EXAMINE") => {
                        "* 1 EXISTS\r\n* OK [UIDVALIDITY 42] ok\r\n".to_owned()
                    }
                    _ if command.starts_with("UID FETCH 7 ") => {
                        let name = match command.ends_with(SEARCH_FIELDS) {
                            true => "BODY[HEADER]",
                            false => "BODY[]",
                        };
                        let (mail, size) = (self.mail, self.mail.len());
                        let said = self.said.unwrap_or(size);
                        format!(
                            "* 1 FETCH (UID 7 RFC822.SIZE {said} {name} {{{size}}}\r\n{mail})\r\n"
                        )
                    }
                    _ if command.starts_with("APPEND") => {
                        if self.append == Append::RefusesAtOnce {
                            write
                                .write_all(format!("{tag} NO full\r\n").as_bytes())
                                .await?;
                            continue;
                        }
                        let size = command.rsplit_once('{').context("no size")?.1;
                        let size: usize = size.trim_end_matches('}').parse()?;
                        write.write_all(b"+ go on\r\n").await?;
                        let mut text = vec![0; size + 2];
                        read.read_exact(&mut text).await?;
                        texts.push(String::from_utf8(text)?);
                        match self.append {
                            Append::Breaks => return Ok((commands, texts)),
                            Append::Hangs => continue,
                            Append::RefusesTheText => {
                                write
                                    .write_all(format!("{tag} NO bad\r\n").as_bytes())
                                    .await?;
                                continue;
                            }
                            Append::Saves | Append::RefusesAtOnce => String::new(),
                        }
                    }
                    _ => String::new(),
                };
                write
                    .write_all(format!("{lines}{tag} OK done\r\n").as_bytes())
                    .await?;
            }
        });
        let session = async_imap::Client::new(client)
            .login("alice", "secret")
            .await
            .map_err(|(error, _)| error)?;
        Ok((session, task))
    }
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

async fn find(
    server: FakeServer,
    answers: Option<(u32, u32)>,
) -> Result<(Result<DraftPlace, ConnectorError>, Vec<String>)> {
    let answers = answers
        .map(|(uid, uidvalidity)| ImapMessageFetchRef::try_new("INBOX", uid, uidvalidity))
        .transpose()?;
    let (mut session, task) = server.start().await?;
    let found = find_drafts(&mut session, answers.as_ref(), 1_000, soon()).await;
    drop(session);
    let commands = task.await??.0;
    // Looking never changes a mailbox, and marks nothing as read.
    let changes = |one: &&String| {
        ["SELECT", "APPEND", "STORE", "BODY["]
            .iter()
            .any(|text| one.contains(text))
    };
    assert_eq!(commands.iter().find(changes), None);
    Ok((found, commands))
}

#[rstest]
#[case::marked(r"\Drafts", true)]
#[case::only_a_name("", false)]
#[case::another_use(r"\Trash", false)]
#[tokio::test]
async fn the_server_names_the_folder(
    #[case] drafts: &'static str,
    #[case] found: bool,
) -> Result<()> {
    let (place, commands) = find(FakeServer { drafts, ..MARKED }, Some((7, 42))).await?;
    match place {
        Ok(place) => assert_eq!((place.folder.as_str(), found), ("Entw&APw-rfe", true)),
        Err(error) => {
            assert!(
                error.to_string().contains("which folder is for drafts"),
                "{error}"
            );
            assert!(!found);
        }
    }
    // Without a folder it does not even look at the mail.
    assert_eq!(
        commands.iter().any(|one| one.starts_with("UID FETCH")),
        found
    );
    Ok(())
}

#[tokio::test]
async fn it_reads_the_mail_that_a_draft_answers() -> Result<()> {
    let text = |found: Result<DraftPlace, ConnectorError>| -> Result<Option<String>> {
        let raw = found?.answered.context("no mail")?.raw;
        Ok(raw.map(String::from_utf8).transpose()?)
    };
    assert_eq!(text(find(MARKED, Some((7, 42))).await?.0)?, None);
    let mail = "From: Bob <bob@example.com>\r\n\r\nHello";
    let without_id = || FakeServer { mail, ..MARKED };
    let (found, _) = find(without_id(), Some((7, 42))).await?;
    assert_eq!(text(found)?.as_deref(), Some(mail));

    let long: &'static str = format!("{mail}{}", "o".repeat(1_000)).leak();
    for said in [None, Some(10)] {
        let server = FakeServer {
            mail: long,
            said,
            ..MARKED
        };
        let (found, _) = find(server, Some((7, 42))).await?;
        assert!(
            matches!(found, Err(ConnectorError::TooLarge(_))),
            "{said:?}: {found:?}"
        );
    }
    let (found, _) = find(MARKED, Some((8, 42))).await?;
    assert!(matches!(found, Err(ConnectorError::NotFound)), "{found:?}");
    // The server numbered its mails anew, so this is another mail.
    let (found, _) = find(MARKED, Some((7, 41))).await?;
    assert!(
        matches!(found, Err(ConnectorError::Changed(_))),
        "{found:?}"
    );
    let (found, _) = find(MARKED, None).await?;
    assert!(found?.answered.is_none());
    Ok(())
}

#[rstest]
#[case::saves(Append::Saves, "Done")]
#[case::refuses_at_once(Append::RefusesAtOnce, "Failed")]
#[case::refuses_the_text(Append::RefusesTheText, "Failed")]
#[case::breaks(Append::Breaks, "Unknown")]
#[case::hangs(Append::Hangs, "Unknown")]
#[tokio::test(start_paused = true)]
async fn a_draft_is_sent_to_the_server_once(
    #[case] append: Append,
    #[case] expected: &str,
) -> Result<()> {
    let (mut session, task) = FakeServer { append, ..MARKED }.start().await?;
    let folder = ImapFolder::try_new("Entw\"rfe")?;
    let raw = "Subject: Hello\r\n\r\na1 LOGOUT\r\n";
    let saved = save_draft(&mut session, &folder, raw.as_bytes(), soon()).await;
    drop(session);
    assert!(format!("{saved:?}").starts_with(expected), "{saved:?}");
    let (commands, texts) = task.await??;
    let appends: Vec<_> = commands
        .iter()
        .filter(|one| one.starts_with("APPEND"))
        .collect();
    let size = raw.len();
    assert_eq!(
        appends,
        [&format!(r#"APPEND "Entw\"rfe" (\Draft \Seen) {{{size}}}"#)]
    );
    let got = (append != Append::RefusesAtOnce).then(|| format!("{raw}\r\n"));
    assert_eq!(texts, got.into_iter().collect::<Vec<_>>());
    Ok(())
}

fn addresses(list: &[&str]) -> Result<Vec<MailAddress>> {
    Ok(list
        .iter()
        .map(|one| MailAddress::try_new(*one))
        .collect::<Result<_, _>>()?)
}

fn written(to: &[&str], subject: Option<&str>, text: &str) -> Result<WrittenMail> {
    Ok(WrittenMail {
        to: addresses(to)?,
        cc: Vec::new(),
        subject: subject.map(MailSubject::try_new).transpose()?,
        text: RecordText::try_entered(text)?,
        answers: None,
    })
}

/// The draft of an answer to a mail with these headers.
fn answer(headers: &str) -> Result<ReadyMail, ConnectorError> {
    let mail = written(&[], None, "Yes.").map_err(ConnectorError::Other)?;
    let folder = ImapFolder::try_new("Drafts").map_err(ValidationError::from)?;
    let headers = Headers::parse(format!("{headers}\r\n\r\n").as_bytes());
    write(&mail, None, &folder, Some(&headers))
}

/// The names of all headers, as a mail server would see them.
fn header_names(raw: &[u8]) -> Result<Vec<String>> {
    let text = std::str::from_utf8(raw)?;
    let (headers, _) = text.split_once("\r\n\r\n").context("no headers")?;
    let lines = headers
        .split("\r\n")
        .filter(|line| !line.starts_with([' ', '\t']));
    lines
        .map(|line| Ok(line.split_once(':').context("no header")?.0.to_owned()))
        .collect()
}

#[test]
fn a_new_mail_reads_as_it_was_written() -> Result<()> {
    let text = "\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442}, M\u{fc}ller \u{1f600}\n.\nFrom here\n\ntwo  spaces\n";
    let subject = "Gr\u{fc}\u{df}e ".repeat(40);
    let mut mail = written(
        &["bob@example.com", "eve@example.com"],
        Some(&subject),
        text,
    )?;
    mail.cc = addresses(&["dad@example.com"])?;
    let from = MailAddress::try_new("alice@example.org")?;
    let ready = write(&mail, Some(from), &ImapFolder::try_new("Drafts")?, None)?;

    let email = myctx_email::Email::parse(&ready.raw).context("it cannot be read")?;
    let headers = email.headers();
    let shown = |list: &[myctx_email::Address]| -> Vec<String> {
        list.iter().map(ToString::to_string).collect()
    };
    assert_eq!(headers.subject.as_deref(), Some(subject.trim()));
    assert_eq!(shown(&headers.from), ["alice@example.org"]);
    assert_eq!(shown(&headers.to), ["bob@example.com", "eve@example.com"]);
    assert_eq!(shown(&headers.cc), ["dad@example.com"]);
    assert!(headers.date.is_some() && headers.references.is_empty());
    let id = headers.message_id.context("no ID")?.to_string();
    assert!(id.ends_with("@example.org"), "{id}");
    assert_eq!(email.text().trim(), text.trim());
    // Many servers take only this.
    assert!(ready.raw.is_ascii());
    assert!(
        ready
            .raw
            .split(|byte| *byte == b'\n')
            .all(|line| line.len() <= 998)
    );
    let raw = String::from_utf8(ready.raw)?;
    assert_eq!(raw.matches('\n').count(), raw.matches("\r\n").count());
    assert_eq!(raw.matches('\r').count(), raw.matches("\r\n").count());
    Ok(())
}

#[test]
fn an_answer_belongs_to_the_conversation() -> Result<()> {
    let ready = answer(concat!(
        "From: Bob <bob@example.com>\r\nReply-To: Office <office@example.com>, eve@example.com\r\n",
        "Subject: Offer\r\nMessage-ID: <three@example.com>\r\nIn-Reply-To: <two@example.com>\r\n",
        "References: <one@example.com> <two@example.com>",
    ))?;
    assert_eq!(
        ready.to,
        addresses(&["office@example.com", "eve@example.com"])?
    );
    let headers = Headers::parse(&ready.raw);
    let ids = |list: &[myctx_email::MessageId]| -> Vec<String> {
        list.iter().map(ToString::to_string).collect()
    };
    assert_eq!(ids(&headers.in_reply_to), ["three@example.com"]);
    assert_eq!(
        ids(&headers.references),
        ["one@example.com", "two@example.com", "three@example.com"]
    );
    assert_eq!(headers.subject.as_deref(), Some("Re: Offer"));

    // What the assistant says comes first.
    let mail = written(&["dad@example.com"], Some("Another offer"), "Yes.")?;
    let folder = ImapFolder::try_new("Drafts")?;
    let asked = Headers::parse(b"From: bob@example.com\r\nSubject: Offer\r\n\r\n");
    let ready = write(&mail, None, &folder, Some(&asked))?;
    assert_eq!(ready.to, addresses(&["dad@example.com"])?);
    assert_eq!(ready.subject, Some(MailSubject::try_new("Another offer")?));
    assert!(!header_names(&ready.raw)?.contains(&"From".to_owned()));
    Ok(())
}

#[rstest]
#[case::first("Offer", "Re: Offer")]
#[case::again("re: Offer", "re: Offer")]
#[case::nothing("", "Re:")]
#[case::two_letters("Re", "Re: Re")]
#[case::not_ascii("=?utf-8?q?=D0=94=D0=B0?=", "Re: \u{414}\u{430}")]
#[case::a_new_header(
    "=?utf-8?q?Offer=0D=0ABcc:_eve@example.com?=",
    "Re: Offer Bcc: eve@example.com"
)]
#[case::hidden("=?utf-8?q?Pay=E2=80=AEpal?=", "Re: Paypal")]
fn the_subject_of_an_answer(#[case] subject: &str, #[case] expected: &str) -> Result<()> {
    let ready = answer(&format!("From: bob@example.com\r\nSubject: {subject}"))?;
    assert_eq!(ready.subject.context("no subject")?.as_ref(), expected);
    assert!(!header_names(&ready.raw)?.contains(&"Bcc".to_owned()));
    Ok(())
}

/// A stranger wrote the mail that a draft answers.
#[rstest]
#[case::nobody("Subject: Offer")]
#[case::only_a_name("From: Bob <>")]
#[case::one_of_two("From: bob@example.com\r\nReply-To: eve@example.com, \"a b\"@example.com")]
#[case::looks_like_another("From: \u{430}lice@example.com")]
#[case::a_new_header("From: \"bob\r\n Bcc: eve\"@example.com")]
fn an_address_that_it_cannot_use(#[case] headers: &str) {
    let error = answer(headers).err().map(|error| error.to_string());
    assert!(
        error
            .as_deref()
            .is_some_and(|text| text.contains("names no address")),
        "{error:?}"
    );
}

/// The rest of a longer list is not read, so the person would not see that others are missing.
#[test]
fn a_list_that_is_too_long() {
    let from = |count: usize| {
        format!(
            "From: \" \" <>, {}",
            vec!["bob@example.com"; count].join(", ")
        )
    };
    assert!(answer(&from(49)).is_ok());
    assert!(answer(&from(50)).is_err());
}

/// The mail program would read it once more and show something else.
#[test]
fn a_subject_that_is_encoded_twice() {
    let error =
        answer("From: bob@example.com\r\nSubject: =?utf-8?q?=3D=3Futf-8=3Fq=3FHello=3F=3D?=")
            .err()
            .map(|error| error.to_string());
    assert!(
        error
            .as_deref()
            .is_some_and(|text| text.contains("`subject`")),
        "{error:?}"
    );
}

/// Such an address is read only in part, so it would belong to somebody else.
#[test]
fn an_address_that_is_too_long() {
    let from = |count: usize| format!("From: {}@example.com.evil.example", "a".repeat(count));
    assert!(answer(&from(150)).is_ok());
    assert!(answer(&from(160)).is_err());
}

#[rstest]
#[case::a_new_header("<one@example.com\r\n Bcc:eve@example.com>")]
#[case::another_id("<one@example.com> <two@example.com")]
#[case::not_ascii("<\u{434}@example.com>")]
fn an_id_that_it_cannot_use(#[case] id: &str) -> Result<()> {
    let ready = answer(&format!(
        "From: bob@example.com\r\nReferences: <first@example.com> <a\u{434}@example.com>\r\nMessage-ID: {id}"
    ))?;
    let mut names = header_names(&ready.raw)?;
    names.sort_unstable();
    let known = [
        "Content-Transfer-Encoding",
        "Content-Type",
        "Date",
        "In-Reply-To",
        "MIME-Version",
        "Message-ID",
        "References",
        "Subject",
        "To",
    ];
    assert!(
        names.iter().all(|name| known.contains(&name.as_str())),
        "{names:?}"
    );
    assert!(ready.raw.is_ascii());
    let long = format!("<{}@example.com>", "a".repeat(crate::compose::MAX_ID_BYTES));
    let ready = answer(&format!("From: bob@example.com\r\nMessage-ID: {long}"))?;
    assert!(!header_names(&ready.raw)?.contains(&"In-Reply-To".to_owned()));
    Ok(())
}
