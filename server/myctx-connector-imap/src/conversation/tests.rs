use std::time::Duration;

use anyhow::{Context as _, Result};
use rstest::rstest;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader, DuplexStream};
use tokio::task::JoinHandle;

use super::*;

struct FakeMail {
    uid: u32,
    headers: String,
    flags: &'static str,
    gmail_thread: u64,
    /// What the server says, if it is not the real size.
    said_size: Option<usize>,
}

struct FakeFolder {
    name: &'static str,
    uses: &'static str,
    mails: Vec<FakeMail>,
}

/// A server that knows only what this file needs. Any other command is refused.
#[derive(Default)]
struct FakeServer {
    capabilities: &'static str,
    folders: Vec<FakeFolder>,
    /// It says no to a command with this text.
    refuses: Option<&'static str>,
    /// It never answers a command with this text.
    hangs_at: Option<&'static str>,
    /// Before each answer.
    delay: Duration,
    /// It closes the connection at a command with this text.
    breaks_at: Option<&'static str>,
}

/// Each mail is one minute newer than the one with the UID before it.
fn mail(uid: u32, id: &str, references: &[&str]) -> FakeMail {
    let references: String = references.iter().map(|id| format!(" <{id}>")).collect();
    let (hour, minute) = (uid / 60, uid % 60);
    FakeMail {
        uid,
        headers: format!(
            "From: Bob <bob@example.com>\r\nSubject: Trip\r\nMessage-ID: <{id}>\r\n\
             References:{references}\r\nDate: Tue, 01 Dec 2026 {hour:02}:{minute:02}:00 +0000\r\n\r\n"
        ),
        flags: "",
        gmail_thread: 0,
        said_size: None,
    }
}

fn folder(name: &'static str, uses: &'static str, mails: Vec<FakeMail>) -> FakeFolder {
    FakeFolder { name, uses, mails }
}

impl FakeMail {
    fn text(&self) -> String {
        format!("{}Text of {}\r\n", self.headers, self.uid)
    }

    fn matches(&self, search: &str) -> bool {
        if let Some(number) = search.strip_prefix("X-GM-THRID ") {
            return number == self.gmail_thread.to_string();
        }
        search.split("HEADER ").skip(1).any(|term| {
            let Some((name, rest)) = term.split_once(" \"") else {
                return false;
            };
            let wanted = rest.rsplit_once('"').map_or(rest, |(wanted, _)| wanted);
            let wanted = wanted.replace("\\\"", "\"").replace("\\\\", "\\");
            self.headers.to_lowercase().lines().any(|line| {
                let value = line.strip_prefix(&format!("{}:", name.to_lowercase()));
                value.is_some_and(|value| value.contains(&wanted))
            })
        })
    }

    fn answer(&self, fields: &str) -> String {
        let Self { uid, flags, .. } = self;
        let text = self.text();
        match fields {
            SEARCH_FIELDS => format!(
                "* 1 FETCH (UID {uid} FLAGS ({flags}) RFC822.SIZE {} BODY[HEADER] {{{}}}\r\n{})\r\n",
                self.said_size.unwrap_or(text.len()),
                self.headers.len(),
                self.headers
            ),
            "(UID BODY.PEEK[])" => {
                format!(
                    "* 1 FETCH (UID {uid} BODY[] {{{}}}\r\n{text})\r\n",
                    text.len()
                )
            }
            "(UID X-GM-THRID)" => {
                format!("* 1 FETCH (UID {uid} X-GM-THRID {})\r\n", self.gmail_thread)
            }
            _ => String::new(),
        }
    }
}

impl FakeServer {
    /// The lines before the last one. `None` if it refuses.
    fn answer(&self, open: &mut Option<usize>, command: &str) -> Option<String> {
        let mails = || open.map_or(&[][..], |at| &self.folders[at].mails);
        if self.refuses.is_some_and(|text| command.contains(text)) {
            None
        } else if command.starts_with("LOGIN ") || command == "LOGOUT" {
            Some(String::new())
        } else if command == "CAPABILITY" {
            Some(format!("* CAPABILITY IMAP4rev1 {}\r\n", self.capabilities))
        } else if command.starts_with("LIST ") {
            let line =
                |one: &FakeFolder| format!("* LIST ({}) \"/\" \"{}\"\r\n", one.uses, one.name);
            Some(self.folders.iter().map(line).collect())
        } else if let Some(name) = command.strip_prefix("EXAMINE ") {
            let name = name.trim_matches('"');
            *open = self.folders.iter().position(|one| one.name == name);
            open.map(|_| "* 1 EXISTS\r\n* OK [UIDVALIDITY 42] ok\r\n".to_owned())
        } else if let Some(search) = command.strip_prefix("UID SEARCH ") {
            let found = mails().iter().filter(|mail| mail.matches(search));
            let uids: String = found.map(|mail| format!(" {}", mail.uid)).collect();
            Some(format!("* SEARCH{uids}\r\n"))
        } else if let Some(rest) = command.strip_prefix("UID FETCH ") {
            let (uids, fields) = rest.split_once(' ')?;
            let uids: Vec<_> = uids.split(',').map(ToOwned::to_owned).collect();
            let wanted = |mail: &&FakeMail| uids.contains(&mail.uid.to_string());
            let answers = mails().iter().filter(wanted);
            Some(answers.map(|mail| mail.answer(fields)).collect())
        } else {
            None
        }
    }

    /// The session, and all commands that the server gets.
    async fn start(
        self,
    ) -> Result<(
        async_imap::Session<DuplexStream>,
        JoinHandle<Result<Vec<String>>>,
    )> {
        let (client, server) = tokio::io::duplex(1024 * 1024);
        let task = tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(server);
            let mut lines = BufReader::new(read).lines();
            let (mut commands, mut open) = (Vec::new(), None);
            while let Some(line) = lines.next_line().await? {
                let (tag, command) = line.split_once(' ').context("no tag")?;
                commands.push(command.to_owned());
                if self.breaks_at.is_some_and(|text| command.contains(text)) {
                    break;
                }
                if self.hangs_at.is_some_and(|text| command.contains(text)) {
                    continue;
                }
                tokio::time::sleep(self.delay).await;
                let answer = match self.answer(&mut open, command) {
                    Some(lines) => format!("{lines}{tag} OK done\r\n"),
                    None => format!("{tag} NO not here\r\n"),
                };
                write.write_all(answer.as_bytes()).await?;
            }
            Ok(commands)
        });
        let session = async_imap::Client::new(client)
            .login("alice", "secret")
            .await
            .map_err(|(error, _)| error)?;
        Ok((session, task))
    }
}

const SIZE_LIMIT: usize = 100_000;

/// What the server returns for the mail in the inbox with this UID, and the commands after the sign-in.
async fn find_with_commands(
    server: FakeServer,
    uid: u32,
) -> Result<(Result<FoundConversation, ConnectorError>, Vec<String>)> {
    let (mut session, task) = server.start().await?;
    let found = find_conversation(
        &mut session,
        &ConversationRequest {
            mail: &ImapMessageFetchRef::try_new("INBOX", uid, 42)?,
            folders: &[ImapFolder::try_new("School")?],
            max_message_bytes: SIZE_LIMIT,
            deadline: Instant::now() + Duration::from_secs(20),
        },
    )
    .await;
    drop(session);
    Ok((found, task.await??.split_off(1)))
}

async fn find(server: FakeServer, uid: u32) -> Result<FoundConversation> {
    Ok(find_with_commands(server, uid).await?.0?)
}

fn uids(found: &FoundConversation) -> Vec<u32> {
    found.mails.iter().map(|one| one.place.uid.get()).collect()
}

/// The first mail is in the archive, the answer in the folder for sent mails.
fn trip() -> FakeServer {
    FakeServer {
        folders: vec![
            folder(
                "INBOX",
                "",
                vec![
                    mail(20, "second@example.com", &["first@example.com"]),
                    mail(21, "same-subject@example.com", &[]),
                ],
            ),
            folder("Old", r"\Archive", vec![mail(10, "first@example.com", &[])]),
            folder(
                "Out",
                r"\Sent",
                vec![mail(30, "answer@example.com", &["first@example.com"])],
            ),
            folder(
                "School",
                "",
                vec![mail(40, "last@example.com", &["answer@example.com"])],
            ),
            folder(
                "Bin",
                r"\Trash",
                vec![mail(50, "deleted@example.com", &["first@example.com"])],
            ),
            folder(
                "Spam",
                r"\Junk",
                vec![mail(51, "spam@example.com", &["first@example.com"])],
            ),
            folder(
                "Not sent",
                r"\Drafts",
                vec![mail(52, "draft@example.com", &["first@example.com"])],
            ),
            folder(
                "Elsewhere",
                "",
                vec![mail(53, "elsewhere@example.com", &["first@example.com"])],
            ),
        ],
        ..FakeServer::default()
    }
}

/// The last one names only the answer, so it takes a second search.
#[tokio::test]
async fn a_conversation_is_found_in_all_its_folders() -> Result<()> {
    let (found, commands) = find_with_commands(trip(), 20).await?;
    let found = found?;
    assert_eq!(uids(&found), [40, 30, 20, 10]);
    assert!(found.complete);
    found.mails.iter().try_for_each(|one| {
        let raw = String::from_utf8(one.raw.clone().context("no text")?)?;
        let end = format!("Text of {}\r\n", one.place.uid);
        assert!(raw.ends_with(&end), "{raw}");
        anyhow::Ok(())
    })?;
    // It never opens a folder for writing and never marks a mail as read.
    commands.iter().for_each(|command| {
        let reads = ["CAPABILITY", "LIST ", "EXAMINE ", "UID SEARCH ", "LOGOUT"]
            .iter()
            .any(|allowed| command.starts_with(allowed))
            || command.starts_with("UID FETCH ")
                && (command.ends_with(SEARCH_FIELDS) || command.ends_with("(UID BODY.PEEK[])"));
        assert!(reads, "{command}");
    });
    Ok(())
}

/// Many servers mark no folder for sent mails. Then nobody knows if there is an answer.
#[tokio::test]
async fn without_a_folder_for_sent_mails_it_is_not_complete() -> Result<()> {
    let server = FakeServer {
        folders: vec![folder("INBOX", "", vec![mail(20, "only@example.com", &[])])],
        ..FakeServer::default()
    };
    let found = find(server, 20).await?;
    assert_eq!((uids(&found), found.complete), (vec![20], false));
    Ok(())
}

#[tokio::test]
async fn a_server_that_can_name_the_use_of_its_folders_is_asked() -> Result<()> {
    let server = FakeServer {
        capabilities: "SPECIAL-USE LIST-EXTENDED",
        ..trip()
    };
    let (found, commands) = find_with_commands(server, 20).await?;
    assert_eq!(uids(&found?).len(), 4);
    let asks = r#"LIST "" "*" RETURN (SPECIAL-USE)"#;
    assert!(
        commands.iter().any(|command| command == asks),
        "{commands:?}"
    );
    Ok(())
}

#[rstest]
#[case::a_folder("EXAMINE \"Out\"", &[20, 10])]
#[case::each_search("UID SEARCH", &[20])]
#[case::the_list("LIST", &[20])]
#[tokio::test]
async fn what_the_server_refuses_makes_it_incomplete(
    #[case] refused: &'static str,
    #[case] expected: &[u32],
) -> Result<()> {
    let server = FakeServer {
        refuses: Some(refused),
        ..trip()
    };
    let found = find(server, 20).await?;
    assert_eq!((uids(&found).as_slice(), found.complete), (expected, false));
    Ok(())
}

#[rstest]
#[case::the_server_hangs(FakeServer { hangs_at: Some("EXAMINE \"Old\""), ..trip() })]
#[case::the_connection_breaks(FakeServer { breaks_at: Some("EXAMINE \"Old\""), ..trip() })]
#[tokio::test(start_paused = true)]
async fn a_failure_on_the_way_leaves_what_was_found(#[case] server: FakeServer) -> Result<()> {
    let start = Instant::now();
    let found = find(server, 20).await?;
    // The folder for sent mails came before.
    assert_eq!((uids(&found), found.complete), (vec![30, 20], false));
    assert!(start.elapsed() <= Duration::from_secs(20));
    Ok(())
}

/// The search stops after half of the time, so there is some left for the texts.
#[tokio::test(start_paused = true)]
async fn a_slow_server_still_returns_texts() -> Result<()> {
    let server = FakeServer {
        delay: Duration::from_secs(1),
        ..trip()
    };
    let found = find(server, 20).await?;
    assert_eq!((uids(&found), found.complete), (vec![30, 20, 10], false));
    assert!(found.mails.iter().all(|one| one.raw.is_some()));
    Ok(())
}

/// Only the texts are missing.
#[tokio::test(start_paused = true)]
async fn a_server_that_hangs_at_a_text_leaves_the_names() -> Result<()> {
    let server = FakeServer {
        hangs_at: Some("UID FETCH 30 (UID BODY.PEEK[])"),
        ..trip()
    };
    let found = find(server, 20).await?;
    let with_text = |one: &FoundMail| one.raw.is_some();
    assert_eq!(uids(&found), [40, 30, 20, 10]);
    assert_eq!(
        found.mails.iter().map(with_text).collect::<Vec<_>>(),
        [true, false, false, false]
    );
    assert!(!found.complete);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn without_the_mail_itself_there_is_no_conversation() -> Result<()> {
    let (missing, _) = find_with_commands(trip(), 99).await?;
    assert!(matches!(missing, Err(ConnectorError::NotFound)));
    let hangs = FakeServer {
        hangs_at: Some("EXAMINE"),
        ..trip()
    };
    let (late, _) = find_with_commands(hangs, 20).await?;
    assert!(
        matches!(&late, Err(ConnectorError::Unavailable(why)) if why.reason == Reason::TimedOut),
        "{late:?}"
    );
    let (mut session, _task) = trip().start().await?;
    let old = ConversationRequest {
        mail: &ImapMessageFetchRef::try_new("INBOX", 20, 41)?,
        folders: &[],
        max_message_bytes: SIZE_LIMIT,
        deadline: Instant::now() + Duration::from_secs(20),
    };
    let changed = find_conversation(&mut session, &old).await;
    assert!(matches!(changed, Err(ConnectorError::Changed(_))));
    Ok(())
}

/// The trash of Gmail has a copy too, and Gmail also counts mails that share only the subject.
#[tokio::test]
async fn gmail_searches_all_mails_by_its_own_number() -> Result<()> {
    let numbered = |mail: FakeMail| FakeMail {
        gmail_thread: 7,
        ..mail
    };
    let server = FakeServer {
        capabilities: "X-GM-EXT-1",
        folders: vec![
            folder(
                "INBOX",
                "",
                vec![numbered(mail(
                    20,
                    "second@example.com",
                    &["first@example.com"],
                ))],
            ),
            folder(
                "Everything",
                r"\All",
                vec![
                    numbered(mail(10, "first@example.com", &[])),
                    numbered(FakeMail {
                        uid: 11,
                        ..mail(20, "second@example.com", &["first@example.com"])
                    }),
                    numbered(mail(12, "answer@example.com", &["second@example.com"])),
                    numbered(mail(13, "same-subject@example.com", &[])),
                    numbered(FakeMail {
                        flags: r"\Draft",
                        ..mail(14, "draft@example.com", &["first@example.com"])
                    }),
                ],
            ),
            folder("Out", r"\Sent", Vec::new()),
        ],
        ..FakeServer::default()
    };
    let (found, commands) = find_with_commands(server, 20).await?;
    let found = found?;
    // 11 is the same mail as the one that somebody asked for.
    assert_eq!((uids(&found), found.complete), (vec![20, 12, 10], true));
    let searches: Vec<_> = commands
        .iter()
        .filter(|command| command.starts_with("UID SEARCH"))
        .collect();
    assert_eq!(searches, ["UID SEARCH X-GM-THRID 7"]);
    assert!(!commands.iter().any(|command| command.contains("Out")));
    Ok(())
}

/// The mail that somebody asked for is the oldest one.
#[tokio::test]
async fn a_long_conversation_keeps_its_newest_mails_and_the_asked_one() -> Result<()> {
    let many = (2..=130)
        .map(|uid| mail(uid, &format!("{uid}@example.com"), &["first@example.com"]))
        .collect();
    let server = FakeServer {
        folders: vec![
            folder("INBOX", "", vec![mail(1, "first@example.com", &[])]),
            folder("Out", r"\Sent", many),
        ],
        ..FakeServer::default()
    };
    let found = find(server, 1).await?;
    let mut expected: Vec<_> = (32..=130).rev().collect();
    expected.push(1);
    assert_eq!(uids(&found), expected);
    let with_text = found.mails.iter().take_while(|one| one.raw.is_some());
    assert_eq!(with_text.count(), MAX_TEXTS);
    let texts = found.mails.iter().filter(|one| one.raw.is_some());
    assert_eq!(texts.count(), MAX_TEXTS);
    assert!(!found.complete);
    Ok(())
}

/// The server says the size before, and can send more.
#[tokio::test]
async fn a_mail_that_is_too_big_has_no_text() -> Result<()> {
    let filler = format!("X-Filler: {}\r\n\r\n", "a".repeat(SIZE_LIMIT));
    let big = |uid: u32, said_size| {
        let mut mail = mail(uid, &format!("{uid}@example.com"), &["first@example.com"]);
        mail.headers = mail
            .headers
            .replacen("\r\n\r\n", &format!("\r\n{filler}"), 1);
        mail.said_size = said_size;
        mail
    };
    let server = FakeServer {
        folders: vec![
            folder(
                "INBOX",
                "",
                vec![
                    mail(1, "first@example.com", &[]),
                    big(2, None),
                    big(3, Some(10)),
                ],
            ),
            folder("Out", r"\Sent", Vec::new()),
        ],
        ..FakeServer::default()
    };
    let (found, commands) = find_with_commands(server, 1).await?;
    let found = found?;
    let texts: Vec<_> = found.mails.iter().map(|one| one.raw.is_some()).collect();
    assert_eq!(
        (uids(&found), texts),
        (vec![3, 2, 1], vec![false, false, true])
    );
    let text_of = |uid: u32| format!("UID FETCH {uid} (UID BODY.PEEK[])");
    assert!(!commands.contains(&text_of(2)) && commands.contains(&text_of(3)));
    Ok(())
}

/// Anybody can write an ID. A server also finds one that is only a part of another.
#[tokio::test]
async fn an_id_from_a_stranger_does_no_harm() -> Result<()> {
    let many: Vec<_> = (0..1_000).map(|n| format!("{n}@many.example")).collect();
    let many: Vec<_> = many.iter().map(String::as_str).collect();
    let server = |ids: &[&str], others| FakeServer {
        folders: vec![
            folder("INBOX", "", vec![mail(20, "a@example.com", ids)]),
            folder("Out", r"\Sent", others),
            folder("School", "", Vec::new()),
        ],
        ..FakeServer::default()
    };
    let part_of_another = vec![mail(21, "b@example.com", &["aa@example.com"])];
    let found = find(server(&[], part_of_another), 20).await?;
    assert_eq!((uids(&found), found.complete), (vec![20], true));

    let quoted = r#"x")_logout_"\@example.com"#;
    let answer = vec![mail(21, "b@example.com", &[quoted])];
    let (found, commands) = find_with_commands(server(&[quoted], answer), 20).await?;
    let found = found?;
    assert_eq!((uids(&found), found.complete), (vec![21, 20], true));
    assert!(
        commands
            .iter()
            .any(|one| one.contains(r#""x\")_logout_\"\\@example.com""#))
    );

    let (found, commands) = find_with_commands(server(&many, Vec::new()), 20).await?;
    assert_eq!(uids(&found?), [20]);
    assert!(commands.len() < 50, "{}", commands.len());
    assert!(commands.iter().all(|command| command.len() < 8_000));

    let found = find(server(&["käse@example.com"], Vec::new()), 20).await?;
    assert_eq!((uids(&found), found.complete), (vec![20], false));
    Ok(())
}

/// Also not if the person chose the folder for the sync.
#[tokio::test]
async fn a_folder_for_deleted_mails_is_left_out() -> Result<()> {
    let server = FakeServer {
        folders: vec![
            folder("INBOX", "", vec![mail(20, "first@example.com", &[])]),
            folder("Out", r"\Sent", Vec::new()),
            folder(
                "School",
                r"\Trash",
                vec![mail(40, "deleted@example.com", &["first@example.com"])],
            ),
        ],
        ..FakeServer::default()
    };
    let found = find(server, 20).await?;
    assert_eq!((uids(&found), found.complete), (vec![20], true));
    Ok(())
}

/// Each answer names 15 other mails that nobody has.
#[tokio::test]
async fn many_ids_do_not_make_many_searches() -> Result<()> {
    let answers = (2..=60).map(|uid| {
        let mut ids: Vec<_> = (0..15).map(|n| format!("{uid}-{n}@many.example")).collect();
        ids.push("first@example.com".to_owned());
        let ids: Vec<_> = ids.iter().map(String::as_str).collect();
        mail(uid, &format!("{uid}@example.com"), &ids)
    });
    let server = FakeServer {
        folders: vec![
            folder("INBOX", "", vec![mail(1, "first@example.com", &[])]),
            folder("Out", r"\Sent", answers.collect()),
        ],
        ..FakeServer::default()
    };
    let (found, commands) = find_with_commands(server, 1).await?;
    let found = found?;
    assert_eq!((uids(&found).len(), found.complete), (60, false));
    let searches = commands.iter().filter(|one| one.starts_with("UID SEARCH"));
    // One for the first mail, and then 20 with ten IDs each, in two folders.
    assert!(searches.count() <= 42);
    Ok(())
}

/// A server finds "." in every ID.
#[tokio::test]
async fn a_short_id_does_not_hide_the_mails_of_the_others() -> Result<()> {
    let mut mails = vec![mail(1, "first@example.com", &[])];
    mails.extend((2..=130).map(|uid| mail(uid, &format!("{uid}@other.example"), &[])));
    mails.push(mail(131, "last@example.com", &["first@example.com", "."]));
    let server = FakeServer {
        folders: vec![
            folder("INBOX", "", mails),
            folder("Out", r"\Sent", Vec::new()),
        ],
        ..FakeServer::default()
    };
    let found = find(server, 131).await?;
    assert_eq!((uids(&found), found.complete), (vec![131, 1], false));
    Ok(())
}

#[tokio::test]
async fn long_ids_do_not_make_a_line_too_long() -> Result<()> {
    let ids: Vec<_> = (0..15)
        .map(|n| format!("{n:02}{}", "\"".repeat(250)))
        .collect();
    let ids: Vec<_> = ids.iter().map(String::as_str).collect();
    let server = FakeServer {
        folders: vec![
            folder("INBOX", "", vec![mail(1, "first@example.com", &ids)]),
            folder("Out", r"\Sent", Vec::new()),
            folder("School", "", Vec::new()),
        ],
        ..FakeServer::default()
    };
    let (found, commands) = find_with_commands(server, 1).await?;
    assert!(found?.complete);
    let longest = commands.iter().map(String::len).max();
    assert!(
        longest.is_some_and(|bytes| (4_000..8_000).contains(&bytes)),
        "{longest:?}"
    );
    Ok(())
}

/// Another server than Gmail can also have the trash in the folder with all mails.
#[tokio::test]
async fn only_gmail_is_searched_in_the_folder_with_all_mails() -> Result<()> {
    let mut server = trip();
    let copy = mail(60, "deleted@example.com", &["first@example.com"]);
    server
        .folders
        .push(folder("Everything", r"\All", vec![copy]));
    assert_eq!(uids(&find(server, 20).await?), [40, 30, 20, 10]);
    Ok(())
}

#[tokio::test]
async fn a_draft_that_somebody_asked_for_is_found() -> Result<()> {
    let mut server = trip();
    server.folders[0].mails[0].flags = r"\Draft";
    assert_eq!(uids(&find(server, 20).await?), [40, 30, 20, 10]);
    Ok(())
}

/// Each of them is small enough alone.
#[tokio::test]
async fn all_texts_together_have_a_limit() -> Result<()> {
    let big = |uid: u32| FakeMail {
        said_size: Some(MAX_FOLDER_PASS_BYTES / 2),
        ..mail(uid, &format!("{uid}@example.com"), &["1@example.com"])
    };
    let server = FakeServer {
        folders: vec![folder("INBOX", "", (1..=3).map(big).collect())],
        ..FakeServer::default()
    };
    let (mut session, _task) = server.start().await?;
    let request = ConversationRequest {
        mail: &ImapMessageFetchRef::try_new("INBOX", 1, 42)?,
        folders: &[],
        max_message_bytes: MAX_FOLDER_PASS_BYTES,
        deadline: Instant::now() + Duration::from_secs(20),
    };
    let found = find_conversation(&mut session, &request).await?;
    let texts: Vec<_> = found.mails.iter().map(|one| one.raw.is_some()).collect();
    assert_eq!(
        (uids(&found), texts),
        (vec![3, 2, 1], vec![true, true, false])
    );
    Ok(())
}
