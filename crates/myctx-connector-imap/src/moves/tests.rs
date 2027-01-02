use std::time::Duration;

use anyhow::{Context as _, Result};
use rstest::rstest;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader, DuplexStream};
use tokio::task::JoinHandle;

use super::*;

#[derive(Clone, Debug, PartialEq)]
struct FakeMail {
    uid: u32,
    /// Empty for a mail without one.
    id: &'static str,
    deleted: bool,
    gmail: &'static str,
}

struct FakeFolder {
    name: &'static str,
    uses: &'static str,
    mails: Vec<FakeMail>,
}

/// A mailbox that really moves its mails. Any command that it does not know is refused.
struct FakeServer {
    capabilities: &'static str,
    /// Of all folders. The tests ask for mails of 42.
    uidvalidity: u32,
    folders: Vec<FakeFolder>,
    /// It does not say where a copy is.
    hides_copies: bool,
    /// It says no to a command with this text.
    refuses: Option<&'static str>,
    /// It does what this command says and closes the connection without an answer.
    breaks_after: Option<&'static str>,
    /// The person removes this mail in another program when a move starts.
    vanishes: Option<u32>,
    /// Before each answer to a move.
    delay: Duration,
    /// It never answers this command.
    hangs_at: Option<&'static str>,
}

const MOVE: &str = "MOVE UIDPLUS";
const GMAIL: &str = "MOVE UIDPLUS X-GM-EXT-1";

fn mail(uid: u32, id: &'static str) -> FakeMail {
    FakeMail {
        uid,
        id,
        deleted: false,
        gmail: r"FLAGS () X-GM-LABELS (\Inbox)",
    }
}

/// The inbox, a folder of the person, and an archive that is marked with `uses`.
fn server(capabilities: &'static str, uses: &'static str) -> FakeServer {
    let folder = |name, uses, mails| FakeFolder { name, uses, mails };
    let inbox = vec![mail(1, "one@example.com"), mail(2, "two@example.com")];
    FakeServer {
        capabilities,
        uidvalidity: 42,
        folders: vec![
            folder("INBOX", "", inbox),
            folder("School", "", vec![mail(5, "five@example.com")]),
            folder("Old mails", uses, vec![mail(70, "seventy@example.com")]),
        ],
        hides_copies: false,
        refuses: None,
        breaks_after: None,
        vanishes: None,
        delay: Duration::ZERO,
        hangs_at: None,
    }
}

impl FakeServer {
    fn at(&self, name: &str) -> Option<usize> {
        let name = name.trim_matches('"');
        self.folders.iter().position(|one| one.name == name)
    }

    fn copy(&mut self, from: usize, uid: u32, to: &str) -> Option<String> {
        let to = self.at(to)?;
        let found = self.folders[from].mails.iter().find(|one| one.uid == uid);
        // As real servers do: nothing to move is no error.
        let Some(found) = found.cloned() else {
            return Some(String::new());
        };
        let mails = &mut self.folders[to].mails;
        let new = mails.iter().map(|one| one.uid).max().unwrap_or(0) + 1;
        mails.push(FakeMail { uid: new, ..found });
        Some(match self.capabilities.contains("UIDPLUS") {
            true if !self.hides_copies => format!("[COPYUID 42 {uid} {new}] "),
            _ => String::new(),
        })
    }

    /// The lines before the last one, and what the last one says after `OK`. `None` if it refuses.
    fn answer(&mut self, opened: &mut Option<usize>, command: &str) -> Option<(String, String)> {
        let said = |lines: String| Some((lines, String::new()));
        if self.refuses.is_some_and(|text| command.contains(text)) {
            return None;
        }
        let mut words = command.split_whitespace();
        let (verb, rest) = command.split_once(' ').unwrap_or((command, ""));
        match verb {
            "LOGIN" | "LOGOUT" => said(String::new()),
            "CAPABILITY" => said(format!("* CAPABILITY IMAP4rev1 {}\r\n", self.capabilities)),
            "LIST" => {
                let line =
                    |one: &FakeFolder| format!("* LIST ({}) \"/\" \"{}\"\r\n", one.uses, one.name);
                said(self.folders.iter().map(line).collect())
            }
            "EXAMINE" | "SELECT" => {
                *opened = self.at(rest);
                (*opened)?;
                let uidvalidity = self.uidvalidity;
                said(format!(
                    "* 1 EXISTS\r\n* OK [UIDVALIDITY {uidvalidity}] ok\r\n"
                ))
            }
            _ => {
                let (from, name) = ((*opened)?, words.nth(1)?);
                if name == "SEARCH" {
                    let id = command.split('"').nth(1)?;
                    let mails = self.folders[from].mails.iter();
                    let found = mails.filter(|one| one.id.contains(id));
                    let uids: String = found.map(|one| format!(" {}", one.uid)).collect();
                    return said(format!("* SEARCH{uids}\r\n"));
                }
                let uids: Vec<u32> = words
                    .next()?
                    .split(',')
                    .filter_map(|uid| uid.parse().ok())
                    .collect();
                let uid = *uids.first()?;
                match name {
                    "FETCH" => {
                        let mails = self.folders[from].mails.iter();
                        let wanted = mails.filter(|one| uids.contains(&one.uid));
                        said(wanted.map(|one| one.answer(command)).collect())
                    }
                    "MOVE" => {
                        let vanishes = self.vanishes == Some(uid);
                        let mails = &mut self.folders[from].mails;
                        mails.retain(|one| !vanishes || one.uid != uid);
                        let is_there = mails.iter().any(|one| one.uid == uid);
                        let place = self.copy(from, uid, command.splitn(4, ' ').nth(3)?)?;
                        self.folders[from].mails.retain(|one| one.uid != uid);
                        let place = match place.is_empty() {
                            true => String::new(),
                            false => format!("* OK {place}moved\r\n"),
                        };
                        // Real servers also report here what another program removed.
                        let reports = is_there || self.capabilities.contains("UIDPLUS");
                        let gone = if reports { "* 1 EXPUNGE\r\n" } else { "" };
                        said(format!("{place}{gone}"))
                    }
                    "COPY" => {
                        let place = self.copy(from, uid, command.splitn(4, ' ').nth(3)?)?;
                        Some((String::new(), place))
                    }
                    "STORE" => {
                        let mails = self.folders[from].mails.iter_mut();
                        mails
                            .filter(|one| one.uid == uid)
                            .for_each(|one| one.deleted = command.contains('+'));
                        said(String::new())
                    }
                    "EXPUNGE" => {
                        let is_gone = |one: &FakeMail| one.uid == uid && one.deleted;
                        self.folders[from].mails.retain(|one| !is_gone(one));
                        said(String::new())
                    }
                    _ => None,
                }
            }
        }
    }

    /// The session, and at the end the server with all commands that it got.
    async fn start(mut self) -> Result<(async_imap::Session<DuplexStream>, Task)> {
        let (client, server) = tokio::io::duplex(1024 * 1024);
        let task = tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(server);
            let mut lines = BufReader::new(read).lines();
            let (mut commands, mut opened) = (Vec::new(), None);
            while let Some(line) = lines.next_line().await? {
                let (tag, command) = line.split_once(' ').context("no tag")?;
                commands.push(command.to_owned());
                if self.hangs_at.is_some_and(|text| command.contains(text)) {
                    continue;
                }
                if command.starts_with("UID MOVE") {
                    tokio::time::sleep(self.delay).await;
                }
                let answer = match self.answer(&mut opened, command) {
                    Some((lines, code)) => format!("{lines}{tag} OK {code}done\r\n"),
                    None => format!("{tag} NO not here\r\n"),
                };
                if self.breaks_after.is_some_and(|text| command.contains(text)) {
                    break;
                }
                write.write_all(answer.as_bytes()).await?;
            }
            Ok((self, commands))
        });
        let session = async_imap::Client::new(client)
            .login("alice", "secret")
            .await
            .map_err(|(error, _)| error)?;
        Ok((session, task))
    }

    fn uids(&self, name: &str) -> Vec<u32> {
        let mails = self.at(name).map(|at| &self.folders[at].mails);
        mails.into_iter().flatten().map(|one| one.uid).collect()
    }
}

type Task = JoinHandle<Result<(FakeServer, Vec<String>)>>;

impl FakeMail {
    fn answer(&self, command: &str) -> String {
        let Self { uid, id, .. } = self;
        if command.ends_with("(UID FLAGS X-GM-LABELS)") {
            return format!("* 1 FETCH (UID {uid} {})\r\n", self.gmail);
        }
        let id = match *id {
            "" => String::new(),
            id => format!("Message-ID: <{id}>\r\n"),
        };
        let headers = format!("From: Bob <bob@example.com>\r\nSubject: Mail {uid}\r\n{id}\r\n");
        let (name, text) = match command {
            _ if command.ends_with(SEARCH_FIELDS) => ("BODY[HEADER]", headers),
            _ if command.ends_with("(UID BODY.PEEK[])") => ("BODY[]", format!("{headers}Hello")),
            _ => return format!("* 1 FETCH (UID {uid} FLAGS ())\r\n"),
        };
        let size = text.len();
        format!("* 1 FETCH (UID {uid} RFC822.SIZE {size} {name} {{{size}}}\r\n{text})\r\n")
    }
}

fn place(folder: &str, uid: u32) -> Result<ImapMessageFetchRef> {
    ImapMessageFetchRef::try_new(folder, uid, 42)
}

fn wanted(folder: &str, uid: u32) -> Result<WantedMail> {
    Ok(WantedMail {
        place: place(folder, uid)?,
        message_id: None,
        back_to: None,
    })
}

type Found = Result<Vec<Result<MovableMail, ConnectorError>>, ConnectorError>;

async fn find(
    server: FakeServer,
    action: MoveAction,
    mails: &[WantedMail],
) -> Result<(Found, Vec<String>)> {
    let (mut session, task) = server.start().await?;
    let request = FindToMove {
        action,
        mails,
        max_message_bytes: 10_000,
        deadline: Instant::now() + Duration::from_secs(20),
    };
    let found = find_to_move(&mut session, &request).await;
    drop(session);
    Ok((found, task.await??.1))
}

/// The plan for one mail, or why there is none.
async fn plan(server: FakeServer, action: MoveAction, mail: WantedMail) -> Result<String> {
    let (found, commands) = find(server, action, &[mail]).await?;
    // Looking never changes a mailbox.
    let changes = |command: &&String| {
        ["SELECT", "MOVE", "COPY", "STORE", "EXPUNGE", "BODY["]
            .iter()
            .any(|text| command.contains(text))
    };
    assert_eq!(commands.iter().find(changes), None);
    let one = match found {
        Ok(mut found) => found.pop().context("no result")?,
        Err(error) => Err(error),
    };
    Ok(match one {
        Ok(MovableMail {
            mail, to, stays, ..
        }) => {
            let ImapMessageFetchRef { folder, uid, .. } = mail.place;
            let stays = if stays { " and stays" } else { "" };
            match to {
                Some(to) => format!("{folder} {uid} to {to}{stays}"),
                None => format!("{folder} {uid} by hand"),
            }
        }
        Err(error) => error.to_string(),
    })
}

#[rstest]
#[case::marked(server(MOVE, r"\Archive"), "INBOX", "INBOX 1 to Old mails")]
#[case::another_folder(
    server(MOVE, r"\Archive"),
    "School",
    "This mail or document was not found."
)]
#[case::gmail(server(GMAIL, r"\All"), "INBOX", "INBOX 1 to Old mails")]
#[case::all_mails_of_another_server(
    server(MOVE, r"\All"),
    "INBOX",
    "This mail server does not say which folder is the archive"
)]
#[case::only_a_name(
    server(MOVE, ""),
    "INBOX",
    "This mail server does not say which folder is the archive"
)]
#[case::a_folder_that_nobody_can_open(
    server(MOVE, r"\Archive \NoSelect"),
    "INBOX",
    "This mail server does not say which folder is the archive"
)]
#[case::without_move(server("UIDPLUS", r"\Archive"), "INBOX", "INBOX 1 to Old mails")]
#[case::no_safe_way(
    server("", r"\Archive"),
    "INBOX",
    "This mail server cannot move a single mail safely"
)]
#[tokio::test]
async fn the_server_names_the_archive(
    #[case] server: FakeServer,
    #[case] folder: &str,
    #[case] expected: &str,
) -> Result<()> {
    let plan = plan(server, MoveAction::Archive, wanted(folder, 1)?).await?;
    assert!(plan.starts_with(expected), "{plan}");
    Ok(())
}

#[tokio::test]
async fn what_cannot_be_archived_says_why() -> Result<()> {
    let archive = |server, mail| plan(server, MoveAction::Archive, mail);
    let marked = || server(MOVE, r"\Archive");
    let there = archive(marked(), wanted("Old mails", 70)?).await?;
    assert_eq!(there, "This mail is in that folder already.");
    let nobody = archive(marked(), wanted("Old mails", 99)?).await?;
    assert_eq!(nobody, there);
    // Another program made the folder new, so the number can be another mail.
    let mut old = wanted("INBOX", 1)?;
    old.place.uidvalidity = ImapUidValidity::try_new(41)?;
    let gone = archive(marked(), old).await?;
    assert_eq!(gone, "This mail or document was not found.");
    let gmail = |mails: &[FakeMail]| {
        let mut server = server(GMAIL, r"\All");
        server.folders[2].mails.extend_from_slice(mails);
        server
    };
    let all_mail = archive(
        gmail(&[mail(71, "one@example.com")]),
        wanted("Old mails", 71)?,
    )
    .await?;
    assert_eq!(all_mail, "INBOX 1 to Old mails");
    let not_in_inbox = archive(gmail(&[]), wanted("Old mails", 70)?).await?;
    assert!(
        not_in_inbox.contains("not found in the inbox"),
        "{not_in_inbox}"
    );
    let label = archive(server(GMAIL, r"\All"), wanted("School", 5)?).await?;
    assert_eq!(label, "In Gmail, only a mail in the inbox can be archived.");
    Ok(())
}

/// A conversation also has the answers of the person.
#[rstest]
#[tokio::test]
async fn a_mail_in_a_folder_with_its_own_use_stays(
    #[values(r"\Sent", r"\Drafts", r"\Trash", r"\Junk")] uses: &'static str,
) -> Result<()> {
    let mut server = server(MOVE, r"\Archive");
    server.folders[1].uses = uses;
    let plan = plan(server, MoveAction::Archive, wanted("School", 5)?).await?;
    assert!(plan.contains("so it stays there"), "{plan}");
    Ok(())
}

/// The person archived it in another program.
#[tokio::test]
async fn a_mail_without_an_id_can_leave_the_archive() -> Result<()> {
    let mut server = server("MOVE", r"\Archive");
    server.folders[2].mails.push(mail(71, ""));
    let plan = plan(server, MoveAction::Unarchive, wanted("Old mails", 71)?).await?;
    assert_eq!(plan, "Old mails 71 to INBOX");
    Ok(())
}

#[rstest]
#[case::the_server_says_where_it_goes(MOVE, "INBOX 3 to Old mails")]
#[case::nobody_could_find_it_again("MOVE", "This mail has no ID, and the mail server does not say")]
#[tokio::test]
async fn a_mail_without_an_id(
    #[case] capabilities: &'static str,
    #[case] expected: &str,
) -> Result<()> {
    let mut server = server(capabilities, r"\Archive");
    server.folders[0].mails.push(mail(3, ""));
    let plan = plan(server, MoveAction::Archive, wanted("INBOX", 3)?).await?;
    assert!(plan.starts_with(expected), "{plan}");
    Ok(())
}

/// The mail 70 is in the archive. `same` is another mail there.
#[rstest]
#[case::at_its_place(70, None, None, None, "Old mails 70 to INBOX")]
#[case::back_to_its_folder(70, None, Some("School"), None, "Old mails 70 to School")]
#[case::that_folder_is_gone(70, None, Some("Trip"), None, "Old mails 70 to INBOX")]
#[case::another_mail_is_at_its_place(
    70,
    Some("nobody@example.com"),
    None,
    None,
    "This mail or document was not found."
)]
#[case::found_by_its_id(9, Some("seventy@example.com"), None, None, "Old mails 70 to INBOX")]
#[case::an_id_that_contains_this_one(
    9,
    Some("seventy@example.com"),
    None,
    Some("x-seventy@example.com"),
    "Old mails 70 to INBOX"
)]
#[case::two_with_this_id(
    9,
    Some("seventy@example.com"),
    None,
    Some("seventy@example.com"),
    "Several mails there"
)]
#[case::unknown_id(
    9,
    Some("nobody@example.com"),
    None,
    None,
    "This mail or document was not found."
)]
#[case::no_id(9, None, None, None, "This mail or document was not found.")]
#[tokio::test]
async fn a_mail_is_found_in_the_archive(
    #[case] uid: u32,
    #[case] message_id: Option<&str>,
    #[case] back_to: Option<&str>,
    #[case] same: Option<&'static str>,
    #[case] expected: &str,
) -> Result<()> {
    let mut server = server(MOVE, r"\Archive");
    server.folders[2].mails.extend(same.map(|id| mail(71, id)));
    let wanted = WantedMail {
        place: place("Old mails", uid)?,
        message_id: message_id.map(ToOwned::to_owned),
        back_to: back_to.map(ImapFolder::try_new).transpose()?,
    };
    let plan = plan(server, MoveAction::Unarchive, wanted).await?;
    assert!(plan.starts_with(expected), "{plan}");
    Ok(())
}

#[tokio::test]
async fn only_the_archive_gives_mails_back() -> Result<()> {
    let marked = server(MOVE, r"\Archive");
    let other = plan(marked, MoveAction::Unarchive, wanted("School", 5)?).await?;
    assert_eq!(
        other,
        "This mail is still in its folder and not in the archive."
    );
    // It never moved, and the archive has another mail with this ID.
    let mut copies = server(MOVE, r"\Archive");
    copies.folders[2].mails.push(mail(71, "five@example.com"));
    let mut unmoved = wanted("School", 5)?;
    unmoved.message_id = Some("five@example.com".to_owned());
    let unmoved = plan(copies, MoveAction::Unarchive, unmoved).await?;
    assert_eq!(
        unmoved,
        "This mail is still in its folder and not in the archive."
    );
    // All Mail keeps every mail, so it gets back only the label of the inbox.
    let gmail = server(GMAIL, r"\All");
    let label = plan(gmail, MoveAction::Unarchive, wanted("Old mails", 70)?).await?;
    assert_eq!(label, "Old mails 70 to INBOX and stays");
    Ok(())
}

/// The results as `done` with the new number, `failed` or `unknown`, and then the server and what it was told.
async fn moved(
    server: FakeServer,
    moves: &[(&str, u32, &str, bool)],
) -> Result<(Vec<String>, FakeServer, Vec<String>)> {
    moved_as(server, MoveAction::Archive, moves).await
}

async fn moved_as(
    server: FakeServer,
    action: MoveAction,
    moves: &[(&str, u32, &str, bool)],
) -> Result<(Vec<String>, FakeServer, Vec<String>)> {
    let moves = moves
        .iter()
        .map(|(from, uid, to, stays)| {
            Ok(MailMove {
                action,
                is_gmail: server.capabilities.contains("X-GM-EXT-1"),
                place: place(from, *uid)?,
                to: ImapFolder::try_new(*to)?,
                stays: *stays,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let (mut session, task) = server.start().await?;
    let deadline = Instant::now() + Duration::from_secs(4);
    let results = move_mails(&mut session, &moves, deadline).await;
    drop(session);
    let (server, commands) = task.await??;
    let results = results.iter().map(|one| match one {
        MailMoved::Done(Some(place)) => format!("done {} {}", place.folder, place.uid),
        MailMoved::Done(None) => "done".to_owned(),
        MailMoved::Failed(_) => "failed".to_owned(),
        MailMoved::Unknown => "unknown".to_owned(),
    });
    let changes = ["MOVE", "COPY", "STORE", "EXPUNGE"];
    let is_change = |command: &String| changes.iter().any(|text| command.contains(text));
    let commands = commands.into_iter().filter(is_change).collect();
    Ok((results.collect(), server, commands))
}

const ONE: (&str, u32, &str, bool) = ("INBOX", 1, "Old mails", false);
const TWO: (&str, u32, &str, bool) = ("INBOX", 2, "Old mails", false);

#[tokio::test]
async fn mails_move_and_keep_their_order() -> Result<()> {
    let marked = server(MOVE, r"\Archive");
    let gone = ("INBOX", 9, "Old mails", false);
    let five = ("School", 5, "Old mails", false);
    let (results, server, _) = moved(marked, &[five, ONE, gone, TWO]).await?;
    // The inbox comes first, because each folder is opened only once.
    let expected = [
        "done Old mails 73",
        "done Old mails 71",
        "failed",
        "done Old mails 72",
    ];
    assert_eq!(results, expected);
    assert_eq!(server.uids("Old mails"), [70, 71, 72, 73]);
    assert!(server.uids("INBOX").is_empty() && server.uids("School").is_empty());
    Ok(())
}

/// After the search, the server gave its mails new numbers. The number 1 can be another mail now.
#[tokio::test]
async fn a_number_from_before_moves_nothing() -> Result<()> {
    let mut renumbered = server(MOVE, r"\Archive");
    renumbered.uidvalidity = 43;
    let (results, server, commands) = moved(renumbered, &[ONE]).await?;
    assert_eq!(results, ["failed"]);
    assert_eq!(server.uids("INBOX"), [1, 2]);
    assert!(commands.is_empty(), "{commands:?}");
    Ok(())
}

/// The person marked the mail 2 as deleted in another program. It has to stay.
#[tokio::test]
async fn without_move_only_this_mail_is_removed() -> Result<()> {
    let mut old = server("UIDPLUS", r"\Archive");
    old.folders[0].mails[1].deleted = true;
    let (results, server, commands) = moved(old, &[ONE]).await?;
    assert_eq!(results, ["done Old mails 71"]);
    assert_eq!(server.uids("INBOX"), [2]);
    let expected = [
        r#"UID COPY 1 "Old mails""#,
        r"UID STORE 1 +FLAGS.SILENT (\Deleted)",
        "UID EXPUNGE 1",
    ];
    assert_eq!(commands, expected);
    Ok(())
}

#[tokio::test]
async fn a_mail_that_stays_is_only_copied() -> Result<()> {
    let back = ("Old mails", 70, "INBOX", true);
    let (results, server, commands) = moved(server(GMAIL, r"\All"), &[back]).await?;
    assert_eq!(results, ["done INBOX 3"]);
    assert_eq!(server.uids("Old mails"), [70]);
    assert_eq!(commands, [r#"UID COPY 70 "INBOX""#]);
    Ok(())
}

#[tokio::test]
async fn a_server_that_can_do_neither_changes_nothing() -> Result<()> {
    let (results, _, commands) = moved(server("", r"\Archive"), &[ONE]).await?;
    assert_eq!(results, ["failed"]);
    assert!(commands.is_empty(), "{commands:?}");
    Ok(())
}

#[tokio::test]
async fn a_refused_move_changes_nothing() -> Result<()> {
    let mut server = server(MOVE, r"\Archive");
    server.refuses = Some("UID MOVE 1 ");
    let (results, server, _) = moved(server, &[ONE, TWO]).await?;
    assert_eq!(results, ["failed", "done Old mails 71"]);
    assert_eq!(server.uids("INBOX"), [1]);
    Ok(())
}

/// Otherwise the next program that empties the folder removes a mail that nobody wanted to delete.
#[tokio::test]
async fn without_the_place_of_the_copy_the_mail_stays() -> Result<()> {
    let mut server = server("UIDPLUS", r"\Archive");
    server.hides_copies = true;
    let (results, server, commands) = moved(server, &[ONE]).await?;
    assert_eq!((results, commands.len()), (vec!["unknown".to_owned()], 1));
    assert_eq!(server.uids("INBOX"), [1, 2]);
    Ok(())
}

#[rstest]
#[case::in_the_inbox(MOVE, r"\Archive", MoveAction::Archive, "INBOX")]
#[case::in_the_archive(MOVE, r"\Archive", MoveAction::Unarchive, "Old mails")]
#[case::in_the_folder_with_all(GMAIL, r"\All", MoveAction::Archive, "Old mails")]
#[tokio::test]
async fn too_large_headers_stay(
    #[case] capabilities: &'static str,
    #[case] uses: &'static str,
    #[case] action: MoveAction,
    #[case] folder: &str,
) -> Result<()> {
    let mut server = server(capabilities, uses);
    let id: &'static str = Box::leak("x".repeat(MAX_HEADER_BYTES).into_boxed_str());
    let at = server.at(folder).context("no such folder")?;
    server.folders[at].mails.push(mail(99, id));
    let mut wanted = wanted(folder, 99)?;
    wanted.message_id = (action == MoveAction::Unarchive).then(|| "one@example.com".to_owned());
    let plan = plan(server, action, wanted).await?;
    assert_eq!(
        plan,
        "The headers of this mail are too large, so it was not moved."
    );
    Ok(())
}

#[tokio::test]
async fn a_mail_that_was_only_copied_is_not_left_as_deleted() -> Result<()> {
    let mut server = server("UIDPLUS", r"\Archive");
    server.refuses = Some("UID EXPUNGE");
    let (results, server, _) = moved(server, &[ONE]).await?;
    assert_eq!(results, ["failed"]);
    assert!(server.folders[0].mails.iter().all(|one| !one.deleted));
    Ok(())
}

/// The server says yes also for a mail that is not there any more.
#[rstest]
#[case::it_can_say_the_new_place(MOVE, "done Old mails 71")]
#[case::it_only_says_that_a_mail_is_gone("MOVE", "done")]
#[tokio::test]
async fn a_mail_that_vanishes_during_the_call_is_unknown(
    #[case] capabilities: &'static str,
    #[case] first: &str,
) -> Result<()> {
    let mut server = server(capabilities, r"\Archive");
    server.vanishes = Some(2);
    let (results, server, _) = moved(server, &[ONE, TWO]).await?;
    assert_eq!(results, [first, "unknown"]);
    assert_eq!(server.uids("Old mails"), [70, 71]);
    Ok(())
}

/// The last quarter of the time is for the move that has started.
#[tokio::test(start_paused = true)]
async fn when_the_time_ends_the_other_mails_are_not_sent() -> Result<()> {
    let mut server = server(MOVE, r"\Archive");
    server.delay = Duration::from_millis(3200);
    let (results, server, commands) = moved(server, &[ONE, TWO]).await?;
    assert_eq!(results, ["done Old mails 71", "failed"]);
    assert_eq!(commands, [r#"UID MOVE 1 "Old mails""#]);
    assert_eq!(server.uids("INBOX"), [2]);
    Ok(())
}

/// Nobody knows if the server did it, so it is not sent again, and no other mail is moved.
#[rstest]
#[case::the_connection_breaks(Some("UID MOVE 1 "), None)]
#[case::no_answer(None, Some("UID MOVE 1 "))]
#[tokio::test]
async fn a_move_without_an_answer_is_unknown(
    #[case] breaks_after: Option<&'static str>,
    #[case] hangs_at: Option<&'static str>,
) -> Result<()> {
    let server = FakeServer {
        breaks_after,
        hangs_at,
        ..server(MOVE, r"\Archive")
    };
    let (results, _, commands) = moved(server, &[ONE, TWO]).await?;
    assert_eq!(results, ["unknown", "failed"]);
    assert_eq!(commands, [r#"UID MOVE 1 "Old mails""#]);
    Ok(())
}

#[rstest]
#[case::after_the_copy("UID COPY")]
#[case::after_the_mark("UID STORE")]
#[case::at_the_end("UID EXPUNGE")]
#[tokio::test]
async fn a_break_in_the_middle_is_unknown(#[case] at: &'static str) -> Result<()> {
    let mut server = server("UIDPLUS", r"\Archive");
    server.breaks_after = Some(at);
    let (results, _, _) = moved(server, &[ONE, TWO]).await?;
    assert_eq!(results, ["unknown", "failed"]);
    Ok(())
}

#[tokio::test]
async fn a_break_before_the_move_is_no_unknown_result() -> Result<()> {
    let mut server = server(MOVE, r"\Archive");
    server.breaks_after = Some("SELECT");
    let (results, _, commands) = moved(server, &[ONE, TWO]).await?;
    assert_eq!(results, ["failed", "failed"]);
    assert!(commands.is_empty(), "{commands:?}");
    Ok(())
}

#[rstest]
#[case::no_archive_needed(MOVE, r"\Trash", "", "INBOX 1 to Old mails")]
#[case::no_marker(MOVE, "", "", "INBOX 1 by hand")]
#[case::not_selectable(MOVE, r"\Trash \NoSelect", "", "INBOX 1 by hand")]
#[case::two_trash_folders(MOVE, r"\Trash", r"\Trash", "INBOX 1 by hand")]
#[case::uidplus_is_not_enough("UIDPLUS", r"\Trash", "", "INBOX 1 by hand")]
#[tokio::test]
async fn only_one_selectable_trash_folder_can_be_offered(
    #[case] capabilities: &'static str,
    #[case] uses: &'static str,
    #[case] school: &'static str,
    #[case] expected: &str,
) -> Result<()> {
    let mut server = server(capabilities, uses);
    server.folders[1].uses = school;
    let plan = plan(server, MoveAction::Delete, wanted("INBOX", 1)?).await?;
    assert_eq!(plan, expected);
    Ok(())
}

#[tokio::test]
async fn trash_lookup_recognizes_gmail_labels() -> Result<()> {
    let mut mailbox = server(GMAIL, r"\Trash");
    mailbox.folders[1].mails.push(mail(6, "one@example.com"));
    let wanted = [wanted("INBOX", 1)?, wanted("School", 6)?];
    let (found, _) = find(mailbox, MoveAction::Delete, &wanted).await?;
    let mails = found?.into_iter().collect::<Result<Vec<_>, _>>()?;
    assert_eq!(mails.len(), 2);
    assert!(mails.iter().all(|one| one.is_gmail));
    assert_eq!(mails[0].message_id, mails[1].message_id);
    Ok(())
}

#[rstest]
#[case::folder(r"\Drafts", r"FLAGS () X-GM-LABELS (\Inbox)")]
#[case::label("", r"FLAGS () X-GM-LABELS (\Inbox \Drafts)")]
#[case::draft("", r"FLAGS () X-GM-LABELS (\Draft)")]
#[case::flag("", r"FLAGS (\Draft) X-GM-LABELS (\Inbox)")]
#[case::no_flags("", r"X-GM-LABELS (\Inbox)")]
#[case::no_labels("", "FLAGS ()")]
#[case::quoted_draft("", r#"FLAGS () X-GM-LABELS ("\\Inbox" "\\Draft")"#)]
#[case::quoted_drafts("", r#"FLAGS () X-GM-LABELS ("\\Inbox" "\\Drafts")"#)]
#[tokio::test]
async fn gmail_drafts_are_refused_even_under_another_label_or_after_approval(
    #[case] uses: &'static str,
    #[case] metadata: &'static str,
) -> Result<()> {
    let changed = || {
        let mut mailbox = server(GMAIL, r"\Trash");
        mailbox.folders[1].uses = uses;
        mailbox.folders[1].mails[0].gmail = metadata;
        mailbox
    };
    let item = wanted("School", 5)?;
    let refused = plan(changed(), MoveAction::Delete, item.clone()).await?;
    assert!(refused.contains("Gmail may discard a draft"), "{refused}");

    // Even a mail which was safe during the lookup must pass a fresh check on the writing connection.
    let safe = plan(server(GMAIL, r"\Trash"), MoveAction::Delete, item).await?;
    assert_eq!(safe, "School 5 to Old mails");
    let moves = [("School", 5, "Old mails", false)];
    let (results, after, commands) = moved_as(changed(), MoveAction::Delete, &moves).await?;
    assert_eq!(results, ["failed"]);
    assert_eq!(after.uids("School"), [5]);
    assert!(commands.is_empty(), "{commands:?}");
    Ok(())
}

#[tokio::test]
async fn a_gmail_move_checks_draft_status_for_each_uid() -> Result<()> {
    let mut mailbox = server(GMAIL, r"\Trash");
    mailbox.folders[0].mails[0].gmail =
        r#"FLAGS () X-GM-LABELS ("\\Inbox" "\\Important" Trip Draft)"#;
    mailbox.folders[0].mails[1].gmail = r"FLAGS (\Draft) X-GM-LABELS (\Inbox)";
    let (results, after, commands) = moved_as(mailbox, MoveAction::Delete, &[ONE, TWO]).await?;
    assert_eq!(results, ["done Old mails 71", "failed"]);
    assert_eq!(after.uids("INBOX"), [2]);
    assert_eq!(commands, [r#"UID MOVE 1 "Old mails""#]);
    Ok(())
}

#[tokio::test]
async fn a_missing_gmail_uid_keeps_its_position_in_the_list() -> Result<()> {
    let mut mailbox = server(GMAIL, r"\Trash");
    mailbox.folders[0].mails[0].gmail =
        r#"FLAGS () X-GM-LABELS ("\\Inbox" "\\Important" Trip Drafts)"#;
    let mails = [
        wanted("INBOX", 1)?,
        wanted("INBOX", 9)?,
        wanted("School", 8)?,
    ];
    let (found, commands) = find(mailbox, MoveAction::Delete, &mails).await?;
    let found = found?;
    assert!(matches!(
        found.as_slice(),
        [
            Ok(_),
            Err(ConnectorError::NotFound),
            Err(ConnectorError::NotFound)
        ]
    ));
    let checks = commands
        .iter()
        .filter(|cmd| cmd.contains("X-GM-LABELS"))
        .collect::<Vec<_>>();
    assert_eq!(checks.len(), 1);
    assert!(checks[0].contains("UID FETCH 1 (UID FLAGS X-GM-LABELS)"));
    Ok(())
}

#[rstest]
#[case::refused(false)]
#[case::broken(true)]
#[tokio::test]
async fn a_failed_gmail_draft_check_never_sends_a_move(#[case] broken: bool) -> Result<()> {
    let mut mailbox = server(GMAIL, r"\Trash");
    if broken {
        mailbox.breaks_after = Some("X-GM-LABELS");
    } else {
        mailbox.refuses = Some("X-GM-LABELS");
    }
    let (results, after, commands) = moved_as(mailbox, MoveAction::Delete, &[ONE]).await?;
    assert_eq!(results, ["failed"]);
    assert_eq!(after.uids("INBOX"), [1, 2]);
    assert!(commands.is_empty());
    Ok(())
}

#[tokio::test]
async fn trash_is_never_guessed_from_the_name() -> Result<()> {
    let mut server = server(MOVE, "");
    server.folders[2].name = "Trash";
    let how = plan(server, MoveAction::Delete, wanted("INBOX", 1)?).await?;
    assert_eq!(how, "INBOX 1 by hand");
    Ok(())
}

#[tokio::test]
async fn a_mail_in_the_trash_cannot_be_deleted_again() -> Result<()> {
    let trash = server(MOVE, r"\Trash");
    let how = plan(trash, MoveAction::Delete, wanted("Old mails", 70)?).await?;
    assert_eq!(how, "This mail is already in the trash.");
    Ok(())
}

#[rstest]
#[case::moves_to_trash(MOVE, r"\Trash", 42, false, "done Old mails 71")]
#[case::lost_move("UIDPLUS", r"\Trash", 42, false, "failed")]
#[case::lost_marker(MOVE, "", 42, false, "failed")]
#[case::lost_access(MOVE, r"\Trash \NoSelect", 42, false, "failed")]
#[case::renumbered(MOVE, r"\Trash", 43, false, "failed")]
#[case::never_copy(MOVE, r"\Trash", 42, true, "failed")]
#[tokio::test]
async fn trash_is_checked_again_and_only_uid_move_can_change_it(
    #[case] capabilities: &'static str,
    #[case] uses: &'static str,
    #[case] validity: u32,
    #[case] stays: bool,
    #[case] expected: &str,
) -> Result<()> {
    let mut mail = server(capabilities, uses);
    mail.uidvalidity = validity;
    let moves = [("INBOX", 1, "Old mails", stays)];
    let (results, server, commands) = moved_as(mail, MoveAction::Delete, &moves).await?;
    assert_eq!(results, [expected]);
    if expected == "failed" {
        assert!(commands.is_empty(), "{commands:?}");
        assert_eq!(server.uids("INBOX"), [1, 2]);
        assert_eq!(server.uids("Old mails"), [70]);
    } else {
        assert_eq!(commands, [r#"UID MOVE 1 "Old mails""#]);
        assert_eq!(server.uids("INBOX"), [2]);
        assert_eq!(server.uids("Old mails"), [70, 71]);
    }
    Ok(())
}

#[tokio::test]
async fn moving_to_a_different_trash_folder_needs_a_new_decision() -> Result<()> {
    let mut mail = server(MOVE, "");
    mail.folders[1].uses = r"\Trash";
    let (results, _, commands) = moved_as(mail, MoveAction::Delete, &[ONE]).await?;
    assert_eq!(results, ["failed"]);
    assert!(commands.is_empty(), "{commands:?}");
    Ok(())
}

#[tokio::test]
async fn losing_the_answer_does_not_repeat_a_move_to_trash() -> Result<()> {
    let mut mail = server(MOVE, r"\Trash");
    mail.breaks_after = Some("UID MOVE");
    let (results, _, commands) = moved_as(mail, MoveAction::Delete, &[ONE, TWO]).await?;
    assert_eq!(results, ["unknown", "failed"]);
    assert_eq!(commands, [r#"UID MOVE 1 "Old mails""#]);
    Ok(())
}
