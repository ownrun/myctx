//! Moves mails to the archive and back or to the trash. [`move_mails`] is the only code that opens a folder for writing.

use std::collections::{HashMap, HashSet};
use std::fmt;

use async_imap::imap_proto::rfc4315::UidSetMember;
use async_imap::imap_proto::{AttributeValue, MailboxDatum, Response, ResponseCode};
use myctx_connector_api::{ConnectorError, Reason};
use myctx_email::Headers;
use myctx_types::{ImapFolder, MoveAction};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, timeout_at};

use crate::fetch::{MAX_FOLDER_PASS_BYTES, SEARCH_FIELDS, format_uid_seq_set};
use crate::place::{ImapMessageFetchRef, ImapUid, ImapUidValidity};
use crate::search::encode_imap_search_string;
use crate::session::{
    Failed, FolderUse, FoundMail, MAX_HEADER_BYTES, can_name_use, fetch, list_folders, run,
    say_goodbye, uidvalidity_of,
};

/// More mails than this with a part of one ID are no ordinary mails.
const MAX_SAME_ID: usize = 20;
/// RFC 2683 says that a server should accept a line of 8000 bytes.
const MAX_ID_BYTES: usize = 2_000;

#[derive(Debug, Clone)]
pub struct WantedMail {
    pub place: ImapMessageFetchRef,
    /// To look for it in the archive, if it is not at `place`.
    pub message_id: Option<String>,
    /// Missing for the inbox.
    pub back_to: Option<ImapFolder>,
}

/// What to look for, and how long that may take.
pub struct FindToMove<'a> {
    pub action: MoveAction,
    pub mails: &'a [WantedMail],
    pub max_message_bytes: usize,
    pub deadline: Instant,
}

#[derive(Debug, Clone)]
pub struct MovableMail {
    pub mail: FoundMail,
    /// In Gmail the same mail can be reached through several labels.
    pub is_gmail: bool,
    pub message_id: Option<String>,
    /// Missing when the person has to move the mail to the trash by hand.
    pub to: Option<ImapFolder>,
    /// A mail in the folder with all mails stays there.
    pub stays: bool,
}

#[derive(Debug, Clone)]
pub struct MailMove {
    pub action: MoveAction,
    /// Do not skip the label check if the writing connection loses the Gmail extension.
    pub is_gmail: bool,
    pub place: ImapMessageFetchRef,
    pub to: ImapFolder,
    pub stays: bool,
}

#[derive(Debug)]
pub enum MailMoved {
    Done(Option<ImapMessageFetchRef>),
    Failed(ConnectorError),
    Unknown,
}

/// What this server can do.
struct Abilities {
    moves: bool,
    /// It says where a copy is, and can remove a single mail for good.
    uid_plus: bool,
    is_gmail: bool,
}

#[derive(Clone)]
enum Destination {
    Archive(Archive),
    Back(Archive),
    Trash(Option<ImapFolder>),
}

#[derive(Clone)]
struct Archive {
    folder: ImapFolder,
    /// It is the folder of Gmail with all mails, so each mail is always in it.
    has_all: bool,
}

/// Only reads. A mail without a safe trash destination has no plan.
pub(crate) async fn find_to_move<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    request: &FindToMove<'_>,
) -> Result<Vec<Result<MovableMail, ConnectorError>>, ConnectorError> {
    let found = timeout_at(request.deadline, async {
        let capabilities = session
            .capabilities()
            .await
            .map_err(Failed::at("CAPABILITY"))?;
        let can = Abilities {
            moves: capabilities.has_str("MOVE"),
            uid_plus: capabilities.has_str("UIDPLUS"),
            is_gmail: capabilities.has_str("X-GM-EXT-1"),
        };
        if request.action != MoveAction::Delete && !can.moves && !can.uid_plus {
            return Err(ConnectorError::Refused(
                "This mail server cannot move a single mail safely, so nothing was moved."
                    .to_owned(),
            ));
        }
        let folders = list_folders(session, can_name_use(&capabilities)).await?;
        let archive = || Archive::of(&folders, can.is_gmail);
        let destination = match request.action {
            MoveAction::Archive => Destination::Archive(archive()?),
            MoveAction::Unarchive => Destination::Back(archive()?),
            MoveAction::Delete => Destination::Trash(trash(&folders, can.moves)),
        };
        let mut finder = Finder {
            session,
            request,
            can,
            destination,
            folders: folders.into_iter().collect(),
            open: None,
            headers: HashMap::new(),
            bytes: 0,
        };
        finder.find_all().await
    })
    .await
    .map_err(|_elapsed| {
        ConnectorError::unavailable(Reason::TimedOut, "The mailbox did not answer in time.")
    })??;
    say_goodbye(session, request.deadline).await;
    Ok(found)
}

fn unsafe_draft() -> ConnectorError {
    ConnectorError::Invalid(
        "Gmail may discard a draft for good. Leave out drafts and mails whose draft status could not be checked.".to_owned(),
    )
}

// imap-proto keeps the escaped backslash of a quoted IMAP string.
// A user label named "Draft" without a leading backslash is ordinary mail.
fn draft_label(label: &str) -> bool {
    label
        .strip_prefix(r"\\")
        .or_else(|| label.strip_prefix('\\'))
        .is_some_and(|name| {
            name.eq_ignore_ascii_case("Draft") || name.eq_ignore_ascii_case("Drafts")
        })
}

// Gmail exposes the same mail under several labels. Its current folder alone cannot rule out a draft.
// Require one complete response for each UID. Never take a missing flag list as an empty one.
async fn gmail_allows_trash<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    uids: &[ImapUid],
) -> Result<bool, Failed> {
    let set = format_uid_seq_set(uids);
    let command = format!("UID FETCH {set} (UID FLAGS X-GM-LABELS)");
    let answers = run(session, &command, |response| {
        let Response::Fetch(_, values) = response else {
            return None;
        };
        let mut uid = None;
        let mut flags = false;
        let mut labels = false;
        let mut draft = false;
        values.iter().for_each(|value| match value {
            AttributeValue::Uid(number) => uid = ImapUid::new(*number),
            AttributeValue::Flags(names) => {
                flags = true;
                draft |= names
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(r"\Draft"));
            }
            AttributeValue::GmailLabels(names) => {
                labels = true;
                draft |= names.iter().any(|name| draft_label(name));
            }
            _ => {}
        });
        uid.filter(|id| uids.contains(id))
            .map(|id| (id, flags && labels && !draft))
    })
    .await;
    let answers = match answers {
        Ok(answers) => answers,
        // The server's refusal can contain folder names.
        Err(Failed::Refused(_)) => return Ok(false),
        Err(broken) => return Err(broken),
    };
    let mut checked = HashSet::new();
    Ok(answers
        .into_iter()
        .all(|(id, safe)| safe && checked.insert(id))
        && uids.iter().all(|id| checked.contains(id)))
}

/// Never guess a name. A server can advertise several trash folders, for example in shared mailboxes.
fn trash(folders: &[(String, Vec<FolderUse>)], can_move: bool) -> Option<ImapFolder> {
    let mut marked = folders
        .iter()
        .filter(|(_, uses)| uses.contains(&FolderUse::Trash));
    let (name, _) = marked.next()?;
    if !can_move || marked.next().is_some() {
        return None;
    }
    // A normalized name could point at a different folder.
    let folder = ImapFolder::try_new(name.as_str()).ok()?;
    (folder.as_str() == name.as_str() && folder.as_str() != "INBOX").then_some(folder)
}

impl Archive {
    fn of(folders: &[(String, Vec<FolderUse>)], is_gmail: bool) -> Result<Self, ConnectorError> {
        let with = |wanted: FolderUse| {
            folders
                .iter()
                .filter(|(_, uses)| uses.contains(&wanted) && !uses.contains(&FolderUse::LeftOut))
                .find_map(|(name, _)| ImapFolder::try_new(name.as_str()).ok())
        };
        // With another server, the folder with all mails can also have the trash.
        let all = || with(FolderUse::All).filter(|_| is_gmail);
        with(FolderUse::Archive)
            .map(|folder| Self {
                folder,
                has_all: false,
            })
            .or_else(|| {
                all().map(|folder| Self {
                    folder,
                    has_all: true,
                })
            })
            .ok_or_else(|| {
                ConnectorError::Refused(
                    "This mail server does not say which folder is the archive, so nothing was moved. The person can move the mails in their mail program."
                        .to_owned(),
                )
            })
    }
}

struct Finder<'a, S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug> {
    session: &'a mut async_imap::Session<S>,
    request: &'a FindToMove<'a>,
    can: Abilities,
    destination: Destination,
    folders: HashMap<String, Vec<FolderUse>>,
    open: Option<(ImapFolder, ImapUidValidity)>,
    /// The headers and the size of the mails that are there. Without headers above [`MAX_HEADER_BYTES`].
    headers: HashMap<ImapMessageFetchRef, (Option<Vec<u8>>, usize)>,
    /// Of the whole mails so far.
    bytes: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug> Finder<'_, S> {
    async fn find_all(
        &mut self,
    ) -> Result<Vec<Result<MovableMail, ConnectorError>>, ConnectorError> {
        let request = self.request;
        let mut seen = HashSet::new();
        for wanted in request.mails {
            let ImapMessageFetchRef {
                folder,
                uidvalidity,
                ..
            } = &wanted.place;
            if seen.insert((folder, uidvalidity)) {
                let places = request.mails.iter().map(|one| &one.place);
                let same =
                    places.filter(|one| one.folder == *folder && one.uidvalidity == *uidvalidity);
                let uids: Vec<_> = same.map(|one| one.uid).collect();
                match self.open(folder).await {
                    Ok(actual) if actual == *uidvalidity => {
                        self.fetch_headers(&uids).await?;
                        if request.action == MoveAction::Delete && self.can.is_gmail {
                            self.check_gmail_drafts(folder, *uidvalidity).await?;
                        }
                    }
                    // Then these mails are not found.
                    Ok(_) | Err(Failed::Refused(_)) => {}
                    Err(broken) => return Err(broken.into()),
                }
            }
        }
        let mut found = Vec::with_capacity(request.mails.len());
        for wanted in request.mails {
            match self.find_one(wanted).await {
                Err(broken @ ConnectorError::Unavailable(_)) => return Err(broken),
                one => found.push(one),
            }
        }
        Ok(found)
    }

    async fn check_gmail_drafts(
        &mut self,
        folder: &ImapFolder,
        validity: ImapUidValidity,
    ) -> Result<(), ConnectorError> {
        // A missing mail must keep its position and its own NotFound result.
        let present: Vec<_> = self
            .headers
            .keys()
            .filter(|place| place.folder == *folder && place.uidvalidity == validity)
            .map(|place| place.uid)
            .collect();
        if present.is_empty() {
            return Ok(());
        }
        let uses = self.folders.get(folder.as_str());
        if uses.is_some_and(|uses| uses.contains(&FolderUse::Drafts))
            || !gmail_allows_trash(self.session, &present).await?
        {
            return Err(unsafe_draft());
        }
        Ok(())
    }

    async fn find_one(&mut self, wanted: &WantedMail) -> Result<MovableMail, ConnectorError> {
        let is_there = self.headers.contains_key(&wanted.place);
        let (place, to, stays) = match self.destination.clone() {
            Destination::Trash(to) => {
                let folder = wanted.place.folder.as_str();
                let uses = self.folders.get(folder);
                if uses.is_some_and(|uses| uses.contains(&FolderUse::Trash)) {
                    return Err(ConnectorError::Invalid(
                        "This mail is already in the trash.".to_owned(),
                    ));
                }
                (wanted.place.clone(), to, false)
            }
            Destination::Archive(archive) => {
                // The folder comes first, so the answer is the same for each mail in such a folder.
                self.check_folder(&wanted.place.folder, &archive)?;
                self.check_headers(&wanted.place)?;
                let place = match wanted.place.folder == archive.folder {
                    // A conversation names the mails of Gmail in the folder that has all.
                    true => self.find_in_inbox(&wanted.place).await?,
                    false if is_there => wanted.place.clone(),
                    false => return Err(ConnectorError::NotFound),
                };
                (place, Some(archive.folder), false)
            }
            Destination::Back(archive) => {
                let in_archive = wanted.place.folder == archive.folder;
                self.check_headers(&wanted.place)?;
                // After a change of the login, another mail can be at this place.
                let id = wanted.message_id.as_ref();
                let is_it = is_there && id.is_none_or(|id| self.has_id(&wanted.place, id));
                let place = match (id, in_archive) {
                    (_, true) if is_it => wanted.place.clone(),
                    // Not one of its copies, which can be in the archive for another reason.
                    (_, false) if is_it => {
                        return Err(ConnectorError::Invalid(
                            "This mail is still in its folder and not in the archive.".to_owned(),
                        ));
                    }
                    (Some(id), _) => self.find_by_id(&archive.folder, id).await?,
                    (None, _) => return Err(ConnectorError::NotFound),
                };
                let back_to = wanted.back_to.clone();
                let back_to = back_to.filter(|folder| self.folders.contains_key(folder.as_str()));
                let to = back_to.map_or_else(inbox, Ok)?;
                (place, Some(to), archive.has_all)
            }
        };
        if to.as_ref() == Some(&place.folder) {
            return Err(ConnectorError::Invalid(
                "This mail is in that folder already.".to_owned(),
            ));
        }
        self.check_headers(&place)?;
        let Some((Some(raw_headers), size)) = self.headers.get(&place).cloned() else {
            return Err(ConnectorError::NotFound);
        };
        let headers = Headers::parse(&raw_headers);
        let message_id = headers.message_id.as_ref().map(|id| id.as_ref().to_owned());
        let message_id = message_id.filter(|id| can_be_searched(id));
        let archives = self.request.action == MoveAction::Archive;
        if archives && message_id.is_none() && !self.can.uid_plus {
            return Err(ConnectorError::Refused(
                "This mail has no ID, and the mail server does not say where a moved mail is. So nobody could move it back, and it was not moved."
                    .to_owned(),
            ));
        }
        // Its import key then comes from the text.
        let raw = match headers.message_id {
            Some(_) => None,
            None => Some(self.fetch_text(&place, size).await?),
        };
        Ok(MovableMail {
            is_gmail: self.can.is_gmail,
            mail: FoundMail {
                place,
                raw_headers,
                raw,
            },
            message_id,
            to,
            stays,
        })
    }

    /// If a mail in this folder can be archived.
    fn check_folder(&self, folder: &ImapFolder, archive: &Archive) -> Result<(), ConnectorError> {
        let uses = self.folders.get(folder.as_str());
        let has = |wanted| uses.is_some_and(|uses| uses.contains(&wanted));
        let why = if *folder == archive.folder {
            match archive.has_all {
                true => return Ok(()),
                false => "This mail is in that folder already.",
            }
        } else if archive.has_all && *folder != inbox()? {
            // Gmail would take away the label of the other folder and leave the mail in the inbox.
            "In Gmail, only a mail in the inbox can be archived."
        } else if has(FolderUse::Sent) || has(FolderUse::LeftOut) {
            "This mail is in the folder for sent mails, drafts, trash or spam, so it stays there."
        } else {
            return Ok(());
        };
        Err(ConnectorError::Invalid(why.to_owned()))
    }

    fn check_headers(&self, place: &ImapMessageFetchRef) -> Result<(), ConnectorError> {
        match self.headers.get(place) {
            Some((None, _)) => Err(ConnectorError::TooLarge(
                "The headers of this mail are too large, so it was not moved.".to_owned(),
            )),
            _ => Ok(()),
        }
    }

    async fn find_in_inbox(
        &mut self,
        place: &ImapMessageFetchRef,
    ) -> Result<ImapMessageFetchRef, ConnectorError> {
        let headers = self.headers.get(place).and_then(|(raw, _)| raw.as_ref());
        let id = headers.and_then(|raw| Headers::parse(raw).message_id);
        let not_there = || {
            ConnectorError::Invalid(
                "This mail was not found in the inbox, and in Gmail only a mail in the inbox can be archived."
                    .to_owned(),
            )
        };
        let id = id.ok_or_else(not_there)?;
        match self.find_by_id(&inbox()?, id.as_ref()).await {
            Err(ConnectorError::NotFound) => Err(not_there()),
            found => found,
        }
    }

    async fn find_by_id(
        &mut self,
        folder: &ImapFolder,
        id: &str,
    ) -> Result<ImapMessageFetchRef, ConnectorError> {
        if !can_be_searched(id) {
            return Err(ConnectorError::NotFound);
        }
        let uidvalidity = self.open(folder).await?;
        let quoted = encode_imap_search_string(id, false)?;
        let command = format!("UID SEARCH HEADER Message-ID {quoted}");
        let answers = run(self.session, &command, |answer| match answer {
            Response::MailboxData(MailboxDatum::Search(uids)) => Some(uids.clone()),
            _ => None,
        })
        .await?;
        let uids: Vec<_> = answers
            .into_iter()
            .flatten()
            .filter_map(ImapUid::new)
            .collect();
        let several = || {
            ConnectorError::Refused(
                "Several mails there have the ID of this one, so none was moved.".to_owned(),
            )
        };
        if uids.is_empty() {
            return Err(ConnectorError::NotFound);
        }
        if uids.len() > MAX_SAME_ID {
            return Err(several());
        }
        self.fetch_headers(&uids).await?;
        // A server also finds an ID that is only a part of another one.
        let places = uids.into_iter().map(|uid| ImapMessageFetchRef {
            folder: folder.clone(),
            uid,
            uidvalidity,
        });
        let same: Vec<_> = places.filter(|place| self.has_id(place, id)).collect();
        match same.as_slice() {
            [] => Err(ConnectorError::NotFound),
            [one] => Ok(one.clone()),
            _ => Err(several()),
        }
    }

    fn has_id(&self, place: &ImapMessageFetchRef, id: &str) -> bool {
        let headers = self.headers.get(place).and_then(|(raw, _)| raw.as_ref());
        headers.is_some_and(|raw| {
            let found = Headers::parse(raw).message_id;
            found.is_some_and(|found| found.as_ref() == id)
        })
    }

    async fn open(&mut self, folder: &ImapFolder) -> Result<ImapUidValidity, Failed> {
        if let Some((_, uidvalidity)) = self.open.as_ref().filter(|(open, _)| open == folder) {
            return Ok(*uidvalidity);
        }
        self.open = None;
        let mailbox = self
            .session
            .examine(folder.as_str())
            .await
            .map_err(Failed::at("EXAMINE"))?;
        let uidvalidity = uidvalidity_of(&mailbox)?;
        self.open = Some((folder.clone(), uidvalidity));
        Ok(uidvalidity)
    }

    /// Of the open folder.
    async fn fetch_headers(&mut self, uids: &[ImapUid]) -> Result<(), ConnectorError> {
        let Some((folder, uidvalidity)) = self.open.clone() else {
            return Ok(());
        };
        let fetched = fetch(self.session, uids, SEARCH_FIELDS, self.request.deadline).await?;
        fetched.iter().for_each(|one| {
            let uid = one.uid.and_then(ImapUid::new);
            if let (Some(uid), Some(headers)) = (uid.filter(|uid| uids.contains(uid)), one.header())
            {
                let place = ImapMessageFetchRef {
                    folder: folder.clone(),
                    uid,
                    uidvalidity,
                };
                let size = one.size.unwrap_or(0) as usize;
                let headers = (headers.len() <= MAX_HEADER_BYTES).then(|| headers.to_vec());
                self.headers.insert(place, (headers, size));
            }
        });
        Ok(())
    }

    async fn fetch_text(
        &mut self,
        place: &ImapMessageFetchRef,
        size: usize,
    ) -> Result<Vec<u8>, ConnectorError> {
        let max = self.request.max_message_bytes;
        let too_large = || {
            ConnectorError::TooLarge(
                "This mail has no ID and is too large to check, so it was not moved.".to_owned(),
            )
        };
        if size > max || self.bytes + size > MAX_FOLDER_PASS_BYTES {
            return Err(too_large());
        }
        if self.open(&place.folder).await? != place.uidvalidity {
            return Err(ConnectorError::NotFound);
        }
        let fields = "(UID BODY.PEEK[])";
        let fetched = fetch(self.session, &[place.uid], fields, self.request.deadline).await?;
        let raw = fetched
            .iter()
            .filter(|one| one.uid == Some(place.uid.get()))
            .find_map(|one| one.body())
            .ok_or(ConnectorError::NotFound)?;
        self.bytes += raw.len().max(size);
        match raw.len() > max {
            true => Err(too_large()),
            false => Ok(raw.to_vec()),
        }
    }
}

/// Moves each mail once. If the connection breaks after a command was sent, it does not know if the server did it, and
/// goes on with none of the others.
pub(crate) async fn move_mails<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    moves: &[MailMove],
    deadline: Instant,
) -> Vec<MailMoved> {
    let started = Instant::now();
    // The rest of the time is for the move that has started.
    let last_start = started + (deadline - started) * 3 / 4;
    let mut results: Vec<Option<MailMoved>> = moves.iter().map(|_| None).collect();
    let mut order: Vec<_> = moves.iter().enumerate().collect();
    order.sort_by_key(|(_, one)| &one.place.folder);
    let mut mover = None;
    for (at, one) in order {
        if Instant::now() >= last_start {
            break;
        }
        if mover.is_none() {
            let capabilities = timeout_at(deadline, session.capabilities()).await;
            let Ok(Ok(capabilities)) = capabilities else {
                break;
            };
            let can_move = capabilities.has_str("MOVE");
            if moves.iter().any(|one| one.action == MoveAction::Delete) {
                // The connection used to prepare the question is gone. Ask this server again.
                let listed = list_folders(session, can_name_use(&capabilities));
                let Ok(Ok(folders)) = timeout_at(last_start, listed).await else {
                    tracing::warn!(
                        "the mailbox did not return its folders before a move to the trash"
                    );
                    break;
                };
                let Some(folder) = trash(&folders, can_move) else {
                    return moves.iter().map(|_| trash_changed()).collect();
                };
                let is_gmail = capabilities.has_str("X-GM-EXT-1");
                if moves.iter().any(|one| {
                    one.action != MoveAction::Delete
                        || one.is_gmail != is_gmail
                        || is_gmail
                            && folders.iter().any(|(name, uses)| {
                                name == one.place.folder.as_str()
                                    && uses.contains(&FolderUse::Drafts)
                            })
                        || one.stays
                        || one.to != folder
                        || one.place.folder == folder
                }) {
                    return moves.iter().map(|_| trash_changed()).collect();
                }
            }
            mover = Some(Mover {
                session: &mut *session,
                moves,
                deadline,
                can_move,
                can_expunge: capabilities.has_str("UIDPLUS"),
                open: None,
            });
        }
        let Some(mover) = mover.as_mut() else { break };
        let moved = mover.move_one(one).await;
        let goes_on = moved.is_ok();
        results[at] = match moved {
            Ok(done) => Some(done),
            Err(Broken::Sent) => Some(MailMoved::Unknown),
            Err(Broken::Before) => None,
        };
        if !goes_on {
            break;
        }
    }
    let all_answered = results
        .iter()
        .all(|one| matches!(one, Some(MailMoved::Done(_) | MailMoved::Failed(_))));
    if all_answered {
        say_goodbye(session, deadline).await;
    }
    results
        .into_iter()
        .map(|one| one.unwrap_or_else(not_tried))
        .collect()
}

/// For a mail that no command named.
pub(crate) fn not_tried() -> MailMoved {
    MailMoved::Failed(ConnectorError::unavailable(
        Reason::Other,
        "The mail server became too slow or broke the connection before this mail, so it was not moved.",
    ))
}

/// The session is of no more use.
enum Broken {
    /// Before the server was told to change something.
    Before,
    Sent,
}

enum Answer {
    Done {
        /// The new place of a mail, if the server says it.
        place: Option<(ImapUidValidity, ImapUid)>,
        /// It says that a mail left the folder.
        is_gone: bool,
    },
    Refused,
}

struct OpenForWriting {
    folder: ImapFolder,
    uidvalidity: ImapUidValidity,
    /// Those of the wanted mails that are there. A server says that it moved a mail even if there is none.
    there: HashSet<ImapUid>,
}

struct Mover<'a, S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug> {
    session: &'a mut async_imap::Session<S>,
    moves: &'a [MailMove],
    deadline: Instant,
    can_move: bool,
    can_expunge: bool,
    open: Option<OpenForWriting>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug> Mover<'_, S> {
    async fn move_one(&mut self, one: &MailMove) -> Result<MailMoved, Broken> {
        let ImapMessageFetchRef {
            folder,
            uid,
            uidvalidity,
        } = &one.place;
        if self.open.as_ref().is_none_or(|open| open.folder != *folder) {
            match timeout_at(self.deadline, self.open_for_writing(folder)).await {
                Ok(Ok(open)) => self.open = Some(open),
                Ok(Err(Failed::Refused(_))) => return Ok(refused()),
                Ok(Err(Failed::Broken(error))) => {
                    tracing::warn!(%error, "a mailbox broke before a move");
                    return Err(Broken::Before);
                }
                Err(_elapsed) => return Err(Broken::Before),
            }
        }
        let is_there = self
            .open
            .as_ref()
            .is_some_and(|open| open.uidvalidity == *uidvalidity && open.there.contains(uid));
        if !is_there {
            return Ok(MailMoved::Failed(ConnectorError::NotFound));
        }
        let to = match encode_imap_search_string(one.to.as_str(), false) {
            Ok(to) => to,
            Err(error) => return Ok(MailMoved::Failed(error)),
        };
        if one.action == MoveAction::Delete && one.is_gmail {
            let check = gmail_allows_trash(self.session, std::slice::from_ref(uid));
            match timeout_at(self.deadline, check).await {
                Ok(Ok(true)) => {}
                Ok(Ok(false) | Err(Failed::Refused(_))) => {
                    return Ok(MailMoved::Failed(unsafe_draft()));
                }
                Ok(Err(Failed::Broken(error))) => {
                    tracing::warn!(%error, "a mailbox broke while checking for a draft");
                    return Err(Broken::Before);
                }
                Err(_elapsed) => {
                    tracing::warn!("a mailbox did not answer the draft check in time");
                    return Err(Broken::Before);
                }
            }
        }
        if self.can_move && !one.stays {
            return Ok(match self.send(&format!("UID MOVE {uid} {to}")).await? {
                // Without `UIDPLUS` there is no better sign. With it, another mail can be the one that is gone.
                Answer::Done { place, is_gone }
                    if place.is_some() || is_gone && !self.can_expunge =>
                {
                    MailMoved::Done(new_place(one, place))
                }
                // It also says yes if the mail left the folder a moment ago.
                Answer::Done { .. } => MailMoved::Unknown,
                Answer::Refused => refused(),
            });
        }
        if one.action == MoveAction::Delete || !one.stays && !self.can_expunge {
            return Ok(refused());
        }
        let place = match self.send(&format!("UID COPY {uid} {to}")).await? {
            Answer::Done { place, .. } => new_place(one, place),
            Answer::Refused => return Ok(refused()),
        };
        // Without the new place nobody knows if there is a copy.
        if place.is_none() {
            return Ok(MailMoved::Unknown);
        }
        if one.stays {
            return Ok(MailMoved::Done(place));
        }
        // Only this mail. A plain EXPUNGE also removes what the person marked in another program.
        let mark = format!(r"UID STORE {uid} +FLAGS.SILENT (\Deleted)");
        let removed = match self.send(&mark).await? {
            Answer::Done { .. } => self.send(&format!("UID EXPUNGE {uid}")).await?,
            Answer::Refused => Answer::Refused,
        };
        let Answer::Refused = removed else {
            return Ok(MailMoved::Done(place));
        };
        let unmark = format!(r"UID STORE {uid} -FLAGS.SILENT (\Deleted)");
        if let Answer::Refused = self.send(&unmark).await? {
            tracing::warn!("a mail that was only copied stays marked as deleted");
        }
        tracing::info!("a mail server only copied a mail");
        Ok(MailMoved::Failed(ConnectorError::Refused(
            "The mail server copied the mail but did not remove it from its folder, so it is in both."
                .to_owned(),
        )))
    }

    async fn open_for_writing(&mut self, folder: &ImapFolder) -> Result<OpenForWriting, Failed> {
        self.open = None;
        let mailbox = self
            .session
            .select(folder.as_str())
            .await
            .map_err(Failed::at("SELECT"))?;
        let uidvalidity = uidvalidity_of(&mailbox)?;
        let places = self.moves.iter().map(|one| &one.place);
        let uids: Vec<_> = places
            .filter(|place| place.folder == *folder)
            .map(|place| place.uid)
            .collect();
        let fetched = fetch(self.session, &uids, "(UID FLAGS)", self.deadline).await?;
        Ok(OpenForWriting {
            folder: folder.clone(),
            uidvalidity,
            there: fetched
                .iter()
                .filter_map(|one| one.uid.and_then(ImapUid::new))
                .collect(),
        })
    }

    /// Tells the server to change something.
    async fn send(&mut self, command: &str) -> Result<Answer, Broken> {
        match timeout_at(self.deadline, run(self.session, command, said)).await {
            Ok(Ok(said)) => Ok(Answer::Done {
                place: said.iter().find_map(|one| *one),
                is_gone: said.contains(&None),
            }),
            Ok(Err(Failed::Refused(_))) => Ok(Answer::Refused),
            Ok(Err(Failed::Broken(error))) => {
                tracing::warn!(%error, "a mailbox broke during a move");
                Err(Broken::Sent)
            }
            Err(_elapsed) => {
                tracing::warn!("a mailbox did not answer a move in time");
                Err(Broken::Sent)
            }
        }
    }
}

fn trash_changed() -> MailMoved {
    MailMoved::Failed(ConnectorError::Changed(
        "The trash folder or the way to move mail changed. Ask again.".to_owned(),
    ))
}

fn refused() -> MailMoved {
    MailMoved::Failed(ConnectorError::Refused(
        "The mail server refused to move this mail.".to_owned(),
    ))
}

fn new_place(
    one: &MailMove,
    place: Option<(ImapUidValidity, ImapUid)>,
) -> Option<ImapMessageFetchRef> {
    place.map(|(uidvalidity, uid)| ImapMessageFetchRef {
        folder: one.to.clone(),
        uid,
        uidvalidity,
    })
}

/// The new place of a mail, or `None` for a mail that left the folder.
fn said(answer: &Response<'_>) -> Option<Option<(ImapUidValidity, ImapUid)>> {
    match answer {
        Response::Expunge(_) => Some(None),
        other => copied_to(other).map(Some),
    }
}

/// `COPYUID` of RFC 4315. It comes with the last answer or, for a move, before it.
fn copied_to(answer: &Response<'_>) -> Option<(ImapUidValidity, ImapUid)> {
    let (Response::Done { outcome, .. } | Response::Data { outcome, .. }) = answer else {
        return None;
    };
    let Some(ResponseCode::CopyUid(uidvalidity, _, uids)) = &outcome.code else {
        return None;
    };
    let uid = match uids.as_slice() {
        [UidSetMember::Uid(uid)] => *uid,
        [UidSetMember::UidRange(uids)] if uids.start() == uids.end() => *uids.start(),
        _ => return None,
    };
    Some((ImapUidValidity::new(*uidvalidity)?, ImapUid::new(uid)?))
}

fn inbox() -> Result<ImapFolder, ConnectorError> {
    Ok(ImapFolder::try_new("INBOX").map_err(myctx_types::ValidationError::from)?)
}

/// Anybody can write an ID, and only ASCII works without a character set.
fn can_be_searched(id: &str) -> bool {
    id.len() <= MAX_ID_BYTES
        && id
            .bytes()
            .all(|byte| byte == b' ' || byte.is_ascii_graphic())
}

#[cfg(test)]
mod tests;
