//! Finds the mails of one conversation, which can be in several folders. It opens each folder only for reading.

use std::cmp::Reverse;
use std::collections::HashSet;
use std::fmt;

use async_imap::error::Error as ImapError;
use async_imap::imap_proto::{
    AttributeValue, MailboxDatum, NameAttribute, Response, Status as AnswerStatus,
};
use async_imap::types::{Capabilities, Flag};
use myctx_connector_api::{ConnectorError, Reason};
use myctx_email::Headers;
use myctx_types::{
    ImapFolder, ImapMessageFetchRef, ImapUid, ImapUidValidity, MAX_THREAD_IMPORT_MESSAGES,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, timeout_at};

use crate::connection::logout_best_effort;
use crate::fetch::{
    MAX_FOLDER_PASS_BYTES, SEARCH_FIELDS, format_uid_seq_set, uid_fetch_bounded, verify_uidvalidity,
};
use crate::group::conversation_ids;
use crate::library_error::without_answer;
use crate::search::encode_imap_search_string;

const MAX_MAILS: usize = 100;
/// As many as one import takes.
const MAX_TEXTS: usize = MAX_THREAD_IMPORT_MESSAGES;
const IDS_PER_SEARCH: usize = 10;
/// How many mails one call looks at, also those that do not belong to the conversation.
const MAX_FETCHED_HEADERS: usize = 1_000;
/// RFC 2683 says that a server should accept a line of 8000 bytes.
const MAX_SEARCH_BYTES: usize = 7_500;
/// Each mail can name many IDs, and anybody can write them.
const MAX_SEARCHED_IDS: usize = 200;

/// What to find, and how long that may take.
pub(crate) struct ConversationRequest<'a> {
    pub mail: &'a ImapMessageFetchRef,
    /// The folders that the person chose for this mailbox.
    pub folders: &'a [ImapFolder],
    pub max_message_bytes: usize,
    pub deadline: Instant,
}

#[derive(Debug, Clone)]
pub struct FoundMail {
    pub place: ImapMessageFetchRef,
    pub raw_headers: Vec<u8>,
    /// The whole mail. Only the newest ones and the one that somebody asked for have it, and none that is too big.
    pub raw: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct FoundConversation {
    /// Newest first.
    pub mails: Vec<FoundMail>,
    /// False if a mail of the searched folders can be missing, or if none is marked for sent mails.
    pub complete: bool,
}

struct Candidate {
    mail: FoundMail,
    headers: Headers,
    ids: Vec<String>,
    size: usize,
}

impl Candidate {
    /// The same mail can be in two folders, such as the inbox and all mails. Without an ID, nobody can say that.
    fn is_copy_of(&self, other: &Self) -> bool {
        let (one, other) = (&self.headers, &other.headers);
        one.message_id.is_some()
            && one.message_id == other.message_id
            && one.date == other.date
            && one.from == other.from
            && one.subject == other.subject
    }
}

struct OpenFolder {
    folder: ImapFolder,
    uidvalidity: ImapUidValidity,
}

/// Why a step brought nothing.
pub(crate) enum Failed {
    /// The server said no. The session still works.
    Refused(String),
    /// The session is of no more use.
    Broken(anyhow::Error),
}

impl Failed {
    /// For an error of the library.
    pub(crate) fn at<E: Into<ImapError>>(step: &str) -> impl FnOnce(E) -> Self {
        move |error| match without_answer(step)(error) {
            ImapError::No(why) | ImapError::Bad(why) => Self::Refused(why),
            error => Self::Broken(error.into()),
        }
    }
}

impl From<Failed> for ConnectorError {
    fn from(failed: Failed) -> Self {
        match failed {
            Failed::Refused(why) => Self::Refused(format!("The mail server refused: {why}")),
            Failed::Broken(error) => Self::unavailable(Reason::Other, error.to_string()),
        }
    }
}

/// Fails only if it does not find the mail itself. If the time is over or the connection breaks later, it returns what it
/// has.
pub(crate) async fn find_conversation<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    request: &ConversationRequest<'_>,
) -> Result<FoundConversation, ConnectorError> {
    let started = Instant::now();
    let mut found = Search {
        session,
        request,
        search_until: started + (request.deadline - started) / 2,
        open: None,
        mails: Vec::new(),
        others: Vec::new(),
        seen: HashSet::new(),
        bytes: 0,
        complete: true,
    };
    let outcome = timeout_at(request.deadline, async {
        found.find_first().await?;
        found.find_others().await?;
        found.read_texts().await
    })
    .await;
    let failure = match outcome {
        Ok(Ok(())) => {
            // A slow goodbye takes nothing away from the answer.
            let goodbye = timeout_at(request.deadline, logout_best_effort(found.session));
            if goodbye.await.is_err() {
                tracing::debug!("IMAP logout timed out");
            }
            None
        }
        Ok(Err(error)) => Some(error),
        Err(_elapsed) => Some(ConnectorError::unavailable(
            Reason::TimedOut,
            "The mailbox did not answer in time.",
        )),
    };
    if let Some(error) = failure {
        if found.mails.is_empty() {
            return Err(error);
        }
        tracing::warn!(%error, "a conversation is not complete");
        found.complete = false;
        found.join();
    }
    found.sort_and_limit();
    Ok(FoundConversation {
        complete: found.complete,
        mails: found.mails.into_iter().map(|one| one.mail).collect(),
    })
}

struct Search<'a, S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug> {
    session: &'a mut async_imap::Session<S>,
    request: &'a ConversationRequest<'a>,
    /// The rest of the time is for the texts.
    search_until: Instant,
    open: Option<OpenFolder>,
    /// Those that belong to the conversation. The first one is the mail that somebody asked for.
    mails: Vec<Candidate>,
    /// Those that a search found, but that share no ID with the conversation so far.
    others: Vec<Candidate>,
    seen: HashSet<(ImapFolder, ImapUidValidity, ImapUid)>,
    /// Of the texts so far.
    bytes: usize,
    complete: bool,
}

/// What one command searches: a folder, and terms of which one is enough.
type FolderSearch = (ImapFolder, Vec<String>);

impl<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug> Search<'_, S> {
    async fn find_first(&mut self) -> Result<(), ConnectorError> {
        let ImapMessageFetchRef {
            folder,
            uid,
            uidvalidity,
        } = self.request.mail;
        let actual = self.open(folder).await?;
        verify_uidvalidity(folder, *uidvalidity, Some(actual))?;
        self.fetch_headers(&[*uid], true).await?;
        if self.others.is_empty() {
            return Err(ConnectorError::NotFound);
        }
        self.mails.append(&mut self.others);
        // Before the searches, because they can use up all the time.
        self.read_text(0).await
    }

    /// Searches for the IDs of the mails that it knows, and again for the new IDs that this brings.
    async fn find_others(&mut self) -> Result<(), ConnectorError> {
        let capabilities = self
            .session
            .capabilities()
            .await
            .map_err(Failed::at("CAPABILITY"))?;
        let gmail_thread = match capabilities.has_str("X-GM-EXT-1") {
            true => self.gmail_thread().await?,
            false => None,
        };
        let can_name_use = can_name_use(&capabilities);
        let mut folders = self.folders(can_name_use, gmail_thread.is_some()).await?;
        let gmail_thread = gmail_thread.filter(|_| folders.all_mails);
        let mut searched = HashSet::new();
        let mut by_number = gmail_thread.map(|number| vec![format!("X-GM-THRID {number}")]);
        loop {
            let ids = self.new_ids(&mut searched);
            if ids.is_empty() {
                return Ok(());
            }
            // Gmail starts another conversation if the subject changes, so its number does not find all.
            let mut searches: Vec<_> = by_number.take().into_iter().collect();
            searches.extend(self.searches(&ids));
            let in_folder = |folder: &ImapFolder| {
                let searches = searches.iter().cloned();
                let folder = folder.clone();
                searches.map(move |terms| (folder.clone(), terms))
            };
            let planned = folders.names.iter().flat_map(in_folder).collect();
            let mut too_broad = self.search(planned, &mut folders.names).await?;
            // A server also finds a part of an ID. So each ID then gets its own search, and the most exact ones come
            // first.
            too_broad
                .sort_by_key(|(_, terms)| Reverse(terms.iter().map(String::len).sum::<usize>()));
            self.search(too_broad, &mut folders.names).await?;
            self.join();
            if self.mails.len() > MAX_MAILS {
                self.complete = false;
                return Ok(());
            }
        }
    }

    /// Newest first, because there the space is limited.
    async fn read_texts(&mut self) -> Result<(), ConnectorError> {
        self.sort_and_limit();
        let asked = self.request.mail;
        let others = self.mails.iter().enumerate();
        let others = others.filter(|(_, one)| one.mail.place != *asked);
        let newest: Vec<_> = others.map(|(at, _)| at).take(MAX_TEXTS - 1).collect();
        for at in newest {
            self.read_text(at).await?;
        }
        Ok(())
    }

    /// Of one of `mails`, if it is not too big.
    async fn read_text(&mut self, at: usize) -> Result<(), ConnectorError> {
        let Candidate { mail, size, .. } = &self.mails[at];
        let (place, size) = (mail.place.clone(), *size);
        if size > self.request.max_message_bytes || self.bytes + size > MAX_FOLDER_PASS_BYTES {
            return Ok(());
        }
        match self.open(&place.folder).await {
            Ok(uidvalidity) if uidvalidity == place.uidvalidity => {}
            Ok(_) | Err(Failed::Refused(_)) => return Ok(()),
            Err(broken) => return Err(broken.into()),
        }
        let raw = self.fetch_text(place.uid).await?;
        // The server can send more than it said.
        let raw = raw.filter(|raw| raw.len() <= self.request.max_message_bytes);
        self.bytes += raw.as_ref().map_or(0, Vec::len).max(size);
        self.mails[at].mail.raw = raw;
        Ok(())
    }

    async fn open(&mut self, folder: &ImapFolder) -> Result<ImapUidValidity, Failed> {
        if let Some(open) = self.open.as_ref().filter(|open| open.folder == *folder) {
            return Ok(open.uidvalidity);
        }
        self.open = None;
        let mailbox = self
            .session
            .examine(folder.as_str())
            .await
            .map_err(Failed::at("EXAMINE"))?;
        let uidvalidity = mailbox
            .uid_validity
            .and_then(ImapUidValidity::new)
            .ok_or_else(|| Failed::Refused("no UIDVALIDITY".to_owned()))?;
        self.open = Some(OpenFolder {
            folder: folder.clone(),
            uidvalidity,
        });
        Ok(uidvalidity)
    }

    /// Returns the searches that found too much, one for each term. A folder that the server refuses is taken out of
    /// `folders`.
    async fn search(
        &mut self,
        planned: Vec<FolderSearch>,
        folders: &mut Vec<ImapFolder>,
    ) -> Result<Vec<FolderSearch>, Failed> {
        let mut too_broad = Vec::new();
        for (folder, terms) in planned {
            if !folders.contains(&folder) {
                continue;
            }
            if Instant::now() >= self.search_until || self.seen.len() >= MAX_FETCHED_HEADERS {
                self.complete = false;
                break;
            }
            match self.search_folder(&folder, &terms).await {
                Ok(true) => {}
                Ok(false) => {
                    too_broad.extend(terms.into_iter().map(|term| (folder.clone(), vec![term])));
                }
                Err(Failed::Refused(_)) => {
                    tracing::info!("a folder could not be searched for a conversation");
                    self.complete = false;
                    folders.retain(|one| *one != folder);
                }
                Err(broken) => return Err(broken),
            }
        }
        Ok(too_broad)
    }

    /// Looks for mails with one of these terms. False if there are too many for several terms, and then it takes none.
    async fn search_folder(
        &mut self,
        folder: &ImapFolder,
        terms: &[String],
    ) -> Result<bool, Failed> {
        let uidvalidity = self.open(folder).await?;
        let command = format!("UID SEARCH {}", any_of(terms));
        let answers = run(self.session, &command, |answer| match answer {
            Response::MailboxData(MailboxDatum::Search(uids)) => Some(uids.clone()),
            _ => None,
        })
        .await?;
        let mut uids: Vec<_> = answers
            .into_iter()
            .flatten()
            .filter_map(ImapUid::new)
            .filter(|uid| !self.seen.contains(&(folder.clone(), uidvalidity, *uid)))
            .collect();
        uids.sort_unstable_by(|a, b| b.cmp(a));
        uids.dedup();
        if uids.len() > MAX_MAILS {
            if terms.len() > 1 {
                return Ok(false);
            }
            self.complete = false;
            uids.truncate(MAX_MAILS);
        }
        if !uids.is_empty() {
            self.fetch_headers(&uids, false).await?;
        }
        Ok(true)
    }

    /// Of the open folder. A draft that is not sent is no part of a conversation, unless somebody asked for it.
    async fn fetch_headers(&mut self, uids: &[ImapUid], with_drafts: bool) -> Result<(), Failed> {
        let fetched = self.fetch(uids, SEARCH_FIELDS).await?;
        let Some(OpenFolder {
            folder,
            uidvalidity,
        }) = &self.open
        else {
            return Ok(());
        };
        // The flags of a mail can come in an answer of their own.
        let answers = |uid: ImapUid| fetched.iter().filter(move |one| one.uid == Some(uid.get()));
        let mails = fetched.iter().filter_map(|one| {
            let uid = one.uid.and_then(ImapUid::new)?;
            let raw_headers = one.header()?.to_vec();
            // Without a size, its length counts after reading.
            let size = answers(uid).find_map(|one| one.size).unwrap_or(0) as usize;
            if !uids.contains(&uid) || !self.seen.insert((folder.clone(), *uidvalidity, uid)) {
                return None;
            }
            let is_draft = answers(uid).any(|one| one.flags().any(|flag| flag == Flag::Draft));
            if is_draft && !with_drafts {
                return None;
            }
            let headers = Headers::parse(&raw_headers);
            Some(Candidate {
                ids: conversation_ids(&headers),
                headers,
                size,
                mail: FoundMail {
                    place: ImapMessageFetchRef {
                        folder: folder.clone(),
                        uid,
                        uidvalidity: *uidvalidity,
                    },
                    raw_headers,
                    raw: None,
                },
            })
        });
        self.others.extend(mails);
        if uids
            .iter()
            .any(|uid| !self.seen.contains(&(folder.clone(), *uidvalidity, *uid)))
        {
            self.complete = false;
        }
        Ok(())
    }

    async fn fetch_text(&mut self, uid: ImapUid) -> Result<Option<Vec<u8>>, Failed> {
        let fetched = self.fetch(&[uid], "(UID BODY.PEEK[])").await?;
        Ok(fetched
            .iter()
            .filter(|one| one.uid == Some(uid.get()))
            .find_map(|one| one.body())
            .map(<[u8]>::to_vec))
    }

    async fn fetch(
        &mut self,
        uids: &[ImapUid],
        fields: &str,
    ) -> Result<Vec<async_imap::types::Fetch>, Failed> {
        uid_fetch_bounded(
            self.session,
            &format_uid_seq_set(uids),
            fields,
            uids.len(),
            uids.len() * 2 + 16,
            "IMAP fetch of a conversation",
            self.request.deadline,
        )
        .await
        .map_err(Failed::Broken)
    }

    /// The number that Gmail gives a conversation.
    async fn gmail_thread(&mut self) -> Result<Option<u64>, Failed> {
        let command = format!("UID FETCH {} (UID X-GM-THRID)", self.request.mail.uid);
        let numbers = run(self.session, &command, |answer| match answer {
            Response::Fetch(_, values) => values.iter().find_map(|value| match value {
                AttributeValue::GmailThrId(number) => Some(*number),
                _ => None,
            }),
            _ => None,
        })
        .await?;
        Ok(numbers.first().copied())
    }

    async fn folders(&mut self, can_name_use: bool, is_gmail: bool) -> Result<Folders, Failed> {
        let listed = match list_folders(self.session, can_name_use).await {
            Ok(listed) => Some(listed),
            Err(Failed::Refused(_)) => None,
            Err(broken) => return Err(broken),
        };
        let folders = Folders::to_search(self.request, listed.as_deref(), is_gmail);
        self.complete &= folders.has_all_uses;
        Ok(folders)
    }

    /// The IDs of the conversation that nobody searched for yet.
    fn new_ids(&mut self, searched: &mut HashSet<String>) -> Vec<String> {
        let mut ids: Vec<_> = self
            .mails
            .iter()
            .flat_map(|one| &one.ids)
            .filter(|id| searched.insert((*id).clone()))
            .cloned()
            .collect();
        let too_many = searched.len().saturating_sub(MAX_SEARCHED_IDS);
        if too_many > 0 {
            self.complete = false;
            ids.truncate(ids.len().saturating_sub(too_many));
        }
        ids
    }

    fn searches(&mut self, ids: &[String]) -> Vec<Vec<String>> {
        let terms: Vec<_> = ids.iter().filter_map(|id| search_for_id(id)).collect();
        if terms.len() < ids.len() {
            self.complete = false;
        }
        let mut searches: Vec<Vec<String>> = Vec::new();
        terms.into_iter().for_each(|term| {
            let fits = |search: &&mut Vec<String>| {
                search.len() < IDS_PER_SEARCH
                    && search.iter().map(String::len).sum::<usize>() + term.len() < MAX_SEARCH_BYTES
            };
            match searches.last_mut().filter(fits) {
                Some(search) => search.push(term),
                None => searches.push(vec![term]),
            }
        });
        searches
    }

    /// A server also finds an ID that is only a part of another one, so the headers have to say it. The same subject does
    /// not count.
    fn join(&mut self) {
        let known: HashSet<&String> = self.mails.iter().flat_map(|one| &one.ids).collect();
        let (joined, others) = std::mem::take(&mut self.others)
            .into_iter()
            .partition::<Vec<_>, _>(|one| one.ids.iter().any(|id| known.contains(id)));
        self.others = others;
        joined.into_iter().for_each(|one| {
            if !self.mails.iter().any(|known| one.is_copy_of(known)) {
                self.mails.push(one);
            }
        });
    }

    /// Newest first. The mail that somebody asked for is never left out.
    fn sort_and_limit(&mut self) {
        let asked = self.request.mail;
        let newest_first = |one: &Candidate| Reverse((one.headers.date, one.mail.place.uid));
        self.mails
            .sort_by_key(|one| (one.mail.place != *asked, newest_first(one)));
        self.mails.truncate(MAX_MAILS);
        self.mails.sort_by_key(newest_first);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FolderUse {
    All,
    Archive,
    Sent,
    /// Trash, spam and drafts.
    LeftOut,
    Drafts,
}

impl FolderUse {
    fn of(attribute: &NameAttribute<'_>) -> Option<Self> {
        match attribute {
            NameAttribute::All => Some(Self::All),
            NameAttribute::Archive => Some(Self::Archive),
            NameAttribute::Sent => Some(Self::Sent),
            NameAttribute::Trash
            | NameAttribute::Junk
            | NameAttribute::Drafts
            | NameAttribute::NoSelect => Some(Self::LeftOut),
            _ => None,
        }
    }
}

struct Folders {
    names: Vec<ImapFolder>,
    /// The only folder is the one of Gmail with all mails except trash and spam.
    all_mails: bool,
    /// False if a folder for sent mails or as the archive is missing here, or has a name that myctx cannot use. A server
    /// does not have to mark an archive, but without one for sent mails the answers of the person can be missing.
    has_all_uses: bool,
}

impl Folders {
    /// If the server refused the list, `listed` is `None`. Then the folders in the settings are left out too, because one
    /// of them can be the trash.
    fn to_search(
        request: &ConversationRequest<'_>,
        listed: Option<&[(String, Vec<FolderUse>)]>,
        is_gmail: bool,
    ) -> Self {
        let chosen = listed.map_or(&[][..], |_| request.folders);
        let listed = listed.unwrap_or_default();
        let with = |wanted: FolderUse| {
            listed
                .iter()
                .filter(move |(_, uses)| {
                    let is_left_out = uses.contains(&FolderUse::LeftOut);
                    uses.contains(&wanted) && (wanted == FolderUse::LeftOut || !is_left_out)
                })
                .filter_map(|(name, _)| ImapFolder::try_new(name.as_str()).ok())
        };
        // With another server, this folder can also have the trash.
        if is_gmail && let Some(all) = with(FolderUse::All).next() {
            return Self {
                names: vec![all],
                all_mails: true,
                has_all_uses: true,
            };
        }
        let is_used = |(name, uses): &(String, Vec<FolderUse>)| {
            let is_wanted = uses.contains(&FolderUse::Sent) || uses.contains(&FolderUse::Archive);
            !is_wanted || ImapFolder::try_new(name.as_str()).is_ok()
        };
        let left_out: HashSet<_> = with(FolderUse::LeftOut).collect();
        let mut seen = HashSet::new();
        Self {
            names: [request.mail.folder.clone()]
                .into_iter()
                .chain(ImapFolder::try_new("INBOX").ok())
                .chain(with(FolderUse::Sent))
                .chain(with(FolderUse::Archive))
                .chain(chosen.iter().cloned())
                .filter(|folder| !left_out.contains(folder) && seen.insert(folder.clone()))
                .collect(),
            all_mails: false,
            has_all_uses: with(FolderUse::Sent).next().is_some() && listed.iter().all(is_used),
        }
    }
}

/// `None` if a server cannot search for it: only ASCII works without a character set. An ID from `conversation_ids` is
/// short and has no control characters.
fn search_for_id(id: &str) -> Option<String> {
    let id = encode_imap_search_string(id, false).ok()?;
    let in_header = |name: &str| format!("HEADER {name} {id}");
    Some(any_of(
        ["Message-ID", "References", "In-Reply-To"].map(in_header),
    ))
}

/// IMAP has only an `OR` with two sides.
fn any_of(terms: impl AsRef<[String]>) -> String {
    let joined = terms.as_ref().iter().cloned();
    joined
        .reduce(|all, one| format!("OR ({all}) ({one})"))
        .unwrap_or_default()
}

/// RFC 6154: only then does a server have to know what to return.
pub(crate) fn can_name_use(capabilities: &Capabilities) -> bool {
    capabilities.has_str("SPECIAL-USE") && capabilities.has_str("LIST-EXTENDED")
}

/// All folders, and what the server says about each.
pub(crate) async fn list_folders<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
    can_name_use: bool,
) -> Result<Vec<(String, Vec<FolderUse>)>, Failed> {
    let command = match can_name_use {
        true => r#"LIST "" "*" RETURN (SPECIAL-USE)"#,
        false => r#"LIST "" "*""#,
    };
    run(session, command, |answer| match answer {
        Response::MailboxData(MailboxDatum::List(folder)) => {
            let attributes = &folder.name_attributes;
            let drafts = attributes.contains(&NameAttribute::Drafts);
            let uses = attributes.iter().filter_map(FolderUse::of);
            let uses = uses.chain(drafts.then_some(FolderUse::Drafts));
            Some((folder.name.to_string(), uses.collect()))
        }
        _ => None,
    })
    .await
}

/// `async-imap` does not say if the server refuses a search or a list. Then it looks as if there was nothing. `pick` also
/// sees the last answer, because it can say where a moved mail is.
pub(crate) async fn run<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug, T>(
    session: &mut async_imap::Session<S>,
    command: &str,
    pick: impl Fn(&Response<'_>) -> Option<T>,
) -> Result<Vec<T>, Failed> {
    let step = command.strip_prefix("UID ").unwrap_or(command);
    let step = step.split(' ').next().unwrap_or_default();
    let tag = session
        .run_command(command)
        .await
        .map_err(Failed::at(step))?;
    let mut picked = Vec::new();
    loop {
        let answer = session
            .read_response()
            .await
            .map_err(Failed::at(step))?
            .ok_or_else(|| Failed::Broken(ImapError::ConnectionLost.into()))?;
        match answer.parsed() {
            last @ Response::Done {
                tag: done,
                status,
                outcome,
            } if *done == tag => {
                return match status {
                    AnswerStatus::Ok => {
                        picked.extend(pick(last));
                        Ok(picked)
                    }
                    _ => {
                        // Its text can name a folder.
                        tracing::info!(code = ?outcome.code, "a mail server refused a command");
                        Err(Failed::Refused(format!("{outcome:?}")))
                    }
                };
            }
            other => picked.extend(pick(other)),
        }
    }
}

#[cfg(test)]
mod tests;
