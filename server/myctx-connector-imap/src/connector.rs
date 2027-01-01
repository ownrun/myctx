use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use myctx_connector_api::{
    Asked, Connection, Connector, ConnectorError, Draft, Failure, FileInfo, FindsNew, Found,
    ItemRef, Items, Login, MailToFind, MailToMove, Moved, Moves, NewItem, News, Page, PlannedMove,
    PreparedDraft, Preview, Query, ReadyMail, Reason, SavedDraft, SavesDrafts, Settings, Tested,
    Thread, ThreadMessage, Threads, Usernames, Wish, Wording, WrittenMail,
};
use myctx_email::{Email, Headers};
use myctx_types::{
    BoxFuture, ConnectedAccountName, ConnectedAccountUuid, ConnectorKind, ExternalKey, ImapFolder,
    ImapMessageFetchRef, ImapUid, ImapUidValidity, MailAddress, MailLogin, MailSettings,
    MoveAction, SyncPart, ValidationError,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::time::Instant;

use crate::client::ImapTransport;
use crate::conversation::FoundConversation;
use crate::drafts::{DraftPlace, write};
use crate::email::{
    EmailSource, Files, Mail, compute_external_key, keys_of_message, list_files,
    prepare_email_document, prepare_email_document_for_import,
    prepare_email_thread_document_for_import, shown_id,
};
use crate::group::{Listed, MailItem, group_into_conversations};
use crate::login::validate;
use crate::moves::{FindToMove, MailMove, MailMoved, MovableMail, WantedMail};
use crate::search::ImapSearchRequest;
use crate::session::FoundMail;
use crate::settings::{ImapCursor, settings_of, validate_and_normalize};

static WORDING: Wording = Wording {
    paused: "The mailbox is paused. Turn it on in Settings before you open its mails.",
    login_locked: "Unable to unlock saved mailbox credentials.",
    login_lost: "Unable to decrypt existing credentials; please enter a new password.",
    login_for_other_server: "Password must be re-entered when changing IMAP host, port, or TLS mode.",
    login_changed_field: "password_rotated",
};

pub struct MailConnector {
    transport: Arc<dyn ImapTransport>,
}

impl MailConnector {
    pub fn new(transport: Arc<dyn ImapTransport>) -> Self {
        Self { transport }
    }
}

/// Where a page of a list ended.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct MailPlace {
    uidvalidity: ImapUidValidity,
    before_uid: ImapUid,
}

/// What nearly every call needs.
fn open(connection: &Connection<'_>) -> Result<(MailSettings, MailLogin), ConnectorError> {
    Ok((connection.settings()?, connection.login.read()?))
}

fn source<'a>(connection: &Connection<'a>, login: &'a MailLogin) -> EmailSource<'a> {
    EmailSource {
        id: connection.id,
        name: connection.name,
        account_username: &login.username,
    }
}

impl Connector for MailConnector {
    fn kind(&self) -> ConnectorKind {
        ConnectorKind::Imap
    }

    fn wording(&self) -> &'static Wording {
        &WORDING
    }

    fn check_settings(&self, entered: Value) -> Result<Settings, ConnectorError> {
        let mut settings: MailSettings = serde_json::from_value(entered)
            .map_err(|err| ConnectorError::Invalid(format!("Invalid mailbox settings: {err}.")))?;
        validate_and_normalize(&mut settings)?;
        settings_of(&settings)
    }

    fn read_settings(&self, saved: Value) -> Result<Settings, ConnectorError> {
        let settings = serde_json::from_value(saved).map_err(|err| {
            anyhow::anyhow!("invalid ingest.connected_accounts.config IMAP JSON: {err}")
        })?;
        settings_of(&settings)
    }

    fn check_login(&self, entered: &Login) -> Result<Login, ConnectorError> {
        let login: MailLogin = entered.read().map_err(|_other_fields| {
            ConnectorError::Invalid("A mailbox needs a username and a password.".to_owned())
        })?;
        validate(&login)?;
        Login::of(&login)
    }

    fn test<'a>(
        &'a self,
        connection: &'a Connection<'a>,
    ) -> BoxFuture<'a, Result<Tested, ConnectorError>> {
        Box::pin(async move {
            let (settings, login) = open(connection)?;
            let hosts = &connection.limits.allowed_private_hosts;
            let folders = self
                .transport
                .test_and_list_folders(&settings, &login, hosts)
                .await
                .map_err(|err| failed_test(connection.name, err))?;
            Ok(Tested {
                noted: Map::from_iter([("folder_count".to_owned(), folders.len().into())]),
                folders: Some(folders),
                ..Tested::default()
            })
        })
    }

    fn explain(&self, err: &ConnectorError) -> &'static str {
        crate::explain::explain(err)
    }

    fn items(&self) -> Option<&dyn Items> {
        Some(self)
    }

    fn usernames(&self) -> Option<&dyn Usernames> {
        Some(self)
    }

    fn threads(&self) -> Option<&dyn Threads> {
        Some(self)
    }

    fn saves_drafts(&self) -> Option<&dyn SavesDrafts> {
        Some(self)
    }

    fn moves(&self) -> Option<&dyn Moves> {
        Some(self)
    }

    fn finds_new(&self) -> Option<&dyn FindsNew> {
        Some(self)
    }
}

impl Items for MailConnector {
    fn key_prefixes(&self) -> &'static [&'static str] {
        &["email", "thread"]
    }

    fn can_filter(&self) -> bool {
        true
    }

    fn list<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        query: &'a Query,
    ) -> BoxFuture<'a, Result<Page, ConnectorError>> {
        Box::pin(async move {
            let (settings, login) = open(connection)?;
            let after: Option<MailPlace> = query
                .after
                .as_ref()
                .map(MailPlace::deserialize)
                .transpose()
                .map_err(|err| {
                    ConnectorError::Invalid(format!("This is no place in a mailbox: {err}."))
                })?;
            let asked = query.folder.as_ref();
            let folder = asked
                .map(|part| ImapFolder::try_new(part.as_str()))
                .transpose()
                .map_err(ValidationError::from)?;
            let request = ImapSearchRequest {
                folder: folder.or_else(|| settings.folders.first().cloned()),
                query: query.text.clone(),
                from: query.from.clone(),
                since: query.since,
                before: query.before,
                before_uid: after.map(|place| place.before_uid),
                limit: query.limit,
            };
            let hosts = &connection.limits.allowed_private_hosts;
            let found = self
                .transport
                .search_messages(&settings, &login, &request, hosts)
                .await?;

            // The numbers of the old mailbox say nothing about the new one.
            if after.is_some_and(|place| Some(place.uidvalidity) != found.uidvalidity) {
                return Err(ConnectorError::Changed(
                    "The mailbox changed since the last page.".to_owned(),
                ));
            }
            let oldest = found.messages.iter().map(|message| message.uid).min();
            let next = oldest
                .zip(found.uidvalidity)
                .filter(|_| found.total_matches > found.messages.len())
                .map(|(before_uid, uidvalidity)| {
                    serde_json::to_value(MailPlace {
                        uidvalidity,
                        before_uid,
                    })
                })
                .transpose()
                .context("a place has no JSON")?;
            let searched = [&query.text, &query.from]
                .into_iter()
                .flatten()
                .any(|text| !text.trim().is_empty());
            let listed = found
                .uidvalidity
                .map(|uidvalidity| {
                    found
                        .messages
                        .into_iter()
                        .map(|hit| Listed::new(connection.id, &found.folder, uidvalidity, hit))
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?
                .unwrap_or_default();
            Ok(Page {
                items: group_into_conversations(connection.id, listed, searched),
                next,
                folder: Some(found.folder.as_part().map_err(ValidationError::from)?),
            })
        })
    }

    fn preview<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        item: &'a ItemRef,
    ) -> BoxFuture<'a, Result<Preview, ConnectorError>> {
        Box::pin(async move {
            let (settings, login) = open(connection)?;
            let limits = connection.limits;
            let fetched = self
                .transport
                .fetch_single_message(
                    &settings,
                    &login,
                    &item.read()?,
                    limits.max_item_bytes,
                    &limits.allowed_private_hosts,
                )
                .await?;
            let (id, max_file_bytes) = (connection.id, limits.max_file_bytes);
            parse_apart(move || {
                let email = read(&fetched.raw_rfc822)?;
                let mail = Mail::of(&email, &Files::No, max_file_bytes)?;
                preview_of(
                    id,
                    &fetched.folder,
                    mail,
                    list_files(&email, max_file_bytes),
                )
            })
            .await
        })
    }

    fn fetch<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        asked: &'a Asked,
        wish: &'a Wish,
    ) -> BoxFuture<'a, Result<Draft<'a>, ConnectorError>> {
        Box::pin(async move {
            let (settings, login) = open(connection)?;
            let limits = connection.limits;
            let max_file_bytes = limits.max_file_bytes;
            let files = Files::wished(wish)?;
            match asked {
                Asked::One(item) => {
                    let fetched = self
                        .transport
                        .fetch_single_message(
                            &settings,
                            &login,
                            &item.read()?,
                            limits.max_item_bytes,
                            &limits.allowed_private_hosts,
                        )
                        .await?;
                    let parsed = parse_apart(move || {
                        Mail::of(&read(&fetched.raw_rfc822)?, &files, max_file_bytes)
                    })
                    .await?;
                    let draft = prepare_email_document_for_import(
                        source(connection, &login),
                        &fetched.folder,
                        &settings,
                        parsed,
                        wish.title.clone(),
                        &wish.tags,
                    )?;
                    Ok(Draft {
                        noted: Map::from_iter([
                            ("folder".to_owned(), fetched.folder.as_str().into()),
                            ("uid".to_owned(), fetched.uid.get().into()),
                        ]),
                        ..draft
                    })
                }
                Asked::Conversation(items) => {
                    let refs = items
                        .iter()
                        .map(ItemRef::read::<ImapMessageFetchRef>)
                        .collect::<Result<Vec<_>, _>>()?;
                    let fetched = self
                        .transport
                        .fetch_messages_by_uid(
                            &settings,
                            &login,
                            &refs,
                            limits.max_item_bytes,
                            &limits.allowed_private_hosts,
                        )
                        .await?;
                    let mut messages = parse_apart(move || {
                        fetched
                            .into_iter()
                            .map(|message| {
                                let email = read(&message.raw_rfc822)?;
                                let parsed = Mail::of(&email, &files, max_file_bytes)?;
                                Ok((message.folder, message.uid, parsed))
                            })
                            .collect::<Result<Vec<_>, _>>()
                    })
                    .await?;
                    messages.sort_by_key(|(_, uid, parsed)| (parsed.head.date, *uid));
                    Ok(prepare_email_thread_document_for_import(
                        source(connection, &login),
                        &settings,
                        messages,
                        wish.title.clone(),
                        &wish.tags,
                    )?)
                }
            }
        })
    }

    fn key(
        &self,
        connected_account: ConnectedAccountUuid,
        item: &ItemRef,
    ) -> Result<Option<ExternalKey>, ConnectorError> {
        let Some(hash) = item.read::<MailItem>()?.hash else {
            return Ok(None);
        };
        // It came back from outside.
        let is_hash = hash.len() == 24
            && hash
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        if !is_hash {
            return Err(ConnectorError::Invalid(
                "This is not an item of this mailbox.".to_owned(),
            ));
        }
        let key = format!("email:{}:{hash}", connected_account.as_uuid().simple());
        Ok(Some(
            ExternalKey::try_new(key).context("the import key of a mail is wrong")?,
        ))
    }
}

impl Threads for MailConnector {
    fn thread<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        item: &'a ItemRef,
        time: Duration,
    ) -> BoxFuture<'a, Result<Thread, ConnectorError>> {
        Box::pin(async move {
            let (settings, login) = open(connection)?;
            let limits = connection.limits;
            let asked = item.read()?;
            let found = self
                .transport
                .find_conversation(
                    &settings,
                    &login,
                    &asked,
                    limits.max_item_bytes,
                    time,
                    &limits.allowed_private_hosts,
                )
                .await?;
            let (id, max_file_bytes) = (connection.id, limits.max_file_bytes);
            parse_apart(move || read_thread(id, &asked, found, max_file_bytes)).await
        })
    }
}

impl Moves for MailConnector {
    fn find_to_move<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        action: MoveAction,
        mails: &'a [MailToFind],
        time: Duration,
    ) -> BoxFuture<'a, Result<Vec<Result<MailToMove, ConnectorError>>, ConnectorError>> {
        Box::pin(async move {
            let deadline = Instant::now() + time;
            let (settings, login) = open(connection)?;
            let limits = connection.limits;
            let wanted = mails
                .iter()
                .map(|one| {
                    Ok(WantedMail {
                        place: one.item.read()?,
                        message_id: one.message_id.clone(),
                        back_to: one.back_to.as_ref().map(folder_of).transpose()?,
                    })
                })
                .collect::<Result<Vec<_>, ConnectorError>>()?;
            let request = FindToMove {
                action,
                mails: &wanted,
                max_message_bytes: limits.max_item_bytes,
                deadline,
            };
            let found = self
                .transport
                .find_to_move(&settings, &login, &request, &limits.allowed_private_hosts)
                .await?;
            let (id, max_file_bytes) = (connection.id, limits.max_file_bytes);
            parse_apart(move || {
                let found = found.into_iter();
                Ok(found
                    .map(|one| mail_to_move(id, one?, max_file_bytes))
                    .collect())
            })
            .await
        })
    }

    fn move_mails<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        moves: &'a [PlannedMove],
        time: Duration,
    ) -> BoxFuture<'a, Vec<Moved>> {
        Box::pin(async move {
            let deadline = Instant::now() + time;
            let planned = open(connection).and_then(|opened| {
                let steps = moves.iter().map(mail_move);
                Ok((opened, steps.collect::<Result<Vec<_>, _>>()?))
            });
            let ((settings, login), steps) = match planned {
                Ok(planned) => planned,
                Err(error) => {
                    let why = error.to_string();
                    let failed = |_| Moved::Failed(ConnectorError::Invalid(why.clone()));
                    return moves.iter().map(failed).collect();
                }
            };
            let hosts = &connection.limits.allowed_private_hosts;
            let moved = self
                .transport
                .move_mails(&settings, &login, &steps, deadline, hosts)
                .await;
            moved
                .into_iter()
                .zip(moves)
                .map(|(moved, plan)| match moved {
                    MailMoved::Done(place) => {
                        Moved::Done(place.and_then(|place| moved_item(&plan.item, place)))
                    }
                    MailMoved::Failed(error) => Moved::Failed(error),
                    MailMoved::Unknown => Moved::Unknown,
                })
                .collect()
        })
    }
}

impl SavesDrafts for MailConnector {
    fn prepare_draft<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        mail: &'a WrittenMail,
        time: Duration,
    ) -> BoxFuture<'a, Result<PreparedDraft, ConnectorError>> {
        Box::pin(async move {
            let deadline = Instant::now() + time;
            let (settings, login) = open(connection)?;
            let answers = mail.answers.as_ref().map(ItemRef::read).transpose()?;
            let place = self
                .transport
                .find_drafts(
                    &settings,
                    &login,
                    answers.as_ref(),
                    connection.limits.max_item_bytes,
                    deadline,
                    &connection.limits.allowed_private_hosts,
                )
                .await?;
            let from = MailAddress::try_new(login.username.as_str()).ok();
            let (id, max_file_bytes) = (connection.id, connection.limits.max_file_bytes);
            let mail = mail.clone();
            parse_apart(move || {
                let DraftPlace { folder, answered } = place;
                let headers = answered
                    .as_ref()
                    .map(|mail| Headers::parse(&mail.raw_headers));
                let answered_keys = match answered {
                    Some(mail) => {
                        thread_message(id, mail, max_file_bytes)?
                            .ok_or_else(unreadable)?
                            .preview
                            .saved_keys
                    }
                    None => Vec::new(),
                };
                Ok(PreparedDraft {
                    answered_keys,
                    mail: write(&mail, from, &folder, headers.as_ref()),
                })
            })
            .await
        })
    }

    fn save_draft<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        mail: &'a ReadyMail,
        time: Duration,
    ) -> BoxFuture<'a, SavedDraft> {
        Box::pin(async move {
            let deadline = Instant::now() + time;
            let opened = open(connection).and_then(|opened| Ok((opened, folder_of(&mail.folder)?)));
            let ((settings, login), folder) = match opened {
                Ok(opened) => opened,
                Err(error) => return SavedDraft::Failed(error),
            };
            let hosts = &connection.limits.allowed_private_hosts;
            self.transport
                .save_draft(&settings, &login, &folder, &mail.raw, deadline, hosts)
                .await
        })
    }
}

fn unreadable() -> ConnectorError {
    ConnectorError::Invalid("This mail cannot be read.".to_owned())
}

fn folder_of(part: &SyncPart) -> Result<ImapFolder, ConnectorError> {
    Ok(ImapFolder::try_new(part.as_ref()).map_err(ValidationError::from)?)
}

fn mail_move(plan: &PlannedMove) -> Result<MailMove, ConnectorError> {
    Ok(MailMove {
        place: plan.item.read()?,
        to: folder_of(&plan.to)?,
        stays: plan.stays,
    })
}

/// The move is done, so an error here only means that nobody learns the new place.
fn moved_item(before: &ItemRef, place: ImapMessageFetchRef) -> Option<ItemRef> {
    let item = before
        .read::<MailItem>()
        .and_then(|item| ItemRef::of(&item.moved_to(place)));
    item.inspect_err(|error| tracing::warn!(%error, "the new place of a mail has no name"))
        .ok()
}

fn mail_to_move(
    connected_account: ConnectedAccountUuid,
    found: MovableMail,
    max_file_bytes: u64,
) -> Result<MailToMove, ConnectorError> {
    let from = &found.mail.place.folder;
    let (from, to) = (from.as_part(), found.to.as_part());
    let (from, to) = (
        from.map_err(ValidationError::from)?,
        to.map_err(ValidationError::from)?,
    );
    let place = found.mail.place.clone();
    let message =
        thread_message(connected_account, found.mail, max_file_bytes)?.ok_or_else(unreadable)?;
    Ok(MailToMove {
        plan: PlannedMove {
            // With the key also for a mail without an ID, because myctx finds the earlier move by it.
            item: ItemRef::of(&MailItem::new(place, Some(&message.preview.key)))?,
            from,
            to,
            stays: found.stays,
        },
        preview: message.preview,
        message_id: found.message_id,
    })
}

impl Usernames for MailConnector {
    fn name(&self, login: &Login) -> Result<String, ConnectorError> {
        let login: MailLogin = login.read()?;
        Ok(login.username.clone())
    }

    fn rename(&self, login: &Login, name: &str) -> Result<Login, ConnectorError> {
        let mut login: MailLogin = login.read()?;
        login.username = name.to_owned();
        validate(&login)?;
        Login::of(&login)
    }
}

impl FindsNew for MailConnector {
    fn find_new<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        part: &'a SyncPart,
        place: Option<&'a Value>,
    ) -> BoxFuture<'a, Result<News, ConnectorError>> {
        Box::pin(async move {
            let (settings, login) = open(connection)?;
            let folder = ImapFolder::try_new(part.as_str()).map_err(ValidationError::from)?;
            let cursor: Option<ImapCursor> = place
                .map(|place| serde_json::from_value(place.clone()))
                .transpose()
                .with_context(|| format!("damaged cursor for folder {folder:?}"))?;
            let limits = connection.limits;
            let fetched = self
                .transport
                .fetch_folder(
                    &settings,
                    &login,
                    &folder,
                    cursor.as_ref(),
                    limits.max_item_bytes,
                    &limits.allowed_private_hosts,
                )
                .await
                .with_context(|| format!("IMAP fetch failed for folder {folder:?}"))?;

            let uidvalidity = fetched.uidvalidity;
            let place_after = |last_uid| {
                serde_json::to_value(ImapCursor {
                    uidvalidity,
                    last_uid,
                })
                .context("a place has no JSON")
            };
            // Without a number of the mailbox nobody knows whether the old place still counts.
            let mut last_uid = cursor
                .filter(|cursor| uidvalidity.is_some() && cursor.uidvalidity == uidvalidity)
                .and_then(|cursor| cursor.last_uid);
            let settings = Arc::new(settings);
            let username: Arc<str> = login.username.as_str().into();
            let items = fetched
                .messages
                .into_iter()
                .map(|message| {
                    let uid = message.uid;
                    last_uid = last_uid.max(Some(uid));
                    let (connected_account_id, name) = (connection.id, connection.name.clone());
                    let (settings, username) = (settings.clone(), username.clone());
                    let (folder, max_file_bytes) = (folder.clone(), limits.max_file_bytes);
                    Ok(NewItem {
                        name: format!("email UID {uid} from folder {:?}", folder.as_str()),
                        place: place_after(last_uid)?,
                        open: Box::new(move || {
                            let raw = message.raw_rfc822;
                            let Some(email) = Email::parse(&raw) else {
                                tracing::warn!(
                                    %connected_account_id,
                                    %folder,
                                    %uid,
                                    bytes = raw.len(),
                                    "skipping unparseable RFC 5322 email message"
                                );
                                return Ok(Found::Unreadable);
                            };
                            let files = match settings.save_attachments {
                                true => Files::All,
                                false => Files::No,
                            };
                            let parsed = Mail::of(&email, &files, max_file_bytes)?;
                            let source = EmailSource {
                                id: connected_account_id,
                                name: &name,
                                account_username: &username,
                            };
                            let draft = prepare_email_document(source, &folder, &settings, parsed)?;
                            Ok(
                                draft
                                    .map_or(Found::Unwanted, |draft| Found::Draft(Box::new(draft))),
                            )
                        }),
                    })
                })
                .collect::<Result<_, ConnectorError>>()?;
            Ok(News {
                items,
                place: place_after(fetched.highest_seen_uid.max(last_uid))?,
                skipped_oversized: fetched.skipped_oversized,
            })
        })
    }
}

/// Parsing a big message takes long, so it must not hold up other requests.
async fn parse_apart<T: Send + 'static>(
    parse: impl FnOnce() -> Result<T, ConnectorError> + Send + 'static,
) -> Result<T, ConnectorError> {
    tokio::task::spawn_blocking(parse)
        .await
        .map_err(|err| anyhow::anyhow!("email parser task failed: {err}"))?
}

fn read_thread(
    connected_account: ConnectedAccountUuid,
    asked: &ImapMessageFetchRef,
    found: FoundConversation,
    max_file_bytes: u64,
) -> Result<Thread, ConnectorError> {
    let count = found.mails.len();
    let messages = found.mails.into_iter().rev().filter_map(|mail| {
        let is_asked = mail.place == *asked;
        match thread_message(connected_account, mail, max_file_bytes).transpose() {
            None if is_asked => Some(Err(ConnectorError::Invalid(
                "This mail has no ID, and its text could not be read together with the others, so myctx cannot check it. Open it alone."
                    .to_owned(),
            ))),
            message => message,
        }
    });
    let messages = messages.collect::<Result<Vec<_>, _>>()?;
    Ok(Thread {
        complete: found.complete
            && messages.len() == count
            && messages.iter().all(|one| one.has_text),
        messages,
    })
}

/// `None` without an ID and a text. Its key needs one of them, so nobody can say if it is saved as sensitive or deleted.
fn thread_message(
    connected_account: ConnectedAccountUuid,
    found: FoundMail,
    max_file_bytes: u64,
) -> Result<Option<ThreadMessage>, ConnectorError> {
    let email = found.raw.as_deref().and_then(Email::parse);
    let (mail, files) = match &email {
        Some(email) => (
            Mail::of(email, &Files::No, max_file_bytes)?,
            list_files(email, max_file_bytes),
        ),
        None => (
            Mail::without_text(Headers::parse(&found.raw_headers)),
            Vec::new(),
        ),
    };
    if email.is_none() && mail.head.message_id.is_none() {
        return Ok(None);
    }
    let preview = preview_of(connected_account, &found.place.folder, mail, files)?;
    Ok(Some(ThreadMessage {
        item: ItemRef::of(&MailItem::new(
            found.place,
            preview.message_id.is_some().then_some(&preview.key),
        ))?,
        has_text: email.is_some(),
        preview,
    }))
}

fn preview_of(
    connected_account: ConnectedAccountUuid,
    folder: &ImapFolder,
    mail: Mail,
    files: Vec<FileInfo>,
) -> Result<Preview, ConnectorError> {
    Ok(Preview {
        key: ExternalKey::try_new(compute_external_key(connected_account, &mail))
            .context("the import key of a mail is wrong")?,
        saved_keys: keys_of_message(connected_account, &mail),
        title: mail.head.subject,
        from: mail.head.from_display,
        to: Some(mail.head.to_display).filter(|to| !to.is_empty()),
        cc: mail.head.cc_display,
        reply_to: mail.head.reply_to_display,
        date: mail.head.date,
        message_id: mail.head.message_id.map(|id| shown_id(id.as_ref())),
        folder: Some(folder.as_part().map_err(ValidationError::from)?),
        text: mail.body_text,
        text_of_file: false,
        files,
        document: None,
    })
}

fn read(raw: &[u8]) -> Result<Email<'_>, ConnectorError> {
    Email::parse(raw).ok_or_else(|| {
        ConnectorError::WrongFile("Unable to parse RFC 5322 email message.".to_owned())
    })
}

/// The person reads only the text. The log also has the causes.
fn failed_test(name: &ConnectedAccountName, err: ConnectorError) -> ConnectorError {
    let text = format!("IMAP test failed for {name:?}: {err}");
    let (reason, error) = match err {
        ConnectorError::Unavailable(failure) => (failure.reason, failure.error),
        other => (Reason::Other, other.into()),
    };
    ConnectorError::Unavailable(Failure {
        reason,
        error: error.context(text),
    })
}

#[cfg(test)]
mod tests;
