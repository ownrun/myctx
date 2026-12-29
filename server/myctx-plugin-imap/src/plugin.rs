use std::sync::Arc;

use anyhow::Context as _;
use myctx_email::{
    AttachmentSelection, ParseEmailWithSelectionError, ParsedEmail, parse_rfc5322,
    parse_rfc5322_with_selection, parse_rfc5322_with_summary,
};
use myctx_plugin_api::{
    Accounts, Asked, Connection, Draft, Failure, FileInfo, FindsNew, Found, ItemRef, Items, Login,
    NewItem, News, Page, Plugin, PluginError, Preview, Query, Reason, Settings, Tested, Wish,
    Wording,
};
use myctx_types::{
    BoxFuture, ExternalKey, ImapFolder, ImapMessageFetchRef, ImapUid, ImapUidValidity, MailLogin,
    MailSettings, PluginKind, PluginUuid, SyncPart, ValidationError,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::client::{ImapSearchRequest, ImapTransport};
use crate::email::{
    EmailSource, compute_external_key, keys_of_message, prepare_email_document,
    prepare_email_document_for_import, prepare_email_thread_document_for_import,
};
use crate::group::{Listed, MailItem, group_into_conversations};
use crate::login::validate;
use crate::settings::{ImapCursor, settings_of, validate_and_normalize};

const MAX_ATTACHMENT_INDICES: usize = 64;

static WORDING: Wording = Wording {
    paused: "The mailbox is paused. Turn it on in Settings before you open its mails.",
    login_locked: "Unable to unlock saved mailbox credentials.",
    login_lost: "Unable to decrypt existing credentials; please enter a new password.",
    login_for_other_server: "Password must be re-entered when changing IMAP host, port, or TLS mode.",
    login_changed_field: "password_rotated",
};

pub struct MailPlugin {
    transport: Arc<dyn ImapTransport>,
}

impl MailPlugin {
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
fn open(connection: &Connection<'_>) -> Result<(MailSettings, MailLogin), PluginError> {
    Ok((connection.settings()?, connection.login.read()?))
}

fn source<'a>(connection: &Connection<'a>, login: &'a MailLogin) -> EmailSource<'a> {
    EmailSource {
        id: connection.id,
        name: connection.name,
        account_username: &login.username,
    }
}

impl Plugin for MailPlugin {
    fn kind(&self) -> PluginKind {
        PluginKind::Imap
    }

    fn wording(&self) -> &'static Wording {
        &WORDING
    }

    fn check_settings(&self, entered: Value) -> Result<Settings, PluginError> {
        let mut settings: MailSettings = serde_json::from_value(entered)
            .map_err(|err| PluginError::Invalid(format!("Invalid mailbox settings: {err}.")))?;
        validate_and_normalize(&mut settings)?;
        settings_of(&settings)
    }

    fn read_settings(&self, saved: Value) -> Result<Settings, PluginError> {
        let settings = serde_json::from_value(saved)
            .map_err(|err| anyhow::anyhow!("invalid ingest.plugins.config IMAP JSON: {err}"))?;
        settings_of(&settings)
    }

    fn check_login(&self, entered: &Login) -> Result<Login, PluginError> {
        let login: MailLogin = entered.read().map_err(|_other_fields| {
            PluginError::Invalid("A mailbox needs a username and a password.".to_owned())
        })?;
        validate(&login)?;
        Login::of(&login)
    }

    fn test<'a>(
        &'a self,
        connection: &'a Connection<'a>,
    ) -> BoxFuture<'a, Result<Tested, PluginError>> {
        Box::pin(async move {
            let (settings, login) = open(connection)?;
            let hosts = &connection.limits.allowed_private_hosts;
            let folders = self
                .transport
                .test_and_list_folders(&settings, &login, hosts)
                .await
                .map_err(|err| {
                    let text = format!("IMAP test failed for {:?}: {err}", connection.name);
                    let reason = match err {
                        PluginError::Unavailable(failure) => failure.reason,
                        _ => Reason::Other,
                    };
                    PluginError::Unavailable(Failure {
                        reason,
                        error: anyhow::Error::msg(text),
                    })
                })?;
            Ok(Tested {
                noted: Map::from_iter([("folder_count".to_owned(), folders.len().into())]),
                folders: Some(folders),
                ..Tested::default()
            })
        })
    }

    fn explain(&self, err: &PluginError) -> &'static str {
        crate::explain::explain(err)
    }

    fn items(&self) -> Option<&dyn Items> {
        Some(self)
    }

    fn accounts(&self) -> Option<&dyn Accounts> {
        Some(self)
    }

    fn finds_new(&self) -> Option<&dyn FindsNew> {
        Some(self)
    }
}

impl Items for MailPlugin {
    fn key_prefixes(&self) -> &'static [&'static str] {
        &["email", "thread"]
    }

    fn imported_twice(&self) -> &'static str {
        "Email was concurrently imported in this space; retry to inspect the existing document."
    }

    fn can_filter(&self) -> bool {
        true
    }

    fn list<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        query: &'a Query,
    ) -> BoxFuture<'a, Result<Page, PluginError>> {
        Box::pin(async move {
            let (settings, login) = open(connection)?;
            let after: Option<MailPlace> = query
                .after
                .as_ref()
                .map(MailPlace::deserialize)
                .transpose()
                .map_err(|err| {
                    PluginError::Invalid(format!("This is no place in a mailbox: {err}."))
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
                return Err(PluginError::Changed(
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
    ) -> BoxFuture<'a, Result<Preview, PluginError>> {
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
            let max_file_bytes = limits.max_file_bytes;
            let (parsed, files) = parse_apart(move || {
                parse_rfc5322_with_summary(&fetched.raw_rfc822, false, max_file_bytes)
                    .ok_or_else(unreadable)
            })
            .await?;
            Ok(Preview {
                key: ExternalKey::try_new(compute_external_key(connection.id, &parsed))
                    .context("the import key of a mail is wrong")?,
                saved_keys: keys_of_message(connection.id, &parsed),
                title: parsed.subject,
                from: parsed.from_display,
                to: (!parsed.to_display.is_empty()).then_some(parsed.to_display),
                cc: parsed.cc_display,
                reply_to: parsed.reply_to_display,
                date: parsed.date,
                message_id: parsed.message_id,
                folder: Some(fetched.folder.as_part().map_err(ValidationError::from)?),
                text: parsed.body_text,
                text_of_file: false,
                files: files
                    .into_iter()
                    .map(|file| FileInfo {
                        filename: file.filename,
                        mime_type: file.mime_type,
                        size_bytes: file.size_bytes,
                        importable: file.importable,
                        is_inline: file.is_inline,
                    })
                    .collect(),
                document: None,
            })
        })
    }

    fn fetch<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        asked: &'a Asked,
        wish: &'a Wish,
    ) -> BoxFuture<'a, Result<Draft<'a>, PluginError>> {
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
                    let parsed =
                        parse_apart(move || files.parse(&fetched.raw_rfc822, max_file_bytes))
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
                                let parsed = files.parse(&message.raw_rfc822, max_file_bytes)?;
                                Ok((message.folder, message.uid, parsed))
                            })
                            .collect::<Result<Vec<_>, _>>()
                    })
                    .await?;
                    messages.sort_by_key(|(_, uid, parsed)| (parsed.date, *uid));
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

    fn key(&self, plugin: PluginUuid, item: &ItemRef) -> Result<Option<ExternalKey>, PluginError> {
        let Some(hash) = item.read::<MailItem>()?.hash else {
            return Ok(None);
        };
        // It came back from outside.
        let is_hash = hash.len() == 24
            && hash
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        if !is_hash {
            return Err(PluginError::Invalid(
                "This is not an item of this mailbox.".to_owned(),
            ));
        }
        let key = format!("email:{}:{hash}", plugin.as_uuid().simple());
        Ok(Some(
            ExternalKey::try_new(key).context("the import key of a mail is wrong")?,
        ))
    }
}

impl Accounts for MailPlugin {
    fn name(&self, login: &Login) -> Result<String, PluginError> {
        let login: MailLogin = login.read()?;
        Ok(login.username.clone())
    }

    fn rename(&self, login: &Login, name: &str) -> Result<Login, PluginError> {
        let mut login: MailLogin = login.read()?;
        login.username = name.to_owned();
        validate(&login)?;
        Login::of(&login)
    }
}

impl FindsNew for MailPlugin {
    fn find_new<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        part: &'a SyncPart,
        place: Option<&'a Value>,
    ) -> BoxFuture<'a, Result<News, PluginError>> {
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
                    let (plugin_id, name) = (connection.id, connection.name.clone());
                    let (settings, username) = (settings.clone(), username.clone());
                    let (folder, max_file_bytes) = (folder.clone(), limits.max_file_bytes);
                    Ok(NewItem {
                        name: format!("email UID {uid} from folder {:?}", folder.as_str()),
                        place: place_after(last_uid)?,
                        open: Box::new(move || {
                            let raw = message.raw_rfc822;
                            let Some(parsed) =
                                parse_rfc5322(&raw, settings.save_attachments, max_file_bytes)
                            else {
                                tracing::warn!(
                                    %plugin_id,
                                    %folder,
                                    %uid,
                                    bytes = raw.len(),
                                    "skipping unparseable RFC 5322 email message"
                                );
                                return Ok(Found::Unreadable);
                            };
                            let source = EmailSource {
                                id: plugin_id,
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
                .collect::<Result<_, PluginError>>()?;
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
    parse: impl FnOnce() -> Result<T, PluginError> + Send + 'static,
) -> Result<T, PluginError> {
    tokio::task::spawn_blocking(parse)
        .await
        .map_err(|err| anyhow::anyhow!("email parser task failed: {err}"))?
}

fn unreadable() -> PluginError {
    PluginError::WrongFile("Unable to parse RFC 5322 email message.".to_owned())
}

/// The attachments that an import saves.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Files {
    All,
    No,
    /// Sorted, without repeats.
    Only(Vec<usize>),
}

impl Files {
    fn wished(wish: &Wish) -> Result<Self, PluginError> {
        match &wish.only_files {
            Some(indices) if indices.len() > MAX_ATTACHMENT_INDICES => Err(PluginError::Invalid(
                format!("Too many attachment_indices: maximum is {MAX_ATTACHMENT_INDICES}."),
            )),
            Some(indices) => {
                let mut indices = indices.clone();
                indices.sort_unstable();
                indices.dedup();
                Ok(Self::Only(indices))
            }
            None if wish.files.unwrap_or(true) => Ok(Self::All),
            None => Ok(Self::No),
        }
    }

    fn parse(&self, raw: &[u8], max_file_bytes: u64) -> Result<ParsedEmail, PluginError> {
        let selection = match self {
            Self::All => AttachmentSelection::All,
            Self::No => AttachmentSelection::None,
            Self::Only(indices) => AttachmentSelection::Indices(indices),
        };
        parse_rfc5322_with_selection(raw, selection, max_file_bytes)
            .map(|(parsed, _)| parsed)
            .map_err(|err| match err {
                ParseEmailWithSelectionError::MalformedMessage => unreadable(),
                ParseEmailWithSelectionError::InvalidAttachmentIndex { index, count } => {
                    PluginError::Invalid(format!(
                        "Invalid attachment index {index}: email has {count} attachment(s)."
                    ))
                }
            })
    }
}

#[cfg(test)]
mod tests;
