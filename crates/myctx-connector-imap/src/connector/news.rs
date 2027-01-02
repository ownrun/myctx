use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use myctx_connector_api::{Connection, ConnectorError, Draft};
use myctx_email::Email;
use myctx_types::{ImapFolder, SyncPart, ValidationError};
use serde_json::Value;

use crate::connector::{MailConnector, open};
use crate::email::{EmailSource, Files, Mail, prepare_email_document};
use crate::settings::ImapCursor;

/// How long the search for new mails in one folder may take. It has to stop by itself, because a sync has a limit only for all
/// folders together.
pub const FIND_NEW_TIMEOUT: Duration = Duration::from_secs(180);

/// What a sync found in one folder.
pub struct News {
    /// In the order in which they are saved.
    pub items: Vec<NewItem>,
    /// Where the next sync starts when all items are saved.
    pub place: Value,
    pub skipped_oversized: u32,
}

pub struct NewItem {
    /// For errors and logs, such as `email UID 7 from folder "INBOX"`.
    pub name: String,
    /// Where the next sync starts when this item is saved, but not the later ones.
    pub place: Value,
    /// Reads the item. This can take a while, so it runs on a thread of its own, one item after the other.
    pub open: Box<dyn FnOnce() -> Result<Found, ConnectorError> + Send>,
}

pub enum Found {
    Draft(Box<Draft<'static>>),
    /// The settings of the connection leave it out.
    Unwanted,
    /// Nobody can read it. The connector logs it.
    Unreadable,
}

impl MailConnector {
    /// Look for mails after the saved place, for at most [`FIND_NEW_TIMEOUT`]. `None` means that this folder never synced.
    pub async fn find_new(
        &self,
        connection: &Connection<'_>,
        part: &SyncPart,
        place: Option<&Value>,
    ) -> Result<News, ConnectorError> {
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
                        Ok(draft.map_or(Found::Unwanted, |draft| Found::Draft(Box::new(draft))))
                    }),
                })
            })
            .collect::<Result<_, ConnectorError>>()?;
        Ok(News {
            items,
            place: place_after(fetched.highest_seen_uid.max(last_uid))?,
            skipped_oversized: fetched.skipped_oversized,
        })
    }
}
