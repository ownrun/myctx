use std::num::NonZeroU32;
use std::time::Duration;

use anyhow::Context as _;
use myctx_connector_api::{
    Asked, Connection, Connector, ConnectorError, Content, Draft, FileChanges, FileSnapshot,
    ItemRef, Items, ListedItem, Login, Page, Preview, Query, Reason, Settings, Tested, TrashCheck,
    Upload, Wish, Wording,
};
use myctx_types::{
    BoxFuture, ConnectedAccountUuid, ConnectorKind, ExternalKey, FileChangeState, PaperlessLogin,
    PaperlessSettings, SearchTerm,
};
use serde::Deserialize as _;
use serde_json::{Map, Value};

use crate::doc_id::PaperlessDocumentRef;
use crate::documents::{Document, Place};
use crate::draft::{draft, key, pdf_name};
use crate::login::authorization;
use crate::server::Server;
use crate::settings::{settings_of, validate_and_normalize};

static WORDING: Wording = Wording {
    paused: "The connected Paperless-ngx server is paused; enable it in Settings before accessing documents.",
    login_locked: "Unable to unlock saved Paperless-ngx credentials.",
    login_lost: "Unable to decrypt existing Paperless-ngx credentials; please enter a new API token.",
    login_for_other_server: "API token must be re-entered when changing Paperless-ngx server URL.",
    login_changed_field: "token_rotated",
};

pub struct PaperlessConnector;

/// What every call needs.
pub(crate) async fn open(
    connection: &Connection<'_>,
) -> Result<(PaperlessSettings, Server), ConnectorError> {
    let settings: PaperlessSettings = connection.settings()?;
    let server = Server::connect(
        &settings.base_url,
        &connection.login.read()?,
        &connection.limits.allowed_private_hosts,
    )
    .await?;
    Ok((settings, server))
}

impl Connector for PaperlessConnector {
    fn kind(&self) -> ConnectorKind {
        ConnectorKind::Paperless
    }

    fn wording(&self) -> &'static Wording {
        &WORDING
    }

    fn check_settings(&self, entered: Value) -> Result<Settings, ConnectorError> {
        let mut settings: PaperlessSettings = serde_json::from_value(entered).map_err(|err| {
            ConnectorError::Invalid(format!("Invalid Paperless-ngx settings: {err}."))
        })?;
        validate_and_normalize(&mut settings)?;
        settings_of(&settings)
    }

    fn read_settings(&self, saved: Value) -> Result<Settings, ConnectorError> {
        settings_of(&Settings::read(&saved)?)
    }

    fn check_login(&self, entered: &Login) -> Result<Login, ConnectorError> {
        let login: PaperlessLogin = entered.read().map_err(|_other_fields| {
            ConnectorError::Invalid("A Paperless-ngx server needs an API token.".to_owned())
        })?;
        authorization(&login)?;
        Login::of(&login)
    }

    fn test<'a>(
        &'a self,
        connection: &'a Connection<'a>,
    ) -> BoxFuture<'a, Result<Tested, ConnectorError>> {
        Box::pin(async move {
            let (_, server) = open(connection).await?;
            let (document_count, tags) = server.count_and_tags().await?;
            Ok(Tested {
                noted: Map::from_iter([
                    ("document_count".to_owned(), document_count.into()),
                    ("tag_count".to_owned(), tags.len().into()),
                ]),
                document_count: Some(document_count),
                tags,
                folders: None,
            })
        })
    }

    fn explain(&self, err: &ConnectorError) -> &'static str {
        match err {
            ConnectorError::Unavailable(failure) => match failure.reason {
                Reason::TimedOut => "Paperless-ngx connection timed out.",
                Reason::LoginRefused => {
                    "Paperless-ngx rejected the API token. Check credentials in Settings."
                }
                Reason::Redirected => {
                    "Paperless-ngx returned a redirect. Use the canonical server URL in Settings."
                }
                Reason::Tls | Reason::Other => "Unable to connect to Paperless-ngx server.",
            },
            ConnectorError::TooLarge(_) => "Paperless-ngx response exceeded size limit.",
            ConnectorError::Invalid(_) => {
                "Check the URL and the API token of Paperless-ngx in Settings. The URL must start with https, unless the server allows its private host. If you change the URL, enter the API token again."
            }
            ConnectorError::Refused(_) => {
                "Paperless-ngx or a proxy in front of it does not allow this. Check the rights of the user of the API token, and the proxy if there is one."
            }
            ConnectorError::Validation(_)
            | ConnectorError::NotFound
            | ConnectorError::Changed(_)
            | ConnectorError::WrongFile(_)
            | ConnectorError::Other(_) => "Temporarily unable to read this Paperless-ngx server.",
        }
    }

    fn file_changes(&self) -> Option<&dyn FileChanges> {
        Some(self)
    }

    fn items(&self) -> Option<&dyn Items> {
        Some(self)
    }
}

impl FileChanges for PaperlessConnector {
    fn upload<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        upload: Upload,
        time: Duration,
    ) -> BoxFuture<'a, Result<FileChangeState, ConnectorError>> {
        Box::pin(crate::upload::upload(connection, upload, time))
    }

    fn check_trash<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        items: &'a [ItemRef],
        time: Duration,
    ) -> BoxFuture<'a, Result<TrashCheck, ConnectorError>> {
        Box::pin(crate::trash::check(connection, items, time))
    }

    fn move_to_trash<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        file: &'a FileSnapshot,
        time: Duration,
    ) -> BoxFuture<'a, FileChangeState> {
        Box::pin(crate::trash::move_one(connection, file, time))
    }
}

impl Items for PaperlessConnector {
    fn key_prefixes(&self) -> &'static [&'static str] {
        &["paperless"]
    }

    fn list<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        query: &'a Query,
    ) -> BoxFuture<'a, Result<Page, ConnectorError>> {
        Box::pin(async move {
            let place = match &query.after {
                Some(after) => Place::deserialize(after).map_err(|err| {
                    ConnectorError::Invalid(format!(
                        "This is no place in a list of documents: {err}."
                    ))
                })?,
                None => Place {
                    page: NonZeroU32::MIN,
                    size: query.limit,
                },
            };
            let (settings, server) = open(connection).await?;
            let found = server
                .list(
                    &settings.include_tags,
                    query.text.as_ref().map(SearchTerm::as_str),
                    place,
                )
                .await?;
            Ok(Page {
                items: found
                    .documents
                    .into_iter()
                    .map(|document| listed(connection.id, document))
                    .collect::<Result<_, _>>()?,
                next: found
                    .has_more
                    .then(|| {
                        serde_json::to_value(Place {
                            page: place.page.saturating_add(1),
                            ..place
                        })
                    })
                    .transpose()
                    .context("a place has no JSON")?,
            })
        })
    }

    fn preview<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        item: &'a ItemRef,
    ) -> BoxFuture<'a, Result<Preview, ConnectorError>> {
        Box::pin(async move {
            let PaperlessDocumentRef { doc_id } = item.read()?;
            let (_, server) = open(connection).await?;
            let document = server.document(doc_id).await?;
            let key = key(connection.id, doc_id)?;
            Ok(Preview {
                saved_keys: vec![key.as_str().to_owned()],
                key,
                title: document.title,
                from: document.details.correspondent.clone().unwrap_or_default(),
                to: None,
                cc: None,
                reply_to: None,
                date: document.created,
                message_id: None,
                folder: None,
                text: document.text,
                text_of_file: true,
                files: Vec::new(),
                document: Some(document.details),
            })
        })
    }

    fn fetch<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        asked: &'a Asked,
        wish: &'a Wish,
    ) -> BoxFuture<'a, Result<Draft<'a>, ConnectorError>> {
        Box::pin(async move {
            let Asked::One(item) = asked else {
                return Err(ConnectorError::Invalid(
                    "A Paperless-ngx server has no conversations.".to_owned(),
                ));
            };
            if wish.only_files.is_some() {
                return Err(ConnectorError::Invalid(
                    "`attachment_indices` is only for a mail.".to_owned(),
                ));
            }
            let PaperlessDocumentRef { doc_id } = item.read()?;
            let (settings, server) = open(connection).await?;
            let document = server.document(doc_id).await?;
            let pdf = if wish.files.unwrap_or(settings.save_pdf) {
                let max_bytes = connection.limits.max_file_bytes;
                let name = pdf_name(document.details.original_file_name.as_deref(), doc_id);
                Content::Download(Box::pin(async move {
                    Ok((name, server.pdf(doc_id, max_bytes).await?))
                }))
            } else {
                Content::Elsewhere
            };
            draft(
                connection.id,
                connection.name,
                &settings,
                document,
                wish.title.clone(),
                &wish.tags,
                pdf,
            )
        })
    }

    fn key(
        &self,
        connected_account: ConnectedAccountUuid,
        item: &ItemRef,
    ) -> Result<Option<ExternalKey>, ConnectorError> {
        let PaperlessDocumentRef { doc_id } = item.read()?;
        key(connected_account, doc_id).map(Some)
    }
}

fn listed(
    connected_account: ConnectedAccountUuid,
    document: Document,
) -> Result<ListedItem, ConnectorError> {
    let doc_id = document.doc_id;
    Ok(ListedItem {
        item: ItemRef::of(&PaperlessDocumentRef { doc_id })?,
        key: Some(key(connected_account, doc_id)?),
        title: document.title,
        from: document.details.correspondent.clone().unwrap_or_default(),
        to: String::new(),
        date: document.created,
        order: doc_id.get(),
        message_id: None,
        size_bytes: 0,
        unseen: false,
        has_files: true,
        conversation: None,
        document: Some(document.details),
    })
}

#[cfg(test)]
mod tests {
    use myctx_connector_api::Limits;
    use myctx_types::{ConnectedAccountName, SyncMode};

    use super::*;
    use crate::fake_server::{TOKEN, address_of};

    #[test]
    fn a_key_names_the_connection_and_the_document() -> anyhow::Result<()> {
        let server = ConnectedAccountUuid::now_v7();
        let key = |item: Value| PaperlessConnector.key(server, &ItemRef::of(&item)?);
        let expected = format!("paperless:{}:418", server.as_uuid().simple());
        let found = key(serde_json::json!({ "doc_id": 418 }))?.context("no key")?;
        assert_eq!(found.as_str(), expected);
        [
            serde_json::json!({ "doc_id": 0 }),
            serde_json::json!({ "doc_id": 1_234_567_890_123_u64 }),
            serde_json::json!({ "folder": "INBOX", "uid": 418, "uidvalidity": 9001 }),
        ]
        .into_iter()
        .for_each(|bad| assert!(key(bad.clone()).is_err(), "{bad}"));
        Ok(())
    }

    #[test]
    fn checked_settings_are_read_again_as_they_were() -> anyhow::Result<()> {
        let checked = PaperlessConnector.check_settings(serde_json::json!({
            "base_url": "https://paperless.example.com///",
            "default_tags": ["Taxes"],
            "include_tags": ["Important", "important"],
            "save_pdf": true,
        }))?;
        assert_eq!(
            checked.saved,
            serde_json::json!({
                "base_url": "https://paperless.example.com",
                "default_tags": ["paperless", "taxes"],
                "include_tags": ["important"],
                "save_pdf": true,
                "sync_mode": "manual",
            })
        );
        assert_eq!(
            checked.endpoint.to_string(),
            "paperless:https://paperless.example.com"
        );
        assert_eq!(checked.sync_mode, SyncMode::Manual);
        assert_eq!(
            PaperlessConnector.read_settings(checked.saved.clone())?,
            checked
        );
        // Older settings can still have the slash, and their login opens only for this text.
        let mut old = checked.saved;
        old["base_url"] = "https://paperless.example.com/".into();
        assert_eq!(
            PaperlessConnector.read_settings(old)?.endpoint.to_string(),
            "paperless:https://paperless.example.com"
        );
        Ok(())
    }

    #[test]
    fn a_login_of_another_kind_is_refused() -> anyhow::Result<()> {
        let mailbox = Login::of(&serde_json::json!({
            "username": "alice@example.com", "password": "horse-battery"
        }))?;
        let refused = PaperlessConnector.check_login(&mailbox);
        assert!(
            matches!(&refused, Err(ConnectorError::Invalid(text)) if !text.contains("horse-battery")),
            "{refused:?}"
        );
        Ok(())
    }

    const KEY: &str = "paperless:01a2d000000070008000000000000051:418";

    /// Documents that are already imported are found by these values, so they stay as they are.
    #[tokio::test]
    async fn what_an_import_saves_stays_the_same() -> anyhow::Result<()> {
        let base_url = address_of(|path| {
            let body = if path.starts_with("/api/documents/418/download/") {
                "%PDF-1.7"
            } else if path.starts_with("/api/documents/418/") {
                r#"{"id":418,"title":" Lease\u0007 ","correspondent":7,"document_type":3,"tags":[1],"created":"2026-04-12T10:00:00Z","archive_serial_number":42,"original_file_name":"scans/lease.tiff","content":" Signed "}"#
            } else if path.starts_with("/api/documents/") {
                r#"{"count":3,"next":"more","results":[{"id":418,"correspondent":7}]}"#
            } else if path.starts_with("/api/correspondents/") {
                r#"{"results":[{"id":7,"name":"Oakwood Realty"}]}"#
            } else if path.starts_with("/api/document_types/") {
                r#"{"results":[{"id":3,"name":"Contract"}]}"#
            } else {
                r#"{"count":1,"results":[{"id":1,"name":"Housing"}]}"#
            };
            (200, body.as_bytes().to_vec())
        })
        .await?;
        let settings =
            PaperlessConnector.check_settings(serde_json::json!({ "base_url": base_url }))?;
        // An older login can have spaces around the token.
        let login = Login::of(&serde_json::json!({ "api_token": format!(" {TOKEN} ") }))?;
        let connection = Connection {
            id: "01a2d000-0000-7000-8000-000000000051".parse()?,
            name: &ConnectedAccountName::try_new("Scans")?,
            settings: &settings.saved,
            login: &login,
            limits: &Limits {
                allowed_private_hosts: vec!["127.0.0.1".parse()?],
                max_item_bytes: 1024,
                max_file_bytes: 1024,
            },
        };
        let query = |after| Query {
            folder: None,
            text: None,
            from: None,
            since: None,
            before: None,
            after,
            limit: 2,
        };
        let first = PaperlessConnector.list(&connection, &query(None)).await?;
        let row = first.items.into_iter().next().context("no row")?;
        assert_eq!(row.key.as_ref().map(ExternalKey::as_str), Some(KEY));
        assert_eq!(row.from, "Oakwood Realty");
        assert!(row.has_files);
        let address = row.document.map(|document| document.external_uri);
        assert_eq!(address.as_deref(), Some("paperless:doc/418"));
        let second = first.next;
        assert_eq!(second, Some(serde_json::json!({ "page": 2, "size": 2 })));
        let third = PaperlessConnector
            .list(&connection, &query(second))
            .await?
            .next;
        assert_eq!(third, Some(serde_json::json!({ "page": 3, "size": 2 })));

        let asked = Asked::One(ItemRef::of(&serde_json::json!({ "doc_id": 418 }))?);
        let wish = |files| Wish {
            tags: vec!["Home".to_owned()],
            files: Some(files),
            ..Wish::default()
        };
        let (with_pdf, without) = (wish(true), wish(false));
        let mut draft = PaperlessConnector
            .fetch(&connection, &asked, &with_pdf)
            .await?;
        assert_eq!(draft.external_key.as_str(), KEY);
        assert_eq!(draft.saved_keys, [KEY]);
        assert_eq!(draft.messages.len(), 1);
        assert_eq!(draft.messages[0].key.as_str(), KEY);
        assert_eq!(draft.messages[0].sender.as_deref(), Some("Oakwood Realty"));
        assert_eq!(draft.external_uri.as_deref(), Some("paperless:doc/418"));
        assert_eq!(draft.title, "Lease");
        assert_eq!(draft.tags, ["home", "housing", "paperless"]);
        assert_eq!(draft.starts_on, Some("2026-04-12T10:00:00Z".parse()?));
        assert_eq!(
            Value::Object(draft.noted),
            serde_json::json!({ "kind": "paperless", "doc_id": 418 })
        );
        assert_eq!(
            draft.body,
            "Paperless-ngx document (paperless:doc/418), from Oakwood Realty, type Contract, dated 2026-04-12.\n\n\
             - **Source:** Scans\n\
             - **Reference:** `paperless:doc/418`\n\
             - **Correspondent:** Oakwood Realty\n\
             - **Document Type:** Contract\n\
             - **Created:** 2026-04-12\n\
             - **Archive Serial Number:** 42\n\
             - **Paperless Tags:** Housing\n"
        );
        let file = draft.files.pop().context("no file")?;
        assert_eq!(file.filename, "lease.tiff.pdf");
        assert_eq!(file.description, "Paperless-ngx PDF copy");
        assert_eq!(file.text, "Signed");
        let Content::Download(download) = file.content else {
            anyhow::bail!("expected a download");
        };
        let pdf = ("lease.tiff.pdf".to_owned(), b"%PDF-1.7".to_vec());
        assert_eq!(download.await?, pdf);

        // The limit for files counts, and not the one for items.
        let small = Connection {
            limits: &Limits {
                max_file_bytes: 7,
                ..connection.limits.clone()
            },
            ..connection
        };
        let mut draft = PaperlessConnector.fetch(&small, &asked, &with_pdf).await?;
        let file = draft.files.pop().context("no file")?;
        let Content::Download(download) = file.content else {
            anyhow::bail!("expected a download");
        };
        assert!(matches!(download.await, Err(ConnectorError::TooLarge(_))));

        let mut link = PaperlessConnector
            .fetch(&connection, &asked, &without)
            .await?;
        let file = link.files.pop().context("no file")?;
        assert_eq!(file.description, "Paperless-ngx document reference");
        assert!(matches!(file.content, Content::Elsewhere));
        Ok(())
    }

    #[test]
    fn the_saved_login_keeps_its_form() -> anyhow::Result<()> {
        let login = PaperlessConnector
            .check_login(&Login::of(&serde_json::json!({ "api_token": "t" }))?)?;
        assert_eq!(login.as_json(), br#"{"api_token":"t"}"#);
        Ok(())
    }
}
