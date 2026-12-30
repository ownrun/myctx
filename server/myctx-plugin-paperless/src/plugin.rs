use std::num::NonZeroU32;
use std::sync::Arc;

use anyhow::Context as _;
use myctx_plugin_api::{
    Asked, Connection, Content, DocumentDetails, Draft, ItemRef, Items, ListedItem, Login, Page,
    Plugin, PluginError, Preview, Query, Reason, Settings, Tested, Wish, Wording,
};
use myctx_types::{
    BoxFuture, ExternalKey, PaperlessDocId, PaperlessDocumentRef, PaperlessLogin,
    PaperlessSettings, PluginKind, PluginUuid,
};
use serde::Deserialize as _;
use serde_json::{Map, Value};

use crate::client::{PaperlessPlace, PaperlessTransport};
use crate::documents::{PaperlessDocumentDetail, PaperlessDocumentSummary};
use crate::draft::{
    format_paperless_external_key, format_paperless_external_uri,
    prepare_paperless_document_for_import,
};
use crate::login::validate;
use crate::settings::{settings_of, validate_and_normalize};

static WORDING: Wording = Wording {
    paused: "Paperless plugin is paused; enable it in Settings before accessing documents.",
    login_locked: "Unable to unlock saved Paperless credentials.",
    login_lost: "Unable to decrypt existing Paperless credentials; please enter a new API token.",
    login_for_other_server: "API token must be re-entered when changing Paperless server URL.",
    login_changed_field: "token_rotated",
};

pub struct PaperlessPlugin {
    transport: Arc<dyn PaperlessTransport>,
}

impl PaperlessPlugin {
    pub fn new(transport: Arc<dyn PaperlessTransport>) -> Self {
        Self { transport }
    }
}

/// What every call needs.
fn open(connection: &Connection<'_>) -> Result<(PaperlessSettings, PaperlessLogin), PluginError> {
    Ok((connection.settings()?, connection.login.read()?))
}

fn key(plugin: PluginUuid, doc_id: PaperlessDocId) -> Result<ExternalKey, PluginError> {
    ExternalKey::try_new(format_paperless_external_key(plugin, doc_id))
        .map_err(|err| PluginError::Other(err.into()))
}

impl Plugin for PaperlessPlugin {
    fn kind(&self) -> PluginKind {
        PluginKind::Paperless
    }

    fn wording(&self) -> &'static Wording {
        &WORDING
    }

    fn check_settings(&self, entered: Value) -> Result<Settings, PluginError> {
        let mut settings: PaperlessSettings = serde_json::from_value(entered)
            .map_err(|err| PluginError::Invalid(format!("Invalid Paperless settings: {err}.")))?;
        validate_and_normalize(&mut settings)?;
        settings_of(&settings)
    }

    fn read_settings(&self, saved: Value) -> Result<Settings, PluginError> {
        let settings = serde_json::from_value(saved).map_err(|err| {
            anyhow::anyhow!("invalid ingest.plugins.config Paperless JSON: {err}")
        })?;
        settings_of(&settings)
    }

    fn check_login(&self, entered: &Login) -> Result<Login, PluginError> {
        let login: PaperlessLogin = entered.read().map_err(|_other_fields| {
            PluginError::Invalid("A Paperless-ngx server needs an API token.".to_owned())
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
            let found = self
                .transport
                .test_connection(&settings, &login, &connection.limits.allowed_private_hosts)
                .await?;
            Ok(Tested {
                noted: Map::from_iter([
                    ("document_count".to_owned(), found.document_count.into()),
                    ("tag_count".to_owned(), found.tags.len().into()),
                ]),
                document_count: Some(found.document_count),
                tags: found.tags,
                folders: None,
            })
        })
    }

    fn explain(&self, err: &PluginError) -> &'static str {
        crate::explain::explain(err)
    }

    fn items(&self) -> Option<&dyn Items> {
        Some(self)
    }
}

impl Items for PaperlessPlugin {
    fn key_prefixes(&self) -> &'static [&'static str] {
        &["paperless"]
    }

    fn imported_twice(&self) -> &'static str {
        "Paperless document was concurrently imported in this space; retry to inspect the existing document."
    }

    fn list<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        query: &'a Query,
    ) -> BoxFuture<'a, Result<Page, PluginError>> {
        Box::pin(async move {
            let (settings, login) = open(connection)?;
            let place = match &query.after {
                Some(after) => PaperlessPlace::deserialize(after).map_err(|err| {
                    PluginError::Invalid(format!("This is no place in a list of documents: {err}."))
                })?,
                None => PaperlessPlace {
                    page: NonZeroU32::MIN,
                    size: query.limit,
                },
            };
            let found = self
                .transport
                .list_documents(
                    &settings,
                    &login,
                    query.text.as_deref(),
                    place,
                    &connection.limits.allowed_private_hosts,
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
                        serde_json::to_value(PaperlessPlace {
                            page: place.page.saturating_add(1),
                            ..place
                        })
                    })
                    .transpose()
                    .context("a place has no JSON")?,
                folder: None,
            })
        })
    }

    fn preview<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        item: &'a ItemRef,
    ) -> BoxFuture<'a, Result<Preview, PluginError>> {
        Box::pin(async move {
            let (_, document) = self.document(connection, item).await?;
            let key = key(connection.id, document.doc_id)?;
            Ok(Preview {
                saved_keys: vec![key.as_str().to_owned()],
                key,
                title: document.title,
                from: document.correspondent.clone().unwrap_or_default(),
                to: None,
                cc: None,
                reply_to: None,
                date: document.created,
                message_id: None,
                folder: None,
                text: document.content,
                text_of_file: true,
                files: Vec::new(),
                document: Some(DocumentDetails {
                    correspondent: document.correspondent,
                    document_type: document.document_type,
                    tags: document.tags,
                    original_file_name: document.original_file_name,
                    external_uri: format_paperless_external_uri(document.doc_id),
                    archive_serial_number: document.archive_serial_number,
                }),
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
            let Asked::One(item) = asked else {
                return Err(PluginError::Invalid(
                    "A Paperless-ngx server has no conversations.".to_owned(),
                ));
            };
            if wish.only_files.is_some() {
                return Err(PluginError::Invalid(
                    "`attachment_indices` is only for a mail.".to_owned(),
                ));
            }
            let (settings, document) = self.document(connection, item).await?;
            let doc_id = document.doc_id;
            let mut draft = prepare_paperless_document_for_import(
                connection.id,
                connection.name,
                &settings,
                &document,
                wish.title.clone(),
                &wish.tags,
            )?;
            if wish.files.unwrap_or(settings.save_pdf) {
                let login: PaperlessLogin = connection.login.read()?;
                let settings = Arc::new(settings);
                draft.files.iter_mut().for_each(|file| {
                    let (settings, login) = (settings.clone(), login.clone());
                    file.description = "Paperless-ngx PDF copy";
                    file.content = Content::Download(Box::pin(async move {
                        let pdf = self
                            .transport
                            .download_document_pdf(
                                &settings,
                                &login,
                                doc_id,
                                &connection.limits.allowed_private_hosts,
                            )
                            .await?;
                        Ok((pdf.filename, pdf.bytes))
                    }));
                });
            }
            Ok(draft)
        })
    }

    fn key(&self, plugin: PluginUuid, item: &ItemRef) -> Result<Option<ExternalKey>, PluginError> {
        let PaperlessDocumentRef { doc_id } = item.read()?;
        key(plugin, doc_id).map(Some)
    }
}

impl PaperlessPlugin {
    async fn document(
        &self,
        connection: &Connection<'_>,
        item: &ItemRef,
    ) -> Result<(PaperlessSettings, PaperlessDocumentDetail), PluginError> {
        let (settings, login) = open(connection)?;
        let PaperlessDocumentRef { doc_id } = item.read()?;
        let hosts = &connection.limits.allowed_private_hosts;
        let document = self
            .transport
            .get_document(&settings, &login, doc_id, hosts)
            .await?;
        if document.doc_id != doc_id {
            return Err(PluginError::unavailable(
                Reason::Other,
                format!(
                    "Paperless-ngx answered with document {} instead of {doc_id}.",
                    document.doc_id
                ),
            ));
        }
        Ok((settings, document))
    }
}

fn listed(
    plugin: PluginUuid,
    document: PaperlessDocumentSummary,
) -> Result<ListedItem, PluginError> {
    Ok(ListedItem {
        item: ItemRef::of(&PaperlessDocumentRef {
            doc_id: document.doc_id,
        })?,
        key: Some(key(plugin, document.doc_id)?),
        title: document.title,
        from: document.correspondent.clone().unwrap_or_default(),
        to: String::new(),
        date: document.created,
        order: document.doc_id.get(),
        message_id: None,
        size_bytes: 0,
        unseen: false,
        has_files: true,
        conversation: None,
        document: Some(DocumentDetails {
            correspondent: document.correspondent,
            document_type: document.document_type,
            tags: document.tags,
            original_file_name: document.original_file_name,
            external_uri: format_paperless_external_uri(document.doc_id),
            archive_serial_number: document.archive_serial_number,
        }),
    })
}

#[cfg(test)]
mod tests {
    use myctx_net_guard::Host;
    use myctx_plugin_api::Limits;
    use myctx_types::{PluginName, SyncMode};

    use super::*;
    use crate::fake_server::spawn_mock_paperless_server;
    use crate::{
        LivePaperlessTransport, PaperlessDownloadedPdf, PaperlessListResult, PaperlessTestResult,
    };

    fn plugin() -> PaperlessPlugin {
        PaperlessPlugin::new(Arc::new(LivePaperlessTransport))
    }

    #[test]
    fn a_key_names_the_connection_and_the_document() -> anyhow::Result<()> {
        let server = PluginUuid::now_v7();
        let key = |item: Value| plugin().key(server, &ItemRef::of(&item)?);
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
        let checked = plugin().check_settings(serde_json::json!({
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
        assert_eq!(checked.endpoint, "paperless:https://paperless.example.com");
        assert_eq!(checked.sync_mode, SyncMode::Manual);
        assert_eq!(plugin().read_settings(checked.saved.clone())?, checked);
        Ok(())
    }

    #[test]
    fn a_login_of_another_kind_is_refused() -> anyhow::Result<()> {
        let mailbox = Login::of(&serde_json::json!({
            "username": "alice@example.com", "password": "horse-battery"
        }))?;
        let refused = plugin().check_login(&mailbox);
        assert!(
            matches!(&refused, Err(PluginError::Invalid(text)) if !text.contains("horse-battery")),
            "{refused:?}"
        );
        Ok(())
    }

    /// Documents that are already imported are found by these values, so they stay as they are.
    #[tokio::test]
    async fn what_an_import_saves_stays_the_same() -> anyhow::Result<()> {
        let base_url = spawn_mock_paperless_server(|path, auth| {
            if auth != "Token horse-battery" {
                return (401, "application/json", Vec::new());
            }
            let body = if path.starts_with("/api/documents/418/download/") {
                "%PDF-1.7"
            } else if path.starts_with("/api/documents/418/") {
                r#"{"id":418,"title":" Lease\u0007 ","correspondent":7,"document_type":3,"tags":[1],"created":"2026-04-12T10:00:00Z","archive_serial_number":42,"original_file_name":"scans/lease.tiff","content":" Signed "}"#
            } else if path.starts_with("/api/documents/") {
                r#"{"count":3,"next":"more","results":[{"id":418}]}"#
            } else if path.starts_with("/api/correspondents/") {
                r#"{"results":[{"id":7,"name":"Oakwood Realty"}]}"#
            } else if path.starts_with("/api/document_types/") {
                r#"{"results":[{"id":3,"name":"Contract"}]}"#
            } else {
                r#"{"count":1,"results":[{"id":1,"name":"Housing"}]}"#
            };
            (200, "application/json", body.as_bytes().to_vec())
        })
        .await?;
        let plugin = plugin();
        let settings = plugin.check_settings(serde_json::json!({ "base_url": base_url }))?;
        // An older login can have spaces around the token.
        let login = Login::of(&serde_json::json!({ "api_token": " horse-battery " }))?;
        let connection = Connection {
            id: "01a2d000-0000-7000-8000-000000000051".parse()?,
            name: &PluginName::try_new("Scans")?,
            settings: &settings.saved,
            login: &login,
            limits: &Limits {
                allowed_private_hosts: vec!["127.0.0.1".parse()?],
                max_item_bytes: 1024,
                max_file_bytes: 1024,
            },
        };
        let query = |after| Query {
            after,
            limit: 2,
            ..Query::default()
        };
        let second = plugin.list(&connection, &query(None)).await?.next;
        assert_eq!(second, Some(serde_json::json!({ "page": 2, "size": 2 })));
        let third = plugin.list(&connection, &query(second)).await?.next;
        assert_eq!(third, Some(serde_json::json!({ "page": 3, "size": 2 })));

        let asked = Asked::One(ItemRef::of(&serde_json::json!({ "doc_id": 418 }))?);
        let wish = |files| Wish {
            tags: vec!["Home".to_owned()],
            files: Some(files),
            ..Wish::default()
        };
        let (with_pdf, without) = (wish(true), wish(false));
        let mut draft = plugin.fetch(&connection, &asked, &with_pdf).await?;
        let key = "paperless:01a2d000000070008000000000000051:418";
        assert_eq!(draft.external_key.as_str(), key);
        assert_eq!(draft.saved_keys, [key]);
        assert_eq!(draft.messages.len(), 1);
        assert_eq!(draft.messages[0].key.as_str(), key);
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
        let pdf = ("paperless-doc-418.pdf".to_owned(), b"%PDF-1.7".to_vec());
        assert_eq!(download.await?, pdf);

        let mut link = plugin.fetch(&connection, &asked, &without).await?;
        let file = link.files.pop().context("no file")?;
        assert_eq!(file.description, "Paperless-ngx document reference");
        assert!(matches!(file.content, Content::Elsewhere));
        Ok(())
    }

    #[test]
    fn the_saved_login_keeps_its_form() -> anyhow::Result<()> {
        let login = plugin().check_login(&Login::of(&serde_json::json!({ "api_token": "t" }))?)?;
        assert_eq!(login.as_json(), br#"{"api_token":"t"}"#);
        Ok(())
    }

    #[test]
    fn a_row_shows_who_sent_the_scan_and_where_it_is() -> anyhow::Result<()> {
        let server = PluginUuid::now_v7();
        let row = listed(
            server,
            PaperlessDocumentSummary {
                doc_id: PaperlessDocId::try_new(418)?,
                title: "Lease".to_owned(),
                correspondent: Some("Oakwood Realty".to_owned()),
                document_type: None,
                tags: Vec::new(),
                created: None,
                archive_serial_number: None,
                original_file_name: None,
            },
        )?;
        assert_eq!(row.from, "Oakwood Realty");
        assert!(row.has_files);
        let address = row.document.map(|document| document.external_uri);
        assert_eq!(address.as_deref(), Some("paperless:doc/418"));
        Ok(())
    }

    /// A server that answers every question with document 7.
    struct Mixed;

    impl PaperlessTransport for Mixed {
        fn test_connection<'a>(
            &'a self,
            _cfg: &'a PaperlessSettings,
            _creds: &'a PaperlessLogin,
            _allowed_private_hosts: &'a [Host],
        ) -> BoxFuture<'a, Result<PaperlessTestResult, PluginError>> {
            Box::pin(async { Err(PluginError::NotFound) })
        }

        fn list_documents<'a>(
            &'a self,
            _cfg: &'a PaperlessSettings,
            _creds: &'a PaperlessLogin,
            _query: Option<&'a str>,
            _place: PaperlessPlace,
            _allowed_private_hosts: &'a [Host],
        ) -> BoxFuture<'a, Result<PaperlessListResult, PluginError>> {
            Box::pin(async { Err(PluginError::NotFound) })
        }

        fn get_document<'a>(
            &'a self,
            _cfg: &'a PaperlessSettings,
            _creds: &'a PaperlessLogin,
            _doc_id: PaperlessDocId,
            _allowed_private_hosts: &'a [Host],
        ) -> BoxFuture<'a, Result<PaperlessDocumentDetail, PluginError>> {
            Box::pin(async {
                Ok(PaperlessDocumentDetail {
                    doc_id: PaperlessDocId::try_new(7).map_err(anyhow::Error::from)?,
                    title: "Lease".to_owned(),
                    content: "Signed".to_owned(),
                    correspondent: None,
                    document_type: None,
                    tags: Vec::new(),
                    created: None,
                    archive_serial_number: None,
                    original_file_name: None,
                })
            })
        }

        fn download_document_pdf<'a>(
            &'a self,
            _cfg: &'a PaperlessSettings,
            _creds: &'a PaperlessLogin,
            _doc_id: PaperlessDocId,
            _allowed_private_hosts: &'a [Host],
        ) -> BoxFuture<'a, Result<PaperlessDownloadedPdf, PluginError>> {
            Box::pin(async { Err(PluginError::NotFound) })
        }
    }

    #[tokio::test]
    async fn another_document_than_the_one_asked_for_is_an_error() -> anyhow::Result<()> {
        let plugin = PaperlessPlugin::new(Arc::new(Mixed));
        let settings = plugin.check_settings(serde_json::json!({
            "base_url": "https://paperless.example.com"
        }))?;
        let connection = Connection {
            id: PluginUuid::now_v7(),
            name: &PluginName::try_new("Scans")?,
            settings: &settings.saved,
            login: &Login::of(&serde_json::json!({ "api_token": "horse-battery" }))?,
            limits: &Limits {
                allowed_private_hosts: Vec::new(),
                max_item_bytes: 1024,
                max_file_bytes: 1024,
            },
        };
        let shown = async |doc_id: u64| {
            let doc_id = PaperlessDocId::try_new(doc_id).map_err(anyhow::Error::from)?;
            let item = ItemRef::of(&PaperlessDocumentRef { doc_id })?;
            plugin.preview(&connection, &item).await
        };
        assert_eq!(shown(7).await?.title, "Lease");
        assert!(matches!(shown(418).await, Err(PluginError::Unavailable(_))));
        Ok(())
    }
}
