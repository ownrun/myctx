use std::sync::Arc;

use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use myctx_plugin_api::{
    Asked, Connection, Content, DocumentDetails, Draft, ItemRef, ListedItem, Login, Named, Page,
    Plugin, PluginError, Preview, Query, Reason, Settings, Tested, Wish, Wording,
};
use myctx_types::{
    BoxFuture, ExternalKey, PaperlessDocId, PaperlessDocumentRef, SourceKind, SourceUuid,
};
use serde_json::{Map, Value};

use crate::client::{
    PaperlessDocumentDetail, PaperlessDocumentSummary, PaperlessTransport,
    format_paperless_external_key, format_paperless_external_uri,
    prepare_paperless_document_for_import,
};
use crate::login::PaperlessCredentials;
use crate::settings::PaperlessSourceConfig;

static WORDING: Wording = Wording {
    not_found: "Paperless source not found.",
    other_kind: "Source is not a Paperless-ngx connector.",
    paused: "Paperless source is paused; enable it in Settings before accessing documents.",
    login_locked: "Unable to unlock saved Paperless credentials.",
    login_lost: "Unable to decrypt existing Paperless credentials; please enter a new API token.",
    login_for_other_server: "API token must be re-entered when changing Paperless server URL.",
    imported_twice: "Paperless document was concurrently imported in this space; retry to inspect the existing document.",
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

/// What every call needs, in the types of this crate.
fn open(
    connection: &Connection<'_>,
) -> Result<(PaperlessSourceConfig, PaperlessCredentials), PluginError> {
    Ok((connection.settings()?, connection.login.read()?))
}

fn key(source: SourceUuid, doc_id: PaperlessDocId) -> Result<ExternalKey, PluginError> {
    ExternalKey::try_new(format_paperless_external_key(source, doc_id))
        .map_err(|err| PluginError::Other(err.into()))
}

impl Plugin for PaperlessPlugin {
    fn kind(&self) -> SourceKind {
        SourceKind::Paperless
    }

    fn wording(&self) -> &'static Wording {
        &WORDING
    }

    fn key_prefixes(&self) -> &'static [&'static str] {
        &["paperless"]
    }

    fn check_settings(&self, entered: Value) -> Result<Settings, PluginError> {
        let mut settings: PaperlessSourceConfig = serde_json::from_value(entered)
            .map_err(|err| PluginError::Invalid(format!("Invalid Paperless settings: {err}.")))?;
        settings.validate_and_normalize()?;
        settings.settings()
    }

    fn read_settings(&self, saved: Value) -> Result<Settings, PluginError> {
        serde_json::from_value::<PaperlessSourceConfig>(saved)
            .map_err(|err| anyhow::anyhow!("invalid ingest.sources.config Paperless JSON: {err}"))?
            .settings()
    }

    fn check_login(&self, entered: &Login) -> Result<Login, PluginError> {
        let login: PaperlessCredentials = entered.read().map_err(|_other_fields| {
            PluginError::Invalid("A Paperless-ngx server needs an API token.".to_owned())
        })?;
        login.validate()?;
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

    fn list<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        query: &'a Query,
    ) -> BoxFuture<'a, Result<Page, PluginError>> {
        Box::pin(async move {
            let (settings, login) = open(connection)?;
            let found = self
                .transport
                .list_documents(
                    &settings,
                    &login,
                    query.text.as_deref(),
                    query.limit,
                    &connection.limits.allowed_private_hosts,
                )
                .await?;
            Ok(Page {
                items: found
                    .documents
                    .into_iter()
                    .filter(|document| in_time(document.created, query))
                    .map(|document| listed(connection.id, document))
                    .collect::<Result<_, _>>()?,
                total: usize::try_from(found.total_count).unwrap_or(usize::MAX),
                has_more: found.has_more,
                ..Page::default()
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
                item: ItemRef::of(&PaperlessDocumentRef {
                    doc_id: document.doc_id,
                })?,
                saved_keys: vec![key.as_str().to_owned()],
                in_conversations: false,
                key,
                title: document.title,
                from: document.correspondent.clone().unwrap_or_default(),
                to: None,
                cc: None,
                reply_to: None,
                date: document.created,
                message_id: None,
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
                let login: PaperlessCredentials = connection.login.read()?;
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

    fn key(&self, source: SourceUuid, named: &Named) -> Result<ExternalKey, PluginError> {
        match named {
            Named::Item(item) => key(source, item.read::<PaperlessDocumentRef>()?.doc_id),
            Named::Key(text) => text
                .strip_prefix(&format!("paperless:{}:", source.as_uuid().simple()))
                .filter(|number| !number.starts_with(['0', '+']))
                .and_then(|number| number.parse().ok())
                .and_then(PaperlessDocId::new)
                .ok_or_else(|| {
                    PluginError::Invalid(
                        "Invalid `external_key`: expected source-bound `paperless:<source32>:<doc_id>` key."
                            .to_owned(),
                    )
                })
                .and_then(|doc_id| key(source, doc_id)),
        }
    }

    fn explain(&self, err: &PluginError) -> &'static str {
        crate::explain::explain(err)
    }
}

impl PaperlessPlugin {
    async fn document(
        &self,
        connection: &Connection<'_>,
        item: &ItemRef,
    ) -> Result<(PaperlessSourceConfig, PaperlessDocumentDetail), PluginError> {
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

/// The server cannot filter by date, so this does. A document without a date always stays.
fn in_time(created: Option<Timestamp>, query: &Query) -> bool {
    let Some(day) = created.map(utc_date) else {
        return true;
    };
    query.since.is_none_or(|since| day >= since) && query.before.is_none_or(|before| day < before)
}

fn utc_date(at: Timestamp) -> Date {
    TimeZone::UTC.to_datetime(at).date()
}

fn listed(
    source: SourceUuid,
    document: PaperlessDocumentSummary,
) -> Result<ListedItem, PluginError> {
    Ok(ListedItem {
        item: ItemRef::of(&PaperlessDocumentRef {
            doc_id: document.doc_id,
        })?,
        key: Some(key(source, document.doc_id)?),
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
    use myctx_plugin_api::Limits;
    use myctx_types::{SourceName, SyncMode};

    use super::*;
    use crate::{
        LivePaperlessTransport, PaperlessDownloadedPdf, PaperlessListResult, PaperlessTestResult,
    };

    fn plugin() -> PaperlessPlugin {
        PaperlessPlugin::new(Arc::new(LivePaperlessTransport))
    }

    #[test]
    fn a_key_belongs_to_one_connection_and_document() -> anyhow::Result<()> {
        let (source, other) = (SourceUuid::now_v7(), SourceUuid::now_v7());
        let doc_id = PaperlessDocId::try_new(418)?;
        let valid = format!("paperless:{}:418", source.as_uuid().simple());
        let named = Named::Key(valid.clone());
        assert_eq!(plugin().key(source, &named)?.as_str(), valid);
        let item = Named::Item(ItemRef::of(&PaperlessDocumentRef { doc_id })?);
        assert_eq!(plugin().key(source, &item)?.as_str(), valid);
        assert!(plugin().key(other, &named).is_err());
        ["0", "0418", "+418", "1234567890123", "418abc", "", " 418"]
            .into_iter()
            .for_each(|bad| {
                let key = format!("paperless:{}:{bad}", source.as_uuid().simple());
                assert!(plugin().key(source, &Named::Key(key)).is_err(), "{bad:?}");
            });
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

    #[test]
    fn a_row_shows_who_sent_the_scan_and_where_it_is() -> anyhow::Result<()> {
        let source = SourceUuid::now_v7();
        let row = listed(
            source,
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
            _cfg: &'a PaperlessSourceConfig,
            _creds: &'a PaperlessCredentials,
            _allowed_private_hosts: &'a [String],
        ) -> BoxFuture<'a, Result<PaperlessTestResult, PluginError>> {
            Box::pin(async { Err(PluginError::NotFound("not asked".to_owned())) })
        }

        fn list_documents<'a>(
            &'a self,
            _cfg: &'a PaperlessSourceConfig,
            _creds: &'a PaperlessCredentials,
            _query: Option<&'a str>,
            _limit: usize,
            _allowed_private_hosts: &'a [String],
        ) -> BoxFuture<'a, Result<PaperlessListResult, PluginError>> {
            Box::pin(async { Err(PluginError::NotFound("not asked".to_owned())) })
        }

        fn get_document<'a>(
            &'a self,
            _cfg: &'a PaperlessSourceConfig,
            _creds: &'a PaperlessCredentials,
            _doc_id: PaperlessDocId,
            _allowed_private_hosts: &'a [String],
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
            _cfg: &'a PaperlessSourceConfig,
            _creds: &'a PaperlessCredentials,
            _doc_id: PaperlessDocId,
            _allowed_private_hosts: &'a [String],
        ) -> BoxFuture<'a, Result<PaperlessDownloadedPdf, PluginError>> {
            Box::pin(async { Err(PluginError::NotFound("not asked".to_owned())) })
        }
    }

    #[tokio::test]
    async fn another_document_than_the_one_asked_for_is_an_error() -> anyhow::Result<()> {
        let plugin = PaperlessPlugin::new(Arc::new(Mixed));
        let settings = plugin.check_settings(serde_json::json!({
            "base_url": "https://paperless.example.com"
        }))?;
        let connection = Connection {
            id: SourceUuid::now_v7(),
            name: &SourceName::try_new("Scans")?,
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
