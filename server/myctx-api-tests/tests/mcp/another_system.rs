//! A system that is neither a mailbox nor Paperless works too, so nothing outside a plugin knows a single system.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result};
use myctx_caller::{AuthUser, Caller};
use myctx_plugin_api::{
    Asked, Connection, Content, Draft, DraftFile, DraftMessage, FindsNew, Found, ItemRef,
    ListedItem, Login, Named, NewItem, News, Page, Plugin, PluginError, Preview, Query, Settings,
    Tested, Wish, Wording,
};
use myctx_plugins::store::{
    LoginChange, PluginAuditActor, PluginAuditMeta, PluginChange, PluginRecord, get_user_plugin,
};
use myctx_plugins::sync::{ImportOptions, ImportRequest};
use myctx_plugins::{
    Connections, EmailFeedRequest, EmailImportStatus, PluginSyncEngine, Plugins, SyncAuditContext,
};
use myctx_server::options::sync_options;
use myctx_test_support::fixtures::TestServer;
use myctx_types::{
    AuditReason, BoxFuture, EffectiveScopes, ExternalKey, ImportEmailStatus, PluginKind,
    PluginName, PluginUuid, RecordPrefix, SyncMode, SyncPart, Username, ValidationError,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// Notebooks with numbered notes. A note has a picture and no sender, folder or original on a server.
struct Notebooks {
    /// How many notes are in each notebook.
    written: AtomicU32,
    /// The number of a note that nobody can open at the moment.
    stuck: AtomicU32,
}

#[derive(Serialize, Deserialize)]
struct NotebookSettings {
    address: String,
    notebooks: Vec<String>,
    sync_mode: SyncMode,
}

#[derive(Serialize, Deserialize)]
struct Pin {
    pin: String,
}

#[derive(Serialize, Deserialize)]
struct Note {
    notebook: String,
    number: u32,
}

/// The database knows only the kinds and import keys of mailboxes and Paperless until it gets a general list, so the
/// notebooks borrow those of a mailbox.
const KIND: PluginKind = PluginKind::Imap;

fn note_key(plugin: PluginUuid, number: u32) -> Result<ExternalKey, PluginError> {
    let plugin = plugin.as_uuid().simple();
    let key = ExternalKey::try_new(format!("email:{plugin}:{number:024x}"));
    Ok(key.map_err(ValidationError::from)?)
}

fn settings_of(settings: &NotebookSettings) -> Result<Settings, PluginError> {
    Ok(Settings {
        saved: Settings::json(settings)?,
        endpoint: format!("notebooks:{}", settings.address),
        sync_mode: settings.sync_mode,
        sync_every: Duration::from_secs(60),
        parts: settings
            .notebooks
            .iter()
            .map(|name| SyncPart::try_new(name.as_str()))
            .collect::<Result<_, _>>()
            .context("a notebook has no part")?,
        saves_files: true,
        noted: Map::new(),
    })
}

fn draft(plugin: PluginUuid, note: &Note) -> Result<Draft<'static>, PluginError> {
    let key = note_key(plugin, note.number)?;
    Ok(Draft {
        external_key: key.clone(),
        label: "note",
        messages: vec![DraftMessage {
            own_id: None,
            key: key.clone(),
            sender: None,
            date: None,
        }],
        is_conversation: false,
        saved_keys: vec![key.as_str().to_owned()],
        in_conversations: false,
        external_uri: None,
        title: format!("Note {}", note.number),
        body: format!("Written in {}.", note.notebook),
        tags: vec!["notes".to_owned()],
        starts_on: None,
        files: vec![DraftFile {
            filename: "drawing.txt".to_owned(),
            mime_type: "text/plain",
            description: "Drawing of a note",
            message: 0,
            text: String::new(),
            content: Content::Bytes(format!("drawing {}", note.number).into_bytes()),
        }],
        noted: Map::new(),
    })
}

impl Notebooks {
    /// Every call shows the PIN, so the login must open again.
    fn open(&self, connection: &Connection<'_>) -> Result<(NotebookSettings, u32), PluginError> {
        let Pin { pin } = connection.login.read()?;
        if pin != "1234" {
            return Err(PluginError::Invalid("Wrong PIN.".to_owned()));
        }
        Ok((connection.settings()?, self.written.load(Ordering::SeqCst)))
    }
}

impl Plugin for Notebooks {
    fn kind(&self) -> PluginKind {
        KIND
    }

    fn wording(&self) -> &'static Wording {
        &Wording {
            not_found: "Notebooks not found.",
            other_kind: "These are no notebooks.",
            paused: "These notebooks are paused.",
            login_locked: "The PIN does not open.",
            login_lost: "Enter the PIN again.",
            login_for_other_server: "Enter the PIN for the new address.",
            imported_twice: "This note was just imported.",
            login_changed_field: "pin_changed",
        }
    }

    fn key_prefixes(&self) -> &'static [&'static str] {
        &["email"]
    }

    fn check_settings(&self, entered: Value) -> Result<Settings, PluginError> {
        self.read_settings(entered)
    }

    fn read_settings(&self, saved: Value) -> Result<Settings, PluginError> {
        let settings = serde_json::from_value(saved).context("no settings of notebooks")?;
        settings_of(&settings)
    }

    fn check_login(&self, entered: &Login) -> Result<Login, PluginError> {
        Login::of(&entered.read::<Pin>()?)
    }

    fn test<'a>(
        &'a self,
        connection: &'a Connection<'a>,
    ) -> BoxFuture<'a, Result<Tested, PluginError>> {
        Box::pin(async move {
            let (_, written) = self.open(connection)?;
            Ok(Tested {
                document_count: Some(written.into()),
                ..Tested::default()
            })
        })
    }

    fn list<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        _query: &'a Query,
    ) -> BoxFuture<'a, Result<Page, PluginError>> {
        Box::pin(async move {
            let (settings, written) = self.open(connection)?;
            let notebook = settings.notebooks.first().context("no notebook")?;
            let items = (1..=written)
                .rev()
                .map(|number| {
                    Ok(ListedItem {
                        item: ItemRef::of(&Note {
                            notebook: notebook.clone(),
                            number,
                        })?,
                        key: Some(note_key(connection.id, number)?),
                        title: format!("Note {number}"),
                        from: String::new(),
                        to: String::new(),
                        date: None,
                        order: number.into(),
                        message_id: None,
                        size_bytes: 0,
                        unseen: false,
                        has_files: true,
                        conversation: None,
                        document: None,
                    })
                })
                .collect::<Result<Vec<_>, PluginError>>()?;
            Ok(Page {
                total: items.len(),
                items,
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
            self.open(connection)?;
            let draft = draft(connection.id, &item.read()?)?;
            Ok(Preview {
                item: item.clone(),
                key: draft.external_key,
                saved_keys: draft.saved_keys,
                in_conversations: false,
                title: draft.title,
                from: String::new(),
                to: None,
                cc: None,
                reply_to: None,
                date: None,
                message_id: None,
                text: draft.body,
                text_of_file: false,
                files: Vec::new(),
                document: None,
            })
        })
    }

    fn fetch<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        asked: &'a Asked,
        _wish: &'a Wish,
    ) -> BoxFuture<'a, Result<Draft<'a>, PluginError>> {
        Box::pin(async move {
            self.open(connection)?;
            let Asked::One(item) = asked else {
                return Err(PluginError::Invalid("Notes have no replies.".to_owned()));
            };
            draft(connection.id, &item.read()?)
        })
    }

    fn key(&self, plugin: PluginUuid, named: &Named) -> Result<ExternalKey, PluginError> {
        match named {
            Named::Key(key) => {
                Ok(ExternalKey::try_new(key.as_str()).map_err(ValidationError::from)?)
            }
            Named::Item(item) => note_key(plugin, item.read::<Note>()?.number),
        }
    }

    fn explain(&self, _err: &PluginError) -> &'static str {
        "The notebooks do not open."
    }

    fn finds_new(&self) -> Option<&dyn FindsNew> {
        Some(self)
    }
}

impl FindsNew for Notebooks {
    fn find_new<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        part: &'a SyncPart,
        place: Option<&'a Value>,
    ) -> BoxFuture<'a, Result<News, PluginError>> {
        Box::pin(async move {
            let (_, written) = self.open(connection)?;
            let read = place.map_or(Some(0), |place| place["read"].as_u64());
            let read = read
                .and_then(|read| u32::try_from(read).ok())
                .context("not a place in a notebook")?;
            let plugin = connection.id;
            let stuck = self.stuck.load(Ordering::SeqCst);
            let items = (read + 1..=written)
                .map(|number| {
                    let notebook = part.as_str().to_owned();
                    NewItem {
                        name: format!("note {number}"),
                        place: json!({ "read": number }),
                        open: Box::new(move || {
                            if number == stuck {
                                return Err(anyhow::anyhow!("a page is stuck").into());
                            }
                            let note = Note { notebook, number };
                            Ok(Found::Draft(Box::new(draft(plugin, &note)?)))
                        }),
                    }
                })
                .collect();
            Ok(News {
                items,
                place: json!({ "read": written }),
                skipped_oversized: 0,
            })
        })
    }
}

#[expect(clippy::disallowed_methods, reason = "a caller of the test")]
fn alice(env: &TestServer) -> Result<AuthUser> {
    Ok(AuthUser {
        caller: Caller::new(env.alice_id, EffectiveScopes::console_full(), "test"),
        db_role: Username::try_new(env.alice_role.as_str())?,
    })
}

const AUDIT: SyncAuditContext<'static> = SyncAuditContext {
    actor: PluginAuditActor::Ui,
    auth_key_id: None,
    session_jti: None,
};
const CHANGE: PluginAuditMeta<'static> = PluginAuditMeta {
    actor: PluginAuditActor::Ui,
    auth_key_id: None,
    session_jti: None,
    enc_key_id: None,
};

/// The status of each note, newest first.
async fn listed(engine: &PluginSyncEngine, auth: &AuthUser) -> Result<Vec<EmailImportStatus>> {
    let request = EmailFeedRequest {
        limit: 10,
        refresh: true,
        ..EmailFeedRequest::default()
    };
    let feed = engine.fetch_plugins_feed(auth, &request).await?;
    assert!(feed.plugins.iter().all(|plugin| plugin.ok), "{feed:?}");
    Ok(feed.messages.iter().map(|hit| hit.import_status).collect())
}

async fn connect(
    engine: &PluginSyncEngine,
    connections: &Connections,
    auth: &AuthUser,
) -> Result<PluginRecord> {
    let settings = json!({
        "address": "notes.example.com", "notebooks": ["Kitchen"], "sync_mode": "auto"
    });
    let change = PluginChange {
        name: PluginName::try_new("Notebooks")?,
        kind: KIND,
        settings: connections.check_settings(KIND, settings)?,
        login: LoginChange::New(
            connections.check_login(KIND, &Login::of(&json!({ "pin": "1234" }))?)?,
        ),
        enabled: true,
    };
    let (plugin, account) = engine.create_plugin(auth, change, CHANGE).await?;
    assert_eq!(account, None);
    Ok(plugin)
}

pub async fn notebooks(env: &TestServer) -> Result<()> {
    let notebooks = Arc::new(Notebooks {
        written: AtomicU32::new(3),
        stuck: AtomicU32::new(0),
    });
    let plugins = Plugins::new([notebooks.clone() as Arc<dyn Plugin>]);
    let connections = Connections::new(env.pools.clone(), plugins.clone());
    let engine = PluginSyncEngine::new(
        sync_options(&env.config),
        env.pools.clone(),
        env.blobs.clone(),
        plugins,
    );
    let auth = &alice(env)?;
    let plugin = connect(&engine, &connections, auth).await?;
    let tested = engine
        .test_plugin(auth, plugin.id, CHANGE)
        .await
        .map_err(|failure| failure.error)?;
    assert_eq!(tested.document_count, Some(3));

    use EmailImportStatus::{Dismissed, Imported, New};
    assert_eq!(listed(&engine, auth).await?, [New, New, New]);
    let second = ItemRef::of(&json!({ "notebook": "Kitchen", "number": 2 }))?;
    let preview = engine
        .preview_item(auth, plugin.id, KIND, &second, 100)
        .await?;
    assert_eq!(preview.preview.text, "Written in Kitchen.");
    assert!(!preview.truncated);

    let import = async || {
        let request = ImportRequest {
            plugin_id: plugin.id,
            kind: KIND,
            asked: Asked::One(second.clone()),
            options: ImportOptions {
                space: None,
                prefix: RecordPrefix::default(),
                title: None,
                tags: vec!["mine".to_owned()],
                link: None,
                reason: AuditReason::try_new("Import a note")?,
            },
            files: None,
            only_files: None,
        };
        anyhow::Ok(engine.import_item(auth, request, AUDIT).await?)
    };
    let first = import().await?;
    assert_eq!(first.outcome, ImportEmailStatus::Created);
    assert_eq!(first.title, "Note 2");
    assert_eq!(first.file_ids.len(), 1);
    assert!(first.original.is_none() && first.messages_imported.is_none());
    let again = import().await?;
    assert_eq!(again.outcome, ImportEmailStatus::Existing);
    assert_eq!(again.document_id, first.document_id);
    assert_eq!(listed(&engine, auth).await?, [New, Imported, New]);

    // Hidden by its reference, shown again by its key.
    let third = Named::Item(ItemRef::of(&json!({ "notebook": "Kitchen", "number": 3 }))?);
    let (key, status) = engine
        .set_dismissed(auth, plugin.id, Some(KIND), &third, true, CHANGE)
        .await?;
    assert_eq!((key.clone(), status), (note_key(plugin.id, 3)?, Dismissed));
    assert_eq!(listed(&engine, auth).await?, [Dismissed, Imported, New]);
    let third = Named::Key(key.as_str().to_owned());
    let (_, status) = engine
        .set_dismissed(auth, plugin.id, None, &third, false, CHANGE)
        .await?;
    assert_eq!(status, New);

    // The sync skips the note that is saved already, goes on where it stopped, and takes a note that is new.
    let sync = async || -> Result<(u32, u32, u32)> {
        let plugin = get_user_plugin(&connections, &auth.caller, plugin.id)
            .await?
            .context("the plugin is gone")?;
        let outcome = engine.sync_plugin_record_with_audit(&plugin, AUDIT).await?;
        Ok((
            outcome.fetched_messages,
            outcome.imported_documents,
            outcome.attached_files,
        ))
    };
    assert_eq!(sync().await?, (3, 2, 2));
    assert_eq!(sync().await?, (0, 0, 0));
    notebooks.written.store(4, Ordering::SeqCst);
    assert_eq!(sync().await?, (1, 1, 1));
    assert_eq!(
        listed(&engine, auth).await?,
        [Imported, Imported, Imported, Imported]
    );

    // The second of three new notes fails. The next sync goes on there and takes each note once.
    notebooks.written.store(7, Ordering::SeqCst);
    notebooks.stuck.store(6, Ordering::SeqCst);
    assert!(sync().await.is_err());
    let place: Value =
        sqlx::query_scalar("SELECT place FROM ingest.sync_places WHERE plugin_id = $1")
            .bind(plugin.id.as_uuid())
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(place, json!({ "read": 5 }));
    notebooks.stuck.store(0, Ordering::SeqCst);
    assert_eq!(sync().await?, (2, 2, 2));
    let titles: Vec<String> = sqlx::query_scalar(
        "SELECT title FROM context.records WHERE external_key LIKE 'email:' || $1 || ':%' ORDER BY 1",
    )
    .bind(plugin.id.as_uuid().simple().to_string())
    .fetch_all(&env.ephemeral_admin_pool)
    .await?;
    let each_once: Vec<_> = (1..=7).map(|number| format!("Note {number}")).collect();
    assert_eq!(titles, each_once);
    Ok(())
}
