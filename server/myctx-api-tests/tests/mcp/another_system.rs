//! A system that is neither a mailbox nor Paperless works too, so nothing outside a plugin knows a single system.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result};
use myctx_caller::{AuthUser, Caller, ServiceError};
use myctx_plugin_api::{
    Asked, Connection, Content, Draft, DraftFile, DraftMessage, FindsNew, Found, ItemRef, Items,
    ListedItem, Login, NewItem, News, Page, Plugin, PluginError, Preview, Query, Settings, Tested,
    Wish, Wording,
};
use myctx_plugin_host::store::{
    LoginChange, PluginAuditActor, PluginAuditMeta, PluginChange, PluginRecord, get_user_plugin,
};
use myctx_plugin_host::sync::{ImportOptions, ImportRequest};
use myctx_plugin_host::{
    Connections, EmailFeedRequest, EmailImportStatus, PluginSyncEngine, Plugins, SyncAuditContext,
};
use myctx_server::options::sync_options;
use myctx_test_server::fixtures::TestServer;
use myctx_types::{
    AuditReason, BoxFuture, EffectiveScopes, ExternalKey, ImportEmailStatus, PluginItem,
    PluginKind, PluginName, PluginUuid, RecordPrefix, SyncMode, SyncPart, Username,
    ValidationError,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::Executor as _;

/// Notebooks with numbered notes. A note has a picture and no sender, folder or original on a server.
struct Notebooks {
    /// How many notes are in each notebook.
    written: AtomicU32,
    /// The number of a note that nobody can open at the moment.
    stuck: AtomicU32,
    /// The notebooks at `SCHOOL` are not there at the moment.
    school_is_closed: AtomicBool,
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
const SCHOOL: &str = "school.example.com";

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
            key: key.clone(),
            sender: None,
            date: None,
        }],
        is_conversation: false,
        saved_keys: vec![key.as_str().to_owned()],
        external_uri: None,
        title: format!("Note {}", note.number),
        body: format!("Written in {}.", note.notebook),
        tags: vec!["notes".to_owned()],
        starts_on: None,
        files: vec![DraftFile {
            filename: "drawing.txt".to_owned(),
            mime_type: "text/plain",
            description: "Drawing of a note",
            messages: vec![0],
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
            paused: "These notebooks are paused.",
            login_locked: "The PIN does not open.",
            login_lost: "Enter the PIN again.",
            login_for_other_server: "Enter the PIN for the new address.",
            login_changed_field: "pin_changed",
        }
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

    fn explain(&self, _err: &PluginError) -> &'static str {
        "The notebooks do not open."
    }

    fn items(&self) -> Option<&dyn Items> {
        Some(self)
    }

    fn finds_new(&self) -> Option<&dyn FindsNew> {
        Some(self)
    }
}

impl Items for Notebooks {
    fn key_prefixes(&self) -> &'static [&'static str] {
        &["email"]
    }

    fn imported_twice(&self) -> &'static str {
        "This note was just imported."
    }

    fn list<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        query: &'a Query,
    ) -> BoxFuture<'a, Result<Page, PluginError>> {
        Box::pin(async move {
            let (settings, written) = self.open(connection)?;
            if settings.address == SCHOOL && self.school_is_closed.load(Ordering::SeqCst) {
                return Err(anyhow::anyhow!("the school is closed").into());
            }
            let written = match &query.after {
                None => written,
                Some(last) => serde_json::from_value::<u32>(last.clone()).context("no note")? - 1,
            };
            let rest = written.saturating_sub(u32::try_from(query.limit).context("a long page")?);
            let notebook = settings.notebooks.first().context("no notebook")?;
            let items = (rest + 1..=written)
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
                items,
                next: (rest > 0).then(|| json!(rest + 1)),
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
                key: draft.external_key,
                saved_keys: draft.saved_keys,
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
                folder: None,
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

    fn key(&self, plugin: PluginUuid, item: &ItemRef) -> Result<Option<ExternalKey>, PluginError> {
        note_key(plugin, item.read::<Note>()?.number).map(Some)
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

/// Each note and its status, newest first.
async fn listed(
    engine: &PluginSyncEngine,
    auth: &AuthUser,
) -> Result<(Vec<PluginItem>, Vec<EmailImportStatus>)> {
    let request = EmailFeedRequest {
        limit: 10,
        refresh: true,
        ..EmailFeedRequest::default()
    };
    let feed = engine.fetch_plugins_feed(auth, &request).await?;
    assert!(feed.plugins.iter().all(|plugin| plugin.ok), "{feed:?}");
    // It syncs its notebooks one by one, but nobody can filter by them.
    assert!(feed.plugins.iter().all(|plugin| plugin.folder.is_none()));
    let notes = feed.messages.into_iter();
    Ok(notes.map(|hit| (hit.item, hit.import_status)).unzip())
}

async fn connect(
    engine: &PluginSyncEngine,
    connections: &Connections,
    auth: &AuthUser,
    (name, address): (&str, &str),
) -> Result<PluginRecord> {
    let settings = json!({
        "address": address, "notebooks": ["Kitchen"], "sync_mode": "auto"
    });
    let change = PluginChange {
        name: PluginName::try_new(name)?,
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
        school_is_closed: AtomicBool::new(true),
    });
    let plugins = Plugins::new([notebooks.clone() as Arc<dyn Plugin>]);
    let connections = Connections::new(env.pools.clone(), plugins.clone());
    let engine = PluginSyncEngine::new(
        sync_options(&env.config),
        env.pools.clone(),
        env.files.transfers.store().clone(),
        plugins,
    );
    let auth = &alice(env)?;
    let home = ("Notebooks", "notes.example.com");
    let plugin = connect(&engine, &connections, auth, home).await?;
    let tested = engine
        .test_plugin(auth, plugin.id, CHANGE)
        .await
        .map_err(|failure| failure.error)?;
    assert_eq!(tested.document_count, Some(3));

    use EmailImportStatus::{Dismissed, Imported, New};
    let (notes, statuses) = listed(&engine, auth).await?;
    assert_eq!(statuses, [New, New, New]);
    let preview = engine.preview_item(auth, &notes[1], 100).await?;
    assert_eq!(preview.preview.text, "Written in Kitchen.");
    assert!(!preview.truncated);

    let import = async || {
        let request = ImportRequest {
            items: vec![notes[1].clone()],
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
    assert_eq!(listed(&engine, auth).await?.1, [New, Imported, New]);

    // Two notes at once, and one of them again.
    let hide = async |items: &[PluginItem], dismiss| {
        engine.set_dismissed(auth, items, dismiss, CHANGE).await
    };
    assert_eq!(
        hide(&[notes[0].clone(), notes[2].clone()], true).await?,
        [Dismissed; 2]
    );
    assert_eq!(
        listed(&engine, auth).await?.1,
        [Dismissed, Imported, Dismissed]
    );
    assert_eq!(hide(&notes, false).await?, [New, Imported, New]);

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
        listed(&engine, auth).await?.1,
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

    // Somebody changes the plugin while it syncs. That is no failure of the notebooks.
    let change = |sql: &'static str| env.ephemeral_admin_pool.execute(sql);
    change(
        "CREATE FUNCTION public.change_plugin() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN
           UPDATE ingest.plugins SET updated_at = clock_timestamp() + '1 s' WHERE id = NEW.plugin_id; RETURN NULL; END $$;
         CREATE TRIGGER change_plugin AFTER UPDATE ON ingest.sync_places
           FOR EACH ROW EXECUTE FUNCTION public.change_plugin()",
    )
    .await?;
    notebooks.written.store(8, Ordering::SeqCst);
    let changing = get_user_plugin(&connections, &auth.caller, plugin.id)
        .await?
        .context("the plugin is gone")?;
    let changed = engine.sync_now(auth, &changing, AUDIT).await;
    assert!(
        matches!(changed, Err(ServiceError::Conflict(_))),
        "{changed:?}"
    );
    change("DROP TRIGGER change_plugin ON ingest.sync_places").await?;

    // A plugin that failed comes back on the next page. Alone it gives no next page, or a caller would never stop.
    notebooks.written.store(3, Ordering::SeqCst);
    let school = connect(&engine, &connections, auth, ("School", SCHOOL)).await?;
    type NotesAndCursor = (Vec<(PluginUuid, String)>, Option<String>);
    let page = async |plugin_id, cursor, limit| -> Result<NotesAndCursor> {
        let request = EmailFeedRequest {
            plugin_id,
            cursor,
            limit,
            ..EmailFeedRequest::default()
        };
        let feed = engine.fetch_plugins_feed(auth, &request).await?;
        let notes = feed.messages.into_iter();
        let notes = notes.map(|hit| (hit.plugin_id, hit.subject)).collect();
        Ok((notes, feed.next_cursor))
    };
    let notes = |plugin: &PluginRecord, numbers: &[u32]| -> Vec<(PluginUuid, String)> {
        let numbers = numbers.iter();
        numbers
            .map(|number| (plugin.id, format!("Note {number}")))
            .collect()
    };
    assert_eq!(page(Some(school.id), None, 4).await?, (Vec::new(), None));
    let (first, next) = page(None, None, 4).await?;
    assert_eq!(first, notes(&plugin, &[3, 2]));
    notebooks.school_is_closed.store(false, Ordering::SeqCst);
    let (second, next) = page(None, Some(next.context("no second page")?), 4).await?;
    assert_eq!(second.len(), 3);
    let expected = [notes(&plugin, &[1]), notes(&school, &[3, 2])].concat();
    assert!(
        expected.iter().all(|note| second.contains(note)),
        "{second:?}"
    );
    let last = page(None, Some(next.context("no third page")?), 4).await?;
    assert_eq!(last, (notes(&school, &[1]), None));

    // Two that fail do not keep each other in the cursor when a page has room for only one.
    connect(&engine, &connections, auth, ("Old school", SCHOOL)).await?;
    notebooks.school_is_closed.store(true, Ordering::SeqCst);
    let (mut found, mut next) = page(None, None, 1).await?;
    let mut pages = 1;
    while let Some(cursor) = next {
        let (more, after) = page(None, Some(cursor), 1).await?;
        found.extend(more);
        next = after;
        pages += 1;
        anyhow::ensure!(pages < 10, "the pages do not end");
    }
    assert_eq!(found, notes(&plugin, &[3, 2, 1]));
    Ok(())
}
