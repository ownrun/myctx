//! Mail and Paperless documents become records, and their attachments become files in the same place.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::StatusCode;
use myctx_admin::database::{RevertArgs, cmd_migrate, cmd_revert, connect};
use myctx_config::{ExternalScope, RequestTimeout};
use myctx_database::connected_accounts::logins::LoginBinding;
use myctx_database::records::texts::RowSealed as _;
use myctx_test_server::fixtures::{
    FULL_MCP_SCOPES, TestServer, WebClient, count_disk_blobs, json_arr, json_str, shown,
};
use myctx_test_server::mocks::{
    GROWING, GROWN, MAIL_WAITS, SLOW_MAIL_SERVER, STUCK, SYNC_WAITS, WAITING_MAIL,
    WAITING_MAIL_SERVER, WAITING_SYNC,
};
use myctx_types::{
    ApprovalTime, ConnectedAccountEndpoint, ConnectedAccountUuid, ConnectorKind, RecordUuid,
};
use reqwest::Method;
use serde_json::{Value, json};

/// What the console sends to connect a mailbox.
pub fn mail_payload(name: &str, password: &str, sync_mode: &str) -> Value {
    json!({ "name": name, "enabled": true, "system": { "imap": {
        "settings": {
            "host": "imap.gmail.com", "port": 993, "tls_mode": "implicit", "folders": ["INBOX"],
            "default_tags": ["email"], "sender_rules": [], "only_matching_rules": false,
            "save_attachments": true, "max_initial_messages": 50, "poll_interval_secs": 300,
            "sync_mode": sync_mode
        },
        "login": { "username": "alice@gmail.com", "password": password }
    } } })
}

/// What the console sends to connect Paperless.
pub fn paperless_payload(env: &TestServer, name: &str) -> Value {
    json!({ "name": name, "enabled": true, "system": { "paperless": {
        "settings": {
            "base_url": env.paperless_url, "default_tags": ["paperless"], "include_tags": [],
            "save_pdf": true, "sync_mode": "manual"
        },
        "login": { "api_token": "pl-test-token-secret" }
    } } })
}

pub async fn mail_connected_account(web: &WebClient<'_>, sync_mode: &str) -> Result<String> {
    let name = format!("Mail {sync_mode}");
    let connected_account = mail_payload(&name, "super-secret-app-pw", sync_mode);
    let created = web
        .post_json(
            "/api/connected-accounts",
            connected_account,
            StatusCode::CREATED,
        )
        .await?;
    Ok(json_str(&created["connected_account"], "id")?.to_owned())
}

/// Turn on automatic sync, as the person does in the console.
pub async fn sync_by_itself(web: &WebClient<'_>, connected_account: &str) -> Result<()> {
    let connected_accounts = web.get_json("/api/connected-accounts").await?;
    let known = json_arr(&connected_accounts, "connected_accounts")?
        .iter()
        .find(|known| known["id"] == connected_account)
        .context("connected_account")?;
    let mut settings = known["settings"]["imap"].clone();
    settings["sync_mode"] = json!("auto");
    // Without a password, the saved one stays.
    let changed = json!({
        "name": known["name"], "enabled": known["enabled"], "system": { "imap": {
            "settings": settings, "login": { "username": known["username"], "password": "" }
        } }
    });
    let path = format!("/api/connected-accounts/{connected_account}");
    let saved = web.put_json(&path, changed, StatusCode::OK).await?;
    assert_eq!(saved["connected_account"]["settings"]["imap"], settings);
    Ok(())
}

/// An item as a search names it. The lists of the test systems do not show all of them.
pub fn item(connected_account: &str, inside: &Value) -> String {
    URL_SAFE_NO_PAD.encode(json!([connected_account, inside]).to_string())
}

pub fn mail(connected_account: &str, uid: u32) -> String {
    item(
        connected_account,
        &json!({ "folder": "INBOX", "uid": uid, "uidvalidity": 9001 }),
    )
}

/// The mailbox was built anew since the search.
pub fn old_mail(connected_account: &str, uid: u32) -> String {
    item(
        connected_account,
        &json!({ "folder": "INBOX", "uid": uid, "uidvalidity": 9999 }),
    )
}

pub fn lease(connected_account: &str) -> String {
    item(connected_account, &json!({ "doc_id": 418 }))
}

/// Mails of one conversation. Only number 202 has an attachment.
pub fn mails(connected_account: &str, uids: &[u32]) -> Vec<String> {
    uids.iter()
        .map(|uid| mail(connected_account, *uid))
        .collect()
}

/// What an import in the console sends.
const IMPORT: &str = "/api/connected-accounts/items/import";

/// Delete a record in the trash for good.
async fn delete_now(web: &WebClient<'_>, record: &Value) -> Result<()> {
    let id = json_str(record, "id")?;
    let trash = web.get_json("/api/trash").await?;
    let deleted = json_arr(&trash, "entries")?
        .iter()
        .find(|entry| entry["id"] == id)
        .context("the record in the trash")?;
    let seen = json!({ "purge_at": deleted["purge_at"] });
    web.post_json(&format!("/api/trash/{id}/delete-now"), seen, StatusCode::OK)
        .await?;
    Ok(())
}

/// What `myctx gc` does each day. Return how many records it removed.
async fn clean_up(env: &TestServer) -> Result<i32> {
    let owner = connect(&env.context_url).await?;
    let removed = sqlx::query_scalar("SELECT records FROM context.purge_trash()")
        .fetch_one(&owner)
        .await?;
    owner.close().await;
    Ok(removed)
}

pub async fn record(web: &WebClient<'_>, id: &Value) -> Result<Value> {
    let id = id.as_str().context("id")?;
    web.get_json(&format!("/api/content/records/{id}")).await
}

/// The only file on a document.
async fn attached(web: &WebClient<'_>, document: &Value) -> Result<Value> {
    let document = record(web, document).await?;
    let files = json_arr(&document, "files")?;
    assert_eq!(files.len(), 1, "{document}");
    record(web, &files[0]["id"]).await
}

fn same_place(file: &Value, document: &Value) {
    ["space", "prefix", "sensitive"]
        .into_iter()
        .for_each(|field| {
            assert_eq!(file[field], document[field], "{field}: {file}");
        });
}

pub async fn delete(web: &WebClient<'_>, record: &Value) -> Result<()> {
    let id = json_str(record, "id")?;
    let seen = shown([(id, record["revision"].clone())], json!({}));
    web.delete(seen).await?;
    Ok(())
}

/// The background sync reads a mailbox again from the start when the mail server renumbers it. It must not import
/// what is there already, and not bring back what the person deleted.
pub async fn sync_after_deleting(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let connected_account = mail_connected_account(&alice, "auto").await?;
    let sync = async || {
        sqlx::query("DELETE FROM ingest.sync_places")
            .execute(&env.ephemeral_admin_pool)
            .await?;
        sqlx::query("UPDATE ingest.connected_accounts SET next_sync_at = NULL")
            .execute(&env.ephemeral_admin_pool)
            .await?;
        let done = env.sync_engine.sync_due_connected_accounts().await?;
        let [outcome] = done.as_slice() else {
            anyhow::bail!("expected one mailbox: {done:?}");
        };
        assert_eq!(outcome.connected_account_id.to_string(), connected_account);
        assert_eq!(outcome.fetched_messages, 1);
        Ok((outcome.imported_documents, outcome.attached_files))
    };
    assert_eq!(sync().await?, (1, 1));
    let overview = alice.get_json("/api/content/records?kind=document").await?;
    let id = &json_arr(&overview, "records")?[0]["id"];
    let document = record(&alice, id).await?;
    let file = attached(&alice, id).await?;
    assert_eq!(document["space"], env.alice_space);
    same_place(&file, &document);
    assert_eq!(sync().await?, (0, 0));

    let moved = shown(
        [(json_str(&document, "id")?, document["revision"].clone())],
        json!({ "space": "family" }),
    );
    alice
        .change(Method::PUT, "/api/content/records/space", moved)
        .await?;
    assert_eq!(sync().await?, (0, 0));
    delete(&alice, &record(&alice, id).await?).await?;
    delete(&alice, &file).await?;
    assert_eq!(sync().await?, (0, 0));
    // Without the days in the trash too.
    delete_now(&alice, &document).await?;
    assert_eq!(sync().await?, (0, 0));
    // Not after that either. Only the person can bring it back.
    assert_eq!(clean_up(env).await?, 1);
    assert_eq!(sync().await?, (0, 0));
    let again = json!({ "items": [mail(&connected_account, 101)] });
    let again = alice.post_json(IMPORT, again, StatusCode::OK).await?;
    assert_ne!(again["document_id"], document["id"]);
    assert_eq!(sync().await?, (0, 0));
    Ok(())
}

/// One of the new mails cannot be saved. The next sync goes on there and takes each mail once.
pub async fn sync_goes_on_where_it_stopped(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let mut mailbox = mail_payload("Slips", "super-secret-app-pw", "auto");
    mailbox["system"]["imap"]["settings"]["folders"] = json!([GROWING]);
    let created = alice
        .post_json("/api/connected-accounts", mailbox, StatusCode::CREATED)
        .await?;
    let id: ConnectedAccountUuid = json_str(&created["connected_account"], "id")?.parse()?;
    let sync = async |grown| {
        GROWN.store(grown, Ordering::SeqCst);
        sqlx::query("UPDATE ingest.connected_accounts SET next_sync_at = NULL")
            .execute(&env.ephemeral_admin_pool)
            .await?;
        let done = env.sync_engine.sync_due_connected_accounts().await?;
        let counts = done.iter().map(|one| {
            (
                one.fetched_messages,
                one.imported_documents,
                one.attached_files,
            )
        });
        anyhow::Ok(counts.collect::<Vec<_>>())
    };
    assert_eq!(sync(3).await?, [(3, 3, 3)]);
    assert_eq!(sync(3).await?, [(0, 0, 0)]);
    assert_eq!(sync(4).await?, [(1, 1, 1)]);
    // From the start again. It skips what is saved already and takes the new one.
    sqlx::query("DELETE FROM ingest.sync_places")
        .execute(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(sync(5).await?, [(5, 1, 1)]);

    sqlx::raw_sql(
        "CREATE FUNCTION context.refuse_slip_7() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'slip 7 is stuck'; END $$;
         CREATE TRIGGER refuse_slip_7 BEFORE INSERT ON context.records
         FOR EACH ROW WHEN (NEW.title = 'Slip 7') EXECUTE FUNCTION context.refuse_slip_7();",
    )
    .execute(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(sync(8).await?, []);
    let (place, error): (Value, Option<String>) = sqlx::query_as(
        "SELECT s.place, a.last_error FROM ingest.sync_places s
         JOIN ingest.connected_accounts a ON a.id = s.connected_account_id",
    )
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(place, json!({ "uidvalidity": 9001, "last_uid": 6 }));
    assert!(error.is_some_and(|error| error.contains("UID 7")));

    sqlx::raw_sql("DROP TRIGGER refuse_slip_7 ON context.records")
        .execute(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(sync(8).await?, [(2, 2, 2)]);
    let titles: Vec<String> = sqlx::query_scalar(
        "SELECT r.title FROM context.records r
         JOIN context.record_texts t ON t.record_id = r.id
         WHERE r.external_key LIKE 'email:' || $1 || ':%'
           AND t.body LIKE '%by Friday.'
         ORDER BY r.title",
    )
    .bind(id.as_uuid().simple().to_string())
    .fetch_all(&env.ephemeral_admin_pool)
    .await?;
    let each_once: Vec<_> = (1..=8).map(|number| format!("Slip {number}")).collect();
    assert_eq!(titles, each_once);
    Ok(())
}

/// The answer of the other system can have private text in it, so only the connected account shows it.
pub async fn a_failed_sync_points_to_the_last_error(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let mut mailbox = mail_payload("Stuck", "super-secret-app-pw", "auto");
    mailbox["system"]["imap"]["settings"]["folders"] = json!([STUCK]);
    let created = alice
        .post_json("/api/connected-accounts", mailbox, StatusCode::CREATED)
        .await?;
    let id = json_str(&created["connected_account"], "id")?;
    let failed = alice
        .expect_err(
            Method::POST,
            &format!("/api/connected-accounts/{id}/sync"),
            Some(json!({})),
            StatusCode::BAD_GATEWAY,
            "connected_account_failed",
        )
        .await?
        .to_string();
    assert!(failed.contains("Look at the last error"), "{failed}");
    assert!(!failed.contains("stuck"), "{failed}");
    let saved: String = sqlx::query_scalar("SELECT last_error FROM ingest.connected_accounts")
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert!(saved.contains("the folder is stuck"), "{saved}");

    // A folder failure delays the next try. Make it due again without waiting for the timer.
    let due = sqlx::query(
        "UPDATE ingest.connected_accounts SET next_sync_at = NULL
         WHERE NOT login_refused AND consecutive_errors = 1 AND next_sync_at > now()",
    )
    .execute(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(due.rows_affected(), 1);
    env.sync_engine.sync_due_connected_accounts().await?;
    let retried: bool = sqlx::query_scalar(
        "SELECT consecutive_errors = 2 AND next_sync_at >= last_sync_at + interval '10 minutes'
         FROM ingest.connected_accounts",
    )
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert!(retried);
    Ok(())
}

pub async fn a_refused_login_stops_only_automatic_sync(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let mut mailbox = mail_payload("Home", "rejected", "auto");
    mailbox["system"]["imap"]["settings"]["host"] = json!(WAITING_MAIL_SERVER);
    let created = alice
        .post_json(
            "/api/connected-accounts",
            mailbox.clone(),
            StatusCode::CREATED,
        )
        .await?;
    let id = json_str(&created["connected_account"], "id")?;
    let path = format!("/api/connected-accounts/{id}");
    let pool = &env.ephemeral_admin_pool;
    let sync = async || env.sync_engine.sync_due_connected_accounts().await;
    let paused = async || {
        sqlx::query_scalar::<_, String>(
            "SELECT last_error FROM ingest.connected_accounts WHERE login_refused AND enabled AND next_sync_at IS NULL",
        )
        .fetch_one(pool)
        .await
    };
    assert!(sync().await?.is_empty());
    let message = paused().await?;
    assert!(message.contains("Change it in Settings"), "{message}");
    assert!(!message.contains("unexpected mock"), "{message}");

    // Neither a saved password nor typing the same one again changes the login.
    mailbox["name"] = json!("Family");
    for password in ["", "rejected"] {
        mailbox["system"]["imap"]["login"]["password"] = json!(password);
        alice
            .put_json(&path, mailbox.clone(), StatusCode::OK)
            .await?;
        assert_eq!(paused().await?, message);
    }
    for enabled in [false, true] {
        let saved = alice
            .post_json(&format!("{path}/toggle"), json!({}), StatusCode::OK)
            .await?;
        assert_eq!(saved["enabled"], enabled);
    }
    let revision = async || {
        sqlx::query_scalar::<_, String>("SELECT updated_at::text FROM ingest.connected_accounts")
            .fetch_one(pool)
            .await
    };
    let before = revision().await?;
    assert!(sync().await?.is_empty());
    assert_eq!(
        revision().await?,
        before,
        "the worker claimed the account again"
    );
    assert_eq!(paused().await?, message);

    // A requested sync can still reach the server. It answers only after the owner replaces the password.
    SYNC_WAITS.store(true, Ordering::Relaxed);
    let replace = async {
        WAITING_SYNC.0.notified().await;
        mailbox["system"]["imap"]["login"]["password"] = json!("super-secret-app-pw");
        let saved = alice.put_json(&path, mailbox, StatusCode::OK).await;
        WAITING_SYNC.1.notify_one();
        saved
    };
    let account = ConnectedAccountUuid::parse(id)?;
    let requested = Box::pin(env.sync_engine.sync_connected_account_by_id(account));
    let (late, saved) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(requested, replace)
    })
    .await?;
    saved?;
    let late = late.err().context("the old login succeeded")?;
    assert!(!format!("{late:#}").contains("unexpected mock"));
    let ready: bool = sqlx::query_scalar(
        "SELECT NOT login_refused AND last_error IS NULL AND next_sync_at IS NULL FROM ingest.connected_accounts",
    )
    .fetch_one(pool)
    .await?;
    assert!(ready);
    assert_eq!(sync().await?.len(), 1);
    Ok(())
}

/// Connected accounts were called sources and then plugins before. The upgrades change only names, in both directions.
pub async fn an_upgrade_from_old_names(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let mailbox = mail_connected_account(&alice, "auto").await?;
    let owner = connect(&env.context_url).await?;
    let sync = async || {
        sqlx::query("UPDATE ingest.connected_accounts SET next_sync_at = NULL")
            .execute(&env.ephemeral_admin_pool)
            .await?;
        let done = env.sync_engine.sync_due_connected_accounts().await?;
        let imported: Vec<u32> = done.iter().map(|one| one.imported_documents).collect();
        anyhow::Ok(imported)
    };
    let feed = async || {
        let feed = alice
            .post_json(
                "/api/connected-accounts/items/search",
                json!({ "refresh": true }),
                StatusCode::OK,
            )
            .await?;
        let mut statuses: Vec<(String, String, String)> = json_arr(&feed, "messages")?
            .iter()
            .map(|mail| {
                let text = |field| json_str(mail, field).map(ToOwned::to_owned);
                Ok((text("external_key")?, text("import_status")?, text("item")?))
            })
            .collect::<Result<_>>()?;
        statuses.sort();
        anyhow::Ok(statuses)
    };
    assert_eq!(sync().await?, [1]);
    let (new, item) = feed()
        .await?
        .into_iter()
        .find_map(|(key, status, item)| (status == "new").then_some((key, item)))
        .context("a mail that is not imported")?;
    alice
        .post_json(
            "/api/connected-accounts/items/dismiss",
            json!({ "items": [item] }),
            StatusCode::OK,
        )
        .await?;
    let shown = feed().await?;
    assert_eq!(shown, [(new.clone(), "dismissed".to_owned(), item)]);
    let documents = async || -> Result<Value> {
        let overview = alice.get_json("/api/content/records?kind=document").await?;
        Ok(json_arr(&overview, "records")?.clone().into())
    };
    let imported = documents().await?;
    assert_eq!(imported.as_array().map(Vec::len), Some(1));
    // A link to set up a connected account, as the version before saved it.
    let link = "a".repeat(43);
    sqlx::query(
        "INSERT INTO mcp.setup_drafts (digest, owner_id, payload, issued_at, expires_at)
         VALUES (sha256(convert_to('myctx:source-draft:v1:' || $3, 'utf8')), $1,
           jsonb_build_object('name', 'Mail', 'connected_account_id', $2), now(), now() + interval '10 minutes')",
    )
    .bind(env.alice_id.as_uuid())
    .bind(&mailbox)
    .bind(&link)
    .execute(&owner)
    .await?;

    // Everything that the mailbox has in the database, by the names that hold now, but not what is about assistants,
    // which the versions before did not have.
    let stored = async |connected_account: &str| -> Result<String> {
        let sql = format!(
            "SELECT jsonb_build_array(
               (SELECT jsonb_agg(to_jsonb(p) - 'assistant_access' - 'changes_explained_at'
                     - 'requests_since' - 'account_changes_explained_at' - 'login_refused' - 'mail_setup_id') FROM ingest.{connected_account}s p),
               (SELECT jsonb_agg(jsonb_build_array({connected_account}_id, part, place, updated_at)) FROM ingest.sync_places),
               (SELECT jsonb_agg(jsonb_build_array({connected_account}_id, external_key)) FROM ingest.email_triage),
               (SELECT jsonb_agg(jsonb_build_array({connected_account}_id, action, details) ORDER BY id) FROM ingest.audit_log),
               (SELECT jsonb_agg(payload -> '{connected_account}_id') FROM mcp.setup_drafts))::text"
        );
        Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_one(&env.ephemeral_admin_pool)
            .await?)
    };
    let opens = async |connected_account: &str| -> Result<()> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT login FROM ingest.{connected_account}s"
        )))
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
        let place = LoginBinding::new(
            ConnectedAccountUuid::parse(&mailbox)?,
            env.alice_id,
            &ConnectedAccountEndpoint::of(ConnectorKind::Imap, "imap.gmail.com:993:implicit"),
        );
        let login = place.open(&env.keys, &row.sealed("login")?)?;
        assert!(
            login
                .expose()
                .windows(19)
                .any(|part| part == b"super-secret-app-pw")
        );
        Ok(())
    };
    let before = stored("connected_account").await?;
    assert!(
        before.contains(&new) && before.matches(&mailbox).count() >= 5,
        "{before}"
    );
    for (version, old_name) in [(20270114000001, "plugin"), (20270107000001, "source")] {
        let to_old_name = RevertArgs {
            steps: None,
            to: Some(version),
            dry_run: false,
            yes: true,
        };
        // This disposable server has a proved key that the old schema cannot represent.
        // Keep the registration with the test while exercising the historical mailbox names.
        let (id, proved, sensitive, legacy): (Vec<u8>, bool, bool, bool) = sqlx::query_as(
            "DELETE FROM mcp.database_key_id RETURNING key_id, copy_proved, sensitive, legacy",
        )
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
        let reverted = cmd_revert(&owner, &to_old_name).await;
        if reverted.is_ok() {
            assert_eq!(stored(old_name).await?, before);
            opens(old_name).await?;
            cmd_migrate(&owner, &Default::default()).await?;
        }
        // Also put the row back if PostgreSQL rolled back the attempted downgrade.
        sqlx::query(
            "INSERT INTO mcp.database_key_id (key_id, copy_proved, sensitive, legacy)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(id)
        .bind(proved)
        .bind(sensitive)
        .bind(legacy)
        .execute(&env.ephemeral_admin_pool)
        .await?;
        reverted?;
        let keys = myctx_schema::open_data_key(
            &env.ephemeral_admin_pool,
            env.config.server.database_key.as_deref(),
            myctx_schema::KeyUse::Check,
        )
        .await?;
        assert_eq!(keys.id(), env.keys.id());
        assert_eq!(keys.copy_proved(), env.keys.copy_proved());
        assert_eq!(stored("connected_account").await?, before);
        opens("connected_account").await?;
        let sending_disabled: bool = sqlx::query_scalar(
            "SELECT mail_setup_id IS NULL FROM ingest.connected_accounts WHERE id = $1",
        )
        .bind(ConnectedAccountUuid::parse(&mailbox)?.as_uuid())
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
        assert!(sending_disabled);
    }
    // An upgrade restarts the server. Its old connections still know the types that are gone.
    sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
         WHERE datname = current_database() AND usename = 'myctx_runtime'",
    )
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let draft = alice
        .get_json(&format!("/api/connected-accounts/draft/{link}"))
        .await?;
    assert_eq!(draft["draft"]["name"], "Mail");
    assert_eq!(draft["draft"]["connected_account_id"], mailbox);
    assert_eq!(sync().await?, [0]);
    // Also if the sync has to start again.
    sqlx::query("DELETE FROM ingest.sync_places")
        .execute(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(sync().await?, [0]);
    assert_eq!(documents().await?, imported);
    assert_eq!(feed().await?, shown);
    owner.close().await;
    Ok(())
}

/// New messages of a known conversation go to its document, wherever that is now.
pub async fn known_conversations(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let connected_account = mail_connected_account(&alice, "manual").await?;
    let import = json!({ "items": mails(&connected_account, &[203, 204]), "prefix": "Visa/2026" });
    let first = alice.post_json(IMPORT, import, StatusCode::OK).await?;
    assert_eq!(first["outcome"], "created");
    assert_eq!(first["file_ids"], json!([]));
    let id = &first["document_id"];
    // One of its mails alone is not saved a second time.
    let alone = json!({ "items": mails(&connected_account, &[204]) });
    let alone = alice.post_json(IMPORT, alone, StatusCode::OK).await?;
    assert_eq!(alone["outcome"], "existing");
    assert_eq!(alone["document_id"], *id);
    alice
        .change(
            Method::PUT,
            "/api/content/records/space",
            shown(
                [(json_str(&first, "document_id")?, 1)],
                json!({ "space": "family" }),
            ),
        )
        .await?;
    alice
        .set_sensitive(json_str(&first, "document_id")?, true)
        .await?;

    // An assistant cannot read which messages are in it, so it asks.
    let more = |numbers: &[u32]| json!({ "items": mails(&connected_account, numbers), "space": "family", "reason": "new reply" });
    let stored = count_disk_blobs(&env.blob_dir);
    let refused = env
        .tool_err(
            &jwt,
            "import_connected_items",
            more(&[202, 203, 204]),
            "APPROVAL_REQUIRED",
        )
        .await?;
    assert!(
        refused
            .to_string()
            .contains(json_str(&first, "document_id")?)
    );
    assert_eq!(count_disk_blobs(&env.blob_dir), stored);
    let ask = json!({ "edit_ids": [id], "reason": "add the reply" });
    let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    let second = env
        .tool_ok(&jwt, "import_connected_items", more(&[202, 203, 204]))
        .await?;
    assert_eq!(second["id"], *id);
    assert_eq!(second["messages_imported"], 3);
    let document = record(&alice, id).await?;
    assert!(json_str(&document, "text")?.contains("receipt notice is attached"));
    assert_eq!(document["space"], "family");
    assert_eq!(document["prefix"], "Visa/2026");
    assert_eq!(document["sensitive"], true);
    let file = attached(&alice, id).await?;
    assert_eq!(second["file_ids"], json!([file["id"]]));
    same_place(&file, &document);
    // The assistant may edit the conversation, not read its attachment.
    let open = json!({ "id": file["id"] });
    assert_eq!(
        env.tool_ok(&jwt, "get_record", open).await?["needs_approval"],
        true
    );

    // The attachment was deleted. The next reply does not bring it back.
    delete(&alice, &file).await?;
    let third = env
        .tool_ok(&jwt, "import_connected_items", more(&[202, 203, 204, 205]))
        .await?;
    assert_eq!(third["id"], *id);
    assert_eq!(third["messages_imported"], 4);
    assert_eq!(third["file_ids"], json!([]));
    assert_eq!(third["attachments_not_allowed"], json!([]));

    // A person who asks for a deleted conversation gets a new document.
    delete(&alice, &record(&alice, id).await?).await?;
    let again = json!({ "items": mails(&connected_account, &[202, 203]) });
    let again = alice.post_json(IMPORT, again, StatusCode::OK).await?;
    assert_eq!(again["outcome"], "created");
    assert_ne!(again["document_id"], *id);
    assert_eq!(again["attachments_saved"], 1);
    let document = record(&alice, &again["document_id"]).await?;
    assert_eq!(document["space"], env.alice_space);
    same_place(&attached(&alice, &again["document_id"]).await?, &document);
    Ok(())
}

/// A person took the import key and a file away. Replies still find the document, and bring only what is new.
pub async fn replies_to_changed_conversations(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let connected_account = mail_connected_account(&alice, "manual").await?;
    let save = "import_connected_items";
    let import =
        |uids: &[u32]| json!({ "items": mails(&connected_account, uids), "reason": "test" });
    let first = env.tool_ok(&jwt, save, import(&[202, 203])).await?;
    let id = json_str(&first, "id")?;
    let clear = json!({
        "id": id, "expected_revision": record(&alice, &first["id"]).await?["revision"],
        "clear_fields": ["external_key"], "reason": "test"
    });
    env.tool_ok(&jwt, "save_record", clear).await?;
    let receipt = attached(&alice, &first["id"]).await?;
    let receipt = json_str(&receipt, "id")?;
    alice.set_sensitive(receipt, true).await?;

    // The document is ordinary, so an assistant adds a reply, and asks only for the mail with the sensitive file.
    let second = env.tool_ok(&jwt, save, import(&[202, 203, 204])).await?;
    assert_eq!(second["id"], id);
    assert_eq!(second["messages_imported"], 3);
    assert_eq!(second["file_ids"], json!([]));
    let same = env.tool_ok(&jwt, save, import(&[202, 203, 204])).await?;
    assert_eq!(same["outcome"], "existing");
    assert_eq!(same["id"], id);
    env.tool_err(&jwt, save, import(&[202]), "APPROVAL_REQUIRED")
        .await?;

    // Without its file, the document gets only the one that is new.
    let detach = json!({ "to_id": receipt, "relation": "attachment" });
    alice
        .req_status(
            Method::DELETE,
            &format!("/api/content/records/{id}/links"),
            Some(detach),
            StatusCode::OK,
        )
        .await?;
    let import = |uids: &[u32]| json!({ "items": mails(&connected_account, uids) });
    let third = import(&[202, 203, 204, 208]);
    let third = alice.post_json(IMPORT, third, StatusCode::OK).await?;
    assert_eq!(third["document_id"], id);
    let answer = attached(&alice, &first["id"]).await?;
    assert_eq!(answer["title"], "answer.pdf");
    assert_eq!(third["file_ids"], json!([answer["id"]]));

    // PostgreSQL gets no readable sender of a sensitive conversation.
    alice.set_sensitive(id, true).await?;
    let fourth = import(&[202, 203, 204, 208, 205]);
    let fourth = alice.post_json(IMPORT, fourth, StatusCode::OK).await?;
    assert_eq!(fourth["document_id"], id);
    let (readable, sealed): (i64, i64) = sqlx::query_as(
        "SELECT count(sender), count(sealed) FROM context.record_imports WHERE record_id = $1::uuid",
    )
    .bind(id)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!((readable, sealed), (0, 5));
    Ok(())
}

/// The level of an assistant also limits what it imports, and nothing is left out without a word.
pub async fn assistants_that_import(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let mailbox = mail_connected_account(&alice, "manual").await?;
    let paperless = paperless_payload(env, "Scans");
    let paperless = alice
        .post_json("/api/connected-accounts", paperless, StatusCode::CREATED)
        .await?;
    let paperless = json_str(&paperless["connected_account"], "id")?;
    let email =
        json!({ "items": [mail(&mailbox, 202)], "prefix": "Receipts", "reason": "receipt" });
    let lease = json!({ "items": [lease(paperless)], "reason": "lease" });
    // The first call makes the assistant known.
    env.tool_ok(&jwt, "orient", json!({})).await?;
    let agents = alice.get_json("/api/agents").await?;
    let agent = format!("/api/agents/{}", json_str(&agents[0], "id")?);
    let limit = async |revision: i32, level: &str| {
        let limits = json!({
            "revision": revision, "selected": false, "level": level,
            "records": [], "circles": []
        });
        alice.put_status(&agent, limits, StatusCode::OK).await
    };

    let auto = mail_connected_account(&alice, "auto").await?;
    let sync = json!({ "action": "sync", "account_id": auto });

    limit(0, "read").await?;
    // A sync runs with the rights of the person, so it must not add what the assistant may not add itself.
    env.tool_err(
        &jwt,
        "manage_connected_account",
        sync.clone(),
        "WRITE_ACCESS_DENIED",
    )
    .await?;
    let stored = count_disk_blobs(&env.blob_dir);
    for import in [&email, &lease] {
        env.tool_err(
            &jwt,
            "import_connected_items",
            import.clone(),
            "WRITE_ACCESS_DENIED",
        )
        .await?;
    }
    limit(1, "edit").await?;
    // This sign-in may add documents, but no files.
    let no_files = env.mint_jwt_with_scopes(
        "rauthy-sub-alice",
        "context:read context:write vault:read sharing:write",
    )?;
    let refused = env
        .tool_err(
            &no_files,
            "manage_connected_account",
            sync.clone(),
            "INSUFFICIENT_SCOPE",
        )
        .await?;
    // Whoever signs in again with exactly these may sync.
    assert_eq!(
        refused["error"]["details"]["required_scopes"],
        json!(["context:read", "context:write", "vault:read", "vault:write"])
    );
    let mut left_out = Vec::new();
    for import in [&email, &lease] {
        let done = env
            .tool_ok(&no_files, "import_connected_items", import.clone())
            .await?;
        assert_eq!(done["outcome"], "created");
        assert_eq!(done["file_ids"], json!([]));
        left_out.push(done["attachments_not_allowed"].clone());
        let document = record(&alice, &done["id"]).await?;
        delete(&alice, &document).await?;
        delete_now(&alice, &document).await?;
    }
    assert_eq!(clean_up(env).await?, 2);
    assert_eq!(count_disk_blobs(&env.blob_dir), stored);

    // The sync writes its state and its position as the person, also when the assistant starts it.
    env.tool_ok(&jwt, "manage_connected_account", sync).await?;
    let written: (bool, i64) = sqlx::query_as(
        "SELECT p.last_success_at IS NOT NULL, (SELECT count(*) FROM ingest.sync_places s WHERE s.connected_account_id = p.id)
         FROM ingest.connected_accounts p WHERE p.id = $1::uuid",
    )
    .bind(&auto)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(written, (true, 1));
    for ((import, prefix), left_out) in [(email, "Receipts"), (lease, "")].into_iter().zip(left_out)
    {
        let done = env.tool_ok(&jwt, "import_connected_items", import).await?;
        assert_eq!(done["attachments_not_allowed"], json!([]));
        let document = record(&alice, &done["id"]).await?;
        let file = attached(&alice, &done["id"]).await?;
        assert_eq!(done["file_ids"], json!([file["id"]]));
        assert_eq!(left_out, json!([file["title"]]));
        assert_eq!(document["prefix"], prefix);
        same_place(&file, &document);
    }
    Ok(())
}

/// Allow, Ask and Deny: the person sets them, or allows one account with a click when the assistant asks.
pub async fn an_account_has_a_setting_for_assistants(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let sign_in = |client: &str, scopes: &str| {
        let mcp = env.url("/mcp");
        env.rauthy
            .sign_client_token(&mcp, "rauthy-sub-alice", scopes, client)
    };
    let (jwt, other) = (
        sign_in("app", FULL_MCP_SCOPES)?,
        sign_in("other", FULL_MCP_SCOPES)?,
    );
    let mailbox = mail_connected_account(&alice, "auto").await?;
    env.sync_engine.sync_due_connected_accounts().await?;
    let item = mail(&mailbox, 202);
    let search = json!({ "account_id": mailbox });
    let link = json!({ "action": "setup_link", "kind": "imap" });
    let (find, manage) = ("search", "manage_assistant");
    let calls = [
        ("get_connected_item", json!({ "item": item })),
        (
            "import_connected_items",
            json!({ "items": [item], "reason": "test" }),
        ),
        (
            "manage_connected_account",
            json!({ "action": "setup_link", "account_id": mailbox }),
        ),
        (
            "manage_connected_account",
            json!({ "action": "sync", "account_id": mailbox }),
        ),
        (
            "manage_connected_account",
            json!({ "action": "test", "account_id": mailbox }),
        ),
        (
            "manage_connected_account",
            json!({ "action": "dismiss", "items": [item] }),
        ),
    ];
    let all_refused = async |jwt: &str, code: &str| {
        for (tool, args) in &calls {
            let refused = env.tool_err(jwt, tool, args.clone(), code).await?;
            if code == "ACCOUNT_NOT_ALLOWED" {
                let named = &refused["error"]["details"]["account_id"];
                assert_eq!(*named, json!(mailbox), "{tool}: {refused}");
            }
        }
        // A search has other places too, so only the group of the mailbox says it.
        if code != "ACCOUNT_NOT_ALLOWED" {
            env.tool_err(jwt, find, search.clone(), code).await?;
            return Ok(());
        }
        let found = env.tool_ok(jwt, find, search.clone()).await?;
        let group = &found["groups"][0];
        assert_eq!(group["account_id"], json!(mailbox), "{found}");
        assert_eq!(group["state"], "not_allowed", "{found}");
        assert_eq!(group["hits"], json!([]), "{found}");
        anyhow::Ok(())
    };
    let account = async |jwt: &str| {
        let start = env.tool_ok(jwt, "orient", json!({})).await?;
        anyhow::Ok(start["connected_accounts"][0].clone())
    };
    let page = format!("/api/connected-accounts/{mailbox}");
    let set_account = async |access: &str| {
        let access = json!({ "access": access });
        let path = format!("{page}/access");
        let saved = alice.put_status(&path, access, StatusCode::OK).await?;
        anyhow::Ok(saved.json::<Value>().await?)
    };

    // A mailbox starts with Allow, for each assistant.
    for jwt in [&jwt, &other] {
        env.tool_ok(jwt, find, search.clone()).await?;
    }
    let seen = account(&jwt).await?;
    assert_eq!(seen["access"], "allow");
    assert_eq!(seen["enabled"], true);

    // With Ask an assistant knows that the mailbox is there, but nothing from inside. It counts from the next call on.
    // What the sync saved is an ordinary record.
    let changed = set_account("ask").await?;
    assert_eq!(changed["connected_account"]["assistant_access"], "ask");
    let refusal = async |jwt: &str, access: &str| {
        let refused = env
            .tool_err(
                jwt,
                "get_connected_item",
                json!({ "item": item }),
                "ACCOUNT_NOT_ALLOWED",
            )
            .await?;
        assert_eq!(
            refused["error"]["details"],
            json!({ "account_id": mailbox, "account_name": seen["name"], "access": access })
        );
        anyhow::Ok(refused["error"].clone())
    };
    let ask_first = refusal(&jwt, "ask").await?;
    all_refused(&jwt, "ACCOUNT_NOT_ALLOWED").await?;
    // To dismiss takes no account at all, so it does not send the assistant to ask for this one.
    let dismiss = json!({ "action": "dismiss", "account_id": mailbox, "items": [item] });
    let refused = env
        .tool_err(&jwt, "manage_connected_account", dismiss, "INVALID_INPUT")
        .await?;
    let says = json_str(&refused["error"], "message")?;
    assert!(says.contains("only accepts `items`"), "{says}");
    assert_eq!(
        account(&jwt).await?,
        json!({ "id": mailbox, "kind": "imap", "name": seen["name"], "access": "ask" })
    );
    let found = env.tool_ok(&jwt, find, json!({ "in": ["mail"] })).await?;
    let hint = json_str(&found["groups"][0], "error")?;
    assert!(hint.contains("`use_account`"), "{hint}");
    assert_eq!(ask_first["message"], hint);
    assert!(found.get("not_searched").is_none(), "{found}");
    // A search in myctx names the mailbox, and so does one for documents where the person has no Paperless.
    let slow = json!([{ "in": "mail", "speed": "slow", "accounts": [seen["name"]] }]);
    let found = env.tool_ok(&jwt, find, json!({})).await?;
    assert_eq!(found["not_searched"], slow, "{found}");
    assert!(found.get("not_connected").is_none(), "{found}");
    let scans = json!({ "in": ["connected_files"] });
    let scans = env.tool_ok(&jwt, find, scans).await?;
    assert_eq!(scans["groups"], json!([]));
    assert_eq!(scans["not_connected"], json!(["connected_files"]));
    assert_eq!(scans["not_searched"], slow, "{scans}");
    let paperless = alice
        .post_json(
            "/api/connected-accounts",
            paperless_payload(env, "Scans"),
            StatusCode::CREATED,
        )
        .await?;
    let paperless = json_str(&paperless["connected_account"], "id")?;
    let paperless = format!("/api/connected-accounts/{paperless}");
    alice
        .put_status(
            &format!("{paperless}/access"),
            json!({ "access": "ask" }),
            StatusCode::OK,
        )
        .await?;
    let found = env.tool_ok(&jwt, find, json!({})).await?;
    assert_eq!(json_arr(&found, "not_searched")?.len(), 2, "{found}");
    // Myctx does not know who sent a mail.
    env.tool_err(&jwt, find, json!({ "from": "shop" }), "INVALID_INPUT")
        .await?;
    alice.delete_json(&paperless, None, StatusCode::OK).await?;
    env.tool_ok(&jwt, "manage_connected_account", link.clone())
        .await?;
    let saved = env
        .search_records(&jwt, json!({ "kind": "document" }))
        .await?;
    let saved = json!({ "id": saved["records"][0]["id"] });
    env.tool_ok(&jwt, "get_record", saved).await?;

    // One click sets this assistant to Allow, and the page says what that means.
    let ask = json!({ "use_account": mailbox, "reason": "find the ticket" });
    let mut both = ask.clone();
    both["level"] = json!("read");
    env.tool_err(&jwt, manage, both, "INVALID_INPUT").await?;
    let unknown = json!({ "use_account": RecordUuid::now_v7(), "reason": "find the ticket" });
    env.tool_err(&jwt, manage, unknown, "NOT_FOUND").await?;
    let asked = env
        .tool_err(&jwt, manage, ask.clone(), "PERSON_REQUIRED")
        .await?;
    all_refused(&jwt, "ACCOUNT_NOT_ALLOWED").await?;
    let change = alice.answer_change(&asked, true).await?;
    let title = json_str(&change, "title")?;
    assert!(title.contains(json_str(&seen, "name")?), "{title}");
    let effects = change["effects"].to_string();
    [
        "read everything in this mailbox",
        "login codes",
        "move mails to the archive and back, and save drafts, only as far as",
        "until you change it",
    ]
    .into_iter()
    .for_each(|warning| assert!(effects.contains(warning), "{warning}: {change}"));
    env.tool_ok(&jwt, find, search.clone()).await?;
    let already = env
        .tool_err(&jwt, manage, ask.clone(), "INVALID_INPUT")
        .await?;
    assert_eq!(
        already["error"]["message"],
        "You can use this account already."
    );
    // Another assistant of the same person still has to ask, and after a no it cannot ask again.
    all_refused(&other, "ACCOUNT_NOT_ALLOWED").await?;
    let asked = env
        .tool_err(&other, manage, ask.clone(), "PERSON_REQUIRED")
        .await?;
    alice.answer_change(&asked, false).await?;
    env.tool_err(&other, manage, ask.clone(), "REQUEST_DENIED")
        .await?;

    // The page of the account lists both. A setting of its own wins over the one of the account.
    let shown = set_account("deny").await?["connected_account"].clone();
    let assistants = json_arr(&shown, "assistants")?;
    let agents = alice.get_json("/api/agents").await?;
    let id_of = |client: &str| {
        let agents = agents.as_array().into_iter().flatten();
        let mut found = agents.filter(|agent| agent["client"] == client);
        let agent = found.next().context("the assistant")?;
        anyhow::Ok(json_str(agent, "id")?.to_owned())
    };
    let own = |shown: &[Value], id: &str| {
        let mut found = shown.iter().filter(|assistant| assistant["id"] == id);
        found.next().map(|assistant| assistant["access"].clone())
    };
    let (app, second) = (id_of("app")?, id_of("other")?);
    assert_eq!(own(assistants, &app), Some(json!("allow")));
    assert_eq!(own(assistants, &second), Some(Value::Null));
    env.tool_ok(&jwt, find, search.clone()).await?;
    all_refused(&other, "ACCOUNT_NOT_ALLOWED").await?;
    assert_eq!(account(&jwt).await?["enabled"], true);
    assert_eq!(
        account(&other).await?,
        json!({ "id": mailbox, "kind": "imap", "name": seen["name"], "access": "deny" })
    );
    let denied = refusal(&other, "deny").await?;
    let cannot_ask = env
        .tool_err(&other, manage, ask.clone(), "ACCOUNT_NOT_ALLOWED")
        .await?;
    assert_eq!(cannot_ask["error"], denied);
    let group = env.tool_ok(&other, find, search.clone()).await?;
    assert_eq!(group["groups"][0]["error"], denied["message"]);
    assert!(json_str(&denied, "message")?.contains("cannot ask"));
    let set_app = async |access: Value| {
        let path = format!("{page}/assistants/{app}");
        let access = json!({ "access": access });
        alice.put_status(&path, access, StatusCode::OK).await
    };
    set_app(Value::Null).await?;
    all_refused(&jwt, "ACCOUNT_NOT_ALLOWED").await?;
    set_app(json!("allow")).await?;
    env.tool_ok(&jwt, find, search.clone()).await?;

    // Nobody else changes it.
    let bob = env.bob_web().await?;
    let allow = json!({ "access": "allow" });
    for path in [format!("{page}/access"), format!("{page}/assistants/{app}")] {
        bob.put_status(&path, allow.clone(), StatusCode::NOT_FOUND)
            .await?;
    }

    // A selection hides all accounts, also with a sign-in that allows less, because another one would not help.
    let path = format!("/api/agents/{app}");
    let limit = async |mut limits: Value| {
        limits["revision"] = alice.get_json(&path).await?["revision"].clone();
        limits["level"] = json!("edit");
        alice.put_status(&path, limits, StatusCode::OK).await
    };
    limit(json!({ "selected": true, "records": [], "circles": [] })).await?;
    all_refused(&jwt, "WRITE_ACCESS_DENIED").await?;
    all_refused(&sign_in("app", "context:read")?, "WRITE_ACCESS_DENIED").await?;
    env.tool_err(
        &jwt,
        "manage_connected_account",
        link,
        "WRITE_ACCESS_DENIED",
    )
    .await?;
    env.tool_err(&jwt, manage, ask.clone(), "WRITE_ACCESS_DENIED")
        .await?;
    assert_eq!(account(&jwt).await?, Value::Null);
    // It can still search in myctx, and hears nothing about the mailbox there or in `orient`.
    let found = env.tool_ok(&jwt, find, json!({})).await?;
    assert_eq!(found["groups"][0]["in"], "myctx");
    assert!(found.get("not_searched").is_none(), "{found}");
    let start = env.tool_ok(&jwt, "orient", json!({})).await?;
    let only_myctx = json!([{ "in": "myctx", "speed": "fast" }]);
    assert_eq!(start["search_in"], only_myctx);
    // Without it the settings count again, and the page of the request says so.
    let all = json!({ "selected_only": false, "reason": "find the ticket" });
    let asked = env.tool_err(&jwt, manage, all, "PERSON_REQUIRED").await?;
    let change = alice.answer_change(&asked, true).await?;
    let effects = change["effects"].to_string();
    assert!(effects.contains("accounts count again"), "{change}");
    env.tool_ok(&jwt, find, search.clone()).await?;

    // The sign-in still counts.
    let reads = sign_in("app", "context:read vault:read")?;
    env.tool_ok(&reads, find, search.clone()).await?;
    let (looks, changes) = calls.split_at(1);
    for (tool, args) in looks {
        env.tool_ok(&reads, tool, args.clone()).await?;
    }
    for (tool, args) in changes {
        env.tool_err(&reads, tool, args.clone(), "INSUFFICIENT_SCOPE")
            .await?;
    }
    // Nobody knows which app would read the mail.
    let unknown = sign_in("", FULL_MCP_SCOPES)?;
    all_refused(&unknown, "WRITE_ACCESS_DENIED").await?;
    env.tool_err(&unknown, manage, ask.clone(), "WRITE_ACCESS_DENIED")
        .await?;
    // A server without connected accounts has nothing to ask for.
    let refused = env
        .tool_on_replica(env.config.clone(), &jwt, manage, ask)
        .await?;
    assert_eq!(refused["error"]["code"], "INVALID_INPUT");
    Ok(())
}

/// The server has a short time limit here, and takes a sign-in that may only read files.
pub async fn a_search_in_many_accounts(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let mut config = (*env.config).clone();
    config.server.mcp_request_timeout = RequestTimeout::try_new(Duration::from_secs(3))?;
    config.auth.external_as.required_scopes = vec![ExternalScope::try_new("vault:read")?];
    let config = Arc::new(config);
    let search = async |jwt: &str, inputs: Value| {
        env.tool_with_accounts(config.clone(), jwt, "search", inputs)
            .await
    };
    let connect = async |name: &str, host: &str| -> Result<String> {
        let mut mailbox = mail_payload(name, "super-secret-app-pw", "manual");
        mailbox["system"]["imap"]["settings"]["host"] = json!(host);
        let created = alice
            .post_json("/api/connected-accounts", mailbox, StatusCode::CREATED)
            .await?;
        Ok(json_str(&created["connected_account"], "id")?.to_owned())
    };
    for number in 1..=14 {
        connect(&format!("Mail {number:02}"), "imap.gmail.com").await?;
    }
    // They are asked by name, so this one has to wait for others.
    let slow = connect("Slow", SLOW_MAIL_SERVER).await?;

    // The slow one costs only its own part. 30 hits are for myctx, so each of the 15 mailboxes gives two.
    let both = json!({ "in": ["myctx", "mail"], "query": "weekly", "limit": 30 });
    let found = search(&jwt, both).await?;
    let groups = json_arr(&found, "groups")?;
    let seen: Vec<_> = groups
        .iter()
        .map(|group| {
            let hits = group["hits"].as_array().map(Vec::len);
            (
                group["state"].as_str(),
                hits,
                group["next_cursor"].is_string(),
            )
        })
        .collect();
    let mut expected = vec![(Some("ok"), Some(2), true); 16];
    expected[0] = (Some("ok"), Some(0), false);
    expected[15] = (Some("timed_out"), Some(0), false);
    assert_eq!(seen, expected, "{found}");
    assert_eq!(groups[15]["account_id"], json!(slow));
    assert!(json_str(&groups[15], "error")?.contains("Try it alone"));

    // The next page goes on after these two, although one mailbox alone could give more.
    let next = json!({
        "in": ["mail"], "query": "weekly", "limit": 30, "cursor": groups[1]["next_cursor"]
    });
    let next = search(&jwt, next).await?;
    assert_eq!(json_arr(&next, "groups")?.len(), 1, "{next}");
    assert_eq!(json_arr(&next["groups"][0], "hits")?.len(), 1, "{next}");
    assert_eq!(next["groups"][0]["hits"][0]["subject"], "Weekly 301");
    let alone = json!({ "account_id": slow, "query": "weekly" });
    let alone = search(&jwt, alone).await?;
    assert_eq!(alone["groups"][0]["state"], "timed_out", "{alone}");
    assert!(json_str(&alone["groups"][0], "error")?.contains("Try again later"));

    // An app that may only read files does not hear of the mailboxes.
    let files_only = env.mint_jwt_with_scopes("rauthy-sub-alice", "vault:read")?;
    let found = search(&files_only, json!({})).await?;
    assert_eq!(found["groups"][0]["state"], "ok", "{found}");
    assert!(found.get("not_searched").is_none(), "{found}");
    let named = json!({ "in": ["mail"] });
    let refused = search(&files_only, named).await?;
    assert_eq!(refused["error"]["code"], "INSUFFICIENT_SCOPE", "{refused}");
    Ok(())
}

/// Paging through a mailbox, choosing attachments and testing a connection.
pub async fn assistants_look_into_connected_accounts(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let connected_account = mail_connected_account(&alice, "manual").await?;
    let search = async |mut inputs: Value| {
        if inputs["account_id"].is_null() {
            inputs["in"] = json!(["mail"]);
        }
        let mut found = env.tool_ok(&jwt, "search", inputs).await?;
        anyhow::Ok(found["groups"][0].take())
    };
    let first = search(json!({ "query": "weekly", "limit": 2 })).await?;
    assert_eq!(json_arr(&first, "hits")?.len(), 2, "{first}");
    let cursor = json_str(&first, "next_cursor")?;
    let second = search(json!({ "query": "weekly", "limit": 2, "cursor": cursor })).await?;
    assert_eq!(json_arr(&second, "hits")?.len(), 1, "{second}");
    assert_eq!(second["hits"][0]["subject"], "Weekly 301", "{second}");
    assert!(second.get("next_cursor").is_none(), "{second}");
    // Together with myctx, only the group of the cursor goes on.
    let both = json!({ "in": ["mail", "myctx"], "query": "weekly", "cursor": cursor });
    let both = env.tool_ok(&jwt, "search", both).await?;
    assert_eq!(json_arr(&both, "groups")?.len(), 1, "{both}");
    assert_eq!(both["groups"][0], second);
    // It goes on only with the search that it came from.
    for wrong in [
        json!({ "in": ["mail"], "query": "daily", "limit": 2, "cursor": cursor }),
        json!({ "query": "weekly", "limit": 2, "cursor": cursor }),
        json!({ "in": ["connected_files"], "query": "weekly", "limit": 2, "cursor": cursor }),
        json!({ "in": ["mail"], "query": "weekly", "limit": 2, "cursor": "next" }),
    ] {
        env.tool_err(&jwt, "search", wrong, "INVALID_INPUT").await?;
    }
    for limit in [1, 30] {
        search(json!({ "query": "weekly", "limit": limit })).await?;
    }
    for wrong in [
        json!({ "limit": 0 }),
        json!({ "limit": 31 }),
        json!({ "in": ["mail"], "since": "2026-12-02", "before": "2026-12-02" }),
        json!({ "account_id": connected_account, "in": ["myctx", "mail"] }),
    ] {
        env.tool_err(&jwt, "search", wrong, "INVALID_INPUT").await?;
    }
    let same = json!({ "account_id": connected_account, "in": ["mail"], "query": "daily" });
    env.tool_ok(&jwt, "search", same).await?;
    // Somebody else hears about it what they hear about a connected account that does not exist.
    let bob = env.bob_jwt()?;
    let nowhere = "01950000-0000-7000-8000-00000000c404";
    let of_alice =
        search(json!({ "account_id": connected_account, "query": "weekly", "limit": 2 })).await?;
    let of_alice = json_str(&of_alice, "next_cursor")?;
    let mut wrong: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(of_alice)?)?;
    wrong["places"][0][1] = json!({ "page": "wrong" });
    let wrong = URL_SAFE_NO_PAD.encode(wrong.to_string());
    let mut answers = Vec::new();
    for id in [&*connected_account, nowhere] {
        for inside in [
            json!({ "folder": "INBOX", "uid": 202, "uidvalidity": 9001 }),
            json!({ "doc_id": 418 }),
            json!({ "wrong": true }),
        ] {
            let item = item(id, &inside);
            for (tool, args) in [
                ("get_connected_item", json!({ "item": item })),
                (
                    "import_connected_items",
                    json!({ "items": [item], "reason": "test" }),
                ),
                (
                    "manage_connected_account",
                    json!({ "action": "dismiss", "items": [item] }),
                ),
                (
                    "manage_connected_account",
                    json!({ "action": "undismiss", "items": [item] }),
                ),
            ] {
                answers.push(env.tool_err(&bob, tool, args, "NOT_FOUND").await?);
            }
        }
    }
    let (theirs, unknown) = answers.split_at(answers.len() / 2);
    assert_eq!(theirs, unknown);
    for cursor in [of_alice, &wrong] {
        let args = json!({ "account_id": connected_account, "query": "weekly", "limit": 2, "cursor": cursor });
        env.tool_err(&bob, "search", args, "NOT_FOUND").await?;
    }
    let args = json!({ "in": ["mail"], "query": "weekly", "limit": 2, "cursor": cursor });
    env.tool_err(&bob, "search", args, "INVALID_INPUT").await?;
    // The filter applies to one page, so an empty page does not mean that there is nothing more.
    let empty = search(json!({ "query": "weekly", "limit": 2, "status": "imported" })).await?;
    assert_eq!(empty["hits"], json!([]));
    assert!(empty["next_cursor"].is_string(), "{empty}");

    let read = json!({ "item": mail(&connected_account, 202) });
    let shown = env.tool_ok(&jwt, "get_connected_item", read).await?;
    assert_eq!(shown["attachments"][0]["index"], 0);
    let import = |uid: u32, indices: Value| json!({ "items": [mail(&connected_account, uid)], "attachment_indices": indices, "reason": "test" });
    let mut without = import(202, json!([0]));
    without["save_files"] = json!(false);
    let thread = json!({
        "items": mails(&connected_account, &[202, 203]), "attachment_indices": [0], "reason": "test"
    });
    for wrong in [without, thread] {
        env.tool_err(&jwt, "import_connected_items", wrong, "INVALID_INPUT")
            .await?;
    }
    let of_console = |indices: Value| json!({ "items": [mail(&connected_account, 101)], "save_files": false, "attachment_indices": indices });
    let refused = alice
        .post_json(IMPORT, of_console(json!([0])), StatusCode::BAD_REQUEST)
        .await?;
    let message = json_str(&refused["error"], "message")?;
    assert!(message.contains("`save_files: false`"), "{message}");
    // The console sends this if the person chose none of the files.
    let imported = alice
        .post_json(IMPORT, of_console(json!([])), StatusCode::OK)
        .await?;
    assert_eq!(imported["outcome"], "created");
    assert_eq!(imported["file_ids"], json!([]));
    // Use a different mail with a PDF so the assistant has to create its own copy.
    let mut none = import(208, json!([]));
    none["save_files"] = json!(false);
    let imported = env.tool_ok(&jwt, "import_connected_items", none).await?;
    assert_eq!(imported["outcome"], "created");
    assert_eq!(imported["file_ids"], json!([]));
    let imported = env
        .tool_ok(&jwt, "import_connected_items", import(202, json!([])))
        .await?;
    assert_eq!(imported["outcome"], "created");
    assert_eq!(imported["file_ids"], json!([]));

    // One of two attachments. A number that the email does not have imports nothing.
    let some = |index: usize| import(207, json!([index]));
    env.tool_err(&jwt, "import_connected_items", some(2), "INVALID_INPUT")
        .await?;
    let imported = env.tool_ok(&jwt, "import_connected_items", some(1)).await?;
    assert_eq!(imported["outcome"], "created", "{imported}");
    let file = attached(&alice, &imported["id"]).await?;
    assert_eq!(imported["file_ids"], json!([file["id"]]));
    assert_eq!(file["title"], "plan.pdf");

    let start = env.tool_ok(&jwt, "orient", json!({})).await?;
    assert_eq!(
        start["connected_accounts"][0]["folders"],
        json!(["INBOX"]),
        "{start}"
    );
    let test = json!({ "action": "test", "account_id": connected_account });
    let tested = env
        .tool_ok(&jwt, "manage_connected_account", test.clone())
        .await?;
    assert_eq!(tested["folders"], json!(["INBOX", "School"]), "{tested}");
    let mut wrong = test.clone();
    wrong["name"] = json!("Mail");
    env.tool_err(&jwt, "manage_connected_account", wrong, "INVALID_INPUT")
        .await?;
    env.tool_err(
        &env.bob_jwt()?,
        "manage_connected_account",
        test,
        "NOT_FOUND",
    )
    .await?;
    let wrong = mail_payload("Old password", "horse-battery", "manual");
    let wrong = alice
        .post_json("/api/connected-accounts", wrong, StatusCode::CREATED)
        .await?;
    let id = &wrong["connected_account"]["id"];
    // The other mailbox still has its hits.
    let found = json!({ "in": ["mail"], "query": "weekly" });
    let found = env.tool_ok(&jwt, "search", found).await?;
    json_arr(&found, "groups")?
        .iter()
        .try_for_each(|group| -> Result<()> {
            let failed = group["account_id"] == *id;
            assert_eq!(
                group["state"],
                if failed { "failed" } else { "ok" },
                "{found}"
            );
            assert_eq!(group["error"].is_string(), failed, "{found}");
            assert_eq!(json_arr(group, "hits")?.is_empty(), failed, "{found}");
            Ok(())
        })?;
    // A cursor goes on with its own mailbox and asks no other.
    let next = json!({ "in": ["mail"], "query": "weekly", "cursor": cursor });
    let next = env.tool_ok(&jwt, "search", next).await?;
    assert_eq!(next["groups"], json!([second]));
    let test = json!({ "action": "test", "account_id": id });
    let refused = env
        .tool_err(
            &jwt,
            "manage_connected_account",
            test,
            "CONNECTED_ACCOUNT_FAILED",
        )
        .await?
        .to_string();
    let short = "Authentication failed. Check mailbox credentials in Settings.";
    assert!(
        refused.contains(short) && !refused.contains("LOGIN"),
        "{refused}"
    );
    Ok(())
}

/// What is sensitive or in the trash counts for all mails of the thread, also for one without its text.
pub async fn a_whole_thread(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let mailbox = mail_connected_account(&alice, "manual").await?;
    let read = "get_connected_item";
    let thread = |uid: u32| json!({ "item": mail(&mailbox, uid), "thread": true });

    let whole = env.tool_ok(&jwt, read, thread(203)).await?;
    let messages = json_arr(&whole, "messages")?;
    let texts: Vec<_> = messages.iter().map(|one| &one["text"]).collect();
    let expected = [
        "Your Form I-485 receipt notice is attached.",
        "Confirming receipt saved to family records.",
        "REPLY-204",
        "PRIVATE-REPLY-205",
        "PRIVATE-REPLY-206",
    ];
    assert_eq!(texts, expected);
    let first = &messages[0];
    assert_eq!(first["attachments"][0]["filename"], "receipt-i485.pdf");
    assert_eq!(
        (&first["folder"], &first["import_status"]),
        (&json!("INBOX"), &json!("new"))
    );
    // 208 is too big.
    let without_text = json_arr(&whole, "without_text")?;
    assert_eq!(without_text.len(), 1);
    assert_eq!(without_text[0]["from"], "Lee <lee@law.example>");
    assert!(without_text[0].get("text").is_none());
    assert_eq!(whole["complete"], false);
    let alone = env.tool_ok(&jwt, read, thread(207)).await?;
    assert_eq!(
        (json_arr(&alone, "messages")?.len(), &alone["complete"]),
        (1, &json!(true))
    );

    // The texts share the limit, and the short one stays whole.
    let short = json!({ "item": mail(&mailbox, 203), "thread": true, "max_text_chars": 100 });
    let short = env.tool_ok(&jwt, read, short).await?;
    let short = json_arr(&short, "messages")?;
    let lengths = short
        .iter()
        .map(|one| one["text"].as_str().map_or(0, str::len));
    assert_eq!(lengths.sum::<usize>(), 100);
    assert_eq!(
        (&short[2]["text"], &short[2]["text_truncated"]),
        (&json!("REPLY-204"), &json!(false))
    );
    assert_eq!(short[0]["text_truncated"], true);

    // The mail that the assistant asks for is never the one that is saved.
    let one = json!({ "item": mail(&mailbox, 203) });
    for uid in [205, 208] {
        let import = json!({ "items": [mail(&mailbox, uid)], "reason": "test" });
        let saved = env.tool_ok(&jwt, "import_connected_items", import).await?;
        let id = json_str(&saved, "id")?;
        env.tool_ok(&jwt, read, thread(203)).await?;

        alice.set_sensitive(id, true).await?;
        env.tool_ok(&jwt, read, one.clone()).await?;
        let refused = env
            .tool_err(&jwt, read, thread(203), "APPROVAL_REQUIRED")
            .await?
            .to_string();
        assert!(
            refused.contains(id) && !refused.contains("REPLY"),
            "{refused}"
        );
        let ask = json!({ "read_ids": [id], "reason": "read the thread" });
        let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
        alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
        env.tool_ok(&jwt, read, thread(203)).await?;
        alice.set_sensitive(id, false).await?;

        delete(&alice, &record(&alice, &json!(id)).await?).await?;
        env.tool_ok(&jwt, read, one.clone()).await?;
        let missing = env
            .tool_err(
                &jwt,
                read,
                json!({ "item": mail(&mailbox, 299) }),
                "NOT_FOUND",
            )
            .await?;
        let deleted = env.tool_err(&jwt, read, thread(203), "NOT_FOUND").await?;
        assert_eq!(deleted, missing);
        let restore = format!("/api/trash/{id}/restore");
        alice.post_json(&restore, json!({}), StatusCode::OK).await?;
    }

    let scans = paperless_payload(env, "Scans");
    let scans = alice
        .post_json("/api/connected-accounts", scans, StatusCode::CREATED)
        .await?;
    let scan = lease(json_str(&scans["connected_account"], "id")?);
    let scan = json!({ "item": scan, "thread": true });
    env.tool_err(&jwt, read, scan, "INVALID_INPUT").await?;
    env.tool_err(&env.bob_jwt()?, read, thread(203), "NOT_FOUND")
        .await?;
    Ok(())
}

/// And not only when the assistant asks.
pub async fn settings_count_when_the_mailbox_answers(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let mut payload = mail_payload("Waits", "super-secret-app-pw", "manual");
    payload["system"]["imap"]["settings"]["host"] = json!(WAITING_MAIL_SERVER);
    let created = alice
        .post_json("/api/connected-accounts", payload, StatusCode::CREATED)
        .await?;
    let mailbox = json_str(&created["connected_account"], "id")?;
    let page = format!("/api/connected-accounts/{mailbox}/access");
    let set = async |access: &str| {
        alice
            .put_status(&page, json!({ "access": access }), StatusCode::OK)
            .await
    };
    let import = json!({ "items": [mail(mailbox, 202)], "reason": "test" });
    let saved = env.tool_ok(&jwt, "import_connected_items", import).await?;
    let id = json_str(&saved, "id")?;

    let read = "get_connected_item";
    let one = json!({ "item": mail(mailbox, 202) });
    let thread = json!({ "item": mail(mailbox, 203), "thread": true });
    let missing = json!({ "item": mail(mailbox, 299) });
    let missing = env.tool_err(&jwt, read, missing, "NOT_FOUND").await?;
    for in_trash in [false, true] {
        match in_trash {
            false => alice.set_sensitive(id, true).await?,
            true => delete(&alice, &record(&alice, &json!(id)).await?).await?,
        };
        for access in ["deny", "ask"] {
            for call in [&one, &thread] {
                MAIL_WAITS.store(true, Ordering::Relaxed);
                let (refused, changed) =
                    tokio::join!(env.tool_err(&jwt, read, call.clone(), "NOT_FOUND"), async {
                        WAITING_MAIL.0.notified().await;
                        let changed = set(access).await;
                        WAITING_MAIL.1.notify_one();
                        changed
                    });
                changed?;
                assert_eq!(refused?, missing, "{access} {call}");
                set("allow").await?;
            }
            let archive =
                json!({ "action": "archive", "items": [mail(mailbox, 203)], "reason": "test" });
            MAIL_WAITS.store(true, Ordering::Relaxed);
            let (refused, changed) = tokio::join!(
                env.tool_err(&jwt, "manage_mail", archive, "NOT_FOUND"),
                async {
                    WAITING_MAIL.0.notified().await;
                    let changed = set(access).await;
                    WAITING_MAIL.1.notify_one();
                    changed
                }
            );
            changed?;
            refused?;
            set("allow").await?;
            let list = json!({ "account_id": mailbox });
            MAIL_WAITS.store(true, Ordering::Relaxed);
            let (found, changed) = tokio::join!(env.tool_ok(&jwt, "search", list), async {
                WAITING_MAIL.0.notified().await;
                let changed = set(access).await;
                WAITING_MAIL.1.notify_one();
                changed
            });
            changed?;
            let found = found?.to_string();
            assert!(!found.contains("I-485"), "{access}: {found}");
            set("allow").await?;
        }
    }
    let changes: i64 = sqlx::query_scalar("SELECT count(*) FROM ingest.mail_changes")
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(changes, 0);
    Ok(())
}

/// The approval for a sensitive record also counts for the mail or Paperless document that it came from.
pub async fn originals_of_sensitive_records(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let mailbox = mail_connected_account(&alice, "manual").await?;
    let paperless = paperless_payload(env, "Scans");
    let paperless = alice
        .post_json("/api/connected-accounts", paperless, StatusCode::CREATED)
        .await?;
    let paperless = json_str(&paperless["connected_account"], "id")?;
    let email = |uid: u32| json!({ "item": mail(&mailbox, uid) });
    let import = |item: Value| json!({ "items": [item["item"]], "reason": "test" });
    let lease = json!({ "item": lease(paperless) });
    let preview = "get_connected_item";
    let save = "import_connected_items";

    // While nothing is saved as sensitive, nobody asks.
    env.tool_ok(&jwt, preview, email(202)).await?;
    let scan = env.tool_ok(&jwt, save, import(lease.clone())).await?;
    env.tool_ok(&jwt, preview, lease.clone()).await?;
    let thread = json!({ "items": mails(&mailbox, &[202, 203, 206]) });
    let thread = alice.post_json(IMPORT, thread, StatusCode::OK).await?;
    env.tool_ok(&jwt, preview, email(203)).await?;
    // Only its file is sensitive. The text of a mail stays open, but an import could bring the file back.
    let receipt = attached(&alice, &thread["document_id"]).await?;
    let receipt = json_str(&receipt, "id")?;
    alice.set_sensitive(receipt, true).await?;
    env.tool_ok(&jwt, preview, email(206)).await?;
    let refused = env
        .tool_err(&jwt, save, import(email(206)), "APPROVAL_REQUIRED")
        .await?;
    assert!(refused.to_string().contains(receipt), "{refused}");
    // Also while the file is in the trash.
    delete(&alice, &record(&alice, &json!(receipt)).await?).await?;
    let missing = env.tool_err(&jwt, preview, email(299), "NOT_FOUND").await?;
    let deleted = env
        .tool_err(&jwt, save, import(email(206)), "NOT_FOUND")
        .await?;
    assert_eq!(deleted, missing);
    alice
        .post_json(
            &format!("/api/trash/{receipt}/restore"),
            json!({}),
            StatusCode::OK,
        )
        .await?;
    alice.set_sensitive(receipt, false).await?;

    let thread = json_str(&thread, "document_id")?;
    let scan = json_str(&scan, "id")?;
    // The text does not say any more which messages it has. The last one, 206, still counts.
    let mut edit = env.begin_user_tx(env.alice_id).await?;
    let set_body = "SELECT context.save_record(id, revision, starts_on, ends_on, p_body => $2)
                FROM context.active_documents WHERE id = $1::uuid";
    sqlx::query(set_body)
        .bind(thread)
        .bind("A note")
        .execute(&mut *edit)
        .await?;
    edit.commit().await?;
    alice.set_sensitive(thread, true).await?;
    alice.set_sensitive(scan, true).await?;
    // Also for a later reply, which is not in the document yet, and for 206, which does not name the first message.
    for (tool, item, record) in [
        (preview, email(206), thread),
        (save, import(email(206)), thread),
        (preview, email(202), thread),
        (preview, email(204), thread),
        (save, import(email(202)), thread),
        (save, import(email(204)), thread),
        (preview, lease.clone(), scan),
    ] {
        let refused = env.tool_err(&jwt, tool, item, "APPROVAL_REQUIRED").await?;
        assert!(refused.to_string().contains(record), "{refused}");
    }

    // An import reads nothing if the record itself is archived, so nobody has to ask. The original still needs an approval.
    let manage = async |action: &str| {
        let call = json!({ "ids": [thread, scan], "action": action, "reason": "test" });
        env.tool_ok(&jwt, "manage_record", call).await
    };
    manage("archive").await?;
    let conversation = json!({ "items": mails(&mailbox, &[202, 203, 206]), "reason": "test" });
    for (item, record) in [(conversation, thread), (import(lease.clone()), scan)] {
        let skipped = env.tool_ok(&jwt, save, item).await?;
        assert_eq!(skipped["outcome"], "archived_skip", "{skipped}");
        assert_eq!(skipped["id"], record);
    }
    // One message of the conversation would become a record of its own.
    for (tool, item) in [
        (save, import(email(202))),
        (preview, email(202)),
        (preview, lease.clone()),
    ] {
        env.tool_err(&jwt, tool, item, "APPROVAL_REQUIRED").await?;
    }
    manage("restore").await?;

    // The person can let the assistant move the records. Their originals stay closed.
    for (id, original) in [(thread, email(202)), (scan, lease.clone())] {
        let into = json!({ "ids": [id], "action": "move", "space": "family", "reason": "test" });
        let out = json!({ "ids": [id], "action": "unshare", "circle": "family", "reason": "test" });
        let space = async || {
            env.tool_err(&jwt, preview, original.clone(), "APPROVAL_REQUIRED")
                .await?;
            anyhow::Ok(record(&alice, &json!(id)).await?["space"].clone())
        };
        let asked = env
            .tool_err(&jwt, "manage_record_access", into, "PERSON_REQUIRED")
            .await?;
        alice.answer_change(&asked, true).await?;
        assert_eq!(space().await?, "family");
        env.tool_ok(&jwt, "manage_record_access", out).await?;
        assert_eq!(space().await?, json!(env.alice_role));
    }

    let ask = json!({ "read_ids": [thread, scan], "reason": "compare" });
    let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    env.tool_ok(&jwt, preview, email(202)).await?;
    env.tool_ok(&jwt, preview, lease.clone()).await?;
    // Each read is logged, as if the assistant had opened the record.
    for record in [thread, scan] {
        let reads = alice
            .get_json(&format!("/api/content/records/{record}/reads"))
            .await?;
        let by_assistant = reads
            .as_array()
            .context("reads")?
            .iter()
            .filter(|read| read["reader"]["agent"].is_string());
        assert_eq!(by_assistant.count(), 1, "{reads}");
    }

    // For a Paperless document the text is in the file, which can be the only sensitive part.
    alice.set_sensitive(scan, false).await?;
    let file = attached(&alice, &json!(scan)).await?;
    let file = json_str(&file, "id")?;
    alice.set_sensitive(file, true).await?;
    let refused = env
        .tool_err(&jwt, preview, lease.clone(), "APPROVAL_REQUIRED")
        .await?;
    assert!(refused.to_string().contains(file), "{refused}");
    // It moves the ordinary document without asking, and the file still protects the original.
    let into = json!({ "ids": [scan], "action": "move", "space": "family", "reason": "test" });
    env.tool_ok(&jwt, "manage_record_access", into).await?;
    env.tool_err(&jwt, preview, lease.clone(), "APPROVAL_REQUIRED")
        .await?;
    // It may detach the file and take the import key away, but the server still knows where both came from.
    let detach = json!({ "action": "unlink", "from_id": scan, "to_id": file, "relation": "attachment", "reason": "test" });
    env.tool_ok(&jwt, "manage_record_links", detach.clone())
        .await?;
    let revision = &record(&alice, &json!(scan)).await?["revision"];
    let clear = json!({ "id": scan, "expected_revision": revision, "clear_fields": ["external_key"], "reason": "test" });
    env.tool_ok(&jwt, "save_record", clear).await?;
    let refused = env
        .tool_err(&jwt, preview, lease.clone(), "APPROVAL_REQUIRED")
        .await?;
    assert!(refused.to_string().contains(file), "{refused}");
    // From a sensitive document only with an approval to edit it.
    let attach = json!({ "to_id": file, "relation": "attachment" });
    alice
        .post_json(
            &format!("/api/content/records/{scan}/links"),
            attach,
            StatusCode::OK,
        )
        .await?;
    alice.set_sensitive(scan, true).await?;
    env.tool_err(
        &jwt,
        "manage_record_links",
        detach.clone(),
        "APPROVAL_REQUIRED",
    )
    .await?;
    let ask = json!({ "edit_ids": [scan], "reason": "detach the scan" });
    let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    // The approval goes on while the document is archived, but its links stay as they are until it is restored.
    for (action, code) in [("archive", Some("RECORD_ARCHIVED")), ("restore", None)] {
        let call = json!({ "ids": [scan], "action": action, "reason": "test" });
        env.tool_ok(&jwt, "manage_record", call).await?;
        let detach = detach.clone();
        match code {
            Some(code) => {
                env.tool_err(&jwt, "manage_record_links", detach, code)
                    .await?
            }
            None => env.tool_ok(&jwt, "manage_record_links", detach).await?,
        };
    }
    let document = record(&alice, &json!(scan)).await?;
    assert_eq!(document["files"], json!([]));
    // An archived file protects the original too, and the person can let the assistant read both.
    let revision = record(&alice, &json!(file)).await?["revision"].clone();
    let seen = shown([(file, revision)], json!({}));
    alice
        .post_json("/api/content/records/archive", seen, StatusCode::OK)
        .await?;
    env.tool_err(&jwt, preview, lease.clone(), "APPROVAL_REQUIRED")
        .await?;
    let ask = json!({ "read_ids": [file], "reason": "test" });
    let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    env.tool_ok(&jwt, preview, lease.clone()).await?;
    env.tool_ok(&jwt, "get_record", json!({ "id": file }))
        .await?;
    // While it is in the trash, the assistant hears the same as for a scan that is not there.
    let archived = format!("/api/content/records/{file}");
    delete(&alice, &alice.get_json(&archived).await?).await?;
    let other = json!({ "item": item(paperless, &json!({ "doc_id": 999 })) });
    let missing = env.tool_err(&jwt, preview, other, "NOT_FOUND").await?;
    let deleted = env.tool_err(&jwt, preview, lease, "NOT_FOUND").await?;
    assert_eq!(deleted, missing);

    // A sync runs for the person, also if an assistant starts it. It leaves the mail alone.
    let trip = json!({ "items": mails(&mailbox, &[101]) });
    let trip = alice.post_json(IMPORT, trip, StatusCode::OK).await?;
    alice
        .set_sensitive(json_str(&trip, "document_id")?, true)
        .await?;
    sync_by_itself(&alice, &mailbox).await?;
    let done = env.sync_engine.sync_due_connected_accounts().await?;
    assert_eq!(done.iter().map(|o| o.fetched_messages).sum::<u32>(), 1);
    assert_eq!(done.iter().map(|o| o.imported_documents).sum::<u32>(), 0);

    // In the trash it is still closed, until the person deletes it for good.
    delete(&alice, &record(&alice, &json!(thread)).await?).await?;
    // A later reply names only another message of the conversation.
    for (tool, item) in [
        (preview, email(202)),
        (save, import(email(203))),
        (preview, email(206)),
        (save, import(email(206))),
    ] {
        env.tool_err(&jwt, tool, item, "NOT_FOUND").await?;
    }
    // Also if the person imported a reply meanwhile, which got the same key.
    let reply = json!({ "items": mails(&mailbox, &[204, 205]) });
    let reply = alice.post_json(IMPORT, reply, StatusCode::OK).await?;
    let whole = json!({ "items": mails(&mailbox, &[202, 203, 204]), "reason": "test" });
    env.tool_err(&jwt, save, whole, "NOT_FOUND").await?;
    let reply = record(&alice, &reply["document_id"]).await?;
    delete(&alice, &reply).await?;
    for deleted in [json!({ "id": thread }), reply] {
        delete_now(&alice, &deleted).await?;
    }
    // Until the clean-up, also a mail that does not name its conversation stays hidden.
    for uid in [202, 206] {
        env.tool_err(&jwt, preview, email(uid), "NOT_FOUND").await?;
    }
    assert_eq!(clean_up(env).await?, 2);

    // A message saved on its own counts in a conversation too.
    let single = env.tool_ok(&jwt, save, import(email(203))).await?;
    let single = json_str(&single, "id")?;
    alice.set_sensitive(single, true).await?;
    let both = json!({ "items": mails(&mailbox, &[202, 203]), "reason": "test" });
    let refused = env.tool_err(&jwt, save, both, "APPROVAL_REQUIRED").await?;
    assert!(refused.to_string().contains(single), "{refused}");
    env.tool_ok(&jwt, preview, email(202)).await?;
    Ok(())
}

/// For an assistant, what is in the trash was never in the mailbox or in Paperless. A person still sees it there.
pub async fn items_of_deleted_records(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let mailbox = mail_connected_account(&alice, "manual").await?;
    let paperless = paperless_payload(env, "Scans");
    let paperless = alice
        .post_json("/api/connected-accounts", paperless, StatusCode::CREATED)
        .await?;
    let paperless = json_str(&paperless["connected_account"], "id")?;
    let (receipt, scan) = (mail(&mailbox, 202), lease(paperless));
    let hide = |item: &str| json!({ "action": "dismiss", "items": [item] });
    let import = |items: &[&str]| json!({ "items": items, "reason": "test" });
    // The two items that the mailbox and Paperless list without a search.
    let listed = async |status: &str| -> Result<Vec<Value>> {
        let both = json!({ "in": ["mail", "connected_files"], "status": status });
        let found = env.tool_ok(&jwt, "search", both).await?;
        let mut places = Vec::new();
        json_arr(&found, "groups")?
            .iter()
            .try_for_each(|group| -> Result<()> {
                assert_eq!(group["state"], "ok", "{found}");
                places.extend(json_arr(group, "hits")?.iter().map(|_| group["in"].clone()));
                Ok(())
            })?;
        Ok(places)
    };
    let saved = async |item: &str| -> Result<Value> {
        let done = alice
            .post_json(IMPORT, json!({ "items": [item] }), StatusCode::OK)
            .await?;
        record(&alice, &done["document_id"]).await
    };
    let restore = async |record: &Value| -> Result<()> {
        let url = format!("/api/trash/{}/restore", json_str(record, "id")?);
        alice.post_json(&url, json!({}), StatusCode::OK).await?;
        Ok(())
    };
    let unknown = env
        .tool_err(
            &jwt,
            "get_connected_item",
            json!({ "item": mail(&mailbox, 999) }),
            "NOT_FOUND",
        )
        .await?;
    let never_there = async |item: &str| -> Result<()> {
        // Another error would say how many attachments the mail has.
        let no_such_file = json!({ "items": [item], "attachment_indices": [99], "reason": "test" });
        for (tool, args) in [
            ("get_connected_item", json!({ "item": item })),
            ("import_connected_items", import(&[item])),
            ("import_connected_items", no_such_file),
        ] {
            let refused = env.tool_err(&jwt, tool, args, "NOT_FOUND").await?;
            assert_eq!(refused, unknown, "{tool}");
        }
        Ok(())
    };
    // To hide an item that a list named, the server does not look for it. So it answers the same for one in the trash
    // and for one that is gone.
    let same_as_gone = async |item: &str, gone: &str| -> Result<()> {
        for (action, status) in [("dismiss", "dismissed"), ("undismiss", "new")] {
            for item in [item, gone] {
                let args = json!({ "action": action, "items": [item] });
                let done = env.tool_ok(&jwt, "manage_connected_account", args).await?;
                assert_eq!(done["import_statuses"], json!([status]), "{done}");
            }
        }
        Ok(())
    };
    let gone = item(
        &mailbox,
        &json!({
            "folder": "INBOX", "uid": 999, "uidvalidity": 9001, "hash": "0".repeat(24)
        }),
    );
    let all = json!({ "account_id": mailbox });
    let all = env.tool_ok(&jwt, "search", all).await?;
    let named = json_str(&all["groups"][0]["hits"][0], "item")?;
    assert_eq!(listed("all").await?.len(), 2);

    let document = saved(&receipt).await?;
    assert_eq!(listed("imported").await?, ["mail"]);
    delete(&alice, &document).await?;
    assert_eq!(listed("all").await?, ["connected_files"]);
    assert_eq!(listed("dismissed").await?, [""; 0]);
    never_there(&receipt).await?;
    env.tool_err(
        &jwt,
        "manage_connected_account",
        hide(&receipt),
        "NOT_FOUND",
    )
    .await?;
    same_as_gone(named, &gone).await?;
    // Also as one mail of a conversation, and then nothing is imported.
    let refused = env
        .tool_err(
            &jwt,
            "import_connected_items",
            import(&[&receipt, &mail(&mailbox, 203)]),
            "NOT_FOUND",
        )
        .await?;
    assert_eq!(refused, unknown);
    // The person sees the mail as dismissed and can import it again.
    let feed = alice
        .post_json(
            "/api/connected-accounts/items/search",
            json!({ "connected_account_id": mailbox }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(feed["messages"][0]["import_status"], "dismissed", "{feed}");
    alice
        .post_json(
            "/api/connected-accounts/items/preview",
            json!({ "item": receipt }),
            StatusCode::OK,
        )
        .await?;
    restore(&document).await?;
    assert_eq!(listed("imported").await?, ["mail"]);

    // Only the file of the document from Paperless is in the trash.
    let document = saved(&scan).await?;
    let file = attached(&alice, &document["id"]).await?;
    delete(&alice, &file).await?;
    assert_eq!(listed("all").await?, ["mail"]);
    never_there(&scan).await?;
    let gone = item(paperless, &json!({ "doc_id": 999 }));
    same_as_gone(&scan, &gone).await?;
    restore(&file).await?;
    delete(&alice, &document).await?;
    same_as_gone(&scan, &gone).await?;
    restore(&document).await?;
    assert_eq!(listed("imported").await?.len(), 2);

    // Deleted for good, it is dismissed as soon as nothing is left of the record. Then an assistant can import it again.
    let document = saved(&receipt).await?;
    delete(&alice, &document).await?;
    delete_now(&alice, &document).await?;
    never_there(&receipt).await?;
    assert_eq!(clean_up(env).await?, 1);
    assert_eq!(listed("dismissed").await?, ["mail"]);
    env.tool_ok(&jwt, "import_connected_items", import(&[&receipt]))
        .await?;
    assert_eq!(listed("imported").await?.len(), 2);

    // A deleted conversation. The mailbox lists only one of its mails. A later reply is new, but nothing that was in it.
    let document = saved(&receipt).await?;
    delete(&alice, &document).await?;
    let both = json!({ "items": mails(&mailbox, &[202, 203]) });
    let both = alice.post_json(IMPORT, both, StatusCode::OK).await?;
    assert_eq!(listed("imported").await?.len(), 2);
    let conversation = record(&alice, &both["document_id"]).await?;
    delete(&alice, &conversation).await?;
    assert_eq!(listed("all").await?, ["connected_files"]);
    never_there(&mail(&mailbox, 203)).await?;
    let reply = json!({ "item": mail(&mailbox, 204) });
    env.tool_ok(&jwt, "get_connected_item", reply).await?;
    let shown = alice
        .post_json(
            "/api/connected-accounts/items/preview",
            json!({ "item": mail(&mailbox, 203) }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(shown["import_status"], "dismissed", "{shown}");
    // The person imports one of its mails again, and the assistant sees that one.
    saved(&receipt).await?;
    assert_eq!(listed("imported").await?.len(), 2);
    env.tool_ok(&jwt, "get_connected_item", json!({ "item": receipt }))
        .await?;
    never_there(&mail(&mailbox, 203)).await?;

    // The items of somebody else are not there either.
    let bob = env.bob_jwt()?;
    for (tool, args) in [
        ("get_connected_item", json!({ "item": receipt })),
        ("import_connected_items", import(&[&receipt])),
        ("manage_connected_account", hide(&receipt)),
    ] {
        env.tool_err(&bob, tool, args, "NOT_FOUND").await?;
    }
    Ok(())
}
