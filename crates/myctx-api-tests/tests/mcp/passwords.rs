//! A password manager in the console: the person approves on their phone before the server reads the list.

use std::fmt::Debug;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Context as _, Result};
use http::StatusCode;
use myctx_test_server::fixtures::{FULL_MCP_SCOPES, TestServer, WebClient, json_arr, json_str};
use myctx_test_server::mocks::{LIBRARY_CHANGED, PHONE_POLLS, PHONE_REQUESTS, SECRETS_READ, SLOW};
use myctx_types::{ConnectedAccountUuid, MAX_QUERY_CHARS};
use reqwest::Method;
use serde_json::{Value, json};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

use crate::connected_account_costs::listen;
use crate::imports::{mail, mail_payload, paperless_payload};
use crate::mail_changes::entries;

/// Without a secret, the saved key stays.
fn vault(email: &str, client_secret: &str) -> Value {
    let client_id = match client_secret {
        "" => "",
        _ => "user.00000000-0000-4000-8000-000000000001",
    };
    json!({
        "name": "Passwords", "enabled": true, "system": { "bitwarden": {
            "settings": { "base_url": "https://vault.example.com/" },
            "login": { "email": email, "client_id": client_id, "client_secret": client_secret }
        } }
    })
}

async fn ask(web: &WebClient<'_>, path: &str) -> Result<()> {
    let asked = web
        .post_json(&format!("{path}/request"), json!({}), StatusCode::OK)
        .await?;
    assert_eq!(asked["words"], "alpha-bravo-charlie-delta-echo");
    Ok(())
}

async fn check(web: &WebClient<'_>, path: &str) -> Result<Value> {
    web.post_json(&format!("{path}/check"), json!({}), StatusCode::OK)
        .await
}

/// Everything in the database about the connected account, as text.
async fn saved(env: &TestServer) -> Result<String> {
    Ok(sqlx::query_scalar(
        "SELECT concat(
           (SELECT jsonb_agg(p) FROM ingest.connected_accounts p),
           (SELECT string_agg(encode(list, 'escape'), ' ') FROM ingest.password_lists),
           (SELECT jsonb_agg(s) || string_agg(encode(sign_in, 'escape'), ' ') FROM ingest.password_sign_ins s),
           (SELECT jsonb_agg(a) FROM ingest.audit_log a))",
    )
    .fetch_one(&env.ephemeral_admin_pool)
    .await?)
}

pub async fn the_list_of_a_password_manager(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let created = alice
        .post_json(
            "/api/connected-accounts",
            vault("Alice@Example.com", "API-SECRET"),
            StatusCode::CREATED,
        )
        .await?;
    let connected_account = &created["connected_account"];
    assert_eq!(connected_account["username"], "alice@example.com");
    assert_eq!(
        connected_account["settings"],
        json!({ "bitwarden": { "base_url": "https://vault.example.com" } })
    );
    assert!(!created.to_string().contains("API-SECRET"), "{created}");
    let one = format!(
        "/api/connected-accounts/{}",
        json_str(connected_account, "id")?
    );
    let passwords = &format!("{one}/passwords");
    alice
        .post_json(&format!("{one}/test"), json!({}), StatusCode::OK)
        .await?;

    // Nothing is read before the person approves.
    assert_eq!(alice.get_json(passwords).await?["list"], Value::Null);
    assert_eq!(check(&alice, passwords).await?["answer"], "gone");
    ask(&alice, passwords).await?;
    let waiting = saved(env).await?;
    ["alpha", "KEY-FOR-THE-ANSWER", "API-SECRET"]
        .into_iter()
        .for_each(|secret| assert!(!waiting.contains(secret), "{secret} in {waiting}"));

    // An approval works once.
    let updated = check(&alice, passwords).await?;
    assert_eq!(updated["answer"], "updated");
    assert_eq!(updated["list"]["items"], 7);
    assert_eq!(updated["list"]["unreadable"], 2);
    assert_eq!(alice.get_json(passwords).await?["list"], updated["list"]);
    assert_eq!(check(&alice, passwords).await?["answer"], "gone");

    // The database and its log do not know the names.
    let known = saved(env).await?;
    ["Example shop", "shop.example.com", "KEY-OF-THE-VAULT"]
        .into_iter()
        .for_each(|name| assert!(!known.contains(name), "{name} in {known}"));
    assert!(known.contains("password_list.updated"), "{known}");

    // A pause ends the request at once, and so does a crash of PostgreSQL, which empties the table.
    ask(&alice, passwords).await?;
    for enabled in [false, true] {
        let toggled = alice
            .post_json(&format!("{one}/toggle"), json!({}), StatusCode::OK)
            .await?;
        assert_eq!(toggled["enabled"], enabled);
    }
    assert_eq!(check(&alice, passwords).await?["answer"], "gone");
    ask(&alice, passwords).await?;
    sqlx::query("TRUNCATE ingest.password_sign_ins")
        .execute(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(check(&alice, passwords).await?["answer"], "gone");

    // Nobody else reaches it, and an assistant only knows that it is there.
    let bob = env.bob_web().await?;
    bob.get_status(passwords, StatusCode::NOT_FOUND).await?;
    for call in ["request", "check"] {
        let path = format!("{passwords}/{call}");
        bob.req_status(Method::POST, &path, Some(json!({})), StatusCode::NOT_FOUND)
            .await?;
    }
    let jwt = env.mint_jwt_with_scopes("rauthy-sub-alice", FULL_MCP_SCOPES)?;
    let find = json!({ "query": "shop" });
    let listed = env.tool_ok(&jwt, "search_passwords", find).await?;
    assert!(!listed.to_string().contains("Example shop"), "{listed}");
    let start = env.tool_ok(&jwt, "orient", json!({})).await?;
    assert!(!start.to_string().contains("vault.example.com"), "{start}");
    let found = env
        .tool_ok(
            &jwt,
            "search",
            json!({ "in": ["myctx", "mail", "connected_files"], "query": "shop" }),
        )
        .await?;
    let logins = json!({ "account_id": connected_account["id"], "query": "shop" });
    env.tool_err(&jwt, "search", logins, "INVALID_INPUT")
        .await?;
    assert!(!found.to_string().contains("Example shop"), "{found}");
    let manage = "manage_connected_account";
    let sync = json!({ "action": "sync", "account_id": connected_account["id"] });
    env.tool_err(&jwt, manage, sync, "ACCOUNT_NOT_ALLOWED")
        .await?;
    let connect = json!({ "action": "setup_link", "kind": "bitwarden" });
    env.tool_err(&jwt, manage, connect, "INVALID_INPUT").await?;

    // The command that syncs all connected accounts leaves it out, and Paperless, which finds nothing on its own.
    let mut added = Vec::new();
    for other in [
        mail_payload("Mail to sync", "super-secret-app-pw", "auto"),
        paperless_payload(env, "Scans to sync"),
    ] {
        let created = alice
            .post_json("/api/connected-accounts", other, StatusCode::CREATED)
            .await?;
        added.push(ConnectedAccountUuid::parse(json_str(
            &created["connected_account"],
            "id",
        )?)?);
    }
    // Asked for by its ID, it only says so and saves no error.
    let refused = env.sync_engine.sync_connected_account_by_id(added[1]).await;
    let refused = refused.err().context("Paperless has a sync")?.to_string();
    assert!(refused.contains("finds nothing on its own"), "{refused}");
    let (synced, not_loaded) = env.sync_engine.sync_all_enabled(Some(env.alice_id)).await?;
    assert_eq!(not_loaded, 0);
    let names = synced
        .iter()
        .map(|(connected_account, _)| connected_account.name.as_str());
    assert_eq!(names.collect::<Vec<_>>(), ["Mail to sync"]);
    assert!(synced.iter().all(|(_, outcome)| outcome.is_ok()));
    let connected_accounts = alice.get_json("/api/connected-accounts").await?;
    let failed = json_arr(&connected_accounts, "connected_accounts")?
        .iter()
        .find(|connected_account| !connected_account["last_error"].is_null());
    assert_eq!(failed, None);

    // The feed says so when somebody opens it with the ID of a password manager.
    let feed = alice
        .post_json(
            "/api/connected-accounts/items/search",
            json!({ "connected_account_id": connected_account["id"] }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(feed["messages"], json!([]));
    assert_eq!(
        feed["connected_accounts"][0]["error"],
        "This connected account has no mails or documents."
    );

    // A new name keeps the list, the key and an open request. Another account needs its own key.
    ask(&alice, passwords).await?;
    let mut change = vault("alice@example.com", "");
    change["name"] = json!("Vault");
    alice.put_json(&one, change, StatusCode::OK).await?;
    assert_eq!(alice.get_json(passwords).await?["list"], updated["list"]);
    assert_eq!(check(&alice, passwords).await?["answer"], "updated");

    let other = vault("waiting@example.com", "");
    alice.put_json(&one, other, StatusCode::BAD_REQUEST).await?;
    let mut half = vault("alice@example.com", "API-SECRET");
    half["system"]["bitwarden"]["login"]["client_secret"] = json!("");
    let refused = alice.put_json(&one, half, StatusCode::BAD_REQUEST).await?;
    assert!(refused.to_string().contains("API key"), "{refused}");
    let other = vault("waiting@example.com", "API-SECRET");
    alice.put_json(&one, other, StatusCode::OK).await?;
    assert_eq!(alice.get_json(passwords).await?["list"], Value::Null);

    // The other server is asked again after 4 seconds, and later after 20.
    ask(&alice, passwords).await?;
    let before = PHONE_POLLS.load(Ordering::Relaxed);
    for (asked_ago, ends_in, polls) in [
        (None, 15, 1),
        (Some(3), 15, 1),
        (Some(5), 15, 2),
        (Some(5), 13, 2),
        (Some(21), 13, 3),
    ] {
        sqlx::query(
            "UPDATE ingest.password_sign_ins
             SET polled_at = now() - make_interval(secs => $1), ends_at = now() + make_interval(mins => $2)",
        )
        .bind(asked_ago.map(f64::from))
        .bind(ends_in)
        .execute(&env.ephemeral_admin_pool)
        .await?;
        assert_eq!(check(&alice, passwords).await?["answer"], "waiting");
        assert_eq!(PHONE_POLLS.load(Ordering::Relaxed), before + polls);
    }
    sqlx::query("UPDATE ingest.password_sign_ins SET ends_at = now()")
        .execute(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(check(&alice, passwords).await?["answer"], "gone");

    // Reading the first list takes until a second one is saved. It does not replace the newer one.
    let slow = vault("slow-list@example.com", "API-SECRET");
    alice.put_json(&one, slow, StatusCode::OK).await?;
    ask(&alice, passwords).await?;
    let second = async {
        SLOW.0.notified().await;
        ask(&alice, passwords).await?;
        let second = check(&alice, passwords).await?;
        SLOW.1.notify_one();
        anyhow::Ok(second)
    };
    let (first, second) = tokio::try_join!(check(&alice, passwords), second)?;
    assert_eq!(second["answer"], "updated");
    assert_eq!(first, second);
    assert_eq!(alice.get_json(passwords).await?["list"], second["list"]);

    // A check that began before another login was saved leaves its request alone.
    let slow = vault("slow@example.com", "API-SECRET");
    alice.put_json(&one, slow, StatusCode::OK).await?;
    ask(&alice, passwords).await?;
    let path = format!("{passwords}/check");
    let old_check = alice.req_status(Method::POST, &path, Some(json!({})), StatusCode::CONFLICT);
    let change = async {
        SLOW.0.notified().await;
        let other = vault("waiting@example.com", "API-SECRET");
        alice.put_json(&one, other, StatusCode::OK).await?;
        ask(&alice, passwords).await?;
        SLOW.1.notify_one();
        anyhow::Ok(())
    };
    tokio::try_join!(old_check, change)?;
    assert_eq!(alice.get_json(passwords).await?["list"], Value::Null);
    assert_eq!(check(&alice, passwords).await?["answer"], "waiting");

    let denied = vault("denied@example.com", "API-SECRET");
    alice.put_json(&one, denied, StatusCode::OK).await?;
    ask(&alice, passwords).await?;
    assert_eq!(check(&alice, passwords).await?["answer"], "denied");
    assert_eq!(check(&alice, passwords).await?["answer"], "gone");

    ask(&alice, passwords).await?;
    alice
        .req_status(Method::DELETE, &one, Some(json!({})), StatusCode::OK)
        .await?;
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM ingest.password_sign_ins")
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(left, 0);
    Ok(())
}

/// An assistant that may use a password manager searches the list. It sees no secret, and the phone is not asked.
pub async fn an_assistant_finds_a_login(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let created = alice
        .post_json(
            "/api/connected-accounts",
            vault("cards@example.com", "API-SECRET"),
            StatusCode::CREATED,
        )
        .await?;
    let connected_account = &created["connected_account"]["id"];
    let one = format!(
        "/api/connected-accounts/{}",
        json_str(&created["connected_account"], "id")?
    );
    let passwords = &format!("{one}/passwords");
    let mcp = env.url("/mcp");
    let sign_in = |sub: &str, client: &str| {
        env.rauthy
            .sign_client_token(&mcp, sub, FULL_MCP_SCOPES, client)
    };
    let jwt = sign_in("rauthy-sub-alice", "app")?;
    let (search, manage) = ("search_passwords", "manage_assistant");
    let query = json!({ "query": "SHOP alice" });

    // A password manager starts with Ask, and one click allows it. The page says what that means.
    let found = env.tool_ok(&jwt, search, query.clone()).await?;
    assert_eq!((&found["found"], &found["lists"]), (&json!(0), &json!([])));
    assert_eq!(found["not_searched"][0]["account_id"], *connected_account);
    assert_eq!(found["not_searched"][0]["access"], "ask");
    let on = json!({ "use_account": connected_account, "reason": "find the shop" });
    let asked = env
        .tool_err(&jwt, manage, on.clone(), "PERSON_REQUIRED")
        .await?;
    let change = alice.answer_change(&asked, true).await?;
    let effects = change["effects"].to_string();
    [
        "in the list of this password manager",
        "you allow each one here and on your phone",
    ]
    .into_iter()
    .for_each(|text| assert!(effects.contains(text), "{text}: {change}"));

    // Before the first list it only learns where the person can get one.
    let found = env.tool_ok(&jwt, search, query.clone()).await?;
    assert_eq!(found["items"], json!([]));
    assert_eq!(found["lists"][0]["account_id"], *connected_account);
    assert_eq!(found["lists"][0]["read_at"], Value::Null);
    let page = json_str(&found, "update_page")?;
    assert!(page.ends_with("/?tab=connected-accounts"), "{page}");

    ask(&alice, passwords).await?;
    let list = check(&alice, passwords).await?["list"].clone();
    let polls = PHONE_POLLS.load(Ordering::Relaxed);
    let found = env.tool_ok(&jwt, search, query.clone()).await?;
    assert_eq!(found["found"], 1);
    assert_eq!(
        found["items"],
        json!([{
            "account_id": connected_account, "item_id": "00000000-0000-0000-0000-000000000001", "kind": "login",
            "name": "Example shop", "username": "alice@example.com",
            "websites": ["https://shop.example.com"], "secrets": [{ "key": "password" }]
        }])
    );
    assert_eq!(found["lists"][0]["read_at"], list["read_at"]);
    let cards = json!({ "kind": "card" });
    let found = env.tool_ok(&jwt, search, cards.clone()).await?;
    assert_eq!(found["found"], 31);
    let hits = json_arr(&found, "items")?;
    assert_eq!(hits.len(), 30);
    assert!(
        hits.iter()
            .all(|hit| hit["kind"] == "card" && hit["account_id"] == *connected_account)
    );
    assert_eq!(hits[0]["name"], "Travel 100");
    assert_eq!(hits[0]["secrets"], json!([]));
    for (kind, count) in [("login", 7), ("note", 0), ("identity", 0)] {
        let found = env.tool_ok(&jwt, search, json!({ "kind": kind })).await?;
        assert_eq!(found["found"], count, "{kind}");
    }
    let travel = json!({ "kind": "card", "query": "travel 127" });
    let found = env.tool_ok(&jwt, search, travel).await?;
    assert_eq!(found["found"], 1);
    assert_eq!(found["items"][0]["name"], "Travel 127");
    let wrong_kind = json!({ "kind": "login", "query": "travel" });
    assert_eq!(env.tool_ok(&jwt, search, wrong_kind).await?["found"], 0);
    let text_only = json!({ "query": "credit card" });
    assert_eq!(env.tool_ok(&jwt, search, text_only).await?["found"], 0);
    env.tool_err(&jwt, search, json!({}), "INVALID_INPUT")
        .await?;
    let blank = json!({ "query": " ", "kind": "card" });
    env.tool_err(&jwt, search, blank, "INVALID_INPUT").await?;
    let longest = json!({ "query": "c".repeat(MAX_QUERY_CHARS) });
    assert_eq!(env.tool_ok(&jwt, search, longest).await?["found"], 0);
    let too_long = json!({ "query": "c".repeat(MAX_QUERY_CHARS + 1) });
    env.tool_err(&jwt, search, too_long, "INVALID_INPUT")
        .await?;
    let nothing = json!({ "query": "shop harvey" });
    assert_eq!(env.tool_ok(&jwt, search, nothing).await?["found"], 0);
    env.tool_err(&jwt, search, json!({ "query": " " }), "INVALID_INPUT")
        .await?;
    // The database logs neither the names nor what the assistant looked for.
    let logged: String = sqlx::query_scalar(
        "SELECT concat((SELECT jsonb_agg(a) FROM ingest.audit_log a), (SELECT jsonb_agg(a) FROM mcp.auth_audit_log a))",
    )
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    [
        "Example shop",
        "SHOP alice",
        "harvey",
        "Travel 100",
        "travel 127",
        "credit card",
    ]
    .into_iter()
    .for_each(|name| assert!(!logged.contains(name), "{name} in {logged}"));

    // It sees the connected account, but cannot make the server use the vault.
    let start = env.tool_ok(&jwt, "orient", json!({})).await?;
    assert_eq!(start["connected_accounts"][0]["id"], *connected_account);
    for action in ["sync", "test", "setup_link"] {
        let args = json!({ "action": action, "account_id": connected_account });
        env.tool_err(&jwt, "manage_connected_account", args, "INVALID_INPUT")
            .await?;
    }
    // It has no mails to move and no place for a draft.
    let id = json_str(&created["connected_account"], "id")?;
    let archive = json!({ "action": "archive", "items": [mail(id, 203)], "reason": "test" });
    let draft = json!({
        "account_id": id, "to": ["bob@example.com"], "subject": "Hello", "text": "Hello", "reason": "test"
    });
    for (tool, args, text) in [
        ("manage_mail", archive, "Only mails can move to the archive"),
        ("save_mail_draft", draft, "cannot save a draft"),
    ] {
        let refused = env.tool_err(&jwt, tool, args, "INVALID_INPUT").await?;
        assert!(refused.to_string().contains(text), "{tool}: {refused}");
    }
    assert_eq!(entries(&alice).await?, Vec::<Value>::new());
    assert_eq!(PHONE_POLLS.load(Ordering::Relaxed), polls);

    // The list of a paused connected account is left out.
    let toggle = format!("{one}/toggle");
    alice.post_json(&toggle, json!({}), StatusCode::OK).await?;
    let found = env.tool_ok(&jwt, search, query.clone()).await?;
    assert_eq!((&found["found"], &found["lists"]), (&json!(0), &json!([])));
    alice.post_json(&toggle, json!({}), StatusCode::OK).await?;

    // Another assistant of the person has to ask, and that of somebody else finds nothing.
    let other = sign_in("rauthy-sub-alice", "other")?;
    let found = env.tool_ok(&other, search, query.clone()).await?;
    assert_eq!((&found["found"], &found["lists"]), (&json!(0), &json!([])));
    let bob = sign_in("rauthy-sub-bob", "app")?;
    let found = env.tool_ok(&bob, search, query.clone()).await?;
    assert_eq!((&found["found"], &found["lists"]), (&json!(0), &json!([])));
    assert!(found.get("not_searched").is_none(), "{found}");
    env.tool_err(&bob, manage, on.clone(), "NOT_FOUND").await?;

    // An app that nobody can identify never gets it.
    let unknown = sign_in("rauthy-sub-alice", "")?;
    for (tool, args) in [(search, &query), (manage, &on)] {
        env.tool_err(&unknown, tool, args.clone(), "WRITE_ACCESS_DENIED")
            .await?;
    }

    // Another setting works from the next call on, and a selection hides all accounts.
    let agents = alice.get_json("/api/agents").await?;
    let agent = agents
        .as_array()
        .into_iter()
        .flatten()
        .find(|agent| agent["client"] == "app")
        .context("the assistant")?;
    let agent = json_str(agent, "id")?;
    let own = format!("{one}/assistants/{agent}");
    alice
        .put_status(&own, json!({ "access": "deny" }), StatusCode::OK)
        .await?;
    let found = env.tool_ok(&jwt, search, query.clone()).await?;
    assert_eq!(found["not_searched"][0]["access"], "deny");
    let refused = env.tool_ok(&jwt, search, cards).await?;
    assert_eq!(refused["found"], 0);
    assert_eq!(refused["items"], json!([]));
    assert_eq!(refused["not_searched"][0]["account_id"], *connected_account);
    env.tool_err(&jwt, manage, on.clone(), "ACCOUNT_NOT_ALLOWED")
        .await?;
    alice
        .put_status(&own, json!({ "access": "allow" }), StatusCode::OK)
        .await?;
    assert_eq!(env.tool_ok(&jwt, search, query.clone()).await?["found"], 1);
    let path = format!("/api/agents/{agent}");
    let revision = alice.get_json(&path).await?["revision"].clone();
    let limits = json!({ "revision": revision, "level": "edit", "selected": true, "records": [], "circles": [] });
    alice.put_status(&path, limits, StatusCode::OK).await?;
    env.tool_err(&jwt, search, query, "WRITE_ACCESS_DENIED")
        .await?;
    env.tool_err(&jwt, manage, on, "WRITE_ACCESS_DENIED")
        .await?;
    Ok(())
}

/// Everything that this thread logs, at every level.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<String>>);

impl Visit for Log {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        let mut log = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        log.push_str(&format!("{field}={value:?}\n"));
    }
}

impl<S: Subscriber> Layer<S> for Log {
    fn on_new_span(&self, span: &Attributes<'_>, _: &Id, _: Context<'_, S>) {
        span.record(&mut self.clone());
    }

    fn on_record(&self, _: &Id, values: &Record<'_>, _: Context<'_, S>) {
        values.record(&mut self.clone());
    }

    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        event.record(&mut self.clone());
    }
}

/// Each row of each table as text.
async fn whole_database(env: &TestServer) -> Result<String> {
    let queries: Vec<String> = sqlx::query_scalar(
        "SELECT format('SELECT coalesce(string_agg(t::text, chr(10)), '''') FROM %s t', c.oid::regclass)
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relkind = 'r' AND n.nspname IN ('context', 'ingest', 'mcp')",
    )
    .fetch_all(&env.ephemeral_admin_pool)
    .await?;
    let mut all = String::new();
    for query in queries {
        let rows: String = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
        all.push_str(&rows);
    }
    Ok(all)
}

/// The call for the secret of an item in the vault of the test, by its number.
fn secret_of(connected_account: &Value, item: u128) -> Value {
    json!({
        "account_id": connected_account,
        "item_id": uuid::Uuid::from_u128(item),
        "key": if item == 6 { "custom.1" } else { "password" },
        "reason": "To sign in",
    })
}

/// "Show a password": a click on the page, then the phone, and then the assistant gets the secret once.
pub async fn an_assistant_gets_one_secret(env: &TestServer) -> Result<()> {
    let log = Log::default();
    let _listening = listen(log.clone());
    let alice = env.alice_web().await?;
    let created = alice
        .post_json(
            "/api/connected-accounts",
            vault("alice@example.com", "API-SECRET"),
            StatusCode::CREATED,
        )
        .await?;
    let connected_account = &created["connected_account"]["id"];
    let one = format!(
        "/api/connected-accounts/{}",
        json_str(&created["connected_account"], "id")?
    );
    let passwords = &format!("{one}/passwords");
    let read_list = async || -> Result<()> {
        ask(&alice, passwords).await?;
        assert_eq!(check(&alice, passwords).await?["answer"], "updated");
        Ok(())
    };
    read_list().await?;
    let mcp = env.url("/mcp");
    let sign_in = |client: &str| {
        env.rauthy
            .sign_client_token(&mcp, "rauthy-sub-alice", FULL_MCP_SCOPES, client)
    };
    let (jwt, other) = (sign_in("app")?, sign_in("other")?);
    let get = "get_password";
    let refused = env
        .tool_err(
            &jwt,
            get,
            secret_of(connected_account, 1),
            "ACCOUNT_NOT_ALLOWED",
        )
        .await?;
    assert_eq!(refused["error"]["details"]["access"], "ask");
    let on = json!({ "use_account": connected_account, "reason": "sign in" });
    for jwt in [&jwt, &other] {
        let asked = env
            .tool_err(jwt, "manage_assistant", on.clone(), "PERSON_REQUIRED")
            .await?;
        alice.answer_change(&asked, true).await?;
    }
    let counts = || {
        (
            PHONE_REQUESTS.load(Ordering::Relaxed),
            PHONE_POLLS.load(Ordering::Relaxed),
        )
    };

    // What cannot work asks nobody.
    env.tool_err(&jwt, get, secret_of(connected_account, 2), "INVALID_INPUT")
        .await?;
    let found = env
        .tool_ok(&jwt, "search_passwords", json!({ "query": "bank" }))
        .await?;
    assert!(found["items"][0]["never_shown"].is_string(), "{found}");
    env.tool_err(&jwt, get, secret_of(connected_account, 99), "NOT_FOUND")
        .await?;
    let mut no_key = secret_of(connected_account, 1);
    no_key["key"] = json!("totp");
    env.tool_err(&jwt, get, no_key, "NOT_FOUND").await?;

    // Asks for a secret. Gives the refusal, the address of the page and the call for the answer.
    let ask_for = async |item: u128| -> Result<(Value, String, Value)> {
        let mut call = secret_of(connected_account, item);
        let asked = env
            .tool_err(&jwt, get, call.clone(), "PERSON_REQUIRED")
            .await?;
        let id = json_str(&asked["error"]["details"], "request_id")?;
        call["request_id"] = json!(id);
        let page = format!("/api/questions/{id}");
        Ok((asked, page, call))
    };
    // The same, and the person allows it on the page and asks the phone.
    let phone = json!({});
    let allow = async |item: u128| -> Result<(String, Value)> {
        let (asked, page, again) = ask_for(item).await?;
        alice.answer_change(&asked, true).await?;
        let ask_phone = format!("{page}/phone");
        let words = alice
            .post_json(&ask_phone, phone.clone(), StatusCode::OK)
            .await?;
        assert_eq!(words["words"], "alpha-bravo-charlie-delta-echo");
        Ok((ask_phone, again))
    };
    let no_phone = async |ask_phone: &str| {
        alice
            .post_status(ask_phone, phone.clone(), StatusCode::NOT_FOUND)
            .await
    };

    // The page says what it is about. Before the click, nothing reaches the phone.
    let before = counts();
    let (asked, page, again) = ask_for(1).await?;
    let ask_phone = format!("{page}/phone");
    let question = alice.get_json(&page).await?;
    assert_eq!(
        question["password"],
        json!({
            "connected_account": "Passwords", "item": "Example shop", "username": "alice@example.com",
            "key": "password", "label": null
        })
    );
    let pending = env
        .tool_err(&jwt, get, again.clone(), "PERSON_REQUIRED")
        .await?;
    assert_eq!(pending, asked);
    assert_eq!(
        pending["error"]["message"],
        "Nothing happened yet, because only the person can allow this. Give them `approval_url`. When they allow it there, the server does it. Do not poll. After they answer, repeat this call with `request_id` to get the result."
    );
    let id = json_str(&question, "id")?;
    let agent = json_str(&question, "agent_id")?;
    let url = env.url(&format!("/a/{id}"));
    assert_eq!(
        pending["error"]["details"],
        json!({ "request_id": id, "approval_url": url, "ends_at": json_str(&question, "answer_until")? })
    );
    no_phone(&ask_phone).await?;
    alice.answer_change(&asked, true).await?;
    let allowed = env
        .tool_err(&jwt, get, again.clone(), "PERSON_REQUIRED")
        .await?;
    assert_eq!(
        allowed["error"]["message"],
        "The person allowed it, but no request waits on their phone. Give them `approval_url`, where they ask the phone again. After they approved there, repeat this call with `request_id`."
    );
    assert_eq!(
        allowed["error"]["details"],
        json!({ "request_id": id, "approval_url": url })
    );
    let question = alice.get_json(&page).await?;
    assert_eq!(question["allowed"], true, "{question}");
    let bob = env.bob_web().await?;
    bob.post_status(&ask_phone, phone.clone(), StatusCode::NOT_FOUND)
        .await?;
    assert_eq!(counts(), before);

    // The assistant gets it once, and no other assistant does. The person can ask the phone twice before that.
    let read = || SECRETS_READ.load(Ordering::Relaxed);
    let read_before = read();
    for _ in 0..2 {
        alice
            .post_json(&ask_phone, phone.clone(), StatusCode::OK)
            .await?;
    }
    env.tool_err(&other, get, again.clone(), "NOT_FOUND")
        .await?;
    let got = env.tool_ok(&jwt, get, again.clone()).await?;
    assert_eq!(got, json!({ "secret": "SECRET-password-OF-1" }));
    let after = counts();
    assert_eq!(after, (before.0 + 2, before.1 + 1));
    env.tool_err(&jwt, get, again, "NOT_FOUND").await?;
    alice
        .req_status(Method::GET, &page, None, StatusCode::NOT_FOUND)
        .await?;
    no_phone(&ask_phone).await?;
    assert_eq!((counts(), read()), (after, read_before + 1));

    // Two calls at the same time that both hear the yes of the phone.
    let (_, again) = allow(5).await?;
    let params = json!({ "name": get, "arguments": again });
    let slow = env.mcp_call(&jwt, "tools/call", params);
    let fast = async {
        SLOW.0.notified().await;
        sqlx::query("UPDATE ingest.password_sign_ins SET polled_at = NULL")
            .execute(&env.ephemeral_admin_pool)
            .await?;
        let got = env.tool_ok(&jwt, get, again.clone()).await?;
        SLOW.1.notify_one();
        anyhow::Ok(got)
    };
    let (slow, fast) = tokio::try_join!(slow, fast)?;
    assert_eq!(fast["secret"], "SECRET-password-OF-5");
    assert!(slow.to_string().contains("NOT_FOUND"), "{slow}");
    assert_eq!(read(), read_before + 2);

    // A no for an old request to the phone says nothing about the one that replaced it.
    let (ask_phone, again) = allow(7).await?;
    let replace = async {
        SLOW.0.notified().await;
        alice
            .post_json(&ask_phone, phone.clone(), StatusCode::OK)
            .await?;
        SLOW.1.notify_one();
        anyhow::Ok(())
    };
    let old = env.tool_err(&jwt, get, again, "PERSON_REQUIRED");
    let (old, ()) = tokio::try_join!(old, replace)?;
    assert_eq!(
        old["error"]["message"],
        "The person allowed it, but has not approved it on their phone yet. Do not poll. After they did, repeat this call with `request_id`."
    );

    // The request ends before the server reads the secret, so it stays used if that fails.
    let (ask_phone, again) = allow(6).await?;
    let change = async {
        SLOW.0.notified().await;
        let left: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM context.action_requests WHERE action ->> 'key' = 'custom.1'",
        )
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
        assert_eq!(left, 0);
        LIBRARY_CHANGED.store(true, Ordering::Relaxed);
        SLOW.1.notify_one();
        anyhow::Ok(())
    };
    let failed = env.tool_err(&jwt, get, again.clone(), "CONFLICT");
    tokio::try_join!(failed, change)?;
    env.tool_err(&jwt, get, again, "NOT_FOUND").await?;
    no_phone(&ask_phone).await?;
    assert_eq!(read(), read_before + 3);

    // The list still has the old order of the fields. The click is for that one, and not for what comes first later.
    let (asked, page, again) = ask_for(6).await?;
    alice.answer_change(&asked, true).await?;
    let ask_phone = format!("{page}/phone");
    let changed = async || {
        alice
            .post_status(&ask_phone, phone.clone(), StatusCode::CONFLICT)
            .await
    };
    changed().await?;
    // This one reached the phone before the change, and it got lost.
    LIBRARY_CHANGED.store(false, Ordering::Relaxed);
    alice
        .post_json(&ask_phone, phone.clone(), StatusCode::OK)
        .await?;
    LIBRARY_CHANGED.store(true, Ordering::Relaxed);
    read_list().await?;
    // The new list is enough to know, so nobody asks the password manager.
    let asked_before = PHONE_REQUESTS.load(Ordering::Relaxed);
    changed().await?;
    assert_eq!(PHONE_REQUESTS.load(Ordering::Relaxed), asked_before);
    let question = alice.get_json(&page).await?;
    assert_eq!(question["allowed"], true, "{question}");
    assert_eq!(question["password"], Value::Null, "{question}");
    let answer = env.tool_err(&jwt, get, again.clone(), "NOT_FOUND").await?;
    assert!(answer.to_string().contains("item changed"), "{answer}");
    // The person can still say no, and that counts for all fields of the item.
    alice.post_json(&page, json!({}), StatusCode::OK).await?;
    env.tool_err(&jwt, get, again, "REQUEST_DENIED").await?;
    let mut other_field = secret_of(connected_account, 6);
    other_field["key"] = json!("custom.2");
    env.tool_err(&jwt, get, other_field, "REQUEST_DENIED")
        .await?;
    no_phone(&ask_phone).await?;

    // Nothing keeps the secret, the words, the keys or the name. The log says which item it was, by its ID.
    let known = whole_database(env).await?;
    assert!(known.contains("request.use"), "{known}");
    let logged = log.0.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert!(!logged.is_empty());
    [
        "SECRET-password",
        "alpha-bravo",
        "KEY-OF-THE-VAULT",
        "KEY-FOR-THE-ANSWER",
        "Example shop",
    ]
    .into_iter()
    .for_each(|text| {
        let bytes: String = text.bytes().map(|byte| format!("{byte:02x}")).collect();
        assert!(!known.contains(text), "the database has {text}");
        assert!(!known.contains(&bytes), "the database has {text}");
        assert!(!logged.contains(text), "the log has {text}");
    });
    let used: Value = sqlx::query_scalar(
        "SELECT details FROM mcp.auth_audit_log WHERE action = 'request.use' ORDER BY id LIMIT 1",
    )
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(
        used["item_id"],
        secret_of(connected_account, 1)["item_id"],
        "{used}"
    );
    assert_eq!(used["do"], "show_password", "{used}");
    assert_eq!(used["key"], "password", "{used}");

    // A no counts for this item, on the phone and on the page.
    let (ask_phone, again) = allow(3).await?;
    let on_phone = env
        .tool_err(&jwt, get, again.clone(), "REQUEST_DENIED")
        .await?;
    assert_eq!(
        on_phone["error"]["message"],
        "The person said no on their phone. Do not ask about this item again, unless they tell you to."
    );
    assert!(on_phone["error"].get("details").is_none());
    let denied = counts();
    let later = env.tool_err(&jwt, get, again, "REQUEST_DENIED").await?;
    assert_eq!(
        later["error"]["message"],
        "The person said no. Do not ask about this again before `ends_at`, unless they say that they let you ask again at `console_url`."
    );
    let details = &later["error"]["details"];
    json_str(details, "ends_at")?.parse::<jiff::Timestamp>()?;
    assert_eq!(
        details["console_url"],
        env.url(&format!("/?tab=agents&agent={agent}"))
    );
    let repeated = env
        .tool_err(&jwt, get, secret_of(connected_account, 3), "REQUEST_DENIED")
        .await?;
    assert_eq!(repeated, later);
    no_phone(&ask_phone).await?;
    let (asked, page, again) = ask_for(5).await?;
    alice.answer_change(&asked, false).await?;
    let on_page = env.tool_err(&jwt, get, again, "REQUEST_DENIED").await?;
    assert_eq!(on_page["error"]["message"], later["error"]["message"]);
    no_phone(&format!("{page}/phone")).await?;
    assert_eq!(counts(), denied);

    // While nobody answers, the other server is not asked for each call.
    let (ask_phone, again) = allow(4).await?;
    env.tool_err(&jwt, get, again.clone(), "PERSON_REQUIRED")
        .await?;
    let early = env
        .tool_err(&jwt, get, again.clone(), "TOO_MANY_REQUESTS")
        .await?;
    let wait = &early["error"]["details"]["retry_after_seconds"];
    assert!(
        wait.as_i64().is_some_and(|wait| (1..=4).contains(&wait)),
        "{early}"
    );
    let polls = counts().1;
    assert_eq!(polls, denied.1 + 1);

    // Its time, a crash of PostgreSQL, a pause and another login end the request to the phone. The person asks again,
    // if the list still has the item.
    let ask_again = async || {
        alice
            .post_json(&ask_phone, phone.clone(), StatusCode::OK)
            .await
    };
    let lost = async || {
        let answer = env
            .tool_err(&jwt, get, again.clone(), "PERSON_REQUIRED")
            .await?;
        assert!(
            answer.to_string().contains("ask the phone again"),
            "{answer}"
        );
        anyhow::Ok(())
    };
    for end in [
        "UPDATE ingest.password_sign_ins SET ends_at = now()",
        "TRUNCATE ingest.password_sign_ins",
    ] {
        ask_again().await?;
        sqlx::query(end).execute(&env.ephemeral_admin_pool).await?;
        lost().await?;
    }
    ask_again().await?;
    for _ in 0..2 {
        alice
            .post_json(&format!("{one}/toggle"), json!({}), StatusCode::OK)
            .await?;
    }
    lost().await?;
    ask_again().await?;
    let polls = counts().1;
    let (_, open, _) = ask_for(1).await?;
    let seen = alice.get_json(&open).await?["change"]["seen"].clone();
    let other_login = vault("lee@example.com", "API-SECRET");
    alice.put_json(&one, other_login, StatusCode::OK).await?;
    env.tool_err(&jwt, get, again.clone(), "NOT_FOUND").await?;
    assert_eq!(counts().1, polls);

    // What the list does not have any more can only be denied, also if the page was open before.
    for (path, body) in [
        (&ask_phone, phone.clone()),
        (&open, json!({ "seen": seen })),
    ] {
        let conflict = alice.post_json(path, body, StatusCode::CONFLICT).await?;
        assert_eq!(conflict["error"]["code"], "conflict");
        assert_eq!(
            conflict["error"]["message"],
            "The item changed since the assistant asked. The assistant has to ask again."
        );
    }
    let question = alice.get_json(&open).await?;
    assert_eq!(question["password"], Value::Null, "{question}");
    assert_eq!(question["change"]["seen"], Value::Null, "{question}");
    assert_eq!(
        question["change"]["effects"],
        json!([
            "The item changed since the assistant asked, the list of your password manager does not have it any more, or Bitwarden asks for your master password before it shows it. The assistant has to ask again. If you deny this, it cannot ask about this item for a day."
        ])
    );
    alice.post_json(&open, json!({}), StatusCode::OK).await?;
    read_list().await?;
    lost().await?;

    // It is over a day after the click, and once the person changes what the assistant may do.
    sqlx::query(
        "UPDATE context.action_requests SET answer_until = now() WHERE done_at IS NOT NULL",
    )
    .execute(&env.ephemeral_admin_pool)
    .await?;
    env.tool_err(&jwt, get, again.clone(), "NOT_FOUND").await?;
    no_phone(&ask_phone).await?;
    sqlx::query("DELETE FROM context.action_requests")
        .execute(&env.ephemeral_admin_pool)
        .await?;
    let (ask_phone, again) = allow(1).await?;
    let polls = counts().1;
    let own = format!("{one}/assistants/{agent}");
    for access in ["ask", "allow"] {
        let access = json!({ "access": access });
        alice.put_status(&own, access, StatusCode::OK).await?;
        env.tool_err(&jwt, get, again.clone(), "NOT_FOUND").await?;
        no_phone(&ask_phone).await?;
    }
    let (_, again) = allow(1).await?;
    alice
        .req_status(Method::DELETE, &one, Some(json!({})), StatusCode::OK)
        .await?;
    env.tool_err(&jwt, get, again, "NOT_FOUND").await?;
    assert_eq!(counts().1, polls);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM ingest.password_sign_ins")
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(left, 0);
    Ok(())
}
