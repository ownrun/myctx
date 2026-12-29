//! A password manager in the console: the person approves on their phone before the server reads the list.

use std::sync::atomic::Ordering;

use anyhow::{Context as _, Result};
use http::StatusCode;
use myctx_test_support::fixtures::{FULL_MCP_SCOPES, TestServer, WebClient, json_arr, json_str};
use myctx_test_support::mocks::{PHONE_POLLS, SLOW};
use myctx_types::PluginUuid;
use reqwest::Method;
use serde_json::{Value, json};

/// Without a secret, the saved key stays.
fn vault(email: &str, client_secret: &str) -> Value {
    let client_id = match client_secret {
        "" => "",
        _ => "user.00000000-0000-4000-8000-000000000001",
    };
    json!({
        "kind": "bitwarden", "name": "Passwords", "base_url": "https://vault.example.com/",
        "username": email, "client_id": client_id,
        "client_secret": client_secret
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

/// Everything in the database about the plugin, as text.
async fn saved(env: &TestServer) -> Result<String> {
    Ok(sqlx::query_scalar(
        "SELECT concat(
           (SELECT jsonb_agg(p) FROM ingest.plugins p),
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
            "/api/plugins",
            vault("Alice@Example.com", "API-SECRET"),
            StatusCode::CREATED,
        )
        .await?;
    let plugin = &created["plugin"];
    assert_eq!(plugin["username"], "alice@example.com");
    assert_eq!(plugin["base_url"], "https://vault.example.com");
    assert!(!created.to_string().contains("API-SECRET"), "{created}");
    let one = format!("/api/plugins/{}", json_str(plugin, "id")?);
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
    assert_eq!(updated["list"]["items"], 1);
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

    // Nobody else reaches it, and an assistant does not even see that it is there.
    let bob = env.bob_web().await?;
    bob.get_status(passwords, StatusCode::NOT_FOUND).await?;
    for call in ["request", "check"] {
        let path = format!("{passwords}/{call}");
        bob.req_status(Method::POST, &path, Some(json!({})), StatusCode::NOT_FOUND)
            .await?;
    }
    let jwt = env.mint_jwt_with_scopes("rauthy-sub-alice", FULL_MCP_SCOPES)?;
    env.use_plugins(&[&jwt]).await?;
    let start = env.tool_ok(&jwt, "orient", json!({})).await?;
    assert!(!start.to_string().contains("vault.example.com"), "{start}");
    assert!(!start.to_string().contains("bitwarden"), "{start}");
    let found = env
        .tool_ok(&jwt, "search_plugin_items", json!({ "query": "shop" }))
        .await?;
    assert!(!found.to_string().contains("Example shop"), "{found}");
    let manage = "manage_plugin";
    let sync = json!({ "action": "sync", "plugin_id": plugin["id"] });
    env.tool_err(&jwt, manage, sync, "NOT_FOUND").await?;
    let connect = json!({ "action": "setup_link", "kind": "bitwarden" });
    env.tool_err(&jwt, manage, connect, "INVALID_INPUT").await?;

    // The command that syncs all plugins leaves it out, and Paperless, which finds nothing on its own.
    let mut added = Vec::new();
    for other in [
        json!({ "name": "Mail to sync", "host": "imap.gmail.com", "username": "alice@gmail.com",
            "password": "super-secret-app-pw", "folders": ["INBOX"], "sync_mode": "auto" }),
        json!({ "name": "Scans to sync", "kind": "paperless", "base_url": "https://paperless.example.com",
            "api_token": "pl-test-token-secret" }),
    ] {
        let created = alice
            .post_json("/api/plugins", other, StatusCode::CREATED)
            .await?;
        added.push(PluginUuid::parse(json_str(&created["plugin"], "id")?)?);
    }
    // Asked for by its ID, it only says so and saves no error.
    let refused = env.sync_engine.sync_plugin_by_id(added[1]).await;
    let refused = refused.err().context("Paperless has a sync")?.to_string();
    assert!(refused.contains("finds nothing on its own"), "{refused}");
    let (synced, not_loaded) = env.sync_engine.sync_all_enabled(Some(env.alice_id)).await?;
    assert_eq!(not_loaded, 0);
    let names = synced.iter().map(|(plugin, _)| plugin.name.as_str());
    assert_eq!(names.collect::<Vec<_>>(), ["Mail to sync"]);
    assert!(synced.iter().all(|(_, outcome)| outcome.is_ok()));
    let plugins = alice.get_json("/api/plugins").await?;
    let failed = json_arr(&plugins, "plugins")?
        .iter()
        .find(|plugin| !plugin["last_error"].is_null());
    assert_eq!(failed, None);

    // The feed says so when somebody opens it with the ID of a password manager.
    let feed = alice
        .post_json(
            "/api/plugins/items/search",
            json!({ "plugin_id": plugin["id"] }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(feed["messages"], json!([]));
    assert_eq!(
        feed["plugins"][0]["error"],
        "This plugin has no mails or documents."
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
    half["client_secret"] = json!("");
    alice.put_json(&one, half, StatusCode::BAD_REQUEST).await?;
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
