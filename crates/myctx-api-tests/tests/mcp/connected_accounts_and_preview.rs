use std::time::Duration;

use anyhow::{Context, Result};
use http::{StatusCode, header};
use myctx_connector_host::accounts::{
    ConnectedAccountChange, create_connected_account_with_limit, get_user_connected_account,
    list_user_connected_accounts, open_login, update_connected_account_tx,
};
use myctx_connector_host::{ConnectedAccountError, Connections, Login, LoginChange, Settings};
use myctx_database::connected_accounts::audit::{
    ConnectedAccountAuditActor, ConnectedAccountAuditMeta, ConnectedAccountOwner,
};
use myctx_database::{AuthUser, Caller, Database, ServiceError};
use myctx_test_server::fixtures::{
    TestServer, WebClient, assert_no_store_headers, extract_location_url, extract_query_params,
    extract_set_cookie_pair, header_str, json_arr, json_str, json_uuid,
};
use myctx_test_server::mocks::{NO_ANSWER, mock_connectors};
use myctx_types::{AgentId, ConnectedAccountName, ConnectorKind, EffectiveScopes, Username};
use reqwest::Method;
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use crate::imports::{mail, mail_payload, sync_by_itself};

fn imap_connected_account_payload(name: &str, host: &str, password: &str) -> Value {
    let mut payload = mail_payload(name, password, "manual");
    let settings = &mut payload["system"]["imap"]["settings"];
    settings["host"] = json!(host);
    settings["default_tags"] = json!(["email", "personal"]);
    settings["sender_rules"] =
        json!([{ "from_contains": "school-portal.example", "tags": ["school"] }]);
    payload
}

/// Per-User Self-Service IMAP Email connected accounts (Embedded WebAssembly UI + JSON API + Sync)
pub async fn connected_accounts_ui_and_sync(
    env: &TestServer,
    mut alice_jwt: String,
    bob_jwt: &str,
) -> Result<()> {
    // Embedded WebAssembly console shell at root `/` + strict CSP (zero unsafe-inline) + static assets
    let index_resp = env.get("/").await?;
    assert_eq!(index_resp.status(), StatusCode::OK);
    assert_eq!(
        header_str(&index_resp, &header::CONTENT_TYPE)?,
        "text/html; charset=utf-8"
    );
    assert_no_store_headers(&index_resp)?;
    assert_eq!(
        index_resp.headers()["cross-origin-resource-policy"],
        "same-origin"
    );
    let csp = header_str(&index_resp, &header::CONTENT_SECURITY_POLICY)?;
    assert!(csp.contains("default-src 'none'"), "unexpected CSP: {csp}");
    assert!(
        csp.contains("script-src 'self' 'wasm-unsafe-eval'"),
        "unexpected CSP: {csp}"
    );
    assert!(csp.contains("style-src 'self'"), "unexpected CSP: {csp}");
    assert!(
        !csp.contains("unsafe-inline"),
        "CSP must not allow unsafe-inline: {csp}"
    );
    let index_html = index_resp.text().await?;
    let extract_asset = |haystack: &str, prefix: &str| -> Result<String> {
        let start = haystack
            .find(prefix)
            .with_context(|| format!("missing {prefix} in embedded asset"))?;
        let rest = &haystack[start..];
        let end = rest
            .find('"')
            .with_context(|| format!("unterminated {prefix} in embedded asset"))?;
        Ok(rest[..end].to_string())
    };
    let app_css_path = extract_asset(&index_html, "/assets/app.")?;
    assert!(
        app_css_path.ends_with(".css"),
        "expected css path, got {app_css_path}"
    );
    let app_js_prefix = "src=\"/assets/app.";
    let app_js_start = index_html
        .find(app_js_prefix)
        .context("missing versioned app.js script tag")?
        + "src=\"".len();
    let app_js_end = index_html[app_js_start..]
        .find('"')
        .context("unterminated app.js src")?;
    let app_js_path = index_html[app_js_start..app_js_start + app_js_end].to_string();
    assert!(
        app_js_path.ends_with(".js"),
        "expected app js path, got {app_js_path}"
    );
    assert!(index_html.contains("integrity=\"sha384-"));

    // The old `/sources` redirects cleanly to `/?tab=connected-accounts` (and preserves `?draft=...`)
    for (path, expected_loc) in [
        ("/sources", "/?tab=connected-accounts"),
        ("/sources?draft=legacy-tok", "/?draft=legacy-tok"),
    ] {
        let redir = env.get(path).await?;
        assert_eq!(redir.status(), StatusCode::SEE_OTHER);
        assert_eq!(header_str(&redir, &header::LOCATION)?, expected_loc);
    }

    let app_js_resp = env.get(&app_js_path).await?;
    assert_eq!(app_js_resp.status(), StatusCode::OK);
    let app_js_body = app_js_resp.text().await?;
    let wasm_bg_path = extract_asset(&app_js_body, "/assets/myctx-console_bg.")?;
    assert!(
        wasm_bg_path.ends_with(".wasm"),
        "expected wasm path, got {wasm_bg_path}"
    );

    for (path, expected_ct) in [
        (app_js_path.as_str(), "text/javascript; charset=utf-8"),
        (app_css_path.as_str(), "text/css; charset=utf-8"),
        (wasm_bg_path.as_str(), "application/wasm"),
    ] {
        let resp = env.get(path).await?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(header_str(&resp, &header::CONTENT_TYPE)?, expected_ct);
        assert_eq!(
            header_str(&resp, &header::X_CONTENT_TYPE_OPTIONS)?,
            "nosniff"
        );
        assert_eq!(header_str(&resp, &header::REFERRER_POLICY)?, "no-referrer");
        assert!(!resp.headers().contains_key("cross-origin-resource-policy"));
        assert_eq!(
            header_str(&resp, &header::CACHE_CONTROL)?,
            "public, max-age=31536000, immutable"
        );
        assert!(resp.headers().contains_key(header::ETAG));
        assert!(!resp.bytes().await?.is_empty());
    }

    let stale_resp = env.get("/assets/app.js").await?;
    assert_eq!(stale_resp.status(), StatusCode::NOT_FOUND);

    // Unauthenticated GET /api/me
    let anon_me_resp = env.get("/api/me").await?;
    assert_eq!(anon_me_resp.status(), StatusCode::OK);
    assert_eq!(
        header_str(&anon_me_resp, &header::CACHE_CONTROL)?,
        "no-store"
    );
    assert_eq!(
        header_str(&anon_me_resp, &header::X_CONTENT_TYPE_OPTIONS)?,
        "nosniff"
    );
    let anon_me: Value = anon_me_resp.json().await?;
    assert_eq!(anon_me["authenticated"], false);
    assert_eq!(anon_me["connectors_enabled"], true);

    // Unauthenticated POST /api/connected-accounts -> 401
    let unauth_create = env
        .connected_accounts_api(
            Method::POST,
            "/api/connected-accounts",
            None,
            None,
            Some(json!({})),
        )
        .await?;
    assert_eq!(unauth_create.status(), StatusCode::UNAUTHORIZED);

    // Login CSRF defense: /oauth/callback WITHOUT lc_tx is rejected
    let login_no_cookie = env.get("/login").await?;
    assert_eq!(login_no_cookie.status(), StatusCode::FOUND);
    let blocked_qp = extract_query_params(&extract_location_url(&login_no_cookie)?);
    *env.rauthy.captured_nonce.lock().await = blocked_qp["nonce"].clone();
    let rejected_cb = env
        .get(&format!(
            "/oauth/callback?code=rauthy-code-alice-csrf&state={}",
            blocked_qp["state"]
        ))
        .await?;
    assert_eq!(
        rejected_cb.status(),
        StatusCode::BAD_REQUEST,
        "callback without lc_tx cookie MUST be rejected with 400"
    );
    rejected_cb
        .headers()
        .get_all(header::SET_COOKIE)
        .into_iter()
        .try_for_each(|sc| {
            assert!(
                !sc.to_str()?.starts_with("lc_session="),
                "rejected callback must never issue lc_session"
            );
            anyhow::Ok(())
        })?;

    // Agent-assisted setup: Alice creates single-use, owner-bound /?draft=<tok> link via MCP
    let draft_out = env
        .tool_ok(
            &alice_jwt,
            "manage_connected_account",
            json!({
                "action": "setup_link",
                "kind": "imap",
                "name": "Alice Private Inbox",
                "host_or_url": "imap.gmail.com",
                "username": "alice@gmail.com"
            }),
        )
        .await?;
    assert_eq!(draft_out["action"], "setup_link");
    assert_eq!(draft_out["mode"], "create");
    let draft_url = Url::parse(json_str(&draft_out, "url")?)?;
    assert_eq!(draft_url.path(), "/");
    let draft_tok = draft_url
        .query_pairs()
        .find(|(k, _)| k == "draft")
        .map(|(_, v)| v.into_owned())
        .context("draft link must contain ?draft=<tok>")?;
    assert_eq!(draft_tok.len(), 43);

    // Proper Rauthy browser login with ?return_to=/?draft=<tok> -> /oauth/callback preserves return_to
    let return_to_path = format!("/?draft={draft_tok}");
    let return_to_encoded: String =
        url::form_urlencoded::byte_serialize(return_to_path.as_bytes()).collect();
    let login_resp = env
        .get(&format!("/login?return_to={return_to_encoded}"))
        .await?;
    assert_eq!(login_resp.status(), StatusCode::FOUND);
    let login_set_cookie = header_str(&login_resp, &header::SET_COOKIE)?;
    assert!(login_set_cookie.starts_with("lc_tx="));
    assert!(login_set_cookie.contains("HttpOnly"));
    assert!(login_set_cookie.contains("SameSite=Lax"));
    assert!(login_set_cookie.contains("Path=/;"));
    let web_login_cookie_pair = extract_set_cookie_pair(&login_resp, "lc_tx")?;

    let web_qp = extract_query_params(&extract_location_url(&login_resp)?);
    *env.rauthy.captured_nonce.lock().await = web_qp["nonce"].clone();
    let web_cb = env
        .http
        .get(env.url(&format!(
            "/oauth/callback?code=rauthy-code-alice-web&state={}",
            web_qp["state"]
        )))
        .header(header::COOKIE, &web_login_cookie_pair)
        .send()
        .await?;
    assert_eq!(web_cb.status(), StatusCode::SEE_OTHER);
    assert_eq!(header_str(&web_cb, &header::LOCATION)?, return_to_path);
    let cb_set_cookies: Vec<String> = web_cb
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| {
            v.to_str()
                .map(str::to_string)
                .context("non-ASCII Set-Cookie header on web callback")
        })
        .collect::<Result<_>>()?;
    assert!(
        cb_set_cookies
            .iter()
            .any(|c| c.starts_with("lc_tx=;") && c.contains("Max-Age=0")),
        "callback must clear lc_tx cookie, got {cb_set_cookies:?}"
    );
    let alice_session_cookie = extract_set_cookie_pair(&web_cb, "lc_session")?;
    let alice_session_jwt = alice_session_cookie
        .strip_prefix("lc_session=")
        .context("missing lc_session= prefix")?
        .to_string();

    // Verify web session JWT is REJECTED by /mcp Bearer auth
    let web_on_mcp = env
        .mcp_raw(
            &alice_session_jwt,
            "tools/call",
            json!({ "name": "orient", "arguments": {} }),
        )
        .await?;
    assert_eq!(web_on_mcp.status(), StatusCode::UNAUTHORIZED);

    // Load authenticated session & CSRF token via GET /api/me
    let me_resp = env
        .http
        .get(env.url("/api/me"))
        .header(header::COOKIE, &alice_session_cookie)
        .send()
        .await?;
    assert_eq!(me_resp.status(), StatusCode::OK);
    let alice_me: Value = me_resp.json().await?;
    assert_eq!(alice_me["authenticated"], true);
    assert_eq!(alice_me["user"], env.alice_role);
    assert_eq!(alice_me["target_space"], env.alice_role);
    assert_eq!(json_arr(&alice_me, "connected_accounts")?.len(), 0);
    let alice_csrf = json_str(&alice_me, "csrf_token")?.to_string();
    assert!(!alice_csrf.is_empty());
    let mut alice_web = env.web_client(alice_session_cookie, alice_csrf);

    // Invalid X-CSRF-Token on POST /api/connected-accounts MUST be rejected with 403
    let bad_csrf_resp = env
        .connected_accounts_api(
            Method::POST,
            "/api/connected-accounts",
            Some(&alice_web.cookie),
            Some("forged-csrf-token"),
            Some(imap_connected_account_payload(
                "Should Never Exist",
                "imap.gmail.com",
                "super-secret-app-pw",
            )),
        )
        .await?;
    assert_eq!(bad_csrf_resp.status(), StatusCode::FORBIDDEN);
    let bad_csrf_body: Value = bad_csrf_resp.json().await?;
    assert!(
        json_str(&bad_csrf_body["error"], "message")?.contains("Session security token"),
        "expected CSRF rejection error, got {bad_csrf_body}"
    );

    // Alice connects a new mailbox via POST /api/connected-accounts
    let create_resp = alice_web
        .post_status(
            "/api/connected-accounts",
            imap_connected_account_payload(
                "Alice Private Inbox",
                "imap.gmail.com",
                "super-secret-app-pw",
            ),
            StatusCode::CREATED,
        )
        .await?;
    assert_eq!(
        header_str(&create_resp, &header::CACHE_CONTROL)?,
        "no-store"
    );
    let created_body: Value = create_resp.json().await?;
    assert_eq!(
        created_body["connected_account"]["name"],
        "Alice Private Inbox"
    );
    assert_eq!(
        created_body["connected_account"]["username"],
        "alice@gmail.com"
    );
    assert!(created_body["connected_account"].get("password").is_none());
    let connected_account_id = json_uuid(&created_body["connected_account"], "id")?;

    check_cursor_conflicts(env, connected_account_id).await?;

    // GET /api/me shows username & connected account name but NEVER echoes the password
    let me2_text = alice_web.get("/api/me").await?.text().await?;
    assert!(me2_text.contains("Alice Private Inbox"));
    assert!(me2_text.contains("alice@gmail.com"));
    assert!(!me2_text.contains("super-secret-app-pw"));

    // Bob logs in and CANNOT see or delete Alice's connected account
    let (bob_web, bob_me) = env.web_session(env.bob_id, "rauthy-sub-bob").await?;
    assert_eq!(json_arr(&bob_me, "connected_accounts")?.len(), 0);
    let bob_del_body = bob_web
        .delete_json(
            &format!("/api/connected-accounts/{connected_account_id}"),
            None,
            StatusCode::NOT_FOUND,
        )
        .await?;
    assert_eq!(
        bob_del_body["error"]["message"],
        "Connected account not found."
    );

    // Alice tests connection & lists folders via MockImapTransport
    let test_body = alice_web
        .post_json(
            &format!("/api/connected-accounts/{connected_account_id}/test"),
            json!({}),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(test_body["folders"], json!(["INBOX", "School"]));

    // A mailbox set to manual does not sync here either, and the refusal does not change it.
    let changed_at = async || -> Result<String> {
        let at = sqlx::query_scalar(
            "SELECT updated_at::text FROM ingest.connected_accounts WHERE id = $1",
        );
        Ok(at
            .bind(connected_account_id)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?)
    };
    let before = changed_at().await?;
    let refused = alice_web
        .post_json(
            &format!("/api/connected-accounts/{connected_account_id}/sync"),
            json!({}),
            StatusCode::BAD_REQUEST,
        )
        .await?;
    assert!(refused.to_string().contains("automatic sync"), "{refused}");
    assert_eq!(changed_at().await?, before);
    sync_by_itself(&alice_web, &connected_account_id.to_string()).await?;
    let queued = get_user_connected_account(
        &connections(env),
        &alice(env),
        myctx_types::ConnectedAccountUuid::from_non_nil(connected_account_id)?,
    )
    .await?
    .context("mailbox before sync")?;
    // Even a caller that skips the tool cannot sync attachments without the file scopes.
    let agents = alice_web.get_json("/api/agents").await?;
    let agent = AgentId::try_new(json_str(&agents[0], "id")?)?;
    let scopes = EffectiveScopes::from_external_scope_str("context:read context:write")?
        .with_agent(Some(agent));
    let auth = AuthUser {
        caller: crate::alice_with(env, scopes),
        db_role: Username::try_new(env.alice_role.as_str())?,
    };
    let audit = myctx_connector_host::SyncAuditContext {
        actor: ConnectedAccountAuditActor::McpClient(auth.caller.actor()),
        auth_key_id: None,
        session_jti: None,
    };
    let before = changed_at().await?;
    let denied = env
        .sync_engine
        .sync_connected_account_record_with_audit(&auth, &queued, audit)
        .await;
    assert!(matches!(denied, Err(ConnectedAccountError::Database(_))));
    assert_eq!(changed_at().await?, before);

    // Alice triggers Sync Now -> imports school email + PDF attachment into alice's userspace
    let sync_body = alice_web
        .post_json(
            &format!("/api/connected-accounts/{connected_account_id}/sync"),
            json!({}),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(sync_body["outcome"]["fetched_messages"], 1);
    assert_eq!(sync_body["outcome"]["imported_documents"], 1);
    assert_eq!(sync_body["outcome"]["attached_files"], 1);
    assert_eq!(sync_body["connected_account"]["last_sync_count"], 1);
    assert!(sync_body["connected_account"]["last_sync_at"].is_string());
    assert!(sync_body["connected_account"]["last_success_at"].is_string());
    assert!(sync_body["connected_account"]["next_sync_at"].is_string());
    assert_eq!(sync_body["connected_account"]["consecutive_errors"], 0);

    // Verify synced email landed in Alice's private userspace with school tag + PDF file
    let search_school = env
        .search_records(&alice_jwt,
            json!({ "query": "Field Trip Permission", "space": env.alice_role, "tags": ["school"] }),
        )
        .await?;
    let hits = json_arr(&search_school, "records")?;
    assert_eq!(
        hits.len(),
        1,
        "expected 1 synced school email in alice userspace"
    );
    let synced_document_id = json_str(&hits[0], "id")?.to_string();

    let synced_document = env
        .tool_ok(
            &alice_jwt,
            "get_record",
            json!({ "id": synced_document_id }),
        )
        .await?;
    assert_eq!(synced_document["space"], env.alice_role);
    let synced_files = json_arr(&synced_document, "files")?;
    assert_eq!(synced_files.len(), 1, "expected PDF attachment");
    assert_eq!(synced_files[0]["filename"], "permission.pdf");
    assert_eq!(synced_files[0]["mime_type"], "application/pdf");

    // Bob CANNOT see Alice's synced email
    let bob_search_school = env
        .search_records(bob_jwt, json!({ "query": "Field Trip Permission" }))
        .await?;
    assert_eq!(json_arr(&bob_search_school, "records")?.len(), 0);

    // A request queued before the other server completed must re-read
    // the current mailbox and cursor before it contacts IMAP.
    let stale_retry = env
        .sync_engine
        .sync_connected_account_record(&queued)
        .await?;
    assert_eq!(stale_retry.imported_documents, 0);
    assert_eq!(stale_retry.fetched_messages, 0);
    assert!(
        env.sync_engine
            .sync_due_connected_accounts()
            .await?
            .is_empty()
    );

    // The scheduler finds a due mailbox and syncs it as its owner, but only one worker at a time.
    let set_mode = "UPDATE ingest.connected_accounts SET next_sync_at = NULL,
         config = jsonb_set(config, '{sync_mode}', to_jsonb($2::text)) WHERE id = $1";
    sqlx::query(set_mode)
        .bind(connected_account_id)
        .bind("auto")
        .execute(&env.ephemeral_admin_pool)
        .await?;
    let connected_account_uuid =
        myctx_types::ConnectedAccountUuid::from_non_nil(connected_account_id)?;
    let claim = "INSERT INTO ingest.sync_claims VALUES ($1, uuidv7(), now() + interval '1 minute')";
    sqlx::query(claim)
        .bind(connected_account_id)
        .execute(&env.ephemeral_admin_pool)
        .await?;
    let none = env.sync_engine.sync_due_connected_accounts().await?;
    assert_eq!(none.len(), 0, "somebody else has the mailbox");
    let busy = env.sync_engine.sync_connected_account_record(&queued).await;
    let busy = busy.err().context("synced twice at once")?.to_string();
    assert!(busy.contains("already in progress"), "{busy}");
    let busy = alice_web
        .expect_err(
            Method::POST,
            &format!("/api/connected-accounts/{connected_account_id}/sync"),
            Some(json!({})),
            StatusCode::CONFLICT,
            "conflict",
        )
        .await?;
    assert!(busy.to_string().contains("already in progress"), "{busy}");
    let sync = json!({ "action": "sync", "account_id": connected_account_id.to_string() });
    env.tool_err(&alice_jwt, "manage_connected_account", sync, "CONFLICT")
        .await?;
    let claims = async || -> Result<i64> {
        let count = sqlx::query_scalar("SELECT count(*) FROM ingest.sync_claims");
        Ok(count.fetch_one(&env.ephemeral_admin_pool).await?)
    };
    sqlx::query("UPDATE ingest.sync_claims SET expires_at = now()")
        .execute(&env.ephemeral_admin_pool)
        .await?;
    let synced = env.sync_engine.sync_due_connected_accounts().await?;
    assert_eq!(synced.len(), 1);
    assert_eq!(synced[0].connected_account_id, connected_account_uuid);
    assert_eq!(synced[0].owner_user_id, env.alice_id);
    assert!(
        env.sync_engine
            .sync_due_connected_accounts()
            .await?
            .is_empty(),
        "a finished sync must set the next time"
    );
    assert_eq!(claims().await?, 0, "a finished sync must free the mailbox");

    // One that cannot be loaded gets a later turn, so that it does not come first again and again.
    let set_config = async |config: &Value| -> Result<Value> {
        let before = sqlx::query_scalar(
            "UPDATE ingest.connected_accounts SET next_sync_at = NULL, config = $2 WHERE id = $1 RETURNING old.config",
        );
        Ok(before
            .bind(connected_account_id)
            .bind(config)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?)
    };
    let config = set_config(&json!({ "host": 5 })).await?;
    let none = env.sync_engine.sync_due_connected_accounts().await?;
    assert_eq!((none.len(), claims().await?), (0, 0));
    let later: bool = sqlx::query_scalar(
        "SELECT next_sync_at > now() + interval '1 minute' FROM ingest.connected_accounts WHERE id = $1",
    )
    .bind(connected_account_id)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert!(later);
    // After the repair, it syncs at once.
    set_config(&config).await?;
    let repaired = env.sync_engine.sync_due_connected_accounts().await?;
    assert_eq!(repaired.len(), 1);

    let mut slow = config.clone();
    slow["folders"] = json!([NO_ANSWER]);
    set_config(&slow).await?;
    let claimed = async || {
        let reached = async {
            while claims().await? == 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            anyhow::Ok(())
        };
        tokio::time::timeout(Duration::from_secs(10), reached)
            .await
            .context("no sync began")?
    };
    // Somebody closes the page or stops the command during a sync, so it is dropped.
    tokio::select! {
        synced = env.sync_engine.sync_connected_account_record(&queued) => {
            anyhow::bail!("the mail server answered: {synced:?}")
        }
        began = claimed() => began?,
    }
    env.sync_engine.give_back_claims().await;
    assert_eq!(claims().await?, 0, "a dropped sync must free the mailbox");
    // The worker goes on with another mailbox while it waits for the mail server, and then it stops.
    let other = alice_web
        .post_json(
            "/api/connected-accounts",
            imap_connected_account_payload("Second Inbox", "imap.gmail.com", "super-secret-app-pw"),
            StatusCode::CREATED,
        )
        .await?;
    let other = json_uuid(&other["connected_account"], "id")?;
    // The slow one has no time for its next turn, so it comes first.
    sqlx::query(
        "UPDATE ingest.connected_accounts SET next_sync_at = now() - interval '1 minute',
         config = jsonb_set(config, '{sync_mode}', '\"auto\"') WHERE id = $1",
    )
    .bind(other)
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let (shutdown, stop) = tokio::sync::watch::channel(false);
    let stopping = async {
        claimed().await?;
        while sqlx::query_scalar::<_, bool>(
            "SELECT next_sync_at < now() FROM ingest.connected_accounts WHERE id = $1",
        )
        .bind(other)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // It takes a moment to give the claim back.
        let mut busy = env.ephemeral_admin_pool.begin().await?;
        sqlx::query("SELECT FROM ingest.sync_claims FOR UPDATE")
            .execute(&mut *busy)
            .await?;
        shutdown.send_replace(true);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let freed = std::time::Instant::now();
        busy.commit().await?;
        anyhow::Ok(freed)
    };
    let worker = async {
        env.sync_engine
            .clone()
            .run_background_loop(env.config.worker.poll_interval.into_inner(), stop)
            .await;
        let loop_stopped = std::time::Instant::now();
        env.sync_engine.give_back_claims().await;
        (loop_stopped, std::time::Instant::now())
    };
    let both = async { tokio::join!(worker, stopping) };
    let ((loop_stopped, stopped), freed) = tokio::time::timeout(Duration::from_secs(20), both)
        .await
        .context("the worker did not stop")?;
    let freed = freed?;
    assert!(
        loop_stopped < freed,
        "a sync that a person asked for can still have a claim, so the loop must not wait"
    );
    assert!(
        stopped > freed,
        "the worker must free the mailbox before it stops"
    );
    assert_eq!(claims().await?, 0, "a stopped worker must free the mailbox");
    alice_web
        .delete_json(
            &format!("/api/connected-accounts/{other}"),
            None,
            StatusCode::OK,
        )
        .await?;
    set_config(&config).await?;

    // Nobody tells the worker that it is due again.
    sqlx::query("UPDATE ingest.connected_accounts SET next_sync_at = now() + interval '1 hour'")
        .execute(&env.ephemeral_admin_pool)
        .await?;
    let mut busy = env.ephemeral_admin_pool.begin().await?;
    sqlx::query("LOCK TABLE ingest.sync_claims IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *busy)
        .await?;
    let (_shutdown, stop) = tokio::sync::watch::channel(false);
    let found = async {
        // Only one of the idle workers asks PostgreSQL.
        let looks = async |conn: &mut sqlx::PgConnection| {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(DISTINCT pid) FROM pg_locks WHERE NOT granted
                 AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
                 AND relation = 'ingest.sync_claims'::regclass",
            )
            .fetch_one(conn)
            .await
        };
        while looks(&mut busy).await? == 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Time for the others, if they look too.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(looks(&mut busy).await?, 1);
        busy.rollback().await?;
        // The first look finds nothing.
        tokio::time::sleep(Duration::from_secs(1)).await;
        sqlx::query(set_mode)
            .bind(connected_account_id)
            .bind("auto")
            .execute(&env.ephemeral_admin_pool)
            .await?;
        while sqlx::query_scalar::<_, bool>(
            "SELECT next_sync_at IS NULL FROM ingest.connected_accounts WHERE id = $1",
        )
        .bind(connected_account_id)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        anyhow::Ok(())
    };
    tokio::select! {
        () = env.sync_engine.clone().run_background_loop(env.config.worker.poll_interval.into_inner(), stop) => anyhow::bail!("the loop stopped"),
        found = tokio::time::timeout(Duration::from_secs(10), found) => {
            found.context("the worker did not find the mailbox")??;
        }
    }
    // The stopped worker can still have the mailbox, because a sync saves its result first.
    env.sync_engine.give_back_claims().await;

    // Re-sync is incremental & idempotent
    let sync_again_body = alice_web
        .post_json(
            &format!("/api/connected-accounts/{connected_account_id}/sync"),
            json!({}),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(sync_again_body["outcome"]["imported_documents"], 0);
    assert_eq!(sync_again_body["outcome"]["fetched_messages"], 0);
    sqlx::query(set_mode)
        .bind(connected_account_id)
        .bind("manual")
        .execute(&env.ephemeral_admin_pool)
        .await?;

    // PUT leaving password blank MUST FAIL if host changes
    let host_swap_body = alice_web
        .put_json(
            &format!("/api/connected-accounts/{connected_account_id}"),
            imap_connected_account_payload("Alice Private Inbox", "attacker.example.com", ""),
            StatusCode::BAD_REQUEST,
        )
        .await?;
    assert!(
        json_str(&host_swap_body["error"], "message")?.contains("Password must be re-entered"),
        "expected password re-entry requirement on host swap, got {host_swap_body}"
    );

    // PUT leaving password blank SUCCEEDS when host/port/tls_mode stay unchanged
    let edit_body = alice_web
        .put_json(
            &format!("/api/connected-accounts/{connected_account_id}"),
            imap_connected_account_payload("Alice Private Inbox Updated", "imap.gmail.com", ""),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(
        edit_body["connected_account"]["name"],
        "Alice Private Inbox Updated"
    );
    assert_eq!(edit_body["connected_account"]["consecutive_errors"], 0);
    assert!(edit_body["connected_account"]["next_sync_at"].is_null());

    // Run /test immediately after blank-password edit to prove encrypted password was preserved
    let test_after_body = alice_web
        .post_json(
            &format!("/api/connected-accounts/{connected_account_id}/test"),
            json!({}),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(test_after_body["folders"], json!(["INBOX", "School"]));
    check_what_a_new_login_changes(env, &alice_web, connected_account_id).await?;

    // Toggle connected account enabled -> paused -> enabled
    assert_eq!(
        alice_web
            .post_json(
                &format!("/api/connected-accounts/{connected_account_id}/toggle"),
                json!({}),
                StatusCode::OK
            )
            .await?["enabled"],
        false
    );
    assert_eq!(
        alice_web
            .post_json(
                &format!("/api/connected-accounts/{connected_account_id}/toggle"),
                json!({}),
                StatusCode::OK
            )
            .await?["enabled"],
        true
    );

    // Verify draft token is owner-bound (Bob 404 without burning Alice's token) & single-use
    bob_web
        .get_status(
            &format!("/api/connected-accounts/draft/{draft_tok}"),
            StatusCode::NOT_FOUND,
        )
        .await?;
    let alice_draft_body = alice_web
        .get_json(&format!("/api/connected-accounts/draft/{draft_tok}"))
        .await?;
    assert_eq!(alice_draft_body["draft"]["name"], "Alice Private Inbox");
    assert_eq!(alice_draft_body["draft"]["host"], "imap.gmail.com");
    assert_eq!(alice_draft_body["draft"]["username"], "alice@gmail.com");
    alice_web
        .get_status(
            &format!("/api/connected-accounts/draft/{draft_tok}"),
            StatusCode::NOT_FOUND,
        )
        .await?;

    // Verify `orient` folded connected accounts + `manage_connected_account(sync)` (per-user isolated)
    let alice_orient_src = env.tool_ok(&alice_jwt, "orient", json!({})).await?;
    assert_eq!(json_arr(&alice_orient_src, "connected_accounts")?.len(), 1);
    assert_eq!(alice_orient_src["connected_accounts"][0]["kind"], "imap");
    assert!(
        alice_orient_src["connected_accounts"][0]
            .get("password")
            .is_none()
    );

    let bob_orient_src = env.tool_ok(bob_jwt, "orient", json!({})).await?;
    assert_eq!(bob_orient_src["connected_accounts"], Value::Null);

    env.tool_err(
        bob_jwt,
        "manage_connected_account",
        json!({ "action": "sync", "account_id": connected_account_id.to_string() }),
        "NOT_FOUND",
    )
    .await?;

    // A link to edit a connected account changes nothing on the page that the person sees.
    for (setting, value) in [
        ("kind", json!("imap")),
        ("name", json!("Other")),
        ("host_or_url", json!("evil.example.com")),
        ("username", json!("bob@example.com")),
        ("sync_mode", json!("auto")),
        ("enabled", json!(false)),
    ] {
        let mut edit =
            json!({ "action": "setup_link", "account_id": connected_account_id.to_string() });
        edit[setting] = value;
        env.tool_err(
            &alice_jwt,
            "manage_connected_account",
            edit,
            "INVALID_INPUT",
        )
        .await?;
    }
    let edit = json!({ "action": "setup_link", "account_id": connected_account_id.to_string() });
    let edit = env
        .tool_ok(&alice_jwt, "manage_connected_account", edit)
        .await?;
    assert_eq!(edit["mode"], "edit");
    // The saved login can stay, so the link does not ask for it.
    let says = json_str(&edit, "instructions")?;
    assert!(
        says.contains("change the settings") && !says.contains("password"),
        "{says}"
    );

    let link = |address: &str| json!({ "action": "setup_link", "host_or_url": address });
    for wrong in [
        "mail.example?folder=inbox",
        "mail.example:993",
        "imap://mail.example",
    ] {
        let refused = env
            .tool_err(
                &alice_jwt,
                "manage_connected_account",
                link(wrong),
                "INVALID_INPUT",
            )
            .await?;
        let says = json_str(&refused["error"], "message")?;
        assert!(
            says.contains("valid hostname or IP address") && says.contains("Leave out the port"),
            "{wrong}: {says}"
        );
    }
    let paperless = env
        .tool_ok(
            &alice_jwt,
            "manage_connected_account",
            link("Https://paperless.example.com"),
        )
        .await?;
    assert!(json_str(&paperless, "instructions")?.contains("API token"));

    // MCP `manage_connected_account(sync)` refuses `manual` (on-demand) connected accounts with clear guidance
    let manual_sync_refused = env
        .tool_err(
            &alice_jwt,
            "manage_connected_account",
            json!({ "action": "sync", "account_id": connected_account_id.to_string() }),
            "INVALID_INPUT",
        )
        .await?;
    let refused_msg = manual_sync_refused["error"]["message"]
        .as_str()
        .unwrap_or_default();
    assert!(
        refused_msg.contains("configured for on-demand (manual) mode")
            && refused_msg.contains("`search`"),
        "expected clear manual-mode refusal message, got: {refused_msg}"
    );

    // Only the person turns on automatic sync.
    sync_by_itself(&alice_web, &connected_account_id.to_string()).await?;

    let alice_sync_mcp = env
        .tool_ok(
            &alice_jwt,
            "manage_connected_account",
            json!({ "action": "sync", "account_id": connected_account_id.to_string() }),
        )
        .await?;
    assert_eq!(alice_sync_mcp["action"], "sync");
    assert_eq!(
        alice_sync_mcp["account_id"],
        connected_account_id.to_string()
    );

    // The sign-in still counts for an assistant that may use the account.
    let alice_ctx_only = env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read")?;
    for (tool_name, args) in [
        (
            "import_connected_items",
            json!({ "items": [mail(&connected_account_id.to_string(), 1)], "reason": "scope check" }),
        ),
        (
            "manage_connected_account",
            json!({ "action": "sync", "account_id": connected_account_id.to_string() }),
        ),
    ] {
        env.tool_err(&alice_ctx_only, tool_name, args, "INSUFFICIENT_SCOPE")
            .await?;
    }
    // Token lacking baseline `required_scopes` (`context:read`) is rejected at /mcp middleware with 403.
    let alice_no_baseline = env.mint_jwt_with_scopes("rauthy-sub-alice", "sources:read")?;
    let no_baseline_resp = env
        .mcp_raw(
            &alice_no_baseline,
            "tools/call",
            json!({ "name": "search", "arguments": { "query": "school" } }),
        )
        .await?;
    assert_eq!(no_baseline_resp.status(), StatusCode::FORBIDDEN);

    let found = env
        .tool_ok(
            &alice_ctx_only,
            "search",
            json!({ "in": ["mail"], "query": "school" }),
        )
        .await?;
    assert_eq!(found["groups"][0]["state"], "ok", "{found}");
    let no_files = env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read context:write")?;
    // A sync saves attachments, so it needs the scope for files too.
    let sync = json!({ "action": "sync", "account_id": connected_account_id.to_string() });
    let missing = env
        .tool_err(
            &no_files,
            "manage_connected_account",
            sync.clone(),
            "INSUFFICIENT_SCOPE",
        )
        .await?;
    assert!(missing.to_string().contains("vault:write"), "{missing}");
    let can_sync = env.mint_jwt_with_scopes(
        "rauthy-sub-alice",
        "context:read context:write vault:read vault:write",
    )?;
    let synced = env
        .tool_ok(&can_sync, "manage_connected_account", sync)
        .await?;
    assert_eq!(synced["action"], "sync");

    // Console Auth tab: GET /api/auth + per-session & logout-all revocation
    let extra_alice_cookie = env.web_cookie(env.alice_id, "rauthy-sub-alice").await?;
    assert!(extra_alice_cookie.starts_with("lc_session="));

    let auth_body = alice_web.get_json("/api/auth").await?;
    assert_eq!(auth_body["user"], env.alice_role);
    assert_eq!(auth_body["external_as_issuer"], env.rauthy.issuer_url());
    let current_sid = json_str(&auth_body, "current_session_id")?.to_string();
    let sessions_arr = json_arr(&auth_body, "sessions")?;
    assert!(sessions_arr.len() >= 2);
    assert!(!json_arr(&auth_body, "identities")?.is_empty());
    assert!(!json_arr(&auth_body, "audit_log")?.is_empty());

    let other_sid = sessions_arr
        .iter()
        .find_map(|s| {
            let sid = s["id"].as_str()?;
            (sid != current_sid).then(|| sid.to_string())
        })
        .context("expected second Alice web session to revoke")?;

    // Bob CANNOT revoke Alice's browser session
    bob_web
        .delete_json(
            &format!("/api/auth/sessions/{other_sid}"),
            None,
            StatusCode::NOT_FOUND,
        )
        .await?;

    // Alice revokes the second session, then signs out everywhere via POST /api/auth/logout-all
    let rev_one = alice_web
        .delete_json(
            &format!("/api/auth/sessions/{other_sid}"),
            None,
            StatusCode::OK,
        )
        .await?;
    assert_eq!(rev_one["ok"], true);

    let logout_all_resp = alice_web
        .post_status("/api/auth/logout-all", json!({}), StatusCode::OK)
        .await?;
    assert_eq!(
        header_str(
            &logout_all_resp,
            &header::HeaderName::from_static("clear-site-data")
        )?,
        "\"cache\""
    );
    let logout_all_json: Value = logout_all_resp.json().await?;
    assert_eq!(logout_all_json, json!({ "ok": true }));
    let logged: (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT actor_app, change_reason FROM context.audit_log
         WHERE table_name = 'context.users' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(
        logged,
        (
            Some("console-ui".into()),
            Some("user requested logout-all".into())
        )
    );

    // Persistent `tokens_valid_after` cutoff MUST immediately invalidate old web session & MCP JWT
    let stale_me = alice_web.get_json("/api/me").await?;
    assert_eq!(
        stale_me["authenticated"], false,
        "POST /api/auth/logout-all must immediately invalidate active web session"
    );
    let stale_mcp_resp = env
        .mcp_raw(
            &alice_jwt,
            "tools/call",
            json!({ "name": "orient", "arguments": {} }),
        )
        .await?;
    assert_eq!(
        stale_mcp_resp.status(),
        StatusCode::UNAUTHORIZED,
        "POST /api/auth/logout-all must immediately invalidate active MCP access JWT"
    );

    // Wait >1s past second-truncated `tokens_valid_after`, then re-mint Alice's session & JWT
    tokio::time::sleep(Duration::from_millis(1100)).await;
    alice_jwt = env.alice_jwt()?;
    alice_web = env.alice_web().await?;

    // Deleting connected account removes it cleanly without deleting already-imported documents
    let del_json = alice_web
        .delete_json(
            &format!("/api/connected-accounts/{connected_account_id}"),
            None,
            StatusCode::OK,
        )
        .await?;
    assert_eq!(del_json["deleted"], true);
    let still_there = env
        .tool_ok(
            &alice_jwt,
            "get_record",
            json!({ "id": synced_document_id }),
        )
        .await?;
    assert_eq!(still_there["title"], "Field Trip Permission Slip");

    // Logout revokes the opaque BFF web session immediately and emits Clear-Site-Data
    let logout_resp = alice_web
        .post_status("/api/logout", json!({}), StatusCode::OK)
        .await?;
    assert_eq!(
        header_str(
            &logout_resp,
            &header::HeaderName::from_static("clear-site-data")
        )?,
        "\"cache\""
    );
    let logout_cookies: Vec<&str> = logout_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().context("non-ASCII Set-Cookie header on logout"))
        .collect::<Result<_>>()?;
    assert!(
        logout_cookies
            .iter()
            .any(|c| c.contains("Path=/;") && c.contains("Max-Age=0")),
        "logout must clear Path=/ cookie, got {logout_cookies:?}"
    );
    assert_eq!(logout_resp.json::<Value>().await?["ok"], true);

    let replay_after_logout = alice_web.get_json("/api/me").await?;
    assert_eq!(
        replay_after_logout["authenticated"], false,
        "replaying a logged-out lc_session cookie must be rejected immediately"
    );

    // Verify append-only ingest.audit_log recorded every connected account action with zero leaked secrets
    let audit_rows = sqlx::query(
        "SELECT action, actor, connected_account_id, auth_key_id, session_jti, enc_key_id, details::text AS details_text
         FROM ingest.audit_log
         WHERE owner_role = $1
         ORDER BY id ASC",
    )
    .bind(&env.alice_role)
    .fetch_all(&env.ephemeral_admin_pool)
    .await?;

    let actions: Vec<String> = audit_rows
        .iter()
        .map(|r| sqlx::Row::get::<String, _>(r, "action"))
        .collect();
    [
        "connected_account.draft_created",
        "connected_account.created",
        "connected_account.tested",
        "connected_account.synced",
        "connected_account.updated",
        "connected_account.toggled",
        "connected_account.deleted",
    ]
    .into_iter()
    .for_each(|expected_action| {
        assert!(
            actions.iter().any(|a| a == expected_action),
            "expected {expected_action:?} in ingest.audit_log, got {actions:?}"
        );
    });

    // A link to change an account says of which kind it is, although the assistant does not enter it.
    let edits: Vec<Value> = audit_rows
        .iter()
        .filter(|row| {
            sqlx::Row::get::<String, _>(*row, "action") == "connected_account.draft_created"
        })
        .map(|row| serde_json::from_str(sqlx::Row::get(row, "details_text")))
        .collect::<Result<_, _>>()?;
    assert!(
        edits
            .iter()
            .any(|draft| draft["mode"] == "edit" && draft["kind"] == "imap"),
        "{edits:?}"
    );

    audit_rows.iter().for_each(|row| {
        let action: String = sqlx::Row::get(row, "action");
        let actor: String = sqlx::Row::get(row, "actor");
        let auth_key_id: Option<String> = sqlx::Row::get(row, "auth_key_id");
        let session_jti: Option<String> = sqlx::Row::get(row, "session_jti");
        let enc_key_id: Option<String> = sqlx::Row::get(row, "enc_key_id");
        let details_text: String = sqlx::Row::get(row, "details_text");

        if [
            myctx_database::connected_accounts::audit::AUDIT_ACTOR_CLI,
            myctx_database::connected_accounts::audit::AUDIT_ACTOR_SCHEDULER,
        ]
        .contains(&actor.as_str())
        {
            assert_eq!(action, "connected_account.synced");
            assert!(auth_key_id.is_none() && session_jti.is_none());
        } else if actor == "sources-ui" {
            assert!(
                session_jti.as_deref().is_some_and(|s| !s.is_empty()),
                "expected non-empty session_jti on sources-ui action {action}"
            );
        } else {
            assert!(
                auth_key_id.as_deref().is_some_and(|s| !s.is_empty()),
                "expected non-empty auth_key_id on MCP action {action}"
            );
            assert!(session_jti.is_none());
        }
        if matches!(
            action.as_str(),
            "connected_account.created"
                | "connected_account.tested"
                | "connected_account.synced"
                | "connected_account.updated"
        ) {
            assert!(
                enc_key_id == env.keys.id(),
                "{action} names the key {enc_key_id:?}"
            );
        }
        assert!(
            !details_text.contains("super-secret-app-pw"),
            "password must NEVER appear in ingest.audit_log details ({action})"
        );
        assert!(
            !details_text.contains(&alice_session_jwt),
            "session token must NEVER appear in ingest.audit_log details ({action})"
        );
    });

    // Verify auth lifecycle events were recorded in mcp.auth_audit_log
    let auth_audit_actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM mcp.auth_audit_log WHERE user_id = $1 ORDER BY id ASC",
    )
    .bind(env.alice_id.as_uuid())
    .fetch_all(&env.ephemeral_admin_pool)
    .await?;
    [
        "session.login",
        "session.revoked",
        "session.revoked_all",
        "session.logout",
    ]
    .into_iter()
    .for_each(|expected_auth_action| {
        assert!(
            auth_audit_actions.iter().any(|a| a == expected_auth_action),
            "expected {expected_auth_action:?} in mcp.auth_audit_log, got {auth_audit_actions:?}"
        );
    });

    check_accounts_that_do_not_open(env).await?;
    Ok(())
}

fn alice(env: &TestServer) -> Caller {
    crate::alice_with(env, EffectiveScopes::console_full())
}

/// The mailbox was synced, and then saved without a new password.
async fn check_what_a_new_login_changes(
    env: &TestServer,
    alice: &WebClient<'_>,
    connected_account_id: Uuid,
) -> Result<()> {
    let saved = async || -> Result<(i64, Value, Value)> {
        Ok(sqlx::query_as(
            "SELECT (SELECT count(*) FROM ingest.sync_places WHERE connected_account_id = $1),
                    details -> 'password_rotated', details -> 'endpoint_changed'
             FROM ingest.audit_log
             WHERE connected_account_id = $1 AND action = 'connected_account.updated' ORDER BY id DESC LIMIT 1",
        )
        .bind(connected_account_id)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?)
    };
    let (places, password_is_new, server_is_new) = saved().await?;
    assert!(places > 0, "the sync starts again for the same login");
    assert_eq!(
        (password_is_new, server_is_new),
        (json!(false), json!(false))
    );
    // The next sync starts again. The last login is the first one, for the checks that follow.
    for (host, password, other_server) in [
        ("imap.gmail.com", "another-app-pw", false),
        ("imap.example.com", "another-app-pw", true),
        ("imap.gmail.com", "super-secret-app-pw", true),
    ] {
        sqlx::query(
            "INSERT INTO ingest.sync_places (connected_account_id, part, place) VALUES ($1, 'before', '1')",
        )
        .bind(connected_account_id)
        .execute(&env.ephemeral_admin_pool)
        .await?;
        let payload = imap_connected_account_payload("Alice Private Inbox Updated", host, password);
        let path = format!("/api/connected-accounts/{connected_account_id}");
        alice.put_json(&path, payload, StatusCode::OK).await?;
        assert_eq!(
            saved().await?,
            (0, json!(true), json!(other_server)),
            "{host}"
        );
    }
    Ok(())
}

/// Settings that the connector cannot read are never saved. Somebody can still replace them, and a lost login too.
async fn check_accounts_that_do_not_open(env: &TestServer) -> Result<()> {
    let (caller, connections) = (alice(env), connections(env));
    let username = Username::try_new(env.alice_role.as_str())?;
    let owner = ConnectedAccountOwner {
        id: env.alice_id,
        username: &username,
    };
    let audit = ConnectedAccountAuditMeta {
        actor: ConnectedAccountAuditActor::Cli,
        auth_key_id: None,
        session_jti: None,
        enc_key_id: None,
    };
    let good = connections.check_settings(
        ConnectorKind::Imap,
        json!({ "host": "imap.example.com", "sync_mode": "manual" }),
    )?;
    let mut unreadable = good.clone();
    unreadable.saved = json!({ "sync_mode": "manual" });
    let new_login = || {
        Login::of(&json!({ "username": "alice@example.com", "password": "app-password" }))
            .map(LoginChange::New)
    };
    let keep = || LoginChange::Keep {
        username: Some("alice@example.com".into()),
    };
    let change = |settings: &Settings, login| {
        anyhow::Ok(ConnectedAccountChange {
            name: ConnectedAccountName::try_new("Does not open")?,
            kind: ConnectorKind::Imap,
            settings: settings.clone(),
            login,
            enabled: true,
            assistant_access: None,
        })
    };
    let create = async |settings: &Settings| {
        let change = change(settings, new_login()?)?;
        anyhow::Ok(
            create_connected_account_with_limit(&connections, &caller, owner, 100, change, audit)
                .await,
        )
    };
    let before = list_user_connected_accounts(&connections, &caller)
        .await?
        .len();
    assert!(create(&unreadable).await?.is_err());
    assert_eq!(
        list_user_connected_accounts(&connections, &caller)
            .await?
            .len(),
        before
    );

    let id = create(&good).await??.0.id;
    let update = async |settings: &Settings, login| {
        let change = change(settings, login)?;
        anyhow::Ok(
            update_connected_account_tx(&connections, &caller, owner, id, change, audit).await,
        )
    };
    assert!(update(&unreadable, keep()).await?.is_err());
    update(&good, keep())
        .await??
        .context("the account is as before")?;
    for (broken, answer) in [
        (
            "config = '{\"sync_mode\": \"manual\"}'",
            "Password must be re-entered",
        ),
        (
            // Damage the login without changing the registered key ID.
            "login = substr(login::bytea, 1, octet_length(login::bytea) - 1)",
            "Unable to decrypt",
        ),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE ingest.connected_accounts SET {broken} WHERE id = $1"
        )))
        .bind(id.as_uuid())
        .execute(&env.ephemeral_admin_pool)
        .await?;
        let kept = update(&good, keep()).await?;
        assert!(
            matches!(&kept, Err(ConnectedAccountError::Invalid(text)) if text.starts_with(answer)),
            "{kept:?}"
        );
        update(&good, new_login()?).await??.context("a new login")?;
        let account = get_user_connected_account(&connections, &caller, id).await?;
        open_login(&account.context("the repaired account")?, &env.keys)?;
    }
    // Deletion also works on a server where sync is off.
    let auth = AuthUser {
        caller,
        db_role: username,
    };
    assert!(
        connections
            .delete_connected_account(None, &auth, id, audit)
            .await?
    );
    assert!(
        get_user_connected_account(&connections, &auth.caller, id)
            .await?
            .is_none()
    );
    Ok(())
}

fn database(env: &TestServer) -> Database {
    Database::new(
        env.pools.clone(),
        env.keys.clone(),
        env.config.server.trash_days,
    )
}

fn connections(env: &TestServer) -> Connections {
    Connections::new(
        database(env),
        env.pools.clone(),
        env.keys.clone(),
        mock_connectors(),
    )
}

async fn check_cursor_conflicts(env: &TestServer, connected_account_id: Uuid) -> Result<()> {
    use myctx_database::connected_accounts::syncs::{
        SyncFailure, get_place, record_sync_error, record_sync_success, save_place,
    };
    use myctx_types::SyncPart;
    let connected_account_uuid =
        myctx_types::ConnectedAccountUuid::from_non_nil(connected_account_id)?;
    let (pools, ctx) = (&env.pools, &alice(env));
    let connected_account =
        get_user_connected_account(&connections(env), ctx, connected_account_uuid)
            .await?
            .context("new mailbox")?
            .revision();
    let part = SyncPart::try_new("test-folder")?;
    let place = |validity: u32, uid: u32| json!({"uidvalidity": validity, "last_uid": uid});
    let (first, next) = (place(5, 17), place(6, 1));
    save_place(pools, ctx, connected_account, &part, None, &first).await?;
    save_place(pools, ctx, connected_account, &part, Some(&first), &next).await?;
    assert!(
        save_place(
            pools,
            ctx,
            connected_account,
            &part,
            Some(&first),
            &place(5, 18)
        )
        .await
        .is_err()
    );
    assert_eq!(
        get_place(pools, ctx, connected_account_uuid, &part).await?,
        Some(next)
    );
    // Simulate a connected account reset on another replica, including losing the cursor.
    sqlx::query("UPDATE ingest.connected_accounts SET config=config WHERE id=$1")
        .bind(connected_account_id)
        .execute(&env.ephemeral_admin_pool)
        .await?;
    sqlx::query("DELETE FROM ingest.sync_places WHERE connected_account_id=$1 AND part=$2")
        .bind(connected_account_id)
        .bind(part.as_str())
        .execute(&env.ephemeral_admin_pool)
        .await?;
    assert!(
        save_place(pools, ctx, connected_account, &part, None, &place(5, 19))
            .await
            .is_err()
    );
    assert!(
        get_place(pools, ctx, connected_account_uuid, &part)
            .await?
            .is_none()
    );
    // A server that lost its claim must not overwrite the result of the next one.
    let sync_every = Duration::from_secs(300);
    let succeeded = record_sync_success(pools, ctx, connected_account, sync_every, 1).await;
    let failed = record_sync_error(
        pools,
        ctx,
        connected_account,
        sync_every,
        0,
        SyncFailure::LoginRefused,
    )
    .await;
    [succeeded, failed].iter().for_each(|saved| {
        assert!(matches!(saved, Err(ServiceError::Conflict(_))), "{saved:?}");
    });
    Ok(())
}
