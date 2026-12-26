#![expect(
    clippy::disallowed_methods,
    reason = "tests open a second pool with the same login"
)]

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::body::{Body, to_bytes};
use http::{StatusCode, header};
use myctx::db::{DbPools, TxContext};
use myctx::files::FilesState;
use myctx::self_check::verify_ingest_schema;
use myctx::server::{ServerComponents, build_app};
use myctx::sources::store::{
    ImapCursor, ImapSourceConfig, SourceRecord, SyncClaim, get_user_source, list_sources_to_sync,
};
use myctx::sources::{
    FolderFetchResult, ImapCredentials, ImapTransport, SourceCipher, SourceSyncEngine,
};
use myctx::types::BoxFuture;
use myctx_blobs::{BlobStore, LocalPlaintextBlobStore};
use myctx_test_support::fixtures::{
    TestServer, WebClient, assert_no_store_headers, build_multipart_body, extract_location_url,
    extract_query_params, extract_set_cookie_pair, header_str, json_arr, json_str, json_uuid,
};
use myctx_test_support::mocks::MockImapTransport;
use myctx_types::{EffectiveScopes, ImapFolder};
use reqwest::Method;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use url::Url;
use uuid::Uuid;

fn imap_source_payload(name: &str, host: &str, password: &str) -> Value {
    json!({
        "name": name,
        "host": host,
        "port": 993,
        "tls_mode": "implicit",
        "username": "alice@gmail.com",
        "password": password,
        "folders": ["INBOX"],
        "default_tags": ["email", "personal"],
        "sender_rules_text": "school-portal.example=school",
        "only_matching_rules": false,
        "save_attachments": true,
        "max_initial_messages": 50,
        "poll_interval_secs": 300,
        "enabled": true
    })
}

/// Per-User Self-Service IMAP Email Sources (Embedded WebAssembly UI + JSON API + Sync)
/// plus the DB Content Preview API suite.
pub async fn sources_ui_and_sync(
    env: &TestServer,
    mut alice_jwt: String,
    bob_jwt: &str,
) -> Result<()> {
    verify_ingest_schema(&env.pools)
        .await
        .context("Flow 9: verify_ingest_schema failed")?;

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

    // Legacy `/sources` redirects cleanly to `/?tab=sources` (and preserves `?draft=...`)
    for (path, expected_loc) in [
        ("/sources", "/?tab=sources"),
        ("/sources?draft=legacy-tok", "/?draft=legacy-tok"),
    ] {
        let redir = env.get(path).await?;
        assert_eq!(redir.status(), StatusCode::SEE_OTHER);
        assert_eq!(header_str(&redir, &header::LOCATION)?, expected_loc);
    }

    let app_js_resp = env.get(&app_js_path).await?;
    assert_eq!(app_js_resp.status(), StatusCode::OK);
    let app_js_body = app_js_resp.text().await?;
    let wasm_bg_path = extract_asset(&app_js_body, "/assets/myctx-web_bg.")?;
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
    assert_eq!(anon_me["sources_enabled"], true);

    // Unauthenticated POST /api/sources -> 401
    let unauth_create = env
        .sources_api(Method::POST, "/api/sources", None, None, Some(json!({})))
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
            "manage_source",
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
    assert_eq!(json_arr(&alice_me, "sources")?.len(), 0);
    let alice_csrf = json_str(&alice_me, "csrf_token")?.to_string();
    assert!(!alice_csrf.is_empty());
    let mut alice_web = env.web_client(alice_session_cookie, alice_csrf);

    // Invalid X-CSRF-Token on POST /api/sources MUST be rejected with 403
    let bad_csrf_resp = env
        .sources_api(
            Method::POST,
            "/api/sources",
            Some(&alice_web.cookie),
            Some("forged-csrf-token"),
            Some(imap_source_payload(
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

    // Alice connects a new IMAP email source via POST /api/sources
    let create_resp = alice_web
        .post_status(
            "/api/sources",
            imap_source_payload(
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
    assert_eq!(created_body["source"]["name"], "Alice Private Inbox");
    assert_eq!(created_body["source"]["username"], "alice@gmail.com");
    assert!(created_body["source"].get("password").is_none());
    let source_id = json_uuid(&created_body["source"], "id")?;

    check_cursor_conflicts(env, source_id).await?;

    // GET /api/me shows username & source name but NEVER echoes the password
    let me2_text = alice_web.get("/api/me").await?.text().await?;
    assert!(me2_text.contains("Alice Private Inbox"));
    assert!(me2_text.contains("alice@gmail.com"));
    assert!(!me2_text.contains("super-secret-app-pw"));

    // Bob logs in and CANNOT see or delete Alice's source
    let (bob_web, bob_me) = env.web_session(env.bob_id, "rauthy-sub-bob").await?;
    assert_eq!(json_arr(&bob_me, "sources")?.len(), 0);
    let bob_del_body = bob_web
        .delete_json(
            &format!("/api/sources/{source_id}"),
            None,
            StatusCode::NOT_FOUND,
        )
        .await?;
    assert_eq!(bob_del_body["error"]["message"], "Source not found.");

    // Alice tests connection & lists folders via MockImapTransport
    let test_body = alice_web
        .post_json(
            &format!("/api/sources/{source_id}/test"),
            json!({}),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(test_body["folders"], json!(["INBOX", "School"]));

    let queued = get_user_source(
        &env.pools,
        &alice_ctx(env),
        myctx_types::SourceUuid::from_non_nil(source_id)?,
    )
    .await?
    .context("mailbox before sync")?;
    // Alice triggers Sync Now -> imports school email + PDF attachment into alice's userspace
    let sync_body = alice_web
        .post_json(
            &format!("/api/sources/{source_id}/sync"),
            json!({}),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(sync_body["outcome"]["fetched_messages"], 1);
    assert_eq!(sync_body["outcome"]["imported_documents"], 1);
    assert_eq!(sync_body["outcome"]["attached_files"], 1);
    assert_eq!(sync_body["source"]["last_sync_count"], 1);
    assert!(sync_body["source"]["last_sync_at"].is_string());
    assert!(sync_body["source"]["last_success_at"].is_string());
    assert!(sync_body["source"]["next_sync_at"].is_string());
    assert_eq!(sync_body["source"]["consecutive_errors"], 0);

    // Verify synced email landed in Alice's private userspace with school tag + PDF file
    let search_school = env
        .tool_ok(
            &alice_jwt,
            "search_documents",
            json!({ "query": "Field Trip Permission", "space": env.alice_role, "tags": ["school"] }),
        )
        .await?;
    let hits = json_arr(&search_school, "documents")?;
    assert_eq!(
        hits.len(),
        1,
        "expected 1 synced school email in alice userspace"
    );
    let synced_document_id = json_str(&hits[0], "id")?.to_string();

    let synced_document = env
        .tool_ok(
            &alice_jwt,
            "get_document",
            json!({ "id": synced_document_id }),
        )
        .await?;
    assert_eq!(synced_document["space"], env.alice_role);
    let synced_files = json_arr(&synced_document, "files")?;
    assert_eq!(
        synced_files.len(),
        1,
        "expected PDF attachment in vault.files"
    );
    assert_eq!(synced_files[0]["filename"], "permission.pdf");
    assert_eq!(synced_files[0]["mime_type"], "application/pdf");

    // Bob CANNOT see Alice's synced email
    let bob_search_school = env
        .tool_ok(
            bob_jwt,
            "search_documents",
            json!({ "query": "Field Trip Permission" }),
        )
        .await?;
    assert_eq!(json_arr(&bob_search_school, "documents")?.len(), 0);

    // A request queued before the other server completed must re-read
    // the current mailbox and cursor before it contacts IMAP.
    let stale_retry = env.sync_engine.sync_source_record(&queued).await?;
    assert_eq!(stale_retry.imported_documents, 0);
    assert_eq!(stale_retry.fetched_messages, 0);
    assert!(env.sync_engine.sync_due_sources().await?.is_empty());

    check_second_server(env, &queued).await?;

    // The scheduler finds a due mailbox and syncs it as its owner, but not one that changed
    // after it was listed.
    let set_mode = "UPDATE ingest.sources SET next_sync_at = NULL,
         config = jsonb_set(config, '{sync_mode}', to_jsonb($2::text)) WHERE id = $1";
    sqlx::query(set_mode)
        .bind(source_id)
        .bind("auto")
        .execute(&env.ephemeral_admin_pool)
        .await?;
    let source_uuid = myctx_types::SourceUuid::from_non_nil(source_id)?;
    let find_due = async || {
        let targets = list_sources_to_sync(&env.pools).await?;
        targets.into_iter().find(|t| t.due).context("due mailbox")
    };
    let load = async || {
        get_user_source(&env.pools, &alice_ctx(env), source_uuid)
            .await?
            .context("mailbox")
    };
    let listed = find_due().await?;
    assert!(listed.is_current(&load().await?));
    sqlx::query(set_mode)
        .bind(source_id)
        .bind("auto")
        .execute(&env.ephemeral_admin_pool)
        .await?;
    assert!(!listed.is_current(&load().await?));
    let synced = env.sync_engine.sync_due_sources().await?;
    assert_eq!(synced.len(), 1);
    assert_eq!(synced[0].source_id, source_uuid);
    assert_eq!(synced[0].owner_user_id, env.alice_id);
    assert!(
        env.sync_engine.sync_due_sources().await?.is_empty(),
        "a finished sync must set the next time"
    );
    sqlx::query(set_mode)
        .bind(source_id)
        .bind("manual")
        .execute(&env.ephemeral_admin_pool)
        .await?;

    // Re-sync is incremental & idempotent
    let sync_again_body = alice_web
        .post_json(
            &format!("/api/sources/{source_id}/sync"),
            json!({}),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(sync_again_body["outcome"]["imported_documents"], 0);
    assert_eq!(sync_again_body["outcome"]["fetched_messages"], 0);

    // PUT leaving password blank MUST FAIL if host changes
    let host_swap_body = alice_web
        .put_json(
            &format!("/api/sources/{source_id}"),
            imap_source_payload("Alice Private Inbox", "attacker.example.com", ""),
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
            &format!("/api/sources/{source_id}"),
            imap_source_payload("Alice Private Inbox Updated", "imap.gmail.com", ""),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(edit_body["source"]["name"], "Alice Private Inbox Updated");
    assert_eq!(edit_body["source"]["consecutive_errors"], 0);
    assert!(edit_body["source"]["next_sync_at"].is_null());

    // Run /test immediately after blank-password edit to prove encrypted password was preserved
    let test_after_body = alice_web
        .post_json(
            &format!("/api/sources/{source_id}/test"),
            json!({}),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(test_after_body["folders"], json!(["INBOX", "School"]));

    // Toggle source enabled -> paused -> enabled
    assert_eq!(
        alice_web
            .post_json(
                &format!("/api/sources/{source_id}/toggle"),
                json!({}),
                StatusCode::OK
            )
            .await?["enabled"],
        false
    );
    assert_eq!(
        alice_web
            .post_json(
                &format!("/api/sources/{source_id}/toggle"),
                json!({}),
                StatusCode::OK
            )
            .await?["enabled"],
        true
    );

    // Verify draft token is owner-bound (Bob 404 without burning Alice's token) & single-use
    bob_web
        .get_status(&format!("/api/draft/{draft_tok}"), StatusCode::NOT_FOUND)
        .await?;
    let alice_draft_body = alice_web
        .get_json(&format!("/api/draft/{draft_tok}"))
        .await?;
    assert_eq!(alice_draft_body["draft"]["name"], "Alice Private Inbox");
    assert_eq!(alice_draft_body["draft"]["host"], "imap.gmail.com");
    assert_eq!(alice_draft_body["draft"]["username"], "alice@gmail.com");
    alice_web
        .get_status(&format!("/api/draft/{draft_tok}"), StatusCode::NOT_FOUND)
        .await?;

    // Verify `orient` folded sources + `manage_source(sync/update)` (per-user isolated)
    let alice_orient_src = env.tool_ok(&alice_jwt, "orient", json!({})).await?;
    assert_eq!(
        alice_orient_src["sources_console_url"],
        format!("{}/?tab=sources", env.base_url)
    );
    assert_eq!(json_arr(&alice_orient_src, "sources")?.len(), 1);
    assert_eq!(alice_orient_src["sources"][0]["kind"], "imap");
    assert!(alice_orient_src["sources"][0].get("password").is_none());

    let bob_orient_src = env.tool_ok(bob_jwt, "orient", json!({})).await?;
    assert_eq!(json_arr(&bob_orient_src, "sources")?.len(), 0);

    env.tool_err(
        bob_jwt,
        "manage_source",
        json!({ "action": "sync", "source_id": source_id.to_string() }),
        "NOT_FOUND",
    )
    .await?;

    // Edit setup_link anti-phishing guard: cannot swap `host_or_url` on existing source
    env.tool_err(
        &alice_jwt,
        "manage_source",
        json!({
            "action": "setup_link",
            "source_id": source_id.to_string(),
            "host_or_url": "evil.example.com"
        }),
        "INVALID_INPUT",
    )
    .await?;

    // MCP `manage_source(sync)` refuses `manual` (on-demand) sources with clear guidance
    let manual_sync_refused = env
        .tool_err(
            &alice_jwt,
            "manage_source",
            json!({ "action": "sync", "source_id": source_id.to_string() }),
            "INVALID_INPUT",
        )
        .await?;
    let refused_msg = manual_sync_refused["error"]["message"]
        .as_str()
        .unwrap_or_default();
    assert!(
        refused_msg.contains("configured for on-demand (manual) mode")
            && refused_msg.contains("search_sources"),
        "expected clear manual-mode refusal message, got: {refused_msg}"
    );

    // Switch source to `auto` mode directly via MCP `manage_source(action: "update")`!
    let upd_auto = env
        .tool_ok(
            &alice_jwt,
            "manage_source",
            json!({
                "action": "update",
                "source_id": source_id.to_string(),
                "name": "Alice Private Inbox Updated",
                "sync_mode": "auto",
                "enabled": true
            }),
        )
        .await?;
    assert_eq!(upd_auto["action"], "update");
    assert_eq!(upd_auto["name"], "Alice Private Inbox Updated");
    assert_eq!(upd_auto["sync_mode"], "auto");
    assert_eq!(upd_auto["enabled"], true);

    let alice_sync_mcp = env
        .tool_ok(
            &alice_jwt,
            "manage_source",
            json!({ "action": "sync", "source_id": source_id.to_string() }),
        )
        .await?;
    assert_eq!(alice_sync_mcp["action"], "sync");
    assert_eq!(alice_sync_mcp["source_id"], source_id.to_string());

    // Scoped MCP enforcement for sources:read / sources:write tools
    let alice_ctx_only = env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read")?;
    for (tool_name, args) in [
        ("search_sources", json!({ "query": "school" })),
        (
            "get_source_document",
            json!({ "source_id": source_id.to_string(), "folder": "INBOX", "uid": 1 }),
        ),
        (
            "manage_source",
            json!({ "action": "sync", "source_id": source_id.to_string() }),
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
            json!({ "name": "search_sources", "arguments": { "query": "school" } }),
        )
        .await?;
    assert_eq!(no_baseline_resp.status(), StatusCode::FORBIDDEN);

    let alice_src_read =
        env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read sources:read")?;
    let src_read_search = env
        .tool_ok(
            &alice_src_read,
            "search_sources",
            json!({ "query": "school" }),
        )
        .await?;
    assert!(src_read_search["documents"].is_array());
    env.tool_err(
        &alice_src_read,
        "manage_source",
        json!({ "action": "sync", "source_id": source_id.to_string() }),
        "INSUFFICIENT_SCOPE",
    )
    .await?;
    env.tool_err(
        &alice_src_read,
        "import_source_document",
        json!({ "source_id": source_id.to_string(), "folder": "INBOX", "uid": 1, "reason": "scope check" }),
        "INSUFFICIENT_SCOPE",
    )
    .await?;
    let alice_src_rw = env.mint_jwt_with_scopes(
        "rauthy-sub-alice",
        "context:read sources:read sources:write",
    )?;
    // A sync creates documents and saves attachments, so it needs those scopes too.
    let sync = json!({ "action": "sync", "source_id": source_id.to_string() });
    let update = |mut args: Value| {
        args["action"] = json!("update");
        args["source_id"] = json!(source_id.to_string());
        args
    };
    for args in [
        sync.clone(),
        update(json!({ "sync_mode": "auto" })),
        update(json!({ "enabled": true })),
    ] {
        env.tool_err(&alice_src_rw, "manage_source", args, "INSUFFICIENT_SCOPE")
            .await?;
    }
    env.tool_ok(
        &alice_src_rw,
        "manage_source",
        update(json!({ "name": "Alice Private Inbox Updated" })),
    )
    .await?;
    let no_files = env.mint_jwt_with_scopes(
        "rauthy-sub-alice",
        "context:read context:write sources:read sources:write",
    )?;
    let missing = env
        .tool_err(
            &no_files,
            "manage_source",
            sync.clone(),
            "INSUFFICIENT_SCOPE",
        )
        .await?;
    assert!(missing.to_string().contains("vault:write"), "{missing}");
    let can_sync = env.mint_jwt_with_scopes(
        "rauthy-sub-alice",
        "context:read context:write vault:read vault:write sources:read sources:write",
    )?;
    let synced = env.tool_ok(&can_sync, "manage_source", sync).await?;
    assert_eq!(synced["action"], "sync");
    env.tool_err(
        &alice_src_rw,
        "import_source_document",
        json!({ "source_id": source_id.to_string(), "folder": "INBOX", "uid": 1, "reason": "scope check" }),
        "INSUFFICIENT_SCOPE",
    )
    .await?;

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
    assert_eq!(logout_all_json["ok"], true);
    assert!(
        logout_all_json["revoked_count"]
            .as_u64()
            .context("missing revoked_count in logout-all response")?
            >= 1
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

    // Deleting source removes it cleanly without deleting already-imported documents
    let del_json = alice_web
        .delete_json(&format!("/api/sources/{source_id}"), None, StatusCode::OK)
        .await?;
    assert_eq!(del_json["deleted"], true);
    let still_there = env
        .tool_ok(
            &alice_jwt,
            "get_document",
            json!({ "id": synced_document_id }),
        )
        .await?;
    assert_eq!(still_there["title"], "Field Trip Permission Slip");

    // DB Content Preview API (/api/content/*)
    Box::pin(verify_content_preview_api(
        env,
        &alice_web,
        &bob_web,
        &alice_jwt,
        &synced_document_id,
    ))
    .await?;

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

    // Verify append-only ingest.audit_log recorded every source action with zero leaked secrets
    let audit_rows = sqlx::query(
        "SELECT action, actor, source_id, auth_key_id, session_jti, enc_key_id, details::text AS details_text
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
        "source.draft_created",
        "source.created",
        "source.tested",
        "source.synced",
        "source.updated",
        "source.toggled",
        "source.deleted",
    ]
    .into_iter()
    .for_each(|expected_action| {
        assert!(
            actions.iter().any(|a| a == expected_action),
            "expected {expected_action:?} in ingest.audit_log, got {actions:?}"
        );
    });

    audit_rows.iter().for_each(|row| {
        let action: String = sqlx::Row::get(row, "action");
        let actor: String = sqlx::Row::get(row, "actor");
        let auth_key_id: Option<String> = sqlx::Row::get(row, "auth_key_id");
        let session_jti: Option<String> = sqlx::Row::get(row, "session_jti");
        let enc_key_id: Option<String> = sqlx::Row::get(row, "enc_key_id");
        let details_text: String = sqlx::Row::get(row, "details_text");

        if [
            myctx::sources::store::AUDIT_ACTOR_CLI,
            myctx::sources::store::AUDIT_ACTOR_SCHEDULER,
        ]
        .contains(&actor.as_str())
        {
            assert_eq!(action, "source.synced");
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
            "source.created" | "source.tested" | "source.synced" | "source.updated"
        ) {
            assert!(
                enc_key_id.as_deref().is_some_and(|s| s.starts_with("v1:")),
                "expected v1:* enc_key_id on {action}, got {enc_key_id:?}"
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

    Ok(())
}

struct PreviewFixtures {
    fam_document_id: Uuid,
    archived_document_id: Uuid,
    inline_file_id: Uuid,
    paperless_file_id: Uuid,
    inline_pdf_bytes: &'static [u8],
    secret_key_name: &'static str,
    secret_value: &'static str,
    long_body: String,
    total_expected_chars: i64,
}

async fn verify_content_preview_api(
    env: &TestServer,
    alice: &WebClient<'_>,
    bob: &WebClient<'_>,
    alice_jwt: &str,
    alice_private_email_id: &str,
) -> Result<()> {
    // 1. Unauthenticated requests to all content endpoints must return 401 + no-store
    let random_file_id = Uuid::now_v7();
    for path in [
        "/api/content/overview",
        "/api/content/files",
        "/api/content/documents",
        &format!("/api/content/documents/{alice_private_email_id}"),
        &format!("/api/content/documents/{alice_private_email_id}/versions"),
        &format!("/api/content/documents/{alice_private_email_id}/versions/1"),
        &format!("/api/content/documents/{alice_private_email_id}/relations"),
        &format!("/api/content/files/{random_file_id}"),
        &format!("/api/content/files/{random_file_id}/text"),
    ] {
        let resp = env.get(path).await?;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "expected 401 for {path}"
        );
        assert_no_store_headers(&resp)?;
    }

    let fx = seed_preview_fixtures(env, alice_jwt).await?;
    let kid = env.web_client(env.web_cookie(env.kid_id, "rauthy-sub-kid").await?, "");

    // One result per document. Only a matching key is visible, never its value.
    for (query, kind) in [
        ("family-dossier.pdf", "file"),
        ("sensitive", "secret_field"),
    ] {
        let web = alice
            .get_json(&format!(
                "/api/content/documents?q={query}&tag=preview-test"
            ))
            .await?;
        let mcp = env
            .tool_ok(
                alice_jwt,
                "search_documents",
                json!({"query":query,"tags":["preview-test"]}),
            )
            .await?;
        [web, mcp].into_iter().try_for_each(|result| {
            let documents = json_arr(&result, "documents")?;
            let hits: Vec<_> = documents
                .iter()
                .filter(|r| r["id"] == fx.fam_document_id.to_string())
                .collect();
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0]["matches"][0]["kind"], kind);
            if kind == "file" {
                assert_eq!(
                    hits[0]["matches"][0]["file_id"],
                    fx.inline_file_id.to_string()
                );
                assert!(!result.to_string().contains(fx.secret_key_name));
            } else {
                assert_eq!(hits[0]["matches"][0]["key"], fx.secret_key_name);
            }
            assert!(!result.to_string().contains(fx.secret_value));
            anyhow::Ok(())
        })?;
    }
    // Both files match. The parent and its tags still count once.
    let both = alice
        .get_json("/api/content/documents?q=pdf&tag=preview-test")
        .await?;
    let documents = json_arr(&both, "documents")?;
    assert_eq!(documents.len(), 1);
    assert_eq!(documents[0]["file_count"], 2);
    assert_eq!(json_arr(&documents[0], "matches")?.len(), 2);
    assert!(
        json_arr(&both, "related_tags")?
            .iter()
            .any(|t| t["tag"] == "passport-renewal" && t["document_count"] == 1)
    );

    // A vault-only grant can discover the file but not the title, even as a search oracle.
    let mut tx = env.begin_vault_tx(env.alice_id).await?;
    sqlx::query("SELECT set_config('myctx.scopes','vault:read',true)")
        .execute(&mut *tx)
        .await?;
    let filter = |q: &str| myctx::store::FileSearch::new(Some(q.into()), None, None, None, 10);
    let visible = myctx::store::browse_files(&mut tx, filter("family-dossier.pdf")?).await?;
    assert_eq!(visible.files.len(), 1);
    assert!(visible.files[0].title.is_none());
    let hidden = myctx::store::browse_files(&mut tx, filter("Expiring Dossier")?).await?;
    assert!(hidden.files.is_empty());
    tx.rollback().await?;

    // 2. Overview + 3. Documents browse/search/expiring/pagination + 4. Document detail
    let (alice_blob_file_id, blob_size) = verify_preview_overview_documents_and_detail(
        env,
        alice,
        bob,
        &kid,
        &fx,
        alice_private_email_id,
    )
    .await?;

    // 5. Files download, Range, legacy BYTEA, ?inline=1 magic-byte defense, /text preview
    verify_preview_files_and_inline(env, alice, bob, &kid, &fx, &alice_blob_file_id, blob_size)
        .await?;

    // 5c. Facets, 5d. Versions, 5e. Relations + sorting
    let (ver_document_id, shared_tag_document_id) = verify_preview_facets_versions_and_relations(
        env,
        alice,
        bob,
        alice_jwt,
        &fx,
        alice_private_email_id,
    )
    .await?;

    verify_preview_sorting(
        alice,
        fx.fam_document_id,
        ver_document_id,
        shared_tag_document_id,
    )
    .await?;

    verify_console_edits(env, alice, bob, ver_document_id, fx.archived_document_id).await?;

    // 6. Verify root Console `/` + `/api/content/*` + `/api/auth` work when `[sources] enabled = false`
    verify_preview_disabled_sources_and_triage_check(env, &alice.cookie).await?;

    let upload = |data: &[u8], path: &str| {
        env.http
            .post(env.url(path))
            .header(header::COOKIE, &alice.cookie)
            .header(header::ORIGIN, &env.base_url)
            .header("x-csrf-token", &alice.csrf)
            .header(
                header::CONTENT_TYPE,
                "multipart/form-data; boundary=testUpload",
            )
            .body(build_multipart_body(
                "testUpload",
                &[],
                Some(("file", "solo-proof.pdf", "application/pdf", data)),
            ))
    };
    assert!(
        upload(b"", "/api/content/files")
            .send()
            .await?
            .status()
            .is_client_error()
    );
    let missing = alice
        .get_json("/api/content/documents?q=solo-proof")
        .await?;
    assert!(json_arr(&missing, "documents")?.is_empty());
    let res = upload(fx.inline_pdf_bytes, "/api/content/files")
        .send()
        .await?;
    assert_eq!(res.status(), StatusCode::CREATED);
    let uploaded: Value = res.json().await?;
    let file_id = json_uuid(&uploaded, "file_id")?;
    let doc = alice
        .get_json(&format!(
            "/api/content/documents/{}",
            json_uuid(&uploaded, "document_id")?
        ))
        .await?;
    assert_eq!(doc["title"], "solo-proof.pdf");
    assert_eq!(doc["space"], env.alice_space);
    assert_eq!(doc["my_access"], "owner");
    let mut tx = env.begin_vault_tx(env.alice_id).await?;
    sqlx::query("INSERT INTO vault.file_pages (file_id, checksum, extractor, page_no, body)
                 SELECT id, checksum, $2, 2, 'A rare verificationphrase here' FROM vault.active_files WHERE id = $1")
        .bind(file_id).bind(myctx::store::FILE_EXTRACTOR_VERSION).execute(&mut *tx).await?;
    tx.commit().await?;
    let page_query = "/api/content/documents?q=verificationphrase";
    [
        alice.get_json(page_query).await?,
        env.tool_ok(
            alice_jwt,
            "search_documents",
            json!({"query":"verificationphrase"}),
        )
        .await?,
    ]
    .into_iter()
    .for_each(|result| {
        let hit = &result["documents"][0]["matches"][0];
        assert_eq!(hit["file_id"], file_id.to_string());
        assert_eq!(hit["page"], 2);
        assert_eq!(hit["excerpt"], "A rare verificationphrase here");
    });
    assert!(json_arr(&bob.get_json(page_query).await?, "documents")?.is_empty());
    let url = "/api/content/files?q=verificationphrase+RARE";
    let hits = alice.get_json(url).await?;
    assert_eq!(
        hits["files"][0]["excerpt"],
        "A rare verificationphrase here"
    );
    assert_eq!(hits["files"][0]["page"], 2);
    assert_eq!(hits["files"][0]["id"], file_id.to_string());
    // A long page shows the part with both words, not the first word.
    let mut tx = env.begin_vault_tx(env.alice_id).await?;
    sqlx::query("INSERT INTO vault.file_pages (file_id, checksum, extractor, page_no, body)
                 SELECT id, checksum, $2, 3, 'longproof ' || repeat('filler ', 4000) || 'sectionproof of the longproof'
                 FROM vault.active_files WHERE id = $1")
        .bind(file_id).bind(myctx::store::FILE_EXTRACTOR_VERSION).execute(&mut *tx).await?;
    tx.commit().await?;
    let query = "q=longproof+sectionproof";
    let documents = alice
        .get_json(&format!("/api/content/documents?{query}"))
        .await?;
    let files = alice
        .get_json(&format!("/api/content/files?{query}"))
        .await?;
    [&documents["documents"][0]["matches"][0], &files["files"][0]]
        .into_iter()
        .for_each(|hit| {
            assert_eq!(hit["page"], 3);
            assert!(
                hit["excerpt"]
                    .as_str()
                    .is_some_and(|text| text.ends_with("sectionproof of the longproof")),
                "{hit}"
            );
        });
    for viewer in [bob, &kid] {
        assert!(json_arr(&viewer.get_json(url).await?, "files")?.is_empty());
    }
    let mcp = env
        .tool_ok(
            alice_jwt,
            "search_files",
            json!({"query":"verificationphrase", "kind":"pdf"}),
        )
        .await?;
    assert_eq!(mcp["files"][0]["page"], 2);
    assert_eq!(mcp["files"][0]["file_id"], file_id.to_string());
    assert!(mcp["files"][0].get("external_uri").is_none());
    assert!(mcp["files"][0].get("download_url").is_none());
    alice
        .put_status(
            &format!("/api/content/files/{file_id}/protection"),
            json!({"is_secret":true}),
            StatusCode::OK,
        )
        .await?;
    let protected = env
        .tool_ok(
            alice_jwt,
            "search_files",
            json!({"query":"verificationphrase"}),
        )
        .await?;
    assert_eq!(protected["files"], json!([]));
    let console = alice.get_json(page_query).await?;
    let page = &console["documents"][0]["matches"][0];
    assert_eq!(page["kind"], "secret_file");
    assert_eq!(page["page"], 2);
    assert!(page.get("excerpt").is_none());
    let search = || {
        env.tool_ok(
            alice_jwt,
            "search_documents",
            json!({"query":"verificationphrase"}),
        )
    };
    assert_eq!(search().await?["documents"], json!([]));
    let args = json!({"id":uploaded["document_id"],"file_id":file_id});
    let pending = env.tool_ok(alice_jwt, "get_secret", args.clone()).await?;
    alice.decide_secret(&pending, "once").await?;
    assert_eq!(search().await?["documents"], json!([]));
    let mut retry = args.clone();
    retry["request_id"] = pending["request_id"].clone();
    let download = env.tool_ok(alice_jwt, "get_secret", retry).await?;
    let url_once = json_str(&download, "download_url")?;
    let redeem = || env.http.post(url_once).send();
    let (a, b) = tokio::try_join!(redeem(), redeem())?;
    assert!(matches!(
        (a.status(), b.status()),
        (StatusCode::OK, StatusCode::NOT_FOUND) | (StatusCode::NOT_FOUND, StatusCode::OK)
    ));
    drop((a, b));
    let pending = env.tool_ok(alice_jwt, "get_secret", args.clone()).await?;
    alice.decide_secret(&pending, "always").await?;
    let granted = env.tool_ok(alice_jwt, "get_secret", args).await?;
    let approved = search().await?;
    assert_eq!(&approved["documents"][0]["matches"][0], page);
    assert!(!approved.to_string().contains("verificationphrase"));
    let id = WebClient::approval_id_from_url(json_str(&pending, "approval_url")?)?;
    alice
        .post_json(
            &format!("/api/secret-approvals/{id}"),
            json!({"action":"revoke"}),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(search().await?["documents"], json!([]));
    let revoked = env
        .http
        .post(json_str(&granted, "download_url")?)
        .send()
        .await?;
    assert_eq!(revoked.status(), StatusCode::NOT_FOUND);
    let reads: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mcp.auth_audit_log
        WHERE action='secret.read' AND details->>'file_id'=$1",
    )
    .bind(file_id.to_string())
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(reads, 1);
    assert!(json_arr(&alice.get_json(url).await?, "files")?.is_empty());
    let by_name = env
        .tool_ok(
            alice_jwt,
            "search_documents",
            json!({"query":"solo-proof.pdf"}),
        )
        .await?;
    let hit = &by_name["documents"][0]["matches"][0];
    assert_eq!(hit["kind"], "secret_file");
    assert_eq!(hit["file_id"], file_id.to_string());
    assert!(hit.get("excerpt").is_none());
    let private = upload(fx.inline_pdf_bytes, "/api/content/files?is_secret=true")
        .send()
        .await?;
    assert_eq!(private.status(), StatusCode::CREATED);
    let private: Value = private.json().await?;
    let detail = alice
        .get_json(&format!(
            "/api/content/documents/{}",
            json_uuid(&private, "document_id")?
        ))
        .await?;
    assert_eq!(detail["files"][0]["is_secret"], true);
    assert_eq!(detail["has_secret"], true);
    assert_eq!(detail["can_reveal_secret"], false);
    // An ordinary replacement inherits protection but never inherits the old approval.
    let document = json_uuid(&private, "document_id")?;
    let old = json_uuid(&private, "file_id")?;
    let args = json!({"id":document,"file_id":old});
    let pending = env.tool_ok(alice_jwt, "get_secret", args.clone()).await?;
    alice.decide_secret(&pending, "always").await?;
    let approved = env.tool_ok(alice_jwt, "get_secret", args).await?;
    let replacement = upload(
        fx.inline_pdf_bytes,
        &format!("/api/content/documents/{document}/files?replace_file_id={old}"),
    )
    .send()
    .await?;
    assert_eq!(replacement.status(), StatusCode::CREATED);
    let replacement: Value = replacement.json().await?;
    let new = json_uuid(&replacement, "file_id")?;
    assert_ne!(old, new);
    let doc = alice
        .get_json(&format!("/api/content/documents/{document}"))
        .await?;
    assert_eq!(doc["files"].as_array().map(Vec::len), Some(1));
    assert_eq!(doc["files"][0]["is_secret"], true);
    assert_eq!(
        env.http
            .post(json_str(&approved, "download_url")?)
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    let fresh = env
        .tool_ok(
            alice_jwt,
            "get_secret",
            json!({"id":document,"file_id":new}),
        )
        .await?;
    assert_eq!(fresh["status"], "pending");
    alice.decide_secret(&fresh, "always").await?;
    let replacement_link = env
        .tool_ok(
            alice_jwt,
            "get_secret",
            json!({"id":document,"file_id":new}),
        )
        .await?;
    assert_eq!(doc["files"][0]["revision"], 2);
    let versions = alice
        .get_json(&format!("/api/content/files/{new}/versions"))
        .await?;
    assert_eq!(versions["versions"][0]["id"], old.to_string());
    assert_eq!(versions["versions"][0]["revision"], 1);
    alice
        .get_status(&format!("/api/content/files/{old}"), StatusCode::NOT_FOUND)
        .await?;
    let prior = alice
        .get_status(
            &format!("/api/content/files/{old}?history_of={new}"),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(prior.bytes().await?.as_ref(), fx.inline_pdf_bytes);
    let restore = format!("/api/content/files/{new}/versions/{old}/restore");
    let restored = alice.post_json(&restore, json!({}), StatusCode::OK).await?;
    let restored_id = json_uuid(&restored, "file_id")?;
    assert_ne!(restored_id, old);
    assert_ne!(restored_id, new);
    alice
        .post_json(&restore, json!({}), StatusCode::CONFLICT)
        .await?;
    let doc = alice
        .get_json(&format!("/api/content/documents/{document}"))
        .await?;
    assert_eq!(doc["files"].as_array().map(Vec::len), Some(1));
    assert_eq!(doc["files"][0]["revision"], 3);
    assert_eq!(doc["files"][0]["is_secret"], true);
    assert_eq!(
        env.http
            .post(json_str(&replacement_link, "download_url")?)
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    let fresh = env
        .tool_ok(
            alice_jwt,
            "get_secret",
            json!({"id":document,"file_id":restored_id}),
        )
        .await?;
    assert_eq!(fresh["status"], "pending");
    alice.decide_secret(&fresh, "deny").await?;
    let mut tx = env.begin_vault_tx(env.alice_id).await?;
    sqlx::query("UPDATE vault.files SET archived_at = now() WHERE id = $1")
        .bind(file_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    assert!(json_arr(&alice.get_json(url).await?, "files")?.is_empty());
    verify_many_file_matches(env, alice, alice_jwt, json_uuid(&uploaded, "document_id")?).await
}

async fn verify_console_edits(
    env: &TestServer,
    owner: &WebClient<'_>,
    reader: &WebClient<'_>,
    id: Uuid,
    archived: Uuid,
) -> Result<()> {
    let path = format!("/api/content/documents/{id}");
    let before = owner.get_json(&path).await?;
    let version = before["version"].as_i64().context("missing version")?;
    let patch = |value| owner.api(Method::PATCH, &path, Some(value));

    // A failed guard must win even when the body would fail JSON extraction.
    for (origin, token) in [
        (env.base_url.as_str(), "invalid"),
        ("https://other.example.com", owner.csrf.as_str()),
    ] {
        let forbidden = env
            .http
            .patch(env.url(&path))
            .header(header::COOKIE, &owner.cookie)
            .header(header::ORIGIN, origin)
            .header("x-csrf-token", token)
            .header(header::CONTENT_TYPE, "application/json")
            .body("{")
            .send()
            .await?;
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        assert_no_store_headers(&forbidden)?;
    }

    for (client, target, status, code) in [
        (owner, Uuid::now_v7(), StatusCode::NOT_FOUND, "not_found"),
        (reader, id, StatusCode::FORBIDDEN, "write_access_denied"),
        (owner, archived, StatusCode::CONFLICT, "document_archived"),
    ] {
        let response = client
            .req_status(
                Method::PATCH,
                &format!("/api/content/documents/{target}"),
                Some(json!({"expected_version":1,"title":"Rejected edit"})),
                status,
            )
            .await?;
        assert_no_store_headers(&response)?;
        let error: Value = response.json().await?;
        assert_eq!(error["code"], code);
        assert_eq!(error["error"]["code"], code);
    }

    let invalid = patch(json!({"expected_version":version,"title":"  "})).await?;
    assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = "x".repeat(90 * 1024);
    let edit = |title| patch(json!({"expected_version":version,"title":title,"body":body}));
    let (first, second) = tokio::try_join!(edit("First edit"), edit("Second edit"))?;
    let (success, conflict, title) = if first.status() == StatusCode::OK {
        (first, second, "First edit")
    } else {
        (second, first, "Second edit")
    };
    assert_eq!(success.status(), StatusCode::OK);
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    assert_no_store_headers(&success)?;
    assert_no_store_headers(&conflict)?;
    let saved: Value = success.json().await?;
    assert_eq!(saved["version"], version + 1);
    assert_eq!(saved["title"], title);
    assert_eq!(saved["body"], body);
    assert_eq!(saved["tags"], before["tags"]);
    let stale: Value = conflict.json().await?;
    assert_eq!(stale["code"], "version_conflict");
    assert_eq!(stale["error"]["code"], "version_conflict");
    assert!(json_str(&stale["error"], "message")?.contains("Reload and try again."));
    let details = &stale["error"]["details"];
    assert_eq!(details["expected_version"], version);
    assert_eq!(details["current_version"], version + 1);
    assert!(details["updated_by"].is_string());
    assert!(details["updated_at"].is_string());
    Box::pin(verify_successive_edits(env, owner, &path, version + 1)).await
}

/// Force the next writer to commit before the first handler could reload the
/// document in a separate transaction. Session checks use the normal pool.
async fn verify_successive_edits(
    env: &TestServer,
    owner: &WebClient<'_>,
    path: &str,
    version: i64,
) -> Result<()> {
    use myctx::db::DbPools;
    use myctx::files::FileTransfers;
    use myctx::http::{self as myctx_http, ConsoleState};
    use sqlx::postgres::PgPoolOptions;
    use tokio::sync::{Notify, Semaphore};

    let committed = Arc::new(Notify::new());
    let resume = Arc::new(Semaphore::new(0));
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .after_release({
            let committed = committed.clone();
            let resume = resume.clone();
            move |_, _| {
                let committed = committed.clone();
                let resume = resume.clone();
                Box::pin(async move {
                    committed.notify_one();
                    // Keep the sole connection unavailable until the second edit finishes.
                    let _permit = resume.acquire().await;
                    Ok(true)
                })
            }
        })
        .connect_lazy_with((*env.pools.main_pool().connect_options()).clone());
    let pools = DbPools::from_pools(
        pool.clone(),
        pool,
        std::time::Duration::from_secs(5),
        std::time::Duration::from_secs(30),
    );
    let app = myctx_http::router(Arc::new(ConsoleState {
        config: env.config.clone(),
        oauth: env.oauth.clone(),
        sources: None,
        blobs: Arc::new(LocalPlaintextBlobStore::open(env.blob_dir.clone())?),
        transfers: Arc::new(FileTransfers::new(env.config.clone(), pools.clone(), None)),
        pools,
    }));
    let first = app.oneshot(
        http::Request::patch(path)
            .header(header::ORIGIN, &env.base_url)
            .header(header::COOKIE, &owner.cookie)
            .header("x-csrf-token", &owner.csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"expected_version":version,"title":"First committed","body":"A"})
                    .to_string(),
            ))?,
    );
    let second = async {
        committed.notified().await;
        let saved = owner
            .req_json(
                Method::PATCH,
                path,
                Some(json!({"expected_version":version+1,"title":"Next committed","body":"B"})),
                StatusCode::OK,
            )
            .await;
        resume.add_permits(1);
        saved
    };
    let (first, second) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(first, second)
    })
    .await?;
    let response = first?;
    assert_eq!(response.status(), StatusCode::OK);
    let saved: Value = serde_json::from_slice(&to_bytes(response.into_body(), 1024 * 1024).await?)?;
    let latest = second?;
    assert_eq!(saved["version"], version + 1);
    assert_eq!(saved["title"], "First committed");
    assert_eq!(saved["body"], "A");
    assert_eq!(latest["version"], version + 2);
    assert_eq!(latest["title"], "Next committed");
    assert_eq!(latest["body"], "B");
    Ok(())
}

async fn verify_many_file_matches(
    env: &TestServer,
    alice: &WebClient<'_>,
    alice_jwt: &str,
    document: Uuid,
) -> Result<()> {
    let mut tx = env.begin_vault_tx(env.alice_id).await?;
    sqlx::query(
        "INSERT INTO vault.files(document_id,filename,mime_type,data)
         SELECT $1, 'manyhits-'||n||'.txt','text/plain',('sample'||n)::bytea
         FROM generate_series(1,60) n",
    )
    .bind(document)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let all = alice.get_json("/api/content/documents?q=manyhits").await?;
    let matches = json_arr(&all["documents"][0], "matches")?;
    assert_eq!(matches.len(), 60);
    let mcp = env
        .tool_ok(alice_jwt, "search_documents", json!({"query":"manyhits"}))
        .await?;
    assert_eq!(json_arr(&mcp["documents"][0], "matches")?, matches);
    let detail = alice
        .get_json(&format!("/api/content/documents/{document}"))
        .await?;
    let files = json_arr(&detail, "files")?;
    let target = matches
        .iter()
        .find(|hit| files.iter().all(|file| file["id"] != hit["file_id"]))
        .context("a match outside the first page")?;
    let id = json_uuid(target, "file_id")?;
    let focused = alice
        .get_json(&format!(
            "/api/content/documents/{document}?focus_file={id}"
        ))
        .await?;
    assert_eq!(focused["files"][0]["id"], id.to_string());
    assert_eq!(json_arr(&focused, "files")?.len(), files.len());
    Ok(())
}

async fn seed_preview_fixtures(env: &TestServer, alice_jwt: &str) -> Result<PreviewFixtures> {
    let secret_key_name = "super_sensitive_passport_field_key";
    let secret_value = "TOP-SECRET-PASSPORT-99887766";
    let long_body_lead =
        "Family passport renewal dossier with **important** checklist and bilingual заметка.\n\n";
    let long_body_filler = "Section line for paginated markdown preview testing. ".repeat(60);
    let long_body = format!("{long_body_lead}{long_body_filler}END_MARKER_PAGINATION");
    let total_expected_chars = long_body.chars().count() as i64;
    let expiry_date = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(20 * 24))
        .strftime("%Y-%m-%d")
        .to_string();

    let fam_saved = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "space": "family",
                "title": "Content Preview Expiring Dossier",
                "body": long_body,
                "tags": ["preview-test", "passport-renewal"],
                "ends_on": expiry_date,
                "external_key": "content-preview-family-dossier",
                "reason": "Seed content preview E2E fixture"
            }),
        )
        .await?;
    let fam_document_id = json_uuid(&fam_saved, "id")?;

    env.alice_web()
        .await?
        .put_secret(
            &fam_document_id.to_string(),
            0,
            json!({secret_key_name:secret_value}),
        )
        .await?;

    let inline_pdf_bytes: &'static [u8] = b"%PDF-1.4\n%Legacy inline preview bytes\n%%EOF\n";
    let (inline_file_id, paperless_file_id) = {
        let mut tx = env.begin_vault_tx(env.alice_id).await?;
        let inline_id: Uuid = sqlx::query_scalar(
            "INSERT INTO vault.files (document_id, filename, description, mime_type, data)
             VALUES ($1, 'family-dossier.pdf', 'Legacy inline scan', 'application/pdf', $2)
             RETURNING id",
        )
        .bind(fam_document_id)
        .bind(inline_pdf_bytes)
        .fetch_one(&mut *tx)
        .await?;
        let paperless_id: Uuid = sqlx::query_scalar(
            "INSERT INTO vault.files (document_id, filename, description, mime_type, external_uri, checksum)
             VALUES ($1, 'paperless-archive.pdf', 'External Paperless ref', 'application/pdf', 'paperless:doc/999', 'd41d8cd98f00b204e9800998ecf8427e')
             RETURNING id",
        )
        .bind(fam_document_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        (inline_id, paperless_id)
    };

    let arch_saved = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "space": env.alice_space,
                "title": "Archived Preview Fixture",
                "body": "Hidden unless archived filter is enabled.",
                "tags": ["preview-archived"],
                "reason": "Seed archived fixture"
            }),
        )
        .await?;
    let archived_document_id = json_uuid(&arch_saved, "id")?;
    env.tool_ok(
        alice_jwt,
        "manage_document",
        json!({
            "action": "archive",
            "id": archived_document_id.to_string(),
            "expected_version": 1,
            "reason": "Archive for preview test"
        }),
    )
    .await?;

    Ok(PreviewFixtures {
        fam_document_id,
        archived_document_id,
        inline_file_id,
        paperless_file_id,
        inline_pdf_bytes,
        secret_key_name,
        secret_value,
        long_body,
        total_expected_chars,
    })
}

async fn verify_preview_overview_documents_and_detail(
    env: &TestServer,
    alice: &WebClient<'_>,
    bob: &WebClient<'_>,
    kid: &WebClient<'_>,
    fx: &PreviewFixtures,
    alice_private_email_id: &str,
) -> Result<(String, u64)> {
    // 2. GET /api/content/overview
    let alice_ov_resp = alice
        .get_status("/api/content/overview", StatusCode::OK)
        .await?;
    assert_eq!(
        header_str(&alice_ov_resp, &header::CACHE_CONTROL)?,
        "no-store"
    );
    let alice_ov: Value = alice_ov_resp.json().await?;
    assert_eq!(alice_ov["can_access_vault"], true);
    let alice_spaces: Vec<&str> = json_arr(&alice_ov, "allowed_spaces")?
        .iter()
        .map(|v| v.as_str().context("non-string in alice_ov allowed_spaces"))
        .collect::<Result<_>>()?;
    assert!(alice_spaces.contains(&"family"));
    assert!(alice_spaces.contains(&env.alice_space.as_str()));
    assert!(!alice_spaces.contains(&env.bob_role.as_str()));
    assert!(
        alice_ov["total_documents"]
            .as_i64()
            .context("total_documents")?
            >= 2
    );
    assert!(alice_ov["email_count"].as_i64().context("email_count")? >= 1);
    assert!(
        alice_ov["archived_count"]
            .as_i64()
            .context("archived_count")?
            >= 1
    );
    assert!(
        alice_ov["expiring_soon_count"]
            .as_i64()
            .context("expiring_soon_count")?
            >= 1
    );
    let fam_circle = json_arr(&alice_ov, "circles")?
        .iter()
        .find(|c| c["circle"] == "family")
        .context("expected family circle in overview.circles")?;
    assert!(
        fam_circle["member_count"]
            .as_i64()
            .context("member_count")?
            >= 2
    );
    assert!(
        fam_circle["document_count"]
            .as_i64()
            .context("document_count")?
            >= 1
    );
    let alice_tags = json_arr(&alice_ov, "tags")?;
    assert!(alice_tags.iter().any(|t| t["tag"] == "passport-renewal"));
    assert!(
        !alice_tags.iter().any(|t| t["tag"] == "(untagged)"),
        "overview tags must omit synthetic '(untagged)' bucket"
    );

    let alice_ov_private = alice
        .get_json(&format!("/api/content/overview?space={}", env.alice_space))
        .await?;
    assert_eq!(
        json_arr(&alice_ov_private, "spaces")?.len(),
        alice_spaces.len()
    );
    assert!(
        !json_arr(&alice_ov_private, "tags")?
            .iter()
            .any(|t| t["tag"] == "passport-renewal"),
        "family-only tag must not appear when overview is filtered to alice's private space"
    );

    let kid_ov = kid.get_json("/api/content/overview").await?;
    assert_eq!(kid_ov["can_access_vault"], true);
    let kid_spaces: Vec<&str> = json_arr(&kid_ov, "allowed_spaces")?
        .iter()
        .map(|v| v.as_str().context("non-string in kid_ov allowed_spaces"))
        .collect::<Result<_>>()?;
    assert!(kid_spaces.contains(&"family"));
    assert!(kid_spaces.contains(&env.kid_role.as_str()));
    assert!(!kid_spaces.contains(&env.alice_space.as_str()));
    assert!(!kid_spaces.contains(&env.bob_role.as_str()));
    assert!(
        kid_ov["total_documents"]
            .as_i64()
            .context("kid total_documents")?
            >= 1
    );

    // 3. GET /api/content/documents
    let alice_browse_text = alice
        .get_status(
            "/api/content/documents?q=&space=&tag=preview-test&expiring_days=&include_archived=false&limit=30&offset=0",
            StatusCode::OK,
        )
        .await?
        .text()
        .await?;
    assert!(
        !alice_browse_text.contains(fx.secret_value)
            && !alice_browse_text.contains(fx.secret_key_name),
        "documents list MUST NEVER leak vault.secrets values or key names"
    );
    let alice_browse: Value = serde_json::from_str(&alice_browse_text)?;
    assert_eq!(alice_browse["mode"], "browse");
    assert_eq!(alice_browse["sort"], "updated");
    assert_eq!(alice_browse["has_more"], false);
    assert!(alice_browse["next_offset"].is_null());
    let browse_documents = json_arr(&alice_browse, "documents")?;
    assert_eq!(browse_documents.len(), 1);
    assert_eq!(browse_documents[0]["id"], fx.fam_document_id.to_string());
    assert_eq!(browse_documents[0]["has_secret"], true);
    assert_eq!(browse_documents[0]["file_count"], 2);
    assert!(
        browse_documents[0]["days_left"]
            .as_i64()
            .context("days_left")?
            <= 21
    );
    assert!(browse_documents[0]["snippet_segments"].is_null());

    // Search mode returns snippet_segments with highlight: true and strips `**`
    let search_body = alice
        .get_json("/api/content/documents?q=dossier+checklist&space=family")
        .await?;
    assert_eq!(search_body["mode"], "search");
    assert_eq!(search_body["sort"], "relevance");
    let dossier_hit = json_arr(&search_body, "documents")?
        .iter()
        .find(|i| i["id"] == fx.fam_document_id.to_string())
        .context("expected family dossier in search results")?;
    assert!(dossier_hit["score"].as_f64().is_some());
    assert!(dossier_hit["match_type"].as_str().is_some());
    assert!(
        !json_str(dossier_hit, "snippet")?.contains("**"),
        "plain snippet must strip ts_headline `**` markers"
    );
    let segments = json_arr(dossier_hit, "snippet_segments")?;
    assert!(
        segments.iter().any(|s| s["highlight"] == true),
        "expected at least one highlighted snippet segment, got {segments:?}"
    );

    // Oversized search query (>500 chars) -> 400
    let long_q = "x".repeat(501);
    alice
        .get_status(
            &format!("/api/content/documents?q={long_q}"),
            StatusCode::BAD_REQUEST,
        )
        .await?;

    // Expiring mode
    let exp_resp = alice
        .get_json("/api/content/documents?expiring_days=45&tag=preview-test")
        .await?;
    assert_eq!(exp_resp["mode"], "expiring");
    assert_eq!(exp_resp["sort"], "expiring");
    let exp_documents = json_arr(&exp_resp, "documents")?;
    assert_eq!(exp_documents.len(), 1);
    assert_eq!(exp_documents[0]["id"], fx.fam_document_id.to_string());
    assert_eq!(exp_documents[0]["has_secret"], true);

    // Pagination
    let page1 = alice
        .get_json("/api/content/documents?limit=1&offset=0")
        .await?;
    assert_eq!(json_arr(&page1, "documents")?.len(), 1);
    assert_eq!(page1["has_more"], true);
    assert_eq!(page1["next_offset"], 1);
    let page2 = alice
        .get_json("/api/content/documents?limit=1&offset=1")
        .await?;
    assert_eq!(json_arr(&page2, "documents")?.len(), 1);
    assert_ne!(page1["documents"][0]["id"], page2["documents"][0]["id"]);

    // RLS isolation: Bob never sees Alice's private space or synced email
    let bob_alice_space = bob
        .get_json(&format!("/api/content/documents?space={}", env.alice_space))
        .await?;
    assert_eq!(json_arr(&bob_alice_space, "documents")?.len(), 0);
    let bob_search_private = bob
        .get_json("/api/content/documents?q=Field+Trip+Permission")
        .await?;
    assert_eq!(json_arr(&bob_search_private, "documents")?.len(), 0);

    // Flat-peer `kid` lists family documents in Console (with vault metadata, never secret values)
    let kid_documents = kid
        .get_json("/api/content/documents?tag=preview-test")
        .await?;
    assert_eq!(json_arr(&kid_documents, "documents")?.len(), 1);
    assert_eq!(kid_documents["documents"][0]["file_count"], 2);
    assert_eq!(kid_documents["documents"][0]["has_secret"], true);

    // 4. GET /api/content/documents/{id}
    alice
        .get_status("/api/content/documents/not-a-uuid", StatusCode::BAD_REQUEST)
        .await?;

    let chunk1_text = alice
        .get_status(
            &format!(
                "/api/content/documents/{}?body_offset=0&max_body_chars=1000",
                fx.fam_document_id
            ),
            StatusCode::OK,
        )
        .await?
        .text()
        .await?;
    assert!(
        !chunk1_text.contains(fx.secret_value) && !chunk1_text.contains(fx.secret_key_name),
        "document detail MUST NEVER leak vault.secrets values or key names"
    );
    let chunk1: Value = serde_json::from_str(&chunk1_text)?;
    assert_eq!(chunk1["id"], fx.fam_document_id.to_string());
    assert_eq!(chunk1["has_secret"], true);
    assert_eq!(chunk1["body_offset"], 0);
    assert_eq!(chunk1["body_total_chars"], fx.total_expected_chars);
    assert_eq!(chunk1["body_truncated"], true);
    assert_eq!(chunk1["next_body_offset"], 1000);
    assert_eq!(json_str(&chunk1, "body")?.chars().count(), 1000);

    let files = json_arr(&chunk1, "files")?;
    assert_eq!(files.len(), 2);
    let inline_f = files
        .iter()
        .find(|f| f["id"] == fx.inline_file_id.to_string())
        .context("expected inline file in document detail")?;
    assert_eq!(inline_f["downloadable"], true);
    assert_eq!(inline_f["preview_kind"], "pdf");
    assert!(inline_f["external_uri"].is_null());
    assert_eq!(inline_f["size_bytes"], fx.inline_pdf_bytes.len() as u64);

    let paperless_f = files
        .iter()
        .find(|f| f["id"] == fx.paperless_file_id.to_string())
        .context("expected paperless ref in document detail")?;
    assert_eq!(paperless_f["downloadable"], false);
    assert!(paperless_f["preview_kind"].is_null());
    assert_eq!(paperless_f["external_uri"], "paperless:doc/999");

    let chunk2 = alice
        .get_json(&format!(
            "/api/content/documents/{}?body_offset=1000&max_body_chars=10000",
            fx.fam_document_id
        ))
        .await?;
    assert_eq!(chunk2["body_offset"], 1000);
    assert_eq!(chunk2["body_truncated"], false);
    assert!(chunk2["next_body_offset"].is_null());
    assert_eq!(
        format!(
            "{}{}",
            json_str(&chunk1, "body")?,
            json_str(&chunk2, "body")?
        ),
        fx.long_body
    );

    let alice_email_detail = alice
        .get_json(&format!("/api/content/documents/{alice_private_email_id}"))
        .await?;
    let blob_files = json_arr(&alice_email_detail, "files")?;
    assert_eq!(blob_files.len(), 1);
    assert_eq!(blob_files[0]["filename"], "permission.pdf");
    assert_eq!(blob_files[0]["downloadable"], true);
    assert!(
        blob_files[0]["external_uri"].is_null(),
        "blob:sha256/* URI must be hidden from JSON external_uri"
    );
    let blob_size = blob_files[0]["size_bytes"]
        .as_u64()
        .context("blob size_bytes must be resolved via BlobStore::stat")?;
    assert!(blob_size > 0);
    let alice_blob_file_id = json_str(&blob_files[0], "id")?.to_string();

    let kid_detail = kid
        .get_json(&format!("/api/content/documents/{}", fx.fam_document_id))
        .await?;
    assert_eq!(kid_detail["has_secret"], true);
    assert_eq!(json_arr(&kid_detail, "files")?.len(), 2);

    // List through the same RLS boundary as document detail. Both PDFs have the
    // same created_at, so paginating by timestamp alone would skip a row.
    let filter = "/api/content/files?space=family&kind=pdf&q=Expiring%20DOSSIER&limit=1";
    let first = kid.get_json(filter).await?;
    let cursor = json_str(&first, "next_cursor")?;
    let encoded: String = url::form_urlencoded::byte_serialize(cursor.as_bytes()).collect();
    let second = kid.get_json(&format!("{filter}&before={encoded}")).await?;
    assert!(second["next_cursor"].is_null());
    let ids = [&first, &second]
        .into_iter()
        .map(|page| {
            let entries = json_arr(page, "files")?;
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0]["document_id"], fx.fam_document_id.to_string());
            json_uuid(&entries[0], "id")
        })
        .collect::<Result<Vec<_>>>()?;
    assert!(ids.contains(&fx.inline_file_id) && ids.contains(&fx.paperless_file_id));
    let private = "/api/content/files?q=PERMISSION.pdf";
    let visible = alice.get_json(private).await?;
    let entry = json_arr(&visible, "files")?
        .iter()
        .find(|f| f["id"] == alice_blob_file_id)
        .context("missing private attachment")?;
    assert_eq!(entry["downloadable"], true);
    assert!(entry["external_uri"].is_null());
    for viewer in [kid, bob] {
        let page = viewer.get_json(private).await?;
        assert!(
            json_arr(&page, "files")?
                .iter()
                .all(|f| f["id"] != alice_blob_file_id)
        );
    }
    for invalid in ["before=bad", "kind=unknown", "limit=0"] {
        alice
            .get_status(
                &format!("/api/content/files?{invalid}"),
                StatusCode::BAD_REQUEST,
            )
            .await?;
    }

    // Uniform 404 across nonexistent UUID, Bob reading Alice's private document, and archived document
    let nonexistent_body: Value = alice
        .get_status(
            &format!("/api/content/documents/{}", Uuid::now_v7()),
            StatusCode::NOT_FOUND,
        )
        .await?
        .json()
        .await?;
    let bob_private_body: Value = bob
        .get_status(
            &format!("/api/content/documents/{alice_private_email_id}"),
            StatusCode::NOT_FOUND,
        )
        .await?
        .json()
        .await?;
    assert_eq!(bob_private_body, nonexistent_body);
    let archived_default_body: Value = alice
        .get_status(
            &format!("/api/content/documents/{}", fx.archived_document_id),
            StatusCode::NOT_FOUND,
        )
        .await?
        .json()
        .await?;
    assert_eq!(archived_default_body, nonexistent_body);

    Ok((alice_blob_file_id, blob_size))
}

fn assert_file_security_headers(resp: &reqwest::Response) -> Result<()> {
    assert_eq!(
        header_str(resp, &header::X_CONTENT_TYPE_OPTIONS)?,
        "nosniff"
    );
    assert_eq!(header_str(resp, &header::REFERRER_POLICY)?, "no-referrer");
    assert_eq!(
        resp.headers()["cross-origin-resource-policy"],
        "same-origin"
    );
    Ok(())
}

async fn verify_preview_files_and_inline(
    env: &TestServer,
    alice: &WebClient<'_>,
    bob: &WebClient<'_>,
    kid: &WebClient<'_>,
    fx: &PreviewFixtures,
    alice_blob_file_id: &str,
    blob_size: u64,
) -> Result<()> {
    let sandbox_csp = "default-src 'none'; sandbox; frame-ancestors 'none'";

    // 5. GET /api/content/files/{id} - blob download
    let blob_dl = alice
        .get_status(
            &format!("/api/content/files/{alice_blob_file_id}"),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(
        header_str(&blob_dl, &header::CONTENT_TYPE)?,
        "application/pdf"
    );
    assert!(
        header_str(&blob_dl, &header::CONTENT_DISPOSITION)?.starts_with("attachment; "),
        "content file download must force Content-Disposition: attachment"
    );
    assert_eq!(
        header_str(&blob_dl, &header::CONTENT_SECURITY_POLICY)?,
        sandbox_csp
    );
    assert_eq!(
        header_str(&blob_dl, &header::CACHE_CONTROL)?,
        "private, no-cache"
    );
    assert_eq!(header_str(&blob_dl, &header::VARY)?, "Cookie");
    let blob_etag = header_str(&blob_dl, &header::ETAG)?.to_string();
    assert!(
        blob_etag.starts_with("\"sha256:") && blob_etag.ends_with("-dl\""),
        "unexpected blob ETag: {blob_etag}"
    );
    assert_eq!(header_str(&blob_dl, &header::X_FRAME_OPTIONS)?, "DENY");
    assert_file_security_headers(&blob_dl)?;
    assert_eq!(header_str(&blob_dl, &header::ACCEPT_RANGES)?, "bytes");
    let blob_bytes = blob_dl.bytes().await?;
    assert_eq!(blob_bytes.len() as u64, blob_size);
    assert!(blob_bytes.starts_with(b"%PDF-"));

    let file_url = env.url(&format!("/api/content/files/{alice_blob_file_id}"));
    // HEAD skips byte sniffing, even when the caller asks for an inline PDF.
    let head = env
        .http
        .head(format!("{file_url}?inline=1"))
        .header(header::COOKIE, &alice.cookie)
        .send()
        .await?;
    assert_eq!(head.status(), StatusCode::OK);
    assert_file_security_headers(&head)?;
    assert_eq!(
        header_str(&head, &header::CONTENT_SECURITY_POLICY)?,
        sandbox_csp
    );
    assert_eq!(header_str(&head, &header::X_FRAME_OPTIONS)?, "DENY");
    assert_eq!(
        header_str(&head, &header::CONTENT_LENGTH)?,
        blob_size.to_string()
    );

    let cached = env
        .http
        .get(&file_url)
        .header(header::COOKIE, &alice.cookie)
        .header(header::IF_NONE_MATCH, &blob_etag)
        .send()
        .await?;
    assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);
    assert_file_security_headers(&cached)?;
    assert_eq!(header_str(&cached, &header::ETAG)?, blob_etag);
    assert_eq!(header_str(&cached, &header::VARY)?, "Cookie");
    assert_eq!(
        header_str(&cached, &header::CACHE_CONTROL)?,
        "private, no-cache"
    );

    let invalid_range = env
        .http
        .get(&file_url)
        .header(header::COOKIE, &alice.cookie)
        .header(header::RANGE, format!("bytes={blob_size}-"))
        .send()
        .await?;
    assert_eq!(invalid_range.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_file_security_headers(&invalid_range)?;
    assert_eq!(
        header_str(&invalid_range, &header::CONTENT_RANGE)?,
        format!("bytes */{blob_size}")
    );
    assert_eq!(
        header_str(&invalid_range, &header::CACHE_CONTROL)?,
        "private, no-store"
    );

    // Byte range download on blob file
    let range_dl = env
        .http
        .get(&file_url)
        .header(header::COOKIE, &alice.cookie)
        .header(header::RANGE, "bytes=0-4")
        .send()
        .await?;
    assert_eq!(range_dl.status(), StatusCode::PARTIAL_CONTENT);
    assert_file_security_headers(&range_dl)?;
    assert_eq!(
        header_str(&range_dl, &header::CONTENT_RANGE)?,
        format!("bytes 0-4/{blob_size}")
    );
    assert_eq!(range_dl.bytes().await?.as_ref(), b"%PDF-");

    // Legacy inline BYTEA download (omits Accept-Ranges)
    let inline_dl = alice
        .get_status(
            &format!("/api/content/files/{}", fx.inline_file_id),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(
        header_str(&inline_dl, &header::CONTENT_TYPE)?,
        "application/pdf"
    );
    assert!(header_str(&inline_dl, &header::CONTENT_DISPOSITION)?.starts_with("attachment; "));
    assert_eq!(
        header_str(&inline_dl, &header::CONTENT_SECURITY_POLICY)?,
        sandbox_csp
    );
    assert!(
        inline_dl.headers().get(header::ACCEPT_RANGES).is_none(),
        "legacy inline BYTEA downloads must omit Accept-Ranges"
    );
    assert_eq!(inline_dl.bytes().await?.as_ref(), fx.inline_pdf_bytes);

    // Uniform 404: external Paperless ref, Bob on Alice's file, non-vault kid on family file
    let ext_dl_body: Value = alice
        .get_status(
            &format!("/api/content/files/{}", fx.paperless_file_id),
            StatusCode::NOT_FOUND,
        )
        .await?
        .json()
        .await?;
    assert_eq!(
        bob.get_status(
            &format!("/api/content/files/{alice_blob_file_id}"),
            StatusCode::NOT_FOUND,
        )
        .await?
        .json::<Value>()
        .await?,
        ext_dl_body
    );
    assert_eq!(
        kid.get_status(
            &format!("/api/content/files/{alice_blob_file_id}"),
            StatusCode::NOT_FOUND,
        )
        .await?
        .json::<Value>()
        .await?,
        ext_dl_body
    );

    // 5b. Inline attachment previews (?inline=1 magic-byte defense-in-depth + /text preview)
    for pdf_id in [
        alice_blob_file_id.to_string(),
        fx.inline_file_id.to_string(),
    ] {
        let pdf_inline = alice
            .get_status(
                &format!("/api/content/files/{pdf_id}?inline=1"),
                StatusCode::OK,
            )
            .await?;
        assert_eq!(
            header_str(&pdf_inline, &header::CONTENT_TYPE)?,
            "application/pdf"
        );
        assert!(
            header_str(&pdf_inline, &header::CONTENT_DISPOSITION)?.starts_with("inline; "),
            "verified PDF ?inline=1 must serve inline"
        );
        assert_eq!(
            header_str(&pdf_inline, &header::CONTENT_SECURITY_POLICY)?,
            "default-src 'none'; script-src 'none'; object-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
        );
        assert_eq!(
            header_str(&pdf_inline, &header::X_FRAME_OPTIONS)?,
            "SAMEORIGIN"
        );
        assert_file_security_headers(&pdf_inline)?;
    }

    // Seed spoofed HTML-as-PDF, valid PNG, oversized text (>64 KiB), and binary-NUL text file
    let png_bytes: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01";
    let big_text_bytes: Vec<u8> = b"Line of preview text.\n".repeat(3_200);
    let mut seeded = Vec::with_capacity(4);
    {
        let mut tx = env.begin_vault_tx(env.alice_id).await?;
        for (fname, desc, mime, data) in [
            (
                "spoof.pdf",
                "HTML disguised as PDF",
                "application/pdf",
                b"<!DOCTYPE html><html><script>alert(1)</script></html>".as_slice(),
            ),
            ("photo.png", "Valid PNG scan", "image/png", png_bytes),
            (
                "notes.txt",
                "Oversized text log",
                "text/plain",
                big_text_bytes.as_slice(),
            ),
            (
                "binary.txt",
                "Binary NUL guard",
                "text/plain",
                b"hello\x00world".as_slice(),
            ),
        ] {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO vault.files (document_id, filename, description, mime_type, data)
                 VALUES ($1, $2, $3, $4, $5) RETURNING id",
            )
            .bind(fx.fam_document_id)
            .bind(fname)
            .bind(desc)
            .bind(mime)
            .bind(data)
            .fetch_one(&mut *tx)
            .await?;
            seeded.push(id);
        }
        tx.commit().await?;
    }
    let (spoof_html_pdf_id, valid_png_id, big_text_id, nul_text_id) =
        (seeded[0], seeded[1], seeded[2], seeded[3]);

    // HTML disguised as application/pdf with ?inline=1 MUST fail closed
    let spoof_resp = alice
        .get_status(
            &format!("/api/content/files/{spoof_html_pdf_id}?inline=1"),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(
        header_str(&spoof_resp, &header::CONTENT_TYPE)?,
        "application/octet-stream"
    );
    assert!(
        header_str(&spoof_resp, &header::CONTENT_DISPOSITION)?.starts_with("attachment; "),
        "spoofed HTML-as-PDF MUST fail closed to attachment"
    );
    assert_eq!(
        header_str(&spoof_resp, &header::CONTENT_SECURITY_POLICY)?,
        sandbox_csp
    );
    assert_eq!(header_str(&spoof_resp, &header::X_FRAME_OPTIONS)?, "DENY");
    assert_file_security_headers(&spoof_resp)?;

    // Valid PNG ?inline=1 -> inline + image/png + sandbox CSP + DENY
    let png_resp = alice
        .get_status(
            &format!("/api/content/files/{valid_png_id}?inline=1"),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(header_str(&png_resp, &header::CONTENT_TYPE)?, "image/png");
    assert!(header_str(&png_resp, &header::CONTENT_DISPOSITION)?.starts_with("inline; "));
    assert_eq!(
        header_str(&png_resp, &header::CONTENT_SECURITY_POLICY)?,
        sandbox_csp
    );
    assert_eq!(header_str(&png_resp, &header::X_FRAME_OPTIONS)?, "DENY");

    // GET /api/content/files/{id}/text: 64 KiB cap + NUL binary guard + 415 on PDF + 404 for kid
    let big_txt = alice
        .get_json(&format!("/api/content/files/{big_text_id}/text"))
        .await?;
    assert_eq!(big_txt["id"], big_text_id.to_string());
    assert_eq!(big_txt["filename"], "notes.txt");
    assert_eq!(big_txt["mime_type"], "text/plain");
    assert_eq!(big_txt["truncated"], true);
    assert_eq!(big_txt["total_bytes"], big_text_bytes.len() as u64);
    assert_eq!(json_str(&big_txt, "text")?.len(), 65_536);

    alice
        .get_status(
            &format!("/api/content/files/{nul_text_id}/text"),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        )
        .await?;
    alice
        .get_status(
            &format!("/api/content/files/{}/text", fx.inline_file_id),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        )
        .await?;
    kid.get_status(
        &format!("/api/content/files/{alice_blob_file_id}/text"),
        StatusCode::NOT_FOUND,
    )
    .await?;

    Ok(())
}

async fn verify_preview_facets_versions_and_relations(
    env: &TestServer,
    alice: &WebClient<'_>,
    bob: &WebClient<'_>,
    alice_jwt: &str,
    fx: &PreviewFixtures,
    alice_private_email_id: &str,
) -> Result<(Uuid, Uuid)> {
    // 5c. Hierarchy: multi-tag facets, related_tags, origin=email|note, source_prefix
    let facet_resp = alice
        .get_json("/api/content/documents?tags=preview-test")
        .await?;
    let related_tags = json_arr(&facet_resp, "related_tags")?;
    assert!(
        related_tags
            .iter()
            .any(|t| t["tag"] == "passport-renewal" && t["document_count"] == 1),
        "expected co-occurring passport-renewal tag in related_tags: {related_tags:?}"
    );
    assert!(
        !related_tags.iter().any(|t| t["tag"] == "preview-test"),
        "selected tag must be excluded from related_tags"
    );

    let origin_email = alice
        .get_json("/api/content/documents?origin=email")
        .await?;
    let email_documents = json_arr(&origin_email, "documents")?;
    assert!(!email_documents.is_empty());
    assert!(
        email_documents.iter().all(|i| {
            i["external_key"]
                .as_str()
                .is_some_and(|k| k.starts_with("email:"))
        }),
        "origin=email must return only email:* documents"
    );

    alice
        .get_status(
            "/api/content/documents?origin=invalid",
            StatusCode::BAD_REQUEST,
        )
        .await?;
    alice
        .get_status(
            "/api/content/documents?source_prefix=not-hex",
            StatusCode::BAD_REQUEST,
        )
        .await?;

    // 5d. Versioning (/versions + /versions/{ver}) with `from_version` pre-share redaction
    let pre_share_secret_draft = "PRIVATE_PRE_SHARE_V1_DRAFT_DO_NOT_LEAK";
    let ver_saved = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "space": env.alice_space,
                "title": "Shared Roadmap Draft",
                "body": format!("Version 1 private draft: {pre_share_secret_draft}"),
                "tags": ["roadmap", "rel-test"],
                "external_key": "shared-roadmap-key",
                "reason": "Initial private draft"
            }),
        )
        .await?;
    let ver_document_id = json_uuid(&ver_saved, "id")?;

    env.tool_ok(
        alice_jwt,
        "save_document",
        json!({
            "id": ver_document_id.to_string(),
            "expected_version": 1,
            "title": "Shared Roadmap v2",
            "body": "Version 2 cleaned up for sharing with Bob.",
            "tags": ["roadmap", "rel-test"],
            "reason": "Cleaned for sharing"
        }),
    )
    .await?;

    {
        let mut tx = env.begin_vault_tx(env.alice_id).await?;
        sqlx::query(
            "INSERT INTO context.document_members (document_id, user_id, role, from_version)
             VALUES ($1, $2, 'read', 2)",
        )
        .bind(ver_document_id)
        .bind(env.bob_id.as_uuid())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO context.document_circles (document_id, circle, access, from_version)
             VALUES ($1, 'family', 'read', 2)",
        )
        .bind(ver_document_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    // Circle-aware space filter
    let fam_circle_documents = bob
        .get_json("/api/content/documents?space=family&tags=roadmap,rel-test")
        .await?;
    assert!(
        json_arr(&fam_circle_documents, "documents")?
            .iter()
            .any(|i| i["id"] == ver_document_id.to_string()),
        "circle-linked document must appear under ?space=family for circle members"
    );

    // Edit to v3 (referencing fam_document_id in body)
    env.tool_ok(
        alice_jwt,
        "save_document",
        json!({
            "id": ver_document_id.to_string(),
            "expected_version": 2,
            "title": "Shared Roadmap v3",
            "body": format!("Version 3 post-share revision. See related dossier {}.", fx.fam_document_id),
            "tags": ["roadmap", "rel-test"],
            "reason": "Post-share update"
        }),
    )
    .await?;

    let alice_vers_txt = alice
        .get_status(
            &format!("/api/content/documents/{ver_document_id}/versions"),
            StatusCode::OK,
        )
        .await?
        .text()
        .await?;
    assert!(!alice_vers_txt.contains("changed_from"));
    let alice_vers: Value = serde_json::from_str(&alice_vers_txt)?;
    assert_eq!(alice_vers["current_version"], 3);
    assert_eq!(alice_vers["hidden_earlier_versions"], false);
    assert_eq!(json_arr(&alice_vers, "versions")?.len(), 3);
    assert!(alice_vers["versions"][0].get("body").is_none());
    assert!(
        alice_vers["versions"][0]["body_chars"]
            .as_i64()
            .context("body_chars")?
            > 0
    );

    // Bob (shared at v2) gets hidden_earlier_versions=true and uniform 404 on v1
    let bob_vers_txt = bob
        .get_status(
            &format!("/api/content/documents/{ver_document_id}/versions"),
            StatusCode::OK,
        )
        .await?
        .text()
        .await?;
    assert!(
        !bob_vers_txt.contains(pre_share_secret_draft),
        "pre-share draft text MUST NEVER leak to Bob"
    );
    let bob_vers: Value = serde_json::from_str(&bob_vers_txt)?;
    assert_eq!(bob_vers["current_version"], 3);
    assert_eq!(bob_vers["hidden_earlier_versions"], true);
    assert!(
        !json_arr(&bob_vers, "versions")?
            .iter()
            .any(|v| v["version"] == 1),
        "v1 must be hidden from Bob by from_version=2"
    );

    let bob_v1_body: Value = bob
        .get_status(
            &format!("/api/content/documents/{ver_document_id}/versions/1"),
            StatusCode::NOT_FOUND,
        )
        .await?
        .json()
        .await?;
    let bob_missing_ver_body: Value = bob
        .get_status(
            &format!("/api/content/documents/{}/versions/1", Uuid::now_v7()),
            StatusCode::NOT_FOUND,
        )
        .await?
        .json()
        .await?;
    assert_eq!(
        bob_v1_body, bob_missing_ver_body,
        "hidden pre-share version 404 must be uniform with missing document 404"
    );

    let bob_v3_txt = bob
        .get_status(
            &format!(
                "/api/content/documents/{ver_document_id}/versions/3?body_offset=0&max_body_chars=1000"
            ),
            StatusCode::OK,
        )
        .await?
        .text()
        .await?;
    assert!(!bob_v3_txt.contains("changed_from"));
    let bob_v3: Value = serde_json::from_str(&bob_v3_txt)?;
    assert_eq!(bob_v3["version"], 3);
    assert!(json_str(&bob_v3, "body")?.contains("Version 3 post-share revision"));

    // 5e. Relations (/relations)
    let pred_saved = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "space": "family",
                "title": "Old Roadmap Predecessor",
                "body": "Superseded roadmap doc.",
                "tags": ["roadmap"],
                "external_key": "shared-roadmap-key",
                "reason": "Seed predecessor"
            }),
        )
        .await?;
    let pred_document_id = json_uuid(&pred_saved, "id")?;
    env.tool_ok(
        alice_jwt,
        "manage_document",
        json!({
            "action": "archive",
            "id": pred_document_id.to_string(),
            "expected_version": 1,
            "reason": "Archive predecessor"
        }),
    )
    .await?;

    let incoming_saved = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "space": "family",
                "title": "Meeting Notes Mentioning Roadmap",
                "body": format!("Follow up on roadmap {ver_document_id} next Tuesday."),
                "tags": ["notes"],
                "reason": "Seed incoming reference"
            }),
        )
        .await?;
    let incoming_document_id = json_uuid(&incoming_saved, "id")?;

    let shared_tag_saved = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "space": "family",
                "title": "Related Roadmap Checklist",
                "body": "Independent checklist sharing tags.",
                "tags": ["roadmap", "rel-test"],
                "reason": "Seed shared tag document"
            }),
        )
        .await?;
    let shared_tag_document_id = json_uuid(&shared_tag_saved, "id")?;

    for (from_id, to_id, relation, note) in [
        (
            ver_document_id.to_string(),
            pred_document_id.to_string(),
            "supersedes",
            Some("Replaced v1 roadmap"),
        ),
        (
            ver_document_id.to_string(),
            fx.fam_document_id.to_string(),
            "part_of",
            Some("Family passport roadmap track"),
        ),
        (
            incoming_document_id.to_string(),
            ver_document_id.to_string(),
            "evidence_for",
            Some("Meeting notes exhibit"),
        ),
        (
            shared_tag_document_id.to_string(),
            ver_document_id.to_string(),
            "related_to",
            None,
        ),
        (
            fx.fam_document_id.to_string(),
            alice_private_email_id.to_string(),
            "evidence_for",
            Some("PRIVATE-ONLY-ALICE-LINK-NOTE"),
        ),
        (
            alice_private_email_id.to_string(),
            fx.fam_document_id.to_string(),
            "part_of",
            Some("PRIVATE-INCOMING-ALICE-NOTE"),
        ),
    ] {
        let mut args = json!({
            "action": "link",
            "from_id": from_id,
            "to_id": to_id,
            "relation": relation,
            "reason": "Seed explicit document_links for /relations E2E"
        });
        if let Some(n) = note {
            args["note"] = json!(n);
        }
        env.tool_ok(alice_jwt, "manage_document_links", args)
            .await?;
    }

    let rel_txt = bob
        .get_status(
            &format!("/api/content/documents/{ver_document_id}/relations"),
            StatusCode::OK,
        )
        .await?
        .text()
        .await?;
    assert!(
        !rel_txt.contains("from_secret_version"),
        "/relations MUST NEVER expose from_secret_version"
    );
    let rel: Value = serde_json::from_str(&rel_txt)?;
    assert_eq!(rel["document_id"], ver_document_id.to_string());
    assert!(
        json_arr(&rel["access"], "members")?
            .iter()
            .any(|m| m["member"] == env.bob_role && m["role"] == "read" && m["from_version"] == 2)
    );
    assert!(
        json_arr(&rel["access"], "circles")?
            .iter()
            .any(|c| c["circle"] == "family" && c["access"] == "read" && c["from_version"] == 2)
    );

    let links = json_arr(&rel, "links")?;
    assert_eq!(
        links.len(),
        4,
        "expected 2 outgoing + 2 incoming explicit links on ver_document_id: {links:?}"
    );
    let supersedes_link = links
        .iter()
        .find(|l| {
            l["direction"] == "outgoing"
                && l["relation"] == "supersedes"
                && l["document"]["id"] == pred_document_id.to_string()
        })
        .context("expected outgoing supersedes link to archived pred_document_id")?;
    assert_eq!(supersedes_link["note"], "Replaced v1 roadmap");
    assert_eq!(supersedes_link["created_by"], env.alice_role);
    assert!(
        supersedes_link["created_at"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert_eq!(supersedes_link["document"]["space"], "family");
    assert_eq!(
        supersedes_link["document"]["title"],
        "Old Roadmap Predecessor"
    );
    // Alice's key relates the two documents for her. Bob does not see it.
    assert!(!rel_txt.contains("shared-roadmap-key"), "{rel_txt}");
    let alice_rel = alice
        .get_json(&format!(
            "/api/content/documents/{ver_document_id}/relations"
        ))
        .await?;
    let predecessor = json_arr(&alice_rel, "related")?
        .iter()
        .find(|r| r["id"] == pred_document_id.to_string())
        .context("expected the document under the same key")?;
    assert_eq!(predecessor["relation_kind"], "predecessor");
    assert_eq!(predecessor["external_key"], "shared-roadmap-key");
    assert!(
        supersedes_link["document"]["version"]
            .as_i64()
            .context("supersedes version")?
            >= 1
    );
    assert!(
        supersedes_link["document"]["updated_at"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        supersedes_link["document"]["archived_at"].is_string(),
        "archived target must expose non-null archived_at"
    );

    let part_of_link = links
        .iter()
        .find(|l| {
            l["direction"] == "outgoing"
                && l["relation"] == "part_of"
                && l["document"]["id"] == fx.fam_document_id.to_string()
        })
        .context("expected outgoing part_of link to fam_document_id")?;
    assert_eq!(part_of_link["note"], "Family passport roadmap track");
    assert_eq!(part_of_link["created_by"], env.alice_role);
    assert_eq!(part_of_link["document"]["space"], "family");
    assert!(part_of_link["document"]["archived_at"].is_null());

    let evidence_link = links
        .iter()
        .find(|l| {
            l["direction"] == "incoming"
                && l["relation"] == "evidence_for"
                && l["document"]["id"] == incoming_document_id.to_string()
        })
        .context("expected incoming evidence_for link from incoming_document_id")?;
    assert_eq!(evidence_link["note"], "Meeting notes exhibit");
    assert_eq!(evidence_link["created_by"], env.alice_role);
    assert_eq!(
        evidence_link["document"]["title"],
        "Meeting Notes Mentioning Roadmap"
    );
    assert!(evidence_link["document"]["archived_at"].is_null());

    let empty_note_link = links
        .iter()
        .find(|l| {
            l["direction"] == "incoming"
                && l["relation"] == "related_to"
                && l["document"]["id"] == shared_tag_document_id.to_string()
        })
        .context("expected incoming related_to link from shared_tag_document_id")?;
    assert_eq!(
        empty_note_link["note"], "",
        "omitted note must serialize as empty string matching NOT NULL DEFAULT ''"
    );

    // Two-sided privacy-safe RLS on `context.document_links`
    let alice_fam_rel = alice
        .get_json(&format!(
            "/api/content/documents/{}/relations",
            fx.fam_document_id
        ))
        .await?;
    let alice_fam_links = json_arr(&alice_fam_rel, "links")?;
    assert!(
        alice_fam_links.iter().any(|l| {
            l["direction"] == "outgoing"
                && l["relation"] == "evidence_for"
                && l["note"] == "PRIVATE-ONLY-ALICE-LINK-NOTE"
                && l["document"]["id"] == alice_private_email_id
                && l["document"]["space"] == env.alice_space
        }),
        "Alice must see outgoing link from family document to her private document: {alice_fam_links:?}"
    );
    assert!(
        alice_fam_links.iter().any(|l| {
            l["direction"] == "incoming"
                && l["relation"] == "part_of"
                && l["note"] == "PRIVATE-INCOMING-ALICE-NOTE"
                && l["document"]["id"] == alice_private_email_id
                && l["document"]["space"] == env.alice_space
        }),
        "Alice must see incoming link from her private document to family document: {alice_fam_links:?}"
    );

    let bob_fam_rel_txt = bob
        .get_status(
            &format!("/api/content/documents/{}/relations", fx.fam_document_id),
            StatusCode::OK,
        )
        .await?
        .text()
        .await?;
    assert!(
        !bob_fam_rel_txt.contains(alice_private_email_id),
        "Bob MUST NOT see Alice's private document ID in /relations"
    );
    assert!(
        !bob_fam_rel_txt.contains("PRIVATE-ONLY-ALICE-LINK-NOTE")
            && !bob_fam_rel_txt.contains("PRIVATE-INCOMING-ALICE-NOTE"),
        "Bob MUST NOT see link notes pointing to/from Alice's private document"
    );
    let bob_fam_rel: Value = serde_json::from_str(&bob_fam_rel_txt)?;
    let bob_fam_links = json_arr(&bob_fam_rel, "links")?;
    assert_eq!(
        bob_fam_links.len(),
        1,
        "Bob should only see the shared incoming part_of link on fam_document_id: {bob_fam_links:?}"
    );
    assert_eq!(bob_fam_links[0]["direction"], "incoming");
    assert_eq!(bob_fam_links[0]["relation"], "part_of");
    assert_eq!(
        bob_fam_links[0]["document"]["id"],
        ver_document_id.to_string()
    );

    let related = json_arr(&rel, "related")?;
    assert!(
        !related.iter().any(|r| r["relation_kind"] == "predecessor"),
        "Alice's key must not relate documents for Bob: {related:?}"
    );
    assert!(
        related.iter().any(|r| {
            r["id"] == fx.fam_document_id.to_string()
                && r["relation_kind"] == "reference"
                && r["direction"] == "outgoing"
        }),
        "expected outgoing UUID reference in related: {related:?}"
    );
    assert!(
        related.iter().any(|r| {
            r["id"] == incoming_document_id.to_string()
                && r["relation_kind"] == "reference"
                && r["direction"] == "incoming"
        }),
        "expected incoming UUID reference in related: {related:?}"
    );
    let shared_hit = related
        .iter()
        .find(|r| {
            r["id"] == shared_tag_document_id.to_string() && r["relation_kind"] == "shared_tags"
        })
        .context("expected shared_tags relation")?;
    let overlap: Vec<&str> = json_arr(shared_hit, "shared_tags")?
        .iter()
        .map(|v| v.as_str().context("non-string in shared_tags"))
        .collect::<Result<_>>()?;
    assert_eq!(overlap, vec!["rel-test", "roadmap"]);

    let bob_ov_after = bob.get_json("/api/content/overview").await?;
    assert!(
        json_arr(&bob_ov_after, "spaces")?
            .iter()
            .any(|s| s["space"] == env.alice_space),
        "overview.spaces must include extra space from directly shared active document"
    );

    Ok((ver_document_id, shared_tag_document_id))
}

async fn verify_preview_sorting(
    alice: &WebClient<'_>,
    fam_document_id: Uuid,
    ver_document_id: Uuid,
    shared_tag_document_id: Uuid,
) -> Result<()> {
    let sort_title = alice.get_json("/api/content/documents?sort=title").await?;
    assert_eq!(sort_title["mode"], "browse");
    assert_eq!(sort_title["sort"], "title");
    let title_documents = json_arr(&sort_title, "documents")?;
    assert!(title_documents.len() >= 3);
    let titles_lower: Vec<String> = title_documents
        .iter()
        .map(|i| Ok(json_str(i, "title")?.to_lowercase()))
        .collect::<Result<_>>()?;
    let mut expected_titles = titles_lower.clone();
    expected_titles.sort();
    assert_eq!(
        titles_lower, expected_titles,
        "?sort=title must order documents by lower(title) ASC"
    );

    let sort_version = alice
        .get_json("/api/content/documents?sort=version")
        .await?;
    assert_eq!(sort_version["mode"], "browse");
    assert_eq!(sort_version["sort"], "version");
    let version_documents = json_arr(&sort_version, "documents")?;
    assert!(version_documents.len() >= 3);
    assert!(version_documents[0]["version"].as_i64().context("v0")? >= 3);
    version_documents.windows(2).try_for_each(|pair| {
        assert!(
            pair[0]["version"].as_i64().context("pair[0]")?
                >= pair[1]["version"].as_i64().context("pair[1]")?,
            "?sort=version must return versions in non-increasing order"
        );
        anyhow::Ok(())
    })?;

    let sort_version_scoped = alice
        .get_json("/api/content/documents?tags=rel-test&sort=version")
        .await?;
    assert_eq!(sort_version_scoped["sort"], "version");
    let scoped_ver_documents = json_arr(&sort_version_scoped, "documents")?;
    assert_eq!(scoped_ver_documents.len(), 2);
    assert_eq!(scoped_ver_documents[0]["id"], ver_document_id.to_string());
    assert_eq!(scoped_ver_documents[0]["version"], 3);
    assert_eq!(
        scoped_ver_documents[1]["id"],
        shared_tag_document_id.to_string()
    );
    assert_eq!(scoped_ver_documents[1]["version"], 1);

    let sort_expiring = alice
        .get_json("/api/content/documents?sort=expiring")
        .await?;
    assert_eq!(sort_expiring["mode"], "browse");
    assert_eq!(sort_expiring["sort"], "expiring");
    let expiring_documents = json_arr(&sort_expiring, "documents")?;
    assert!(expiring_documents.len() >= 3);
    assert!(
        expiring_documents
            .iter()
            .take_while(|i| !i["ends_on"].is_null())
            .any(|i| i["id"] == fam_document_id.to_string()),
        "?sort=expiring must place fam_document_id among non-null ends_on documents before NULLs"
    );
    let mut prev_ends: Option<&str> = None;
    let mut seen_null_ends = false;
    expiring_documents.iter().for_each(|document| {
        if let Some(ends) = document["ends_on"].as_str() {
            assert!(
                !seen_null_ends,
                "?sort=expiring must order ends_on NULLS LAST"
            );
            if let Some(prev) = prev_ends {
                assert!(
                    prev <= ends,
                    "?sort=expiring must order non-null ends_on ascending ({prev} <= {ends})"
                );
            }
            prev_ends = Some(ends);
        } else {
            seen_null_ends = true;
        }
    });
    assert!(
        seen_null_ends,
        "expected at least one NULL ends_on document to exercise NULLS LAST"
    );

    let sort_created = alice
        .get_json("/api/content/documents?sort=created")
        .await?;
    assert_eq!(sort_created["sort"], "created");
    assert!(!json_arr(&sort_created, "documents")?.is_empty());

    let sort_relevance_browse = alice
        .get_json("/api/content/documents?sort=relevance")
        .await?;
    assert_eq!(sort_relevance_browse["mode"], "browse");
    assert_eq!(sort_relevance_browse["sort"], "updated");

    let sort_search_title = alice
        .get_json("/api/content/documents?q=roadmap&sort=title")
        .await?;
    assert_eq!(sort_search_title["mode"], "search");
    assert_eq!(sort_search_title["sort"], "title");
    let search_titles: Vec<String> = json_arr(&sort_search_title, "documents")?
        .iter()
        .map(|i| Ok(json_str(i, "title")?.to_lowercase()))
        .collect::<Result<_>>()?;
    let mut expected_search_titles = search_titles.clone();
    expected_search_titles.sort();
    assert_eq!(search_titles, expected_search_titles);

    let sort_expiring_mode_title = alice
        .get_json("/api/content/documents?expiring_days=45&sort=title")
        .await?;
    assert_eq!(sort_expiring_mode_title["mode"], "expiring");
    assert_eq!(sort_expiring_mode_title["sort"], "title");

    let bad_sort_body: Value = alice
        .get_status(
            "/api/content/documents?sort=drop_table",
            StatusCode::BAD_REQUEST,
        )
        .await?
        .json()
        .await?;
    assert_eq!(bad_sort_body["error"]["message"], "Invalid sort parameter.");

    Ok(())
}

async fn verify_preview_disabled_sources_and_triage_check(
    env: &TestServer,
    alice_cookie: &str,
) -> Result<()> {
    let blobs: Arc<dyn BlobStore> = Arc::new(LocalPlaintextBlobStore::open(env.blob_dir.clone())?);
    let files = Arc::new(FilesState::new(
        env.config.clone(),
        env.pools.clone(),
        blobs.clone(),
    ));
    // Session verification uses the normal OAuth pool. A lazy console pool lets
    // us detect any additional profile lookup without relying on request timing.
    let console_pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy_with((*env.pools.main_pool().connect_options()).clone());
    let disabled_app = build_app(ServerComponents {
        config: env.config.clone(),
        pools: myctx::db::DbPools::from_pools(
            console_pool.clone(),
            console_pool.clone(),
            env.pools.default_statement_timeout(),
            env.pools.file_statement_timeout(),
        ),
        oauth: env.oauth.clone(),
        files,
        blobs,
        sources: None,
    })?;

    let oneshot_get = |uri: String, with_cookie: bool| {
        let app = disabled_app.clone();
        let cookie = alice_cookie.to_string();
        async move {
            let mut b = axum::http::Request::builder().uri(uri);
            if with_cookie {
                b = b.header(header::COOKIE, cookie);
            }
            let req = b.body(Body::empty())?;
            Ok::<_, anyhow::Error>(app.oneshot(req).await?)
        }
    };

    assert_eq!(
        oneshot_get("/".to_string(), false).await?.status(),
        StatusCode::OK
    );

    let me_resp = oneshot_get("/api/me".to_string(), true).await?;
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me_json: Value = serde_json::from_slice(&to_bytes(me_resp.into_body(), 16384).await?)?;
    assert_eq!(me_json["authenticated"], true);
    assert_eq!(
        console_pool.size(),
        0,
        "session already supplies the profile"
    );
    assert_eq!(me_json["sources_enabled"], false);
    assert!(me_json["defaults"].is_null());
    assert_eq!(json_arr(&me_json, "sources")?.len(), 0);

    let auth_resp = oneshot_get("/api/auth".to_string(), true).await?;
    assert_eq!(auth_resp.status(), StatusCode::OK);
    // This response includes recent auth events, including approval audit metadata.
    let auth_json: Value =
        serde_json::from_slice(&to_bytes(auth_resp.into_body(), 128 * 1024).await?)?;
    assert_eq!(auth_json["external_as_issuer"], env.rauthy.issuer_url());
    assert!(!json_arr(&auth_json, "sessions")?.is_empty());
    assert!(!json_arr(&auth_json, "identities")?.is_empty());

    let ov_resp = oneshot_get("/api/content/overview".to_string(), true).await?;
    assert_eq!(ov_resp.status(), StatusCode::OK);
    assert!(
        console_pool.size() > 0,
        "overview must exercise the console pool"
    );
    let ov_json: Value = serde_json::from_slice(&to_bytes(ov_resp.into_body(), 16384).await?)?;
    assert!(
        ov_json["total_documents"]
            .as_i64()
            .context("ov total_documents")?
            >= 2
    );

    let dummy_source_id = Uuid::now_v7();
    let mut disabled_post_paths = vec!["/api/sources".to_string(), "/api/sources/feed".to_string()];
    ["search", "preview", "import", "dismiss", "undismiss"]
        .into_iter()
        .for_each(|sub| {
            disabled_post_paths.push(format!("/api/sources/{dummy_source_id}/emails/{sub}"));
        });
    ["preview", "import", "dismiss", "undismiss"]
        .into_iter()
        .for_each(|sub| {
            disabled_post_paths.push(format!("/api/sources/{dummy_source_id}/paperless/{sub}"));
        });
    for uri in disabled_post_paths {
        let resp = disabled_app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::POST)
                    .uri(&uri)
                    .header(header::COOKIE, alice_cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))?,
            )
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "disabled sources must return 404 for {uri}"
        );
    }

    // Verify Paperless triage CHECK constraint (MIGRATION_11)
    let pl_source_id = Uuid::now_v7();
    let other_source_id = Uuid::now_v7();
    let valid_pl_key = format!("paperless:{}:418", pl_source_id.simple());
    let cross_pl_key = format!("paperless:{}:418", other_source_id.simple());
    let bad_pl_key = format!("paperless:{}:notanumber", pl_source_id.simple());
    sqlx::query(
        "INSERT INTO ingest.sources (id, owner_user_id, aad_owner, name, kind, config, credentials_enc, credentials_nonce, key_version)
         VALUES ($1, $2, $3, 'E2E Paperless Triage Check', 'paperless', '{\"base_url\":\"https://paperless.example.com\"}'::jsonb, $4, $5, 2)",
    )
    .bind(pl_source_id)
    .bind(env.alice_id.as_uuid())
    .bind(env.alice_id.to_string())
    .bind(b"cipher".as_slice())
    .bind([1u8; 12].as_slice())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO ingest.email_triage (owner_user_id, source_id, external_key)
         VALUES ($1, $2, $3)",
    )
    .bind(env.alice_id.as_uuid())
    .bind(pl_source_id)
    .bind(&valid_pl_key)
    .execute(&env.ephemeral_admin_pool)
    .await?;

    for (key, label) in [
        (&cross_pl_key, "cross-source paperless key"),
        (&bad_pl_key, "malformed paperless key"),
    ] {
        assert!(
            sqlx::query(
                "INSERT INTO ingest.email_triage (owner_user_id, source_id, external_key)
                 VALUES ($1, $2, $3)",
            )
            .bind(env.alice_id.as_uuid())
            .bind(pl_source_id)
            .bind(key)
            .execute(&env.ephemeral_admin_pool)
            .await
            .is_err(),
            "{label} must be rejected by chk_ingest_triage_external_key"
        );
    }
    sqlx::query("DELETE FROM ingest.sources WHERE id = $1")
        .bind(pl_source_id)
        .execute(&env.ephemeral_admin_pool)
        .await?;

    Ok(())
}

fn alice_ctx(env: &TestServer) -> TxContext {
    TxContext::read_write(
        env.alice_id,
        EffectiveScopes::console_full(),
        "test".into(),
        None,
        env.pools.default_statement_timeout(),
    )
}

/// A mail server that looks at the database while a sync waits for its answer.
struct SlowMail {
    pools: DbPools,
    other: Arc<SourceSyncEngine>,
    source: SourceRecord,
}

impl ImapTransport for SlowMail {
    fn test_and_list_folders<'a>(
        &'a self,
        cfg: &'a ImapSourceConfig,
        creds: &'a ImapCredentials,
        hosts: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<String>>> {
        MockImapTransport.test_and_list_folders(cfg, creds, hosts)
    }

    fn fetch_folder<'a>(
        &'a self,
        cfg: &'a ImapSourceConfig,
        creds: &'a ImapCredentials,
        folder: &'a ImapFolder,
        cursor: Option<&'a ImapCursor>,
        max_bytes: usize,
        hosts: &'a [String],
    ) -> BoxFuture<'a, Result<FolderFetchResult>> {
        Box::pin(async move {
            let Err(busy) = self.other.sync_source_record(&self.source).await else {
                anyhow::bail!("two servers synced the same mailbox");
            };
            anyhow::ensure!(busy.to_string().contains("already in progress"), busy);
            // A connection returns to the pool in the background.
            let pool = self.pools.main_pool();
            tokio::time::timeout(Duration::from_secs(5), async {
                while pool.num_idle() < pool.size() as usize {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .context("the sync keeps a database connection while it waits")?;
            MockImapTransport
                .fetch_folder(cfg, creds, folder, cursor, max_bytes, hosts)
                .await
        })
    }
}

async fn check_second_server(env: &TestServer, source: &SourceRecord) -> Result<()> {
    let pools = DbPools::connect(&env.config).await?;
    let key = env.config.secrets.parse_sources_key()?;
    let server = SourceSyncEngine::with_transport(
        env.config.clone(),
        pools.clone(),
        env.blobs.clone(),
        Arc::new(SourceCipher::new(&*key.context("sources key")?)?),
        Arc::new(SlowMail {
            pools: pools.clone(),
            other: env.sync_engine.clone(),
            source: source.clone(),
        }),
    );
    server.sync_source_record(source).await?;

    // Someone closes the page during a sync.
    let claim = SyncClaim::take(&pools, source.id).await?.context("free")?;
    assert!(SyncClaim::take(&env.pools, source.id).await?.is_none());
    drop(claim);
    let next = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(claim) = SyncClaim::take(&env.pools, source.id).await? {
                return anyhow::Ok(claim);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("a stopped sync keeps its claim")??;
    next.release().await;
    pools.close().await;
    Ok(())
}

async fn check_cursor_conflicts(env: &TestServer, source_id: Uuid) -> Result<()> {
    use myctx::sources::store::{advance_imap_cursor, get_imap_cursor};
    use myctx_types::{ImapUid, ImapUidValidity};
    let source_uuid = myctx_types::SourceUuid::from_non_nil(source_id)?;
    let (pools, ctx) = (&env.pools, &alice_ctx(env));
    let source = get_user_source(pools, ctx, source_uuid)
        .await?
        .context("new mailbox")?;
    let claim = SyncClaim::take(pools, source_uuid)
        .await?
        .context("free mailbox")?;
    let ticket = claim.ticket(&source);
    let folder = ImapFolder::try_new("test-folder")?;
    let first = advance_imap_cursor(
        pools,
        ctx,
        ticket,
        &folder,
        None,
        ImapUidValidity::new(5),
        ImapUid::new(17),
    )
    .await?;
    let next = advance_imap_cursor(
        pools,
        ctx,
        ticket,
        &folder,
        Some(&first),
        ImapUidValidity::new(6),
        ImapUid::new(1),
    )
    .await?;
    assert!(
        advance_imap_cursor(
            pools,
            ctx,
            ticket,
            &folder,
            Some(&first),
            ImapUidValidity::new(5),
            ImapUid::new(18),
        )
        .await
        .is_err()
    );
    assert_eq!(
        get_imap_cursor(pools, ctx, source_uuid, &folder).await?,
        Some(next)
    );
    // Simulate a source reset on another replica, including losing the cursor.
    sqlx::query("UPDATE ingest.sources SET config=config WHERE id=$1")
        .bind(source_id)
        .execute(&env.ephemeral_admin_pool)
        .await?;
    sqlx::query("DELETE FROM ingest.imap_cursors WHERE source_id=$1 AND folder=$2")
        .bind(source_id)
        .bind(folder.as_str())
        .execute(&env.ephemeral_admin_pool)
        .await?;
    assert!(
        advance_imap_cursor(
            pools,
            ctx,
            ticket,
            &folder,
            None,
            ImapUidValidity::new(5),
            ImapUid::new(19),
        )
        .await
        .is_err()
    );
    assert!(
        get_imap_cursor(pools, ctx, source_uuid, &folder)
            .await?
            .is_none()
    );
    claim.release().await;
    Ok(())
}
