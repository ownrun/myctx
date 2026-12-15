use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use http::{StatusCode, header};
use lifecontext::files::run_gc_blobs;
use lifecontext::oauth::{compute_pkce_s256, hash_token};
use lifecontext::types::parse_blob_sha256_uri;
use lifecontext::validated::UserId;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::circles_and_links::{
    run_flow_10_circles_and_acls, run_flow_11_mcp_uploads, run_flow_12_item_links,
};
use super::console_circles_api::run_flow_15_circles_and_access_ui;
use super::email_and_archive::{run_flow_13_on_demand_email, run_flow_14_archive_restore};
use super::harness::{
    E2eEnv, TEST_OIDC_ISSUER, begin_role_tx, build_multipart_body, extract_html_input_value,
    extract_location_url, extract_query_params, extract_set_cookie_pair, header_str, json_arr,
    json_str,
};
use super::mocks::TINY_PNG;
use super::sources_and_preview::run_flow_9_sources_ui_and_sync;

pub(crate) async fn run_all_flows(env: &E2eEnv) -> Result<()> {
    run_flow_1_health_and_readyz(env).await?;
    let (mut alice_jwt, bob_jwt, kid_jwt, dcr_client_id, dcr_jwt) =
        run_flow_2_oauth_and_dcr(env).await?;
    let item_id = run_flow_3_mcp_tools_and_rls(
        env,
        &alice_jwt,
        &bob_jwt,
        &kid_jwt,
        &dcr_client_id,
        &dcr_jwt,
    )
    .await?;
    let (priv_item_id, priv_item_uuid) = run_flow_4_blobs_and_gc(env, &alice_jwt, &bob_jwt).await?;
    run_flow_5_inline_files_and_archive(env, &alice_jwt, &priv_item_id, priv_item_uuid).await?;

    // Flow 9 logs out & triggers revoke-all, returning a freshly minted Alice JWT.
    alice_jwt = Box::pin(run_flow_9_sources_ui_and_sync(env, alice_jwt, &bob_jwt)).await?;

    Box::pin(run_flow_10_circles_and_acls(
        env,
        &alice_jwt,
        &bob_jwt,
        &kid_jwt,
        &priv_item_id,
    ))
    .await?;
    Box::pin(run_flow_11_mcp_uploads(
        env,
        &alice_jwt,
        &bob_jwt,
        &kid_jwt,
        &item_id,
        &priv_item_id,
    ))
    .await?;
    let (dossier_id, exhibit_id) =
        Box::pin(run_flow_12_item_links(env, &alice_jwt, &bob_jwt)).await?;
    Box::pin(run_flow_13_on_demand_email(
        env,
        &alice_jwt,
        &bob_jwt,
        &dossier_id,
        &exhibit_id,
    ))
    .await?;
    Box::pin(run_flow_14_archive_restore(
        env, &alice_jwt, &bob_jwt, &kid_jwt,
    ))
    .await?;
    Box::pin(run_flow_15_circles_and_access_ui(
        env, &alice_jwt, &bob_jwt, &kid_jwt,
    ))
    .await?;

    // Instant <1ms Kill-Switch: disabling user in context.users blocks Bearer JWT immediately.
    sqlx::query("UPDATE context.users SET enabled = FALSE WHERE username = $1")
        .bind(&env.bob_role)
        .execute(&env.ephemeral_admin_pool)
        .await?;
    let bob_disabled_resp = env
        .mcp_raw(
            &bob_jwt,
            "tools/call",
            json!({ "name": "orient", "arguments": {} }),
        )
        .await?;
    assert_eq!(
        bob_disabled_resp.status(),
        StatusCode::UNAUTHORIZED,
        "valid 15m JWT must be rejected with 401 immediately after disabling user in context.users"
    );

    Ok(())
}

// Flow 1: Boot self-check + /healthz + /readyz proxy guard
async fn run_flow_1_health_and_readyz(env: &E2eEnv) -> Result<()> {
    let enabled_users = env
        .pools
        .boot_self_check()
        .await
        .context("Flow 1: boot_self_check failed")?;
    assert_eq!(
        enabled_users.len(),
        3,
        "expected 3 enabled users in mcp.users_ro"
    );

    let hz_json = env.get_json("/healthz").await?;
    assert_eq!(hz_json["status"], "ok");

    let rz_json = env.get_json("/readyz").await?;
    assert_eq!(rz_json["status"], "ready");
    assert_eq!(rz_json["db"], "ok");
    assert_eq!(rz_json["blob_store"], "ok");

    for (hdr_name, hdr_val) in [
        ("X-Forwarded-For", "203.0.113.1"),
        ("X-Forwarded-Proto", "https"),
        ("Forwarded", "for=203.0.113.1;proto=https"),
    ] {
        let proxied = env
            .http
            .get(env.url("/readyz"))
            .header(hdr_name, hdr_val)
            .send()
            .await?;
        assert_eq!(
            proxied.status(),
            StatusCode::NOT_FOUND,
            "/readyz must return 404 when {hdr_name} is set"
        );
    }
    Ok(())
}

/// Completes `/oauth/authorize` -> `/oauth/callback` -> `/oauth/consent` and returns the
/// client redirect query params plus consent HTML.
async fn complete_oauth_authorize_and_consent(
    env: &E2eEnv,
    authorize_url: &str,
    rauthy_code: &str,
    expected_state: &str,
) -> Result<(std::collections::HashMap<String, String>, String)> {
    let auth_resp = env.http.get(authorize_url).send().await?;
    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    let oauth_login_cookie = extract_set_cookie_pair(&auth_resp, "lc_oauth_login")?;
    let rauthy_params = extract_query_params(&extract_location_url(&auth_resp)?);
    let upstream_state = rauthy_params["state"].clone();
    *env.rauthy.captured_nonce.lock().await = rauthy_params["nonce"].clone();

    let cb_resp = env
        .http
        .get(env.url(&format!(
            "/oauth/callback?code={rauthy_code}&state={upstream_state}"
        )))
        .header(header::COOKIE, &oauth_login_cookie)
        .send()
        .await?;
    assert_eq!(cb_resp.status(), StatusCode::OK);
    let consent_cookie = extract_set_cookie_pair(&cb_resp, "lc_consent")?;
    let consent_html = cb_resp.text().await?;
    let consent_token = extract_html_input_value(&consent_html, "consent_token")?;

    let consent_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("consent_token", &consent_token)
        .append_pair("decision", "approve")
        .finish();
    let consent_resp = env
        .http
        .post(env.url("/oauth/consent"))
        .header(header::ORIGIN, &env.base_url)
        .header(header::COOKIE, &consent_cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(consent_body)
        .send()
        .await?;
    assert_eq!(consent_resp.status(), StatusCode::FOUND);
    let cb_params = extract_query_params(&extract_location_url(&consent_resp)?);
    assert_eq!(cb_params["state"], expected_state);
    Ok((cb_params, consent_html))
}

// Flow 2 + Flow 2b: OAuth 2.1 Broker, Refresh Grace/Reuse/Revoke, and RFC 7591 DCR
async fn run_flow_2_oauth_and_dcr(
    env: &E2eEnv,
) -> Result<(String, String, String, String, String)> {
    let pkce_verifier = "e2e-pkce-verifier-with-plenty-of-entropy-0123456789";
    let pkce_challenge = compute_pkce_s256(pkce_verifier);

    // Omit `scope` intentionally to verify default `lifecontext offline_access`!
    let authorize_url = format!(
        "{}/oauth/authorize?response_type=code&client_id=claude-lifecontext&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&code_challenge={pkce_challenge}&code_challenge_method=S256&state=cli-e2e-1&resource={}",
        env.base_url,
        url::form_urlencoded::byte_serialize(env.config.server.mcp_resource_uri().as_bytes())
            .collect::<String>()
    );
    let (cb_params, _) =
        complete_oauth_authorize_and_consent(env, &authorize_url, "rauthy-code-e2e", "cli-e2e-1")
            .await?;
    assert_eq!(cb_params["iss"], env.base_url);
    let mcp_code = cb_params["code"].clone();

    let token_resp = env
        .post_form(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", mcp_code.as_str()),
                ("redirect_uri", "https://claude.ai/api/mcp/auth_callback"),
                ("client_id", "claude-lifecontext"),
                ("code_verifier", pkce_verifier),
                ("resource", env.config.server.mcp_resource_uri().as_str()),
            ],
        )
        .await?;
    assert_eq!(token_resp.status(), StatusCode::OK);
    let tok1: Value = token_resp.json().await?;
    let alice_jwt = json_str(&tok1, "access_token")?.to_string();
    let rt1 = json_str(&tok1, "refresh_token")?.to_string();

    async fn refresh_post(env: &E2eEnv, rt: &str) -> Result<reqwest::Response> {
        env.post_form(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", rt),
                ("client_id", "claude-lifecontext"),
            ],
        )
        .await
    }

    // Rotate rt1 -> rt2
    let rot1 = refresh_post(env, &rt1).await?;
    assert_eq!(rot1.status(), StatusCode::OK);
    let tok2: Value = rot1.json().await?;
    let rt2 = json_str(&tok2, "refresh_token")?.to_string();
    assert_ne!(rt1, rt2);

    // 15s rotation grace window: immediate reuse of rt1 returns 400 invalid_grant WITHOUT revoking family!
    let grace_reuse = refresh_post(env, &rt1).await?;
    assert_eq!(grace_reuse.status(), StatusCode::BAD_REQUEST);
    let grace_json: Value = grace_reuse.json().await?;
    assert_eq!(grace_json["error"], "invalid_grant");

    // Family is still alive: rt2 rotates cleanly to rt3!
    let rot2 = refresh_post(env, &rt2).await?;
    assert_eq!(rot2.status(), StatusCode::OK);
    let tok3: Value = rot2.json().await?;
    let rt3 = json_str(&tok3, "refresh_token")?.to_string();

    // Post-grace reuse: backdate rt2.replaced_at > 15s -> reusing rt2 revokes the ENTIRE family!
    let rt2_hash = hash_token(&rt2);
    sqlx::query(
        "UPDATE mcp.refresh_tokens SET replaced_at = now() - interval '30 seconds' WHERE token_hash = $1",
    )
    .bind(rt2_hash.as_slice())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    assert_eq!(
        refresh_post(env, &rt2).await?.status(),
        StatusCode::BAD_REQUEST
    );
    // Now rt3 (same family) MUST fail with 400 invalid_grant!
    assert_eq!(
        refresh_post(env, &rt3).await?.status(),
        StatusCode::BAD_REQUEST
    );

    // RFC 7009 /oauth/revoke on a fresh token
    let rt_revoke = "e2e-direct-revoke-token-value-0123456789abcdef";
    sqlx::query(
        "INSERT INTO mcp.refresh_tokens (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at)
         VALUES ($1, $2, $3, 'rauthy-sub-alice', $4, 'claude-lifecontext', 'lifecontext offline_access', now() + interval '30 days')",
    )
    .bind(hash_token(rt_revoke).as_slice())
    .bind(Uuid::now_v7())
    .bind(TEST_OIDC_ISSUER)
    .bind(env.alice_id.as_uuid())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    let revoke_resp = env
        .post_form(
            "/oauth/revoke",
            &[("token", rt_revoke), ("token_type_hint", "refresh_token")],
        )
        .await?;
    assert_eq!(revoke_resp.status(), StatusCode::OK);
    assert_eq!(
        refresh_post(env, rt_revoke).await?.status(),
        StatusCode::BAD_REQUEST
    );

    // Flow 2b: RFC 7591 Dynamic Client Registration (POST /oauth/register)
    let as_meta = env
        .get_json("/.well-known/oauth-authorization-server")
        .await?;
    assert_eq!(as_meta["registration_endpoint"], env.url("/oauth/register"));

    let bad_dcr = env
        .http
        .post(env.url("/oauth/register"))
        .json(&json!({
            "client_name": "Untrusted",
            "redirect_uris": ["https://evil.example/cb"]
        }))
        .send()
        .await?;
    assert_eq!(bad_dcr.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_dcr.json::<Value>().await?["error"],
        "invalid_redirect_uri"
    );

    let dcr_redirect = "http://127.0.0.1:43210/callback";
    let dcr_body = json!({
        "client_name": "Antigravity CLI",
        "redirect_uris": [dcr_redirect],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none"
    });
    let dcr_resp = env
        .http
        .post(env.url("/oauth/register"))
        .json(&dcr_body)
        .send()
        .await?;
    assert_eq!(dcr_resp.status(), StatusCode::CREATED);
    let dcr_json: Value = dcr_resp.json().await?;
    let dcr_client_id = json_str(&dcr_json, "client_id")?.to_string();
    assert!(dcr_client_id.starts_with("dcr_"));
    assert_eq!(dcr_json["token_endpoint_auth_method"], "none");

    // Retrying DCR with identical (client_name, redirect_uris) reuses existing client_id
    let dcr_retry = env
        .http
        .post(env.url("/oauth/register"))
        .json(&dcr_body)
        .send()
        .await?;
    assert_eq!(dcr_retry.status(), StatusCode::CREATED);
    let dcr_retry_json: Value = dcr_retry.json().await?;
    assert_eq!(
        json_str(&dcr_retry_json, "client_id")?,
        dcr_client_id,
        "DCR retry with identical (client_name, redirect_uris) must reuse existing client_id"
    );
    let (dcr_row_count, dcr_has_last_used): (i64, bool) = sqlx::query_as(
        "SELECT COUNT(*)::bigint, BOOL_AND(last_used_at IS NOT NULL)
         FROM mcp.oauth_clients
         WHERE client_name = 'Antigravity CLI'",
    )
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(dcr_row_count, 1);
    assert!(
        !dcr_has_last_used,
        "unauthenticated DCR retries must NOT set last_used_at before a real user consent grant"
    );

    // Different redirect_uris mints a distinct client_id
    let dcr_distinct = env
        .http
        .post(env.url("/oauth/register"))
        .json(&json!({
            "client_name": "Antigravity CLI",
            "redirect_uris": ["http://127.0.0.1:43211/callback"]
        }))
        .send()
        .await?;
    assert_eq!(dcr_distinct.status(), StatusCode::CREATED);
    let dcr_distinct_json: Value = dcr_distinct.json().await?;
    let dcr_distinct_id = json_str(&dcr_distinct_json, "client_id")?;
    assert!(dcr_distinct_id.starts_with("dcr_"));
    assert_ne!(dcr_distinct_id, dcr_client_id);

    // Full OAuth handshake with DCR client_id -> POST /mcp `orient` succeeds
    let dcr_verifier = "dcr-pkce-verifier-with-plenty-of-entropy-0123456789";
    let dcr_challenge = compute_pkce_s256(dcr_verifier);
    let dcr_auth_url = format!(
        "{}/oauth/authorize?response_type=code&client_id={dcr_client_id}&redirect_uri={}&code_challenge={dcr_challenge}&code_challenge_method=S256&state=dcr-state-1",
        env.base_url,
        url::form_urlencoded::byte_serialize(dcr_redirect.as_bytes()).collect::<String>()
    );
    let (dcr_cb_params, dcr_consent_html) =
        complete_oauth_authorize_and_consent(env, &dcr_auth_url, "rauthy-code-dcr", "dcr-state-1")
            .await?;
    assert!(dcr_consent_html.contains("Dynamically Registered (DCR)"));

    let dcr_authorized_now: bool = sqlx::query_scalar(
        "SELECT last_used_at IS NOT NULL FROM mcp.oauth_clients WHERE client_id = $1",
    )
    .bind(&dcr_client_id)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert!(dcr_authorized_now);

    let dcr_tok_resp = env
        .post_form(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", dcr_cb_params["code"].as_str()),
                ("redirect_uri", dcr_redirect),
                ("client_id", dcr_client_id.as_str()),
                ("code_verifier", dcr_verifier),
            ],
        )
        .await?;
    assert_eq!(dcr_tok_resp.status(), StatusCode::OK);
    let dcr_tok: Value = dcr_tok_resp.json().await?;
    let dcr_jwt = json_str(&dcr_tok, "access_token")?.to_string();
    let dcr_orient = env.tool_ok(&dcr_jwt, "orient", json!({})).await?;
    assert_eq!(dcr_orient["db_user"], env.alice_role);

    let bob_jwt = env.bob_jwt()?;
    let kid_jwt = env.kid_jwt()?;
    Ok((alice_jwt, bob_jwt, kid_jwt, dcr_client_id, dcr_jwt))
}

// Flow 3: All MCP Tools over POST /mcp + RLS + Pre-Commit Secret Gate
async fn run_flow_3_mcp_tools_and_rls(
    env: &E2eEnv,
    alice_jwt: &str,
    bob_jwt: &str,
    kid_jwt: &str,
    dcr_client_id: &str,
    dcr_jwt: &str,
) -> Result<String> {
    let init_rpc = env
        .mcp_call(
            alice_jwt,
            "initialize",
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "e2e-test", "version": "1.0" }
            }),
        )
        .await?;
    assert!(
        init_rpc["result"]["instructions"]
            .as_str()
            .context("missing instructions in initialize response")?
            .contains("orient")
    );

    let list_rpc = env.mcp_call(alice_jwt, "tools/list", json!({})).await?;
    let tools = json_arr(&list_rpc["result"], "tools")?;
    assert_eq!(
        tools.len(),
        17,
        "expected 17 unified MCP tools with allow_secrets and sources enabled"
    );
    let tools_json_bytes = serde_json::to_string(&list_rpc["result"]["tools"])?.len();
    assert!(
        tools_json_bytes < 18_000,
        "tools/list payload must stay < 18,000 bytes (actual: {tools_json_bytes})"
    );
    let tool_names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    for expected in [
        "get_secret",
        "set_secret",
        "upload_file",
        "manage_item",
        "manage_circle",
        "manage_item_access",
        "manage_item_links",
        "search_sources",
        "get_source_item",
        "import_source_item",
        "manage_source",
    ] {
        assert!(
            tool_names.contains(&expected),
            "missing MCP tool {expected}"
        );
    }

    // 3.1 orient
    let orient_out = env.tool_ok(alice_jwt, "orient", json!({})).await?;
    assert_eq!(orient_out["db_user"], env.alice_role);
    assert_eq!(orient_out["can_access_vault"], true);
    assert_eq!(
        orient_out["sources_console_url"],
        format!("{}/?tab=sources", env.base_url)
    );
    assert!(orient_out["sources"].is_array());

    // 3.2 save_item: create, idempotent upsert, update, VERSION_CONFLICT
    let created = env
        .tool_ok(
            alice_jwt,
            "save_item",
            json!({
                "space": env.alice_space,
                "title": "Alice US Passport <Secret & \"Meta\">",
                "body": "US biometric passport (загранпаспорт). Last 4: 4821.",
                "tags": ["Alice", "Passport", "passport"],
                "ends_on": "2028-06-15",
                "external_key": "passport:alice-us",
                "reason": "initial create"
            }),
        )
        .await?;
    assert_eq!(created["outcome"], "created");
    assert_eq!(created["version"], 1);
    let item_id = json_str(&created, "id")?.to_string();
    let item_uuid = Uuid::parse_str(&item_id)?;

    let noop = env
        .tool_ok(
            alice_jwt,
            "save_item",
            json!({
                "space": env.alice_space,
                "title": "Alice US Passport <Secret & \"Meta\">",
                "body": "US biometric passport (загранпаспорт). Last 4: 4821.",
                "tags": ["PASSPORT", "alice"],
                "ends_on": "2028-06-15",
                "external_key": "passport:alice-us",
                "reason": "idempotent re-sync"
            }),
        )
        .await?;
    assert_eq!(noop["outcome"], "unchanged");
    assert_eq!(noop["changed"], false);
    assert_eq!(noop["version"], 1);

    let upserted = env
        .tool_ok(
            alice_jwt,
            "save_item",
            json!({
                "space": env.alice_space,
                "title": "Alice US Passport <Secret & \"Meta\">",
                "body": "US biometric passport (загранпаспорт). Last 4: 4821. Renewed in NY.",
                "tags": ["alice", "passport"],
                "ends_on": "2028-06-15",
                "external_key": "passport:alice-us",
                "reason": "added issue city"
            }),
        )
        .await?;
    assert_eq!(upserted["outcome"], "updated");
    assert_eq!(upserted["version"], 2);

    let conflict = env
        .tool_err(
            alice_jwt,
            "save_item",
            json!({
                "id": item_id,
                "expected_version": 1,
                "body": "stale write",
                "reason": "should conflict"
            }),
            "VERSION_CONFLICT",
        )
        .await?;
    assert_eq!(conflict["error"]["details"]["current_version"], 2);

    let updated = env
        .tool_ok(
            alice_jwt,
            "save_item",
            json!({
                "id": item_id,
                "expected_version": 2,
                "body": "US biometric passport (загранпаспорт). Last 4: 4821. Issued in New York.",
                "reason": "clarified city"
            }),
        )
        .await?;
    assert_eq!(updated["outcome"], "updated");
    assert_eq!(updated["version"], 3);

    // 3.3 search_items (Russian FTS + expiring_within_days)
    let search_ru = env
        .tool_ok(
            alice_jwt,
            "search_items",
            json!({ "query": "загранпаспорт 4821" }),
        )
        .await?;
    assert_eq!(search_ru["items"][0]["id"], item_id);

    let search_exp = env
        .tool_ok(
            alice_jwt,
            "search_items",
            json!({ "expiring_within_days": 3650 }),
        )
        .await?;
    assert_eq!(search_exp["items"][0]["id"], item_id);
    assert_eq!(search_exp["items"][0]["match_type"], "expiring");

    // 3.3b Historical get_item(version: 1)
    let hist_item = env
        .tool_ok(
            alice_jwt,
            "get_item",
            json!({ "id": item_id, "version": 1 }),
        )
        .await?;
    assert_eq!(hist_item["version"], 1);
    assert_eq!(hist_item["latest_version"], 3);
    assert_eq!(hist_item["is_historical"], true);
    assert_eq!(
        hist_item["body"],
        "US biometric passport (загранпаспорт). Last 4: 4821."
    );
    assert_eq!(hist_item["change_reason"], "initial create");

    // 3.4 set_secret + get_secret versioning, optimistic lock, READ audit & RLS
    env.tool_err(
        alice_jwt,
        "set_secret",
        json!({ "id": item_id, "secret": {}, "reason": "empty should fail" }),
        "INVALID_INPUT",
    )
    .await?;

    let sec_set1 = env
        .tool_ok(
            alice_jwt,
            "set_secret",
            json!({
                "id": item_id,
                "secret": { "passport_number": "RAW-SECRET-999994821" },
                "reason": "store passport number"
            }),
        )
        .await?;
    assert_eq!(sec_set1["item_id"], item_id);
    assert_eq!(sec_set1["version"], 1);
    assert_eq!(sec_set1["outcome"], "created");
    assert_eq!(sec_set1["changed"], true);
    assert_eq!(sec_set1["keys"], json!(["passport_number"]));
    assert_eq!(sec_set1["merge"], true);
    assert!(!sec_set1.to_string().contains("RAW-SECRET-999994821"));

    let sec_set2 = env
        .tool_ok(
            alice_jwt,
            "set_secret",
            json!({
                "id": item_id,
                "secret": { "mrz_line1": "P<USAALICE<<<" },
                "reason": "add mrz line"
            }),
        )
        .await?;
    assert_eq!(sec_set2["version"], 2);
    assert_eq!(sec_set2["outcome"], "updated");
    assert_eq!(sec_set2["changed"], true);
    assert_eq!(sec_set2["keys"], json!(["mrz_line1", "passport_number"]));
    assert_eq!(sec_set2["merge"], true);

    let sec_noop = env
        .tool_ok(
            alice_jwt,
            "set_secret",
            json!({
                "id": item_id,
                "secret": { "mrz_line1": "P<USAALICE<<<" },
                "reason": "idempotent noop"
            }),
        )
        .await?;
    assert_eq!(sec_noop["version"], 2);
    assert_eq!(sec_noop["outcome"], "unchanged");
    assert_eq!(sec_noop["changed"], false);

    let sec_conflict = env
        .tool_err(
            alice_jwt,
            "set_secret",
            json!({
                "id": item_id,
                "expected_version": 1,
                "secret": { "mrz_line1": "STALE" },
                "reason": "should conflict"
            }),
            "VERSION_CONFLICT",
        )
        .await?;
    assert_eq!(sec_conflict["error"]["details"]["current_version"], 2);

    let got_sec_id = env
        .tool_ok(
            alice_jwt,
            "get_secret",
            json!({ "id": item_id, "reason": "check passport for visa form" }),
        )
        .await?;
    assert_eq!(got_sec_id["item_id"], item_id);
    assert_eq!(got_sec_id["space"], env.alice_space);
    assert_eq!(got_sec_id["version"], 2);
    assert_eq!(got_sec_id["latest_version"], 2);
    assert_eq!(got_sec_id["versions_available"], json!([1, 2]));
    assert_eq!(got_sec_id["is_historical"], false);
    assert_eq!(
        got_sec_id["secret"]["passport_number"],
        "RAW-SECRET-999994821"
    );
    assert_eq!(got_sec_id["secret"]["mrz_line1"], "P<USAALICE<<<");

    let got_sec_key = env
        .tool_ok(
            alice_jwt,
            "get_secret",
            json!({ "space": env.alice_space, "external_key": "passport:alice-us" }),
        )
        .await?;
    assert_eq!(got_sec_key["item_id"], item_id);
    assert_eq!(got_sec_key["version"], 2);
    assert_eq!(
        got_sec_key["secret"]["passport_number"],
        "RAW-SECRET-999994821"
    );
    assert_eq!(got_sec_key["secret"]["mrz_line1"], "P<USAALICE<<<");

    let sec_replace = env
        .tool_ok(
            alice_jwt,
            "set_secret",
            json!({
                "id": item_id,
                "expected_version": 2,
                "secret": { "passport_number": "RAW-SECRET-999994821" },
                "merge": false,
                "reason": "replace with passport only"
            }),
        )
        .await?;
    assert_eq!(sec_replace["version"], 3);
    assert_eq!(sec_replace["outcome"], "updated");
    assert_eq!(sec_replace["changed"], true);
    assert_eq!(sec_replace["keys"], json!(["passport_number"]));
    assert_eq!(sec_replace["merge"], false);

    let hist_sec = env
        .tool_ok(
            alice_jwt,
            "get_secret",
            json!({ "id": item_id, "version": 2, "reason": "inspect prior mrz" }),
        )
        .await?;
    assert_eq!(hist_sec["version"], 2);
    assert_eq!(hist_sec["latest_version"], 3);
    assert_eq!(hist_sec["versions_available"], json!([1, 2, 3]));
    assert_eq!(hist_sec["is_historical"], true);
    assert_eq!(hist_sec["secret"]["mrz_line1"], "P<USAALICE<<<");

    let got_sec_dcr = env
        .tool_ok(
            dcr_jwt,
            "get_secret",
            json!({ "id": item_id, "reason": "dcr form fill" }),
        )
        .await?;
    assert_eq!(got_sec_dcr["version"], 3);
    assert_eq!(
        got_sec_dcr["secret"],
        json!({ "passport_number": "RAW-SECRET-999994821" })
    );

    // Verify context.audit_log records key names ONLY (never secret values) for writes & READs
    {
        type SecretAuditRow = (
            String,
            Option<i32>,
            Option<String>,
            Option<String>,
            Option<Value>,
            Option<Value>,
            Vec<String>,
        );
        let audit_rows: Vec<SecretAuditRow> = sqlx::query_as(
            "SELECT action, item_version, actor_app, change_reason, old_data, new_data, changed_fields
             FROM context.audit_log
             WHERE table_name = 'vault.secrets' AND item_id = $1
             ORDER BY id",
        )
        .bind(item_uuid)
        .fetch_all(&env.ephemeral_admin_pool)
        .await?;
        assert_eq!(
            audit_rows.len(),
            7,
            "expected 3 writes + 4 reads in vault.secrets audit_log"
        );
        let dump = format!("{audit_rows:?}");
        assert!(!dump.contains("RAW-SECRET-999994821"));
        assert!(!dump.contains("P<USAALICE<<<"));
        assert!(dump.contains("passport_number"));
        assert!(dump.contains("mrz_line1"));

        let dcr_prefix = &dcr_client_id[..dcr_client_id.len().min(12)];
        let dcr_read = audit_rows
            .iter()
            .find(|r| r.0 == "READ" && r.3.as_deref() == Some("dcr form fill"))
            .context("missing DCR secret READ audit row")?;
        assert_eq!(dcr_read.1, Some(3));
        assert!(
            dcr_read
                .2
                .as_deref()
                .unwrap_or_default()
                .ends_with(&format!(":{dcr_prefix}")),
            "DCR actor_app must include :{dcr_prefix}, got {:?}",
            dcr_read.2
        );
        assert_eq!(dcr_read.6, vec!["passport_number".to_string()]);
    }

    // get_item exposes has_secret: true and never leaks raw secret values
    let got_item = env
        .tool_ok(alice_jwt, "get_item", json!({ "id": item_id }))
        .await?;
    assert_eq!(got_item["has_secret"], true);
    assert!(!got_item.to_string().contains("RAW-SECRET-999994821"));

    // Cross-user RLS: bob gets NOT_FOUND on alice's private item & secret
    env.tool_err(bob_jwt, "get_item", json!({ "id": item_id }), "NOT_FOUND")
        .await?;
    env.tool_err(bob_jwt, "get_secret", json!({ "id": item_id }), "NOT_FOUND")
        .await?;
    env.tool_err(
        bob_jwt,
        "set_secret",
        json!({ "id": item_id, "secret": { "hack": "no" }, "reason": "rls check" }),
        "NOT_FOUND",
    )
    .await?;

    // 3.5 manage_item(move_space) pre-commit secret gate
    env.tool_err(
        alice_jwt,
        "manage_item",
        json!({
            "action": "move_space",
            "id": item_id,
            "expected_version": 3,
            "target_space": "family",
            "reason": "share passport with family"
        }),
        "SECRET_SHARE_CONFIRMATION_REQUIRED",
    )
    .await?;

    env.tool_err(
        alice_jwt,
        "manage_item",
        json!({
            "action": "move_space",
            "id": item_id,
            "ids": [item_id],
            "expected_version": 3,
            "target_space": "family",
            "reason": "stray ids rejected"
        }),
        "INVALID_INPUT",
    )
    .await?;

    let still_priv = env
        .tool_ok(alice_jwt, "get_item", json!({ "id": item_id }))
        .await?;
    assert_eq!(still_priv["space"], env.alice_space);
    assert_eq!(still_priv["version"], 3);

    let moved = env
        .tool_ok(
            alice_jwt,
            "manage_item",
            json!({
                "action": "move_space",
                "id": item_id,
                "expected_version": 3,
                "target_space": "family",
                "confirm_share_secret": true,
                "reason": "confirmed family share"
            }),
        )
        .await?;
    assert_eq!(moved["to_space"], "family");
    assert_eq!(moved["audit_redaction"], "old_data_redacted");
    assert_eq!(moved["has_attached_secret"], true);
    assert_eq!(moved["version"], 4);

    // Bob & kid_novault access checks after moving to family
    let bob_fam = env
        .tool_ok(bob_jwt, "get_item", json!({ "id": item_id }))
        .await?;
    assert_eq!(bob_fam["space"], "family");

    let kid_fam = env
        .tool_ok(kid_jwt, "get_item", json!({ "id": item_id }))
        .await?;
    assert!(kid_fam["has_secret"].is_null());
    assert_eq!(json_arr(&kid_fam, "files")?.len(), 0);

    env.tool_err(
        kid_jwt,
        "create_upload_link",
        json!({ "item_id": item_id }),
        "VAULT_ACCESS_DENIED",
    )
    .await?;
    env.tool_err(
        kid_jwt,
        "get_secret",
        json!({ "id": item_id }),
        "VAULT_ACCESS_DENIED",
    )
    .await?;
    env.tool_err(
        kid_jwt,
        "set_secret",
        json!({ "id": item_id, "secret": { "pin": "0000" }, "reason": "no vault role" }),
        "VAULT_ACCESS_DENIED",
    )
    .await?;

    // Bob reads shared secret, but pre-share versions v1..v3 remain hidden
    let bob_fam_sec = env
        .tool_ok(bob_jwt, "get_secret", json!({ "id": item_id }))
        .await?;
    assert_eq!(
        bob_fam_sec["secret"]["passport_number"],
        "RAW-SECRET-999994821"
    );
    assert_eq!(bob_fam_sec["version"], 3);
    assert_eq!(bob_fam_sec["versions_available"], json!([]));

    env.tool_err(
        bob_jwt,
        "get_secret",
        json!({ "id": item_id, "version": 2 }),
        "NOT_FOUND",
    )
    .await?;

    let sec_v4 = env
        .tool_ok(
            alice_jwt,
            "set_secret",
            json!({
                "id": item_id,
                "expected_version": 3,
                "secret": { "issue_country": "USA" },
                "reason": "shared metadata"
            }),
        )
        .await?;
    assert_eq!(sec_v4["version"], 4);

    let bob_v4 = env
        .tool_ok(
            bob_jwt,
            "get_secret",
            json!({ "id": item_id, "version": 4 }),
        )
        .await?;
    assert_eq!(bob_v4["version"], 4);
    assert_eq!(bob_v4["versions_available"], json!([4]));
    assert_eq!(bob_v4["secret"]["issue_country"], "USA");

    Ok(item_id)
}

// Flow 4: Server-Owned blob_dir Upload, Unfurler-Safe Download & gc-blobs
async fn run_flow_4_blobs_and_gc(
    env: &E2eEnv,
    alice_jwt: &str,
    bob_jwt: &str,
) -> Result<(String, Uuid)> {
    let priv_item = env
        .tool_ok(
            alice_jwt,
            "save_item",
            json!({
                "space": env.alice_space,
                "title": "Private Scan <Alice & \"Bob\">",
                "body": "Private scan container",
                "tags": ["private"],
                "reason": "upload test item"
            }),
        )
        .await?;
    let priv_item_id = json_str(&priv_item, "id")?.to_string();
    let priv_item_uuid = Uuid::parse_str(&priv_item_id)?;

    let upload_link = env
        .tool_ok(
            alice_jwt,
            "create_upload_link",
            json!({
                "item_id": priv_item_id,
                "description": "Bio page scan",
                "reason": "attach passport scan"
            }),
        )
        .await?;
    let upload_url = json_str(&upload_link, "upload_url")?.to_string();
    assert_eq!(
        json_str(&upload_link, "raw_upload_url")?,
        format!("{upload_url}/raw")
    );

    // GET /u/<tok>: unfurler-safe + nonce CSP
    let u_get = env.http.get(&upload_url).send().await?;
    assert_eq!(u_get.status(), StatusCode::OK);
    assert!(header_str(&u_get, &header::CONTENT_SECURITY_POLICY)?.contains("script-src 'nonce-"));
    let u_html = u_get.text().await?;
    assert!(u_html.contains("Attach File"));
    assert!(
        !u_html.contains("Private Scan"),
        "GET /u/<tok> must not leak private item titles to unauthenticated unfurlers"
    );

    // POST /u/<tok> with disallowed HTML -> 415 AND token NOT burned!
    let boundary = "----lc-e2e-boundary";
    let bad_mp = build_multipart_body(
        boundary,
        &[("description", "Evil HTML")],
        Some((
            "file",
            "evil.html",
            "text/html",
            b"<html><script>alert(1)</script></html>",
        )),
    );
    assert_eq!(
        env.post_multipart(&upload_url, boundary, bad_mp)
            .await?
            .status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );

    // Retry same upload_url with valid PDF -> 200 OK
    let pdf_bytes = b"%PDF-1.4\n%e2e-blob-content-payload-0123456789\n%%EOF\n";
    let ok_mp = build_multipart_body(
        boundary,
        &[("description", "Clean PDF scan")],
        Some(("file", "passport.pdf", "application/pdf", pdf_bytes)),
    );
    assert_eq!(
        env.post_multipart(&upload_url, boundary, ok_mp.clone())
            .await?
            .status(),
        StatusCode::OK
    );

    // Replay consumed upload token -> rejected!
    let replay_post = env.post_multipart(&upload_url, boundary, ok_mp).await?;
    assert!(
        matches!(
            replay_post.status(),
            StatusCode::CONFLICT | StatusCode::NOT_FOUND | StatusCode::GONE
        ),
        "replaying consumed upload token must fail, got {}",
        replay_post.status()
    );

    let priv_got = env
        .tool_ok(alice_jwt, "get_item", json!({ "id": priv_item_id }))
        .await?;
    let files_arr = json_arr(&priv_got, "files")?;
    assert_eq!(files_arr.len(), 1);
    let uploaded_file_id = json_str(&files_arr[0], "id")?.to_string();
    assert_eq!(files_arr[0]["storage"], "blob");
    assert_eq!(files_arr[0]["size_bytes"], pdf_bytes.len() as u64);
    let active_blob_hex = parse_blob_sha256_uri(json_str(&files_arr[0], "external_uri")?)
        .context("invalid blob sha256 external_uri")?
        .to_string();

    // get_file -> unfurler-safe /f/<tok> flow + Range 206 + HEAD
    let gf_out = env
        .tool_ok(
            alice_jwt,
            "get_file",
            json!({ "file_id": uploaded_file_id }),
        )
        .await?;
    let dl_url = json_str(&gf_out, "download_url")?.to_string();

    // Step 1: GET /f/<tok> returns interstitial HTML (NOT raw PDF bytes)
    let f_get = env.http.get(&dl_url).send().await?;
    assert_eq!(f_get.status(), StatusCode::OK);
    assert!(header_str(&f_get, &header::CONTENT_TYPE)?.starts_with("text/html"));
    let f_html = f_get.text().await?;
    assert!(!f_html.contains("%PDF-1.4"));
    assert!(!f_html.contains("passport.pdf"));

    // Step 2: POST /f/<tok> -> 303 See Other + lc_dl cookie
    let f_post = env
        .http
        .post(&dl_url)
        .header(header::ORIGIN, &env.base_url)
        .send()
        .await?;
    assert_eq!(f_post.status(), StatusCode::SEE_OTHER);
    let raw_loc = header_str(&f_post, &header::LOCATION)?.to_string();
    let set_cookie = header_str(&f_post, &header::SET_COOKIE)?;
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie_pair = extract_set_cookie_pair(&f_post, "lc_dl")?;
    let raw_url = env.url(&raw_loc);

    // Step 3: GET /f/<tok>/raw with Range: bytes=0-7 -> 206 Partial Content
    let range_resp = env
        .http
        .get(&raw_url)
        .header(header::COOKIE, &cookie_pair)
        .header(header::RANGE, "bytes=0-7")
        .send()
        .await?;
    assert_eq!(range_resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(header_str(&range_resp, &header::ACCEPT_RANGES)?, "bytes");
    assert_eq!(
        header_str(&range_resp, &header::X_CONTENT_TYPE_OPTIONS)?,
        "nosniff"
    );
    assert!(
        header_str(&range_resp, &header::CONTENT_SECURITY_POLICY)?.contains("default-src 'none'")
    );
    assert_eq!(range_resp.bytes().await?.as_ref(), &pdf_bytes[0..=7]);

    // Step 4: HEAD /f/<tok>/raw -> 200 OK with exact Content-Length
    let head_resp = env
        .http
        .head(&raw_url)
        .header(header::COOKIE, &cookie_pair)
        .send()
        .await?;
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert_eq!(
        header_str(&head_resp, &header::CONTENT_LENGTH)?,
        pdf_bytes.len().to_string()
    );

    // Cross-user RLS on files
    env.tool_err(
        bob_jwt,
        "get_file",
        json!({ "file_id": uploaded_file_id }),
        "NOT_FOUND",
    )
    .await?;

    // Upload a second distinct PDF and soft-archive it via manage_item(archive) to test gc-blobs
    let ul2 = env
        .tool_ok(
            alice_jwt,
            "create_upload_link",
            json!({ "item_id": priv_item_id }),
        )
        .await?;
    let pdf2_bytes = b"%PDF-1.4\n%archived-scan-must-survive-gc\n%%EOF\n";
    let mp2 = build_multipart_body(
        boundary,
        &[("description", "Old scan")],
        Some(("file", "old.pdf", "application/pdf", pdf2_bytes)),
    );
    assert_eq!(
        env.post_multipart(json_str(&ul2, "upload_url")?, boundary, mp2)
            .await?
            .status(),
        StatusCode::OK
    );

    let priv_got2 = env
        .tool_ok(alice_jwt, "get_item", json!({ "id": priv_item_id }))
        .await?;
    let archived_file = json_arr(&priv_got2, "files")?
        .iter()
        .find(|f| f["filename"] == "old.pdf")
        .context("missing old.pdf in priv_got2 files")?;
    let archived_file_id = json_str(archived_file, "id")?.to_string();
    let archived_blob_hex = parse_blob_sha256_uri(json_str(archived_file, "external_uri")?)
        .context("invalid blob sha256 external_uri on archived_file")?
        .to_string();

    let arch_f = env
        .tool_ok(
            alice_jwt,
            "manage_item",
            json!({ "action": "archive", "file_id": archived_file_id, "reason": "superseded scan" }),
        )
        .await?;
    assert_eq!(arch_f["target"], "file");
    assert_eq!(arch_f["archived"], true);
    assert_eq!(arch_f["changed"], true);

    // Plant an unreferenced 48h-old orphan blob on disk
    let orphan_hex = "deadbeef".repeat(8);
    let blob_path = |hex: &str| {
        env.blob_dir
            .join("sha256")
            .join(&hex[0..2])
            .join(&hex[2..4])
            .join(hex)
    };
    let orphan_path = blob_path(&orphan_hex);
    std::fs::create_dir_all(orphan_path.parent().context("orphan parent dir")?)?;
    std::fs::write(&orphan_path, b"orphan-garbage")?;
    let old_time = SystemTime::now() - Duration::from_secs(48 * 3600);
    std::fs::File::options()
        .write(true)
        .open(&orphan_path)?
        .set_modified(old_time)?;

    // gc-blobs MUST refuse to run as lifecontext_mcp!
    assert!(
        run_gc_blobs(&env.config, &env.proxy_url).await.is_err(),
        "gc-blobs must refuse lifecontext_mcp"
    );

    let gc_stats = run_gc_blobs(&env.config, &env.context_url).await?;
    assert_eq!(gc_stats.deleted, 1);
    assert!(!orphan_path.exists());
    assert!(
        blob_path(&active_blob_hex).exists(),
        "active referenced blob must be preserved"
    );
    assert!(
        blob_path(&archived_blob_hex).exists(),
        "soft-archived referenced blob must be preserved"
    );

    Ok((priv_item_id, priv_item_uuid))
}

// Flow 5: Legacy Inline vault.files.data (No Accept-Ranges) + XSS Guard + Inline Image
async fn run_flow_5_inline_files_and_archive(
    env: &E2eEnv,
    alice_jwt: &str,
    priv_item_id: &str,
    priv_item_uuid: Uuid,
) -> Result<()> {
    let inline_pdf_bytes = b"%PDF-1.4\n%legacy-inline-bytea-pdf\n%%EOF\n";
    let inline_html_bytes = b"<html><body><script>alert(1)</script></body></html>";
    let inline_svg_bytes =
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";

    let (inline_pdf_id, inline_html_id, inline_svg_id, inline_png_id) = seed_flow5_inline_files(
        &env.ephemeral_admin_pool,
        env.alice_id,
        priv_item_uuid,
        inline_pdf_bytes,
        inline_html_bytes,
        inline_svg_bytes,
    )
    .await?;

    // Inline PDF -> 200 OK WITHOUT Accept-Ranges
    let ipdf_resp = env.download_raw(alice_jwt, inline_pdf_id).await?;
    assert_eq!(ipdf_resp.status(), StatusCode::OK);
    assert!(
        ipdf_resp.headers().get(header::ACCEPT_RANGES).is_none(),
        "legacy inline BYTEA must NOT advertise Accept-Ranges"
    );
    assert!(header_str(&ipdf_resp, &header::CONTENT_DISPOSITION)?.starts_with("inline"));
    assert_eq!(ipdf_resp.bytes().await?.as_ref(), inline_pdf_bytes);

    // Inline HTML & SVG -> FORCED attachment + sandbox CSP!
    for (fid, label) in [
        (inline_html_id, "text/html"),
        (inline_svg_id, "image/svg+xml"),
    ] {
        let resp = env.download_raw(alice_jwt, fid).await?;
        assert_eq!(resp.status(), StatusCode::OK, "{label} download status");
        assert!(
            header_str(&resp, &header::CONTENT_DISPOSITION)?.starts_with("attachment"),
            "{label} MUST force Content-Disposition: attachment"
        );
        assert!(
            header_str(&resp, &header::CONTENT_SECURITY_POLICY)?.contains("sandbox"),
            "{label} MUST include sandbox CSP"
        );
        assert_eq!(
            header_str(&resp, &header::X_CONTENT_TYPE_OPTIONS)?,
            "nosniff"
        );
    }

    // Opt-in inline_image on tiny PNG returns 2 blocks (text + image)
    let (is_err, png_meta, png_raw_result) = env
        .call_tool(
            alice_jwt,
            "get_file",
            json!({ "file_id": inline_png_id.to_string(), "inline_image": true }),
        )
        .await?;
    assert!(!is_err);
    assert_eq!(png_meta["inline_image_included"], true);
    let blocks = json_arr(&png_raw_result, "content")?;
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[1]["type"], "image");
    assert_eq!(blocks[1]["mimeType"], "image/png");

    // Soft-archive the private item + idempotent replay
    let arch_item = env
        .tool_ok(
            alice_jwt,
            "manage_item",
            json!({ "action": "archive", "id": priv_item_id, "expected_version": 1, "reason": "done testing" }),
        )
        .await?;
    assert_eq!(arch_item["target"], "item");
    assert_eq!(arch_item["archived"], true);
    assert_eq!(arch_item["changed"], true);

    let arch_again = env
        .tool_ok(
            alice_jwt,
            "manage_item",
            json!({ "action": "archive", "id": priv_item_id, "expected_version": 1, "reason": "idempotent archive" }),
        )
        .await?;
    assert_eq!(arch_again["archived"], true);
    assert_eq!(arch_again["changed"], false);

    Ok(())
}

async fn seed_flow5_inline_files(
    pool: &PgPool,
    alice_id: UserId,
    priv_item_uuid: Uuid,
    inline_pdf_bytes: &[u8],
    inline_html_bytes: &[u8],
    inline_svg_bytes: &[u8],
) -> Result<(Uuid, Uuid, Uuid, Uuid)> {
    let mut tx = begin_role_tx(pool, "lifecontext_vault", alice_id).await?;
    let mut ids = Vec::with_capacity(4);
    for (filename, desc, mime, data) in [
        (
            "legacy.pdf",
            "Inline PDF",
            "application/pdf",
            inline_pdf_bytes,
        ),
        ("xss.html", "Inline HTML", "text/html", inline_html_bytes),
        ("xss.svg", "Inline SVG", "image/svg+xml", inline_svg_bytes),
        ("tiny.png", "Tiny PNG", "image/png", TINY_PNG),
    ] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO vault.files (item_id, filename, description, mime_type, data)
             VALUES ($1, $2, $3, $4, $5) RETURNING id",
        )
        .bind(priv_item_uuid)
        .bind(filename)
        .bind(desc)
        .bind(mime)
        .bind(data)
        .fetch_one(&mut *tx)
        .await?;
        ids.push(id);
    }
    tx.commit().await?;
    Ok((ids[0], ids[1], ids[2], ids[3]))
}
