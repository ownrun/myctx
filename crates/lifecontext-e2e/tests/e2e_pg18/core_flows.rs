use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use http::{StatusCode, header};
use lifecontext::files::{GcBlobsOptions, run_gc_blobs, run_gc_blobs_with_options};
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
    E2eEnv, begin_role_tx, build_multipart_body, extract_set_cookie_pair, header_str, json_arr,
    json_str,
};
use super::mocks::TINY_PNG;
use super::sources_and_preview::run_flow_9_sources_ui_and_sync;

pub async fn run_all_flows(env: &E2eEnv) -> Result<()> {
    run_flow_1_health_and_readyz(env).await?;
    let (mut alice_jwt, bob_jwt, kid_jwt) = run_flow_2_external_as_prm(env).await?;
    let item_id = run_flow_3_mcp_tools_and_rls(env, &alice_jwt, &bob_jwt, &kid_jwt).await?;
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
        StatusCode::FORBIDDEN,
        "valid JWT must be rejected with 403 immediately after disabling user in context.users"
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

// Flow 2: RFC 9728 Protected Resource Metadata + External-AS Bearer JWT Validation
async fn run_flow_2_external_as_prm(env: &E2eEnv) -> Result<(String, String, String)> {
    // 1. Both root and /mcp PRM endpoints advertise the external AS and resource URI.
    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let prm = env.get_json(path).await?;
        assert_eq!(prm["resource"], env.config.server.mcp_resource_uri());
        assert_eq!(
            prm["authorization_servers"],
            json!([env.rauthy.issuer_url()])
        );
        assert_eq!(prm["bearer_methods_supported"], json!(["header"]));
    }

    // 2. Removed built-in OAuth AS broker & legacy Console admin routes must return 404.
    for removed in [
        "/.well-known/oauth-authorization-server",
        "/oauth/authorize",
        "/oauth/register",
        "/api/admin/users",
    ] {
        let resp = env.get(removed).await?;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "removed route {removed} must return 404"
        );
    }

    // 3. Unauthenticated POST /mcp returns 401 with RFC 9728 WWW-Authenticate challenge.
    let unauth = env
        .http
        .post(env.url("/mcp"))
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .send()
        .await?;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    let www_auth = header_str(&unauth, &header::WWW_AUTHENTICATE)?;
    assert!(
        www_auth.contains("resource_metadata=")
            && www_auth.contains("/.well-known/oauth-protected-resource/mcp"),
        "expected RFC 9728 resource_metadata in WWW-Authenticate, got {www_auth}"
    );
    assert!(
        www_auth.contains(r#"scope="context:read""#),
        "expected initial scope=\"context:read\" in WWW-Authenticate, got {www_auth}"
    );

    // 4. Wrong-audience external-AS JWT must be rejected with 401.
    let wrong_aud_jwt = env.rauthy.sign_access_token(
        "https://other-service.example/mcp",
        "rauthy-sub-alice",
        "context:read",
    )?;
    let wrong_aud_resp = env
        .mcp_raw(
            &wrong_aud_jwt,
            "tools/call",
            json!({ "name": "orient", "arguments": {} }),
        )
        .await?;
    assert_eq!(wrong_aud_resp.status(), StatusCode::UNAUTHORIZED);

    let alice_jwt = env.alice_jwt()?;
    let bob_jwt = env.bob_jwt()?;
    let kid_jwt = env.kid_jwt()?;
    Ok((alice_jwt, bob_jwt, kid_jwt))
}

// Flow 3: All MCP Tools over POST /mcp + RLS + Pre-Commit Secret Gate
async fn run_flow_3_mcp_tools_and_rls(
    env: &E2eEnv,
    alice_jwt: &str,
    bob_jwt: &str,
    kid_jwt: &str,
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
        18,
        "expected all unified MCP tools with allow_secrets and sources enabled"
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
        "search_files",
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
    assert_eq!(orient_out["can_read_vault"], true);
    assert_eq!(orient_out["can_write_vault"], true);
    assert_eq!(
        orient_out["sources_console_url"],
        format!("{}/?tab=sources", env.base_url)
    );
    assert!(orient_out["sources"].is_array());
    assert!(orient_out.get("search_languages").is_none());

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
                "search_aliases": [" Travel document ", "travel document", "удостоверение"],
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

    // An identical upsert that omits the optional field keeps existing aliases.
    let query = json!({"query": "удостоверение"});
    let found = env
        .tool_ok(alice_jwt, "search_items", query.clone())
        .await?;
    assert_eq!(found["items"][0]["id"], item_id);
    assert_eq!(found["items"][0]["tags"], json!(["alice", "passport"]));
    let hidden = env.tool_ok(bob_jwt, "search_items", query.clone()).await?;
    assert_eq!(hidden["returned"], 0);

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

    // A changed body invalidates the old terms. A later alias refresh is version-neutral.
    let stale = env
        .tool_ok(alice_jwt, "search_items", query.clone())
        .await?;
    assert_eq!(stale["returned"], 0);
    for (terms, changed) in [
        (json!(["удостоверение"]), true),
        (json!(["удостоверение"]), false),
        (json!([]), true),
    ] {
        let refreshed = env.tool_ok(alice_jwt, "save_item", json!({
            "id": item_id, "expected_version": 2, "search_aliases": terms, "reason": "refresh search terms"
        })).await?;
        assert_eq!(refreshed["version"], 2);
        assert_eq!(refreshed["changed"], changed);
        assert_eq!(refreshed["updated_at"], upserted["updated_at"]);
    }
    let cleared = env
        .tool_ok(alice_jwt, "search_items", query.clone())
        .await?;
    assert_eq!(cleared["returned"], 0);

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
                "search_aliases": ["удостоверение"],
                "reason": "clarified city"
            }),
        )
        .await?;
    assert_eq!(updated["outcome"], "updated");
    assert_eq!(updated["version"], 3);

    let refreshed = env.tool_ok(alice_jwt, "search_items", query).await?;
    assert_eq!(refreshed["items"][0]["id"], item_id);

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

    let got_sec_latest = env
        .tool_ok(
            alice_jwt,
            "get_secret",
            json!({ "id": item_id, "reason": "mcp form fill" }),
        )
        .await?;
    assert_eq!(got_sec_latest["version"], 3);
    assert_eq!(
        got_sec_latest["secret"],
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

        let form_read = audit_rows
            .iter()
            .find(|r| r.0 == "READ" && r.3.as_deref() == Some("mcp form fill"))
            .context("missing MCP secret READ audit row")?;
        assert_eq!(form_read.1, Some(3));
        assert!(
            form_read
                .2
                .as_deref()
                .unwrap_or_default()
                .contains("claude-lifecontext"),
            "MCP actor_app must include client id, got {:?}",
            form_read.2
        );
        assert_eq!(form_read.6, vec!["passport_number".to_string()]);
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
    assert_eq!(kid_fam["has_secret"], true);
    assert_eq!(json_arr(&kid_fam, "files")?.len(), 0);

    env.tool_err(
        kid_jwt,
        "create_upload_link",
        json!({ "item_id": item_id }),
        "INSUFFICIENT_SCOPE",
    )
    .await?;
    env.tool_err(
        kid_jwt,
        "get_secret",
        json!({ "id": item_id }),
        "INSUFFICIENT_SCOPE",
    )
    .await?;
    env.tool_err(
        kid_jwt,
        "set_secret",
        json!({ "id": item_id, "secret": { "pin": "0000" }, "reason": "no vault scope" }),
        "INSUFFICIENT_SCOPE",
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

    // Plant an unreferenced orphan blob on disk with a backdated 48h-old mtime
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

    // Default 24h GC uses max(mtime, ctime) on Unix (RFC 0008), so a freshly created orphan
    // with backdated mtime is preserved while its ctime is still within the grace period.
    let default_gc_stats = run_gc_blobs(&env.config, &env.context_url).await?;
    assert_eq!(default_gc_stats.deleted, 0);
    assert_eq!(default_gc_stats.skipped_grace, 1);
    assert!(
        orphan_path.exists(),
        "freshly created orphan with backdated mtime must be preserved by default 24h grace"
    );

    // Wait briefly so ctime < cutoff_now even on coarse filesystem clocks, then reap with
    // explicit zero-grace override (`allow_short_grace: true`).
    tokio::time::sleep(Duration::from_millis(50)).await;
    let gc_report = run_gc_blobs_with_options(
        &env.config,
        &env.context_url,
        GcBlobsOptions {
            all_stores: true,
            store: None,
            grace_period: Some(Duration::ZERO),
            allow_short_grace: true,
            dry_run: false,
        },
    )
    .await?;
    assert_eq!(gc_report.totals.deleted, 1);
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
