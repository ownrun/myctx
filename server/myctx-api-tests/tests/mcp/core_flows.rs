use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use http::{StatusCode, header};
use myctx::files::{GcBlobsOptions, run_gc_blobs, run_gc_blobs_with_options};
use myctx::types::parse_blob_sha256_uri;
use myctx::validated::UserId;
use myctx_api_tests::fixtures::{
    TestServer, build_multipart_body, extract_set_cookie_pair, header_str, json_arr, json_str,
};
use myctx_api_tests::mocks::TINY_PNG;
use myctx_postgres_tests::begin_role_tx;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::circles_and_links::{
    run_flow_10_circles_and_acls, run_flow_11_mcp_uploads, run_flow_12_document_links,
};
use super::console_circles_api::run_flow_15_circles_and_access_ui;
use super::email_and_archive::{run_flow_13_on_demand_email, run_flow_14_archive_restore};
use super::sources_and_preview::run_flow_9_sources_ui_and_sync;

pub async fn run_all_flows(env: &TestServer) -> Result<()> {
    run_flow_1_health_and_readyz(env).await?;
    let (mut alice_jwt, bob_jwt, kid_jwt) = run_flow_2_external_as_prm(env).await?;
    let document_id = run_flow_3_mcp_tools_and_rls(env, &alice_jwt, &bob_jwt, &kid_jwt).await?;
    let (priv_document_id, priv_document_uuid) =
        run_flow_4_blobs_and_gc(env, &alice_jwt, &bob_jwt).await?;
    run_flow_5_inline_files_and_archive(env, &alice_jwt, &priv_document_id, priv_document_uuid)
        .await?;

    // Flow 9 logs out & triggers revoke-all, returning a freshly minted Alice JWT.
    alice_jwt = Box::pin(run_flow_9_sources_ui_and_sync(env, alice_jwt, &bob_jwt)).await?;

    Box::pin(run_flow_10_circles_and_acls(
        env,
        &alice_jwt,
        &bob_jwt,
        &kid_jwt,
        &priv_document_id,
    ))
    .await?;
    Box::pin(run_flow_11_mcp_uploads(
        env,
        &alice_jwt,
        &bob_jwt,
        &kid_jwt,
        &document_id,
        &priv_document_id,
    ))
    .await?;
    let (dossier_id, exhibit_id) =
        Box::pin(run_flow_12_document_links(env, &alice_jwt, &bob_jwt)).await?;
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
async fn run_flow_1_health_and_readyz(env: &TestServer) -> Result<()> {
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
async fn run_flow_2_external_as_prm(env: &TestServer) -> Result<(String, String, String)> {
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
    env: &TestServer,
    alice_jwt: &str,
    bob_jwt: &str,
    kid_jwt: &str,
) -> Result<String> {
    // Losing the deployment key must not reject a valid bearer or allow a
    // secret request. After repair, a warm worker and a fresh one must agree.
    env.mcp_call(alice_jwt, "tools/list", json!({})).await?;
    sqlx::query("DELETE FROM mcp.approval_binding_key")
        .execute(&env.ephemeral_admin_pool)
        .await?;
    env.tool_ok(alice_jwt, "orient", json!({})).await?;
    let (failed, error, _) = env
        .call_tool(
            alice_jwt,
            "get_secret",
            json!({"id":Uuid::now_v7(),"key":"example"}),
        )
        .await?;
    assert!(failed);
    assert!(error.to_string().contains("temporarily unavailable"));
    sqlx::query("INSERT INTO mcp.approval_binding_key(key_bytes) VALUES (uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()))")
        .execute(&env.ephemeral_admin_pool).await?;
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
        "expected all unified MCP tools with allow_secrets and sources enabled"
    );
    let tools_json_bytes = serde_json::to_string(&list_rpc["result"]["tools"])?.len();
    assert!(
        tools_json_bytes < 18_000,
        "tools/list payload must stay < 18,000 bytes (actual: {tools_json_bytes})"
    );
    let tool_names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(!tool_names.contains(&"set_secret"));
    for expected in [
        "get_secret",
        "upload_file",
        "search_files",
        "manage_document",
        "manage_circle",
        "manage_document_access",
        "manage_document_links",
        "search_sources",
        "get_source_document",
        "import_source_document",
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

    // 3.2 save_document: create, idempotent upsert, update, VERSION_CONFLICT
    let created = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "space": env.alice_space,
                "title": "\tAlice US Passport <Secret & \"Meta\">  \n",
                "body": "US biometric passport (загранпаспорт). Last 4: 4821.",
                "tags": ["Alice", "Passport", "passport"],
                "search_aliases": [" Travel document ", "travel document", "удостоверение"],
                "ends_on": "2028-06-15",
                "external_key": "passport:alice-us",
                "reason": "initial create"
            }),
        )
        .await?;
    assert_eq!(created["title"], "Alice US Passport <Secret & \"Meta\">");
    assert_eq!(created["outcome"], "created");
    assert_eq!(created["version"], 1);
    let document_id = json_str(&created, "id")?.to_string();
    let document_uuid = Uuid::parse_str(&document_id)?;

    let noop = env
        .tool_ok(
            alice_jwt,
            "save_document",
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
        .tool_ok(alice_jwt, "search_documents", query.clone())
        .await?;
    assert_eq!(found["documents"][0]["id"], document_id);
    assert_eq!(found["documents"][0]["tags"], json!(["alice", "passport"]));
    let hidden = env
        .tool_ok(bob_jwt, "search_documents", query.clone())
        .await?;
    assert_eq!(hidden["returned"], 0);

    let upserted = env
        .tool_ok(
            alice_jwt,
            "save_document",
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
        .tool_ok(alice_jwt, "search_documents", query.clone())
        .await?;
    assert_eq!(stale["returned"], 0);
    for (terms, changed) in [
        (json!(["удостоверение"]), true),
        (json!(["удостоверение"]), false),
        (json!([]), true),
    ] {
        let refreshed = env.tool_ok(alice_jwt, "save_document", json!({
            "id": document_id, "expected_version": 2, "search_aliases": terms, "reason": "refresh search terms"
        })).await?;
        assert_eq!(refreshed["version"], 2);
        assert_eq!(refreshed["changed"], changed);
        assert_eq!(refreshed["updated_at"], upserted["updated_at"]);
    }
    let cleared = env
        .tool_ok(alice_jwt, "search_documents", query.clone())
        .await?;
    assert_eq!(cleared["returned"], 0);

    let conflict = env
        .tool_err(
            alice_jwt,
            "save_document",
            json!({
                "id": document_id,
                "expected_version": 1,
                "body": "stale write",
                "reason": "should conflict"
            }),
            "VERSION_CONFLICT",
        )
        .await?;
    assert_eq!(conflict["error"]["details"]["current_version"], 2);

    env.tool_err(
        alice_jwt,
        "save_document",
        json!({
            "id": document_id,
            "expected_version": 2,
            "title": "two\nlines",
            "reason": "reject an invalid title before updating"
        }),
        "INVALID_INPUT",
    )
    .await?;

    let updated = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "id": document_id,
                "expected_version": 2,
                "title": "  Alice US Passport <Secret & \"Meta\">\t",
                "body": "US biometric passport (загранпаспорт). Last 4: 4821. Issued in New York.",
                "search_aliases": ["удостоверение"],
                "reason": "clarified city"
            }),
        )
        .await?;
    assert_eq!(updated["title"], "Alice US Passport <Secret & \"Meta\">");
    assert_eq!(updated["outcome"], "updated");
    assert_eq!(updated["version"], 3);

    let refreshed = env.tool_ok(alice_jwt, "search_documents", query).await?;
    assert_eq!(refreshed["documents"][0]["id"], document_id);

    // 3.3 search_documents (Russian FTS + expiring_within_days)
    let search_ru = env
        .tool_ok(
            alice_jwt,
            "search_documents",
            json!({ "query": "загранпаспорт 4821" }),
        )
        .await?;
    assert_eq!(search_ru["documents"][0]["id"], document_id);

    let search_exp = env
        .tool_ok(
            alice_jwt,
            "search_documents",
            json!({ "expiring_within_days": 3650 }),
        )
        .await?;
    assert_eq!(search_exp["documents"][0]["id"], document_id);
    assert_eq!(search_exp["documents"][0]["match_type"], "expiring");

    // 3.3b Historical get_document(version: 1)
    let hist_document = env
        .tool_ok(
            alice_jwt,
            "get_document",
            json!({ "id": document_id, "version": 1 }),
        )
        .await?;
    assert_eq!(hist_document["version"], 1);
    assert_eq!(hist_document["latest_version"], 3);
    assert_eq!(hist_document["is_historical"], true);
    assert_eq!(
        hist_document["body"],
        "US biometric passport (загранпаспорт). Last 4: 4821."
    );
    assert_eq!(hist_document["change_reason"], "initial create");

    // 3.4 Console writes and audited single-key reads through the live MCP and HTTP routers.
    let alice = env.alice_web().await?;
    let bob = env.bob_web().await?;
    let key = "passport_number";
    let args = json!({"id":document_id,"key":key,"reason":"mcp form fill"});
    alice
        .put_secret(&document_id, 0, json!({"passport_number":"first"}))
        .await?;
    // Initialize and first read are allowed to land on different replicas.
    let pending = env.retry_on_replica(alice_jwt, args.clone()).await?;
    assert_eq!(pending["status"], "pending");
    assert_eq!(
        env.tool_ok(alice_jwt, "get_secret", args.clone()).await?,
        pending
    );
    assert!(
        bob.get_json("/api/secret-approvals")
            .await?
            .as_array()
            .is_some_and(Vec::is_empty)
    );
    let rows = alice.get_json("/api/secret-approvals").await?;
    assert_eq!(rows[0]["can_remember"], true);
    assert_eq!(rows[0]["reported_name"], "e2e-test");
    assert_eq!(rows[0]["default_name"], "e2e-test");
    let label_path = format!(
        "/api/secret-agents/{}/name",
        json_str(&rows[0], "agent_id")?
    );
    let forget_path = format!(
        "/api/secret-agents/{}/forget",
        json_str(&rows[0], "agent_id")?
    );
    alice
        .post_status(&forget_path, json!({}), StatusCode::CONFLICT)
        .await?;
    let label = json!({"name":"  My laptop  "});
    bob.put_status(&label_path, label.clone(), StatusCode::CONFLICT)
        .await?;
    alice
        .put_status(&label_path, json!({"name":"   "}), StatusCode::BAD_REQUEST)
        .await?;
    alice.put_status(&label_path, label, StatusCode::OK).await?;
    let named = alice.get_json("/api/secret-approvals").await?;
    assert_eq!(named[0]["custom_name"], "My laptop");
    assert_eq!(named[0]["decision"], "pending");
    assert!(json_str(&pending, "approval_url")?.contains("/?tab=secrets#approval-"));
    assert!(!rows.to_string().contains("first"));
    let path = format!("/api/secret-approvals/{}", json_str(&rows[0], "id")?);
    let decision = json!({"action":"once"});
    assert_eq!(
        env.sources_api(
            http::Method::POST,
            &path,
            Some(&alice.cookie),
            None,
            Some(decision.clone())
        )
        .await?
        .status(),
        StatusCode::FORBIDDEN
    );
    bob.post_status(&path, decision, StatusCode::BAD_REQUEST)
        .await?;
    alice.decide_secret(&pending, "once").await?;
    let retry = json!({"id":document_id,"key":key,"request_id":pending["request_id"]});
    let refreshed = env.alice_jwt()?;
    let fresh = env.rauthy.sign_client_token(
        &env.url("/mcp"),
        "rauthy-sub-alice",
        "context:read vault:read",
        "second-client",
    )?;
    assert_eq!(
        env.tool_ok(&refreshed, "get_secret", retry.clone()).await?["status"],
        "denied"
    );
    let (first, second) = tokio::try_join!(
        env.tool_ok(alice_jwt, "get_secret", retry.clone()),
        env.tool_ok(alice_jwt, "get_secret", retry.clone())
    )?;
    let pair = [first, second];
    assert_eq!(pair.iter().filter(|v| v["value"] == "first").count(), 1);
    assert_eq!(pair.iter().filter(|v| v["status"] == "denied").count(), 1);

    alice
        .put_secret(&document_id, 1, json!({"passport_number":"second"}))
        .await?;
    let pending = env.tool_ok(alice_jwt, "get_secret", args.clone()).await?;
    alice.decide_secret(&pending, "always").await?;
    alice
        .put_secret(&document_id, 2, json!({"passport_number":"second"}))
        .await?;
    assert_eq!(
        env.tool_ok(&fresh, "get_secret", args.clone()).await?["status"],
        "pending"
    );
    assert_eq!(
        env.tool_ok(&refreshed, "get_secret", args.clone()).await?["value"],
        "second"
    );
    alice
        .put_secret(
            &document_id,
            2,
            json!({"passport_number":"RAW-SECRET-999994821","mrz_line1":"P<USAALICE<<<"}),
        )
        .await?;
    let pending = env.tool_ok(alice_jwt, "get_secret", args.clone()).await?;
    alice.decide_secret(&pending, "always").await?;
    for _ in 0..2 {
        let read = env.tool_ok(alice_jwt, "get_secret", args.clone()).await?;
        assert_eq!(
            read,
            json!({"status":"approved","key":key,"value":"RAW-SECRET-999994821"})
        );
    }
    let sibling = env
        .tool_ok(
            alice_jwt,
            "get_secret",
            json!({"id":document_id,"key":"mrz_line1"}),
        )
        .await?;
    alice.decide_secret(&sibling, "deny").await?;
    let denied = env
        .tool_ok(
            alice_jwt,
            "get_secret",
            json!({
                "id": document_id, "key":"mrz_line1", "request_id":sibling["request_id"]
            }),
        )
        .await?;
    assert_eq!(denied["status"], "denied");
    // A missing OAuth client ID cannot inherit a grant or receive permanent access.
    let unknown_token = || {
        env.rauthy.sign_client_token(
            &env.url("/mcp"),
            "rauthy-sub-alice",
            "context:read vault:read",
            "",
        )
    };
    let token = unknown_token()?;
    let public = env.tool_ok(&token, "get_secret", args.clone()).await?;
    assert_eq!(public["status"], "pending");
    let rows = alice.get_json("/api/secret-approvals").await?;
    assert_eq!(rows[0]["can_remember"], false);
    assert!(rows[0].get("reported_name").is_none());
    let public_path = format!("/api/secret-approvals/{}", json_str(&rows[0], "id")?);
    alice
        .post_status(
            &public_path,
            json!({"action":"always"}),
            StatusCode::BAD_REQUEST,
        )
        .await?;
    alice.decide_secret(&public, "once").await?;
    let retry = json!({"id":document_id,"key":key,"request_id":public["request_id"]});
    assert_eq!(
        env.tool_ok(&unknown_token()?, "get_secret", retry.clone())
            .await?["status"],
        "denied"
    );
    assert_eq!(
        env.retry_on_replica(&token, retry).await?["value"],
        "RAW-SECRET-999994821"
    );
    // Two OAuth clients. Revoking the first leaves the second untouched.
    let second_key = json!({"id":document_id, "key":"mrz_line1"});
    let once = env.tool_ok(&refreshed, "get_secret", second_key).await?;
    alice.decide_secret(&once, "once").await?;
    let other = env.tool_ok(&fresh, "get_secret", args.clone()).await?;
    alice.decide_secret(&other, "always").await?;
    let waiting = env
        .tool_ok(
            alice_jwt,
            "get_secret",
            json!({"id":document_id,"key":"missing"}),
        )
        .await?;
    let handle = |request: &Value| -> Result<String> {
        Ok(json_str(request, "approval_url")?
            .split_once("#approval-")
            .context("approval handle")?
            .1
            .into())
    };
    let id = handle(&pending)?;
    let once_id = handle(&once)?;
    let other_id = handle(&other)?;
    let rows = alice.get_json("/api/secret-approvals").await?;
    let rows = rows.as_array().context("approval list")?;
    let connection = |key: &str| -> Result<String> {
        let row = rows.iter().find(|r| r["id"] == key).context("approval")?;
        assert!(row.get("binding").is_none() && row.get("request_id").is_none());
        Ok(json_str(row, "connection_id")?.into())
    };
    assert_ne!(connection(&id)?, connection(&once_id)?);
    assert_ne!(connection(&id)?, connection(&other_id)?);
    let grant = |key: &str| rows.iter().find(|r| r["id"] == key).context("grant");
    assert_ne!(grant(&id)?["agent_id"], grant(&other_id)?["agent_id"]);
    assert_eq!(grant(&id)?["field_id"], grant(&other_id)?["field_id"]);
    assert_ne!(grant(&id)?["field_id"], grant(&once_id)?["field_id"]);
    assert_eq!(grant(&id)?["reported_name"], "e2e-test");
    assert_eq!(grant(&id)?["custom_name"], "My laptop");
    assert_eq!(grant(&once_id)?["custom_name"], "My laptop");
    assert!(grant(&other_id)?["custom_name"].is_null());
    alice
        .put_status(
            &label_path,
            json!({"name":"second-client"}),
            StatusCode::CONFLICT,
        )
        .await?;
    assert_eq!(grant(&id)?["decision"], "always");
    assert!(grant(&id)?["expires_at"].is_null());
    assert!(grant(&other_id)?.get("reported_name").is_none());
    let path = format!("/api/secret-approvals/{id}");
    assert_eq!(grant(&id)?["agent_id"], grant(&once_id)?["agent_id"]);
    assert!(grant(&id)?["requested_at"].is_string());
    assert!(grant(&id)?["granted_at"].is_string());
    assert!(grant(&id)?.get("subject").is_none());
    assert!(grant(&once_id)?.get("reported_name").is_none());
    alice
        .post_status(
            &path,
            json!({"action":"revoke_connection","expected_ids":[once_id,id]}),
            StatusCode::CONFLICT,
        )
        .await?;
    let revoke = json!({"action":"revoke_agent","expected_ids":[once_id,id]});
    bob.post_status(&path, revoke.clone(), StatusCode::CONFLICT)
        .await?;
    for wrong in [json!([id]), json!([id, other_id])] {
        alice
            .post_status(
                &path,
                json!({"action":"revoke_agent","expected_ids":wrong}),
                StatusCode::CONFLICT,
            )
            .await?;
    }
    let by_document = format!("/api/secret-approvals?document_id={document_id}");
    let badges = alice.get_json(&by_document).await?;
    assert_eq!(badges.as_array().context("granted fields")?.len(), 3);
    assert!(!badges.to_string().contains("RAW-SECRET"));
    assert_eq!(bob.get_json(&by_document).await?, json!([]));
    assert_eq!(
        alice
            .get_json(&format!(
                "/api/secret-approvals?document_id={}",
                Uuid::now_v7()
            ))
            .await?,
        json!([])
    );
    alice
        .post_status(
            &path,
            json!({"action":"revoke_field","expected_ids":[id,once_id]}),
            StatusCode::CONFLICT,
        )
        .await?;
    alice.post_status(&path, revoke, StatusCode::OK).await?;
    let remaining = alice.get_json("/api/secret-approvals").await?;
    let remaining = remaining.as_array().context("remaining approvals")?;
    assert!(
        !remaining
            .iter()
            .any(|r| r["id"] == id || r["id"] == once_id)
    );
    assert!(remaining.iter().any(|r| r["id"] == other_id));
    let waiting_id = handle(&waiting)?;
    assert!(remaining.iter().any(|r| r["id"] == waiting_id));
    // The same field can also be disconnected across connections.
    let again = env.tool_ok(alice_jwt, "get_secret", args.clone()).await?;
    alice.decide_secret(&again, "once").await?;
    let again_id = handle(&again)?;
    let named = alice.get_json(&by_document).await?;
    assert!(
        named
            .as_array()
            .context("agent labels")?
            .iter()
            .any(|row| row["id"] == again_id && row["custom_name"] == "My laptop")
    );
    alice
        .put_status(&label_path, json!({"name":"e2e-test"}), StatusCode::OK)
        .await?;
    let reset = alice.get_json(&by_document).await?;
    assert!(
        reset
            .as_array()
            .context("reset labels")?
            .iter()
            .any(|row| row["id"] == again_id && row["custom_name"].is_null())
    );
    let other_path = format!("/api/secret-approvals/{other_id}");
    alice
        .post_status(
            &other_path,
            json!({"action":"revoke_field","expected_ids":[other_id,again_id]}),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(alice.get_json(&by_document).await?, json!([]));
    alice.decide_secret(&waiting, "deny").await?;
    let last = env.tool_ok(alice_jwt, "get_secret", args.clone()).await?;
    assert_eq!(last["status"], "pending");
    alice.decide_secret(&last, "once").await?;
    let last_id = handle(&last)?;
    alice
        .post_status(
            &format!("/api/secret-approvals/{last_id}"),
            json!({"action":"revoke_connection","expected_ids":[last_id]}),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(alice.get_json(&by_document).await?, json!([]));

    let agent = &grant(&id)?["agent_id"];
    let aid = agent.as_str().context("observed agent")?;
    let access_path = format!("/api/agents/{aid}");
    let directory = alice.get_json("/api/agents").await?;
    assert!(
        directory
            .as_array()
            .context("agent directory")?
            .iter()
            .any(|r| r["id"] == *agent)
    );
    assert!(!bob.get_json("/api/agents").await?.to_string().contains(aid));
    let restrict = json!({"revision":0,"selected":true,"files":false,"documents":[],"circles":[]});
    bob.put_status(&access_path, restrict.clone(), StatusCode::CONFLICT)
        .await?;
    alice
        .put_status(&access_path, restrict.clone(), StatusCode::OK)
        .await?;
    alice
        .put_status(&access_path, restrict, StatusCode::CONFLICT)
        .await?;
    alice
        .post_status(&forget_path, json!({}), StatusCode::CONFLICT)
        .await?;
    assert_eq!(alice.get_json(&access_path).await?["documents"], json!([]));
    let fields = json!({"query":"mrz"});
    assert_eq!(
        env.tool_ok(alice_jwt, "search_documents", fields.clone())
            .await?["documents"],
        json!([])
    );
    let search = json!({"query":"passport"});
    assert_eq!(
        env.tool_ok(alice_jwt, "search_documents", search.clone())
            .await?["documents"],
        json!([])
    );
    assert_eq!(
        env.tool_ok(alice_jwt, "get_secret", args.clone()).await?["status"],
        "denied"
    );
    alice
        .put_status(
            &access_path,
            json!({"revision":1,"selected":true,"files":false,"documents":[document_id],"circles":[]}),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(
        alice.get_json(&access_path).await?["documents"][0]["id"],
        document_id
    );
    assert_eq!(
        env.tool_ok(alice_jwt, "search_documents", search).await?["documents"][0]["id"],
        document_id
    );
    let effective = env.tool_ok(alice_jwt, "orient", json!({})).await?["effective_scopes"].clone();
    assert!(
        effective.to_string().contains("context:read"),
        "{effective}"
    );
    assert!(!effective.to_string().contains("vault:"));
    let result = env.tool_ok(alice_jwt, "search_documents", fields).await?;
    assert_eq!(
        result["documents"][0]["matches"],
        json!([{"kind":"secret_field","key":"mrz_line1"}])
    );
    assert!(!result.to_string().contains("P<USAALICE"));
    // Normal note permissions, no separate secret permission or file grant.
    let ask = env.tool_ok(alice_jwt, "get_secret", args.clone()).await?;
    assert_eq!(ask["status"], "pending");
    assert!(ask.get("value").is_none());
    alice.decide_secret(&ask, "once").await?;
    let retry = json!({"id": document_id,"key":key,"request_id":ask["request_id"]});
    assert_eq!(
        env.tool_ok(alice_jwt, "get_secret", retry.clone()).await?["value"],
        "RAW-SECRET-999994821"
    );
    assert_eq!(
        env.tool_ok(alice_jwt, "get_secret", retry).await?["status"],
        "denied"
    );
    env.tool_err(alice_jwt, "search_files", json!({}), "INSUFFICIENT_SCOPE")
        .await?;
    env.tool_err(
        alice_jwt,
        "manage_document",
        json!({
            "action": "move_space",
            "id": document_id,
            "expected_version": 3,
            "target_space": "family",
            "confirm_share_secret": true,
            "reason": "limited agent cannot change sharing"
        }),
        "INSUFFICIENT_SCOPE",
    )
    .await?;
    alice
        .put_status(
            &access_path,
            json!({"revision":2,"selected":false,"files":true,"documents":[],"circles":[]}),
            StatusCode::OK,
        )
        .await?;
    // Active registrations remain visible even without any secret grants.
    alice
        .post_status(&forget_path, json!({}), StatusCode::CONFLICT)
        .await?;
    sqlx::query("UPDATE vault.agent_scopes SET expires_at=now() WHERE agent_id=$1")
        .bind(aid)
        .execute(&env.ephemeral_admin_pool)
        .await?;
    let inactive = alice.get_json("/api/secret-agents/inactive").await?;
    assert!(
        inactive
            .as_array()
            .context("inactive agents")?
            .iter()
            .any(|r| r["agent_id"] == *agent)
    );
    assert_eq!(
        bob.get_json("/api/secret-agents/inactive").await?,
        json!([])
    );
    bob.post_status(&forget_path, json!({}), StatusCode::CONFLICT)
        .await?;
    alice
        .post_status(&forget_path, json!({}), StatusCode::OK)
        .await?;
    alice
        .post_status(&forget_path, json!({}), StatusCode::CONFLICT)
        .await?;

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
            "SELECT action, document_version, actor_app, change_reason, old_data, new_data, changed_fields
             FROM context.audit_log
             WHERE table_name = 'vault.secrets' AND document_id = $1
             ORDER BY id",
        )
        .bind(document_uuid)
        .fetch_all(&env.ephemeral_admin_pool)
        .await?;
        assert_eq!(
            audit_rows.len(),
            9,
            "expected 3 writes + 6 reads in vault.secrets audit_log"
        );
        let dump = format!("{audit_rows:?}");
        assert!(!dump.contains("RAW-SECRET-999994821"));
        assert!(!dump.contains("P<USAALICE<<<"));
        assert!(dump.contains("passport_number"));
        assert!(dump.contains("mrz_line1"));

        let form_read = audit_rows
            .iter()
            .find(|r| r.0 == "READ" && r.1 == Some(3) && r.3.as_deref() == Some("mcp form fill"))
            .context("missing MCP secret READ audit row")?;
        assert_eq!(form_read.1, Some(3));
        assert!(
            form_read
                .2
                .as_deref()
                .unwrap_or_default()
                .contains("claude-myctx"),
            "MCP actor_app must include client id, got {:?}",
            form_read.2
        );
        assert_eq!(form_read.6, vec!["passport_number".to_string()]);
    }

    // get_document exposes has_secret: true and never leaks raw secret values
    let got_document = env
        .tool_ok(alice_jwt, "get_document", json!({ "id": document_id }))
        .await?;
    assert_eq!(got_document["has_secret"], true);
    assert!(!got_document.to_string().contains("RAW-SECRET-999994821"));

    // Cross-user RLS: bob gets NOT_FOUND on alice's private document & secret
    env.tool_err(
        bob_jwt,
        "get_document",
        json!({ "id": document_id }),
        "NOT_FOUND",
    )
    .await?;
    assert_eq!(
        env.tool_ok(bob_jwt, "get_secret", args.clone()).await?["status"],
        "denied"
    );

    // 3.5 manage_document(move_space) pre-commit secret gate
    env.tool_err(
        alice_jwt,
        "manage_document",
        json!({
            "action": "move_space",
            "id": document_id,
            "expected_version": 3,
            "target_space": "family",
            "reason": "share passport with family"
        }),
        "SECRET_SHARE_CONFIRMATION_REQUIRED",
    )
    .await?;

    env.tool_err(
        alice_jwt,
        "manage_document",
        json!({
            "action": "move_space",
            "id": document_id,
            "ids": [document_id],
            "expected_version": 3,
            "target_space": "family",
            "reason": "stray ids rejected"
        }),
        "INVALID_INPUT",
    )
    .await?;

    let still_priv = env
        .tool_ok(alice_jwt, "get_document", json!({ "id": document_id }))
        .await?;
    assert_eq!(still_priv["space"], env.alice_space);
    assert_eq!(still_priv["version"], 3);

    let moved = env
        .tool_ok(
            alice_jwt,
            "manage_document",
            json!({
                "action": "move_space",
                "id": document_id,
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
        .tool_ok(bob_jwt, "get_document", json!({ "id": document_id }))
        .await?;
    assert_eq!(bob_fam["space"], "family");

    let kid_fam = env
        .tool_ok(kid_jwt, "get_document", json!({ "id": document_id }))
        .await?;
    assert_eq!(kid_fam["has_secret"], true);
    assert_eq!(json_arr(&kid_fam, "files")?.len(), 0);

    env.tool_err(
        kid_jwt,
        "create_upload_link",
        json!({ "document_id": document_id }),
        "INSUFFICIENT_SCOPE",
    )
    .await?;
    let requested = env.tool_ok(kid_jwt, "get_secret", args.clone()).await?;
    assert_eq!(requested["status"], "pending");
    assert!(requested.get("value").is_none());
    env.kid_web()
        .await?
        .decide_secret(&requested, "deny")
        .await?;
    let retry = json!({"id":document_id,"key":key,"request_id":requested["request_id"]});
    let denied = env.tool_ok(kid_jwt, "get_secret", retry).await?;
    assert_eq!(denied["status"], "denied");
    assert!(denied.get("value").is_none());
    let pending = env.tool_ok(bob_jwt, "get_secret", args.clone()).await?;
    bob.decide_secret(&pending, "once").await?;
    let retry = json!({"id":document_id,"key":key,"request_id":pending["request_id"]});
    assert_eq!(
        env.tool_ok(bob_jwt, "get_secret", retry).await?["value"],
        "RAW-SECRET-999994821"
    );
    let versions = bob
        .get_json(&format!(
            "/api/content/documents/{document_id}/secret/versions"
        ))
        .await?;
    assert_eq!(versions["versions"], json!([]));
    let sec_v4 = alice
        .put_secret(&document_id, 3, json!({"issue_country":"USA"}))
        .await?;
    assert_eq!(sec_v4["version"], 4);
    let versions = bob
        .get_json(&format!(
            "/api/content/documents/{document_id}/secret/versions"
        ))
        .await?;
    assert_eq!(versions["versions"][0]["version"], 4);

    Ok(document_id)
}

// Flow 4: Server-Owned blob_dir Upload, Unfurler-Safe Download & gc-blobs
async fn run_flow_4_blobs_and_gc(
    env: &TestServer,
    alice_jwt: &str,
    bob_jwt: &str,
) -> Result<(String, Uuid)> {
    let priv_document = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "space": env.alice_space,
                "title": "Private Scan <Alice & \"Bob\">",
                "body": "Private scan container",
                "tags": ["private"],
                "reason": "upload test document"
            }),
        )
        .await?;
    let priv_document_id = json_str(&priv_document, "id")?.to_string();
    let priv_document_uuid = Uuid::parse_str(&priv_document_id)?;

    let upload_link = env
        .tool_ok(
            alice_jwt,
            "create_upload_link",
            json!({
                "document_id": priv_document_id,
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
        "GET /u/<tok> must not leak private document titles to unauthenticated unfurlers"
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
        .tool_ok(alice_jwt, "get_document", json!({ "id": priv_document_id }))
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

    // A link created before a file restriction must obey it on the next read.
    let alice = env.alice_web().await?;
    let directory = alice.get_json("/api/agents").await?;
    let app = directory
        .as_array()
        .context("agent list")?
        .iter()
        .find(|a| a["client"] == "claude-myctx")
        .context("agent registration")?;
    let path = format!("/api/agents/{}", json_str(app, "id")?);
    let revision = app["revision"].as_i64().context("access revision")?;
    let limits = |revision: i64, files: bool| {
        json!({
            "revision":revision,"selected":false,"files":files,"documents":[],"circles":[]
        })
    };
    alice
        .put_status(&path, limits(revision, false), StatusCode::OK)
        .await?;
    let blocked = env
        .http
        .get(&raw_url)
        .header(header::COOKIE, &cookie_pair)
        .send()
        .await?;
    assert_eq!(blocked.status(), StatusCode::NOT_FOUND);
    env.tool_err(
        alice_jwt,
        "get_file",
        json!({"file_id":uploaded_file_id}),
        "INSUFFICIENT_SCOPE",
    )
    .await?;
    alice
        .put_status(&path, limits(revision + 1, true), StatusCode::OK)
        .await?;

    // A protected file is discoverable by name, but ordinary download links
    // (even ones already activated), previews and file search cannot open it.
    let protection = format!("/api/content/files/{uploaded_file_id}/protection");
    alice
        .put_status(&protection, json!({"is_secret":true}), StatusCode::OK)
        .await?;
    let blocked = env
        .http
        .get(&raw_url)
        .header(header::COOKIE, &cookie_pair)
        .send()
        .await?;
    assert_eq!(blocked.status(), StatusCode::NOT_FOUND);
    env.tool_err(
        alice_jwt,
        "get_file",
        json!({"file_id":uploaded_file_id,"inline_image":true}),
        "NOT_FOUND",
    )
    .await?;
    let visible = env
        .tool_ok(alice_jwt, "get_document", json!({"id":priv_document_id}))
        .await?;
    assert_eq!(visible["has_secret"], true);
    assert_eq!(visible["files"], json!([]));
    assert_eq!(
        visible["secret_files"],
        json!([{"file_id":uploaded_file_id,"filename":"passport.pdf"}])
    );
    let hits = env
        .tool_ok(alice_jwt, "search_files", json!({"query":"passport.pdf"}))
        .await?;
    assert!(!hits.to_string().contains(&uploaded_file_id));
    let file_args = json!({"id":priv_document_id,"file_id":uploaded_file_id});
    let pending = env
        .tool_ok(alice_jwt, "get_secret", file_args.clone())
        .await?;
    assert!(pending.get("download_url").is_none());
    alice.decide_secret(&pending, "once").await?;
    let mut retry = file_args.clone();
    retry["request_id"] = pending["request_id"].clone();
    let first = env.tool_ok(alice_jwt, "get_secret", retry.clone()).await?;
    let duplicate = env.tool_ok(alice_jwt, "get_secret", retry.clone()).await?;
    assert!(first.get("grant_id").is_none());
    let url = json_str(&first, "download_url")?;
    assert_eq!(
        env.http.get(url).send().await?.status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
    let response = env.http.post(url).send().await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.bytes().await?.as_ref(), pdf_bytes);
    for link in [url, json_str(&duplicate, "download_url")?] {
        assert_eq!(
            env.http.post(link).send().await?.status(),
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        env.tool_ok(alice_jwt, "get_secret", retry).await?["status"],
        "denied"
    );

    let pending = env
        .tool_ok(alice_jwt, "get_secret", file_args.clone())
        .await?;
    alice.decide_secret(&pending, "always").await?;
    let grant = env.tool_ok(alice_jwt, "get_secret", file_args).await?;
    let directory = alice.get_json("/api/secret-approvals").await?;
    let entry = json_arr(&json!({"rows":directory}), "rows")?
        .iter()
        .find(|r| r["file_id"] == uploaded_file_id)
        .context("approved file")?
        .clone();
    assert_eq!(entry["available"], true);
    assert_eq!(entry["key"], "passport.pdf");
    alice
        .post_json(
            &format!("/api/secret-approvals/{}", json_str(&entry, "id")?),
            json!({"action":"revoke"}),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(
        env.http
            .post(json_str(&grant, "download_url")?)
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    alice
        .put_status(&protection, json!({"is_secret":false}), StatusCode::OK)
        .await?;

    let restored = env
        .tool_ok(alice_jwt, "get_document", json!({"id":priv_document_id}))
        .await?;
    assert_eq!(restored["files"][0]["id"], uploaded_file_id);
    assert!(restored.get("secret_files").is_none());
    // Cross-user RLS on files
    env.tool_err(
        bob_jwt,
        "get_file",
        json!({ "file_id": uploaded_file_id }),
        "NOT_FOUND",
    )
    .await?;

    // Upload a second distinct PDF and soft-archive it via manage_document(archive) to test gc-blobs
    let ul2 = env
        .tool_ok(
            alice_jwt,
            "create_upload_link",
            json!({ "document_id": priv_document_id }),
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
        .tool_ok(alice_jwt, "get_document", json!({ "id": priv_document_id }))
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
            "manage_document",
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

    // gc-blobs MUST refuse to run as myctx_mcp!
    assert!(
        run_gc_blobs(&env.config, &env.proxy_url).await.is_err(),
        "gc-blobs must refuse myctx_mcp"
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

    Ok((priv_document_id, priv_document_uuid))
}

// Flow 5: Legacy Inline vault.files.data (No Accept-Ranges) + XSS Guard + Inline Image
async fn run_flow_5_inline_files_and_archive(
    env: &TestServer,
    alice_jwt: &str,
    priv_document_id: &str,
    priv_document_uuid: Uuid,
) -> Result<()> {
    let inline_pdf_bytes = b"%PDF-1.4\n%legacy-inline-bytea-pdf\n%%EOF\n";
    let inline_html_bytes = b"<html><body><script>alert(1)</script></body></html>";
    let inline_svg_bytes =
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";

    let (inline_pdf_id, inline_html_id, inline_svg_id, inline_png_id) = seed_flow5_inline_files(
        &env.ephemeral_admin_pool,
        env.alice_id,
        priv_document_uuid,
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

    // Soft-archive the private document + idempotent replay
    let arch_document = env
        .tool_ok(
            alice_jwt,
            "manage_document",
            json!({ "action": "archive", "id": priv_document_id, "expected_version": 1, "reason": "done testing" }),
        )
        .await?;
    assert_eq!(arch_document["target"], "document");
    assert_eq!(arch_document["archived"], true);
    assert_eq!(arch_document["changed"], true);

    let arch_again = env
        .tool_ok(
            alice_jwt,
            "manage_document",
            json!({ "action": "archive", "id": priv_document_id, "expected_version": 1, "reason": "idempotent archive" }),
        )
        .await?;
    assert_eq!(arch_again["archived"], true);
    assert_eq!(arch_again["changed"], false);

    Ok(())
}

async fn seed_flow5_inline_files(
    pool: &PgPool,
    alice_id: UserId,
    priv_document_uuid: Uuid,
    inline_pdf_bytes: &[u8],
    inline_html_bytes: &[u8],
    inline_svg_bytes: &[u8],
) -> Result<(Uuid, Uuid, Uuid, Uuid)> {
    let mut tx = begin_role_tx(pool, "myctx_vault", alice_id).await?;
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
            "INSERT INTO vault.files (document_id, filename, description, mime_type, data)
             VALUES ($1, $2, $3, $4, $5) RETURNING id",
        )
        .bind(priv_document_uuid)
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
