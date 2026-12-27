use std::sync::Arc;

use anyhow::{Context, Result};
use http::{Method, StatusCode, header};
use myctx_database_tests::begin_role_tx;
use myctx_test_support::fixtures::{
    TestServer, WebClient, build_multipart_body, count_disk_blobs, header_str, json_arr, json_str,
};
use myctx_test_support::mocks::TINY_PNG;
use myctx_types::UserId;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

// All MCP Tools over POST /mcp + RLS + Pre-Commit Secret Gate
pub async fn tools_and_rls(
    env: &TestServer,
    alice_jwt: &str,
    bob_jwt: &str,
    kid_jwt: &str,
) -> Result<()> {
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
        "expected all unified MCP tools with sources enabled"
    );
    let tools_json_bytes = serde_json::to_string(&list_rpc["result"]["tools"])?.len();
    assert!(
        tools_json_bytes < 18_000,
        "tools/list payload must stay < 18,000 bytes (actual: {tools_json_bytes})"
    );
    let tool_names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(!tool_names.contains(&"set_secret"));
    [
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
    ]
    .into_iter()
    .for_each(|expected| {
        assert!(
            tool_names.contains(&expected),
            "missing MCP tool {expected}"
        );
    });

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

    // An upsert keeps the fields it leaves out.
    let partial = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "space": env.alice_space,
                "title": "Alice US Passport <Secret & \"Meta\">",
                "external_key": "passport:alice-us",
                "reason": "title only"
            }),
        )
        .await?;
    assert_eq!(partial["outcome"], "unchanged");
    assert_eq!(partial["version"], 2);
    assert_eq!(partial["tags"], json!(["alice", "passport"]));
    assert_eq!(partial["ends_on"], upserted["ends_on"]);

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
        .put_secret(&document_id, json!({"passport_number":"first"}))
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
    let approval_url = json_str(&pending, "approval_url")?;
    assert!(approval_url.contains("/a/"));
    let review_id = WebClient::approval_id_from_url(approval_url)?;
    let redirect = env.http.get(approval_url).send().await?;
    assert_eq!(redirect.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        header_str(&redirect, &header::LOCATION)?,
        format!("/?tab=secrets#approval-{review_id}")
    );
    assert_eq!(header_str(&redirect, &header::CACHE_CONTROL)?, "no-store");
    assert_eq!(
        header_str(&redirect, &header::REFERRER_POLICY)?,
        "no-referrer"
    );
    assert!(!rows.to_string().contains("first"));
    let path = format!("/api/secret-approvals/{}", json_str(&rows[0], "id")?);
    let decision = json!({"action":"once"});
    assert_eq!(
        env.sources_api(
            Method::POST,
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
        .put_secret(&document_id, json!({"passport_number":"second"}))
        .await?;
    let pending = env.tool_ok(alice_jwt, "get_secret", args.clone()).await?;
    alice.decide_secret(&pending, "always").await?;
    alice
        .put_secret(&document_id, json!({"passport_number":"second"}))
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
            json!({"passport_number":"RAW-SECRET-999994821","mrz_line1":"P<USAALICE<<<"}),
        )
        .await?;
    // The names of the current fields come with the document, also without a key.
    let get = json!({"id":document_id});
    let shown = env.tool_ok(alice_jwt, "get_document", get.clone()).await?;
    assert_eq!(shown["secret_fields"], json!(["mrz_line1", key]));
    assert!(!shown.to_string().contains("RAW-SECRET"));
    let old = env
        .tool_ok(
            alice_jwt,
            "get_document",
            json!({"id":document_id,"version":1}),
        )
        .await?;
    assert!(old.get("secret_fields").is_none());
    let mut config = (*env.config).clone();
    config.secrets.secrets_key = None;
    let config = Arc::new(config);
    let locked = env
        .tool_on_replica(config.clone(), alice_jwt, "get_document", get)
        .await?;
    assert_eq!(locked["secret_fields"], shown["secret_fields"]);
    let refused = env
        .tool_on_replica(config, alice_jwt, "get_secret", args.clone())
        .await?;
    assert_eq!(refused["error"]["code"], "VAULT_ACCESS_DENIED");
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
        Ok(WebClient::approval_id_from_url(json_str(request, "approval_url")?)?.into())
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
    // The field name alone, then words from the title and the name.
    for query in [fields, json!({"query":"mrz us passport"})] {
        let result = env.tool_ok(alice_jwt, "search_documents", query).await?;
        assert_eq!(
            result["documents"][0]["matches"],
            json!([{"kind":"secret_field","key":"mrz_line1"}])
        );
        assert!(!result.to_string().contains("P<USAALICE"));
    }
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
            json!({"revision":2,"selected":true,"files":false,"documents":[],"circles":["family"]}),
            StatusCode::OK,
        )
        .await?;
    env.tool_err(
        alice_jwt,
        "manage_circle",
        json!({
            "action": "archive",
            "circle": "family",
            "reason": "limited agent cannot suspend access through a circle"
        }),
        "INSUFFICIENT_SCOPE",
    )
    .await?;
    alice
        .put_status(
            &access_path,
            json!({"revision":3,"selected":false,"files":true,"documents":[],"circles":[]}),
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
            Option<String>,
            Option<String>,
            Option<Value>,
            Option<Value>,
            Vec<String>,
        );
        let audit_rows: Vec<SecretAuditRow> = sqlx::query_as(
            "SELECT action, actor_app, change_reason, old_data, new_data, changed_fields
             FROM context.audit_log
             WHERE table_name = 'vault.entries' AND document_id = $1
             ORDER BY id",
        )
        .bind(document_uuid)
        .fetch_all(&env.ephemeral_admin_pool)
        .await?;
        let count = |action: &str| audit_rows.iter().filter(|row| row.0 == action).count();
        // Two new names and two new values. The save without a change left no record.
        assert_eq!((count("INSERT"), count("UPDATE"), count("READ")), (4, 0, 6));
        let dump = format!("{audit_rows:?}");
        assert!(!dump.contains("RAW-SECRET-999994821"));
        assert!(!dump.contains("P<USAALICE<<<"));
        assert!(dump.contains("passport_number"));
        assert!(dump.contains("mrz_line1"));

        let form_read = audit_rows
            .iter()
            .find(|r| r.0 == "READ" && r.2.as_deref() == Some("mcp form fill"))
            .context("missing MCP secret READ audit row")?;
        assert!(
            form_read
                .1
                .as_deref()
                .unwrap_or_default()
                .contains("claude-myctx"),
            "MCP actor_app must include client id, got {:?}",
            form_read.1
        );
        assert_eq!(form_read.5, vec!["passport_number".to_string()]);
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
    assert_eq!(kid_fam["secret_fields"], json!(["mrz_line1", key]));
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
    // Bob sees what is current since he got access, and keeps seeing it after a change. The value
    // from before stays hidden.
    let path = format!("/api/content/documents/{document_id}/secret/versions");
    let seen = async || -> Result<Vec<(Value, Value)>> {
        let versions = bob.get_json(&path).await?;
        let versions = versions.as_array().context("versions")?.iter();
        Ok(versions
            .map(|version| (version["name"].clone(), version["state"].clone()))
            .collect())
    };
    let pair = |name: &str, state: &str| (json!(name), json!(state));
    assert_eq!(
        seen().await?,
        [
            pair("mrz_line1", "current"),
            pair("passport_number", "current")
        ]
    );
    alice
        .put_secret(&document_id, json!({"issue_country":"USA"}))
        .await?;
    assert_eq!(
        seen().await?,
        [
            pair("issue_country", "current"),
            pair("mrz_line1", "removed"),
            pair("passport_number", "removed"),
        ]
    );

    Ok(())
}

// Server-Owned blob_dir Upload, Unfurler-Safe Download
pub async fn file_transfers(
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
    // `no-referrer` makes browsers submit the form with `Origin: null`, which is refused.
    assert!(u_html.contains(r#"<meta name="referrer" content="strict-origin">"#));
    assert!(
        !u_html.contains("Private Scan"),
        "GET /u/<tok> must not leak private document titles to unauthenticated unfurlers"
    );

    // POST /u/<tok> with disallowed HTML -> 415 AND token NOT burned!
    let boundary = "----lc-e2e-boundary";
    let before = count_disk_blobs(&env.blob_dir);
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

    assert_eq!(count_disk_blobs(&env.blob_dir), before);

    let pdf_bytes = b"%PDF-1.4\n%e2e-blob-content-payload-0123456789\n%%EOF\n";
    let pdf_form = |bytes: &[u8]| {
        build_multipart_body(
            boundary,
            &[("description", "Clean PDF scan")],
            Some(("file", "passport.pdf", "application/pdf", bytes)),
        )
    };
    assert_eq!(
        env.post_multipart(&upload_url, boundary, pdf_form(pdf_bytes))
            .await?
            .status(),
        StatusCode::OK
    );
    assert_eq!(count_disk_blobs(&env.blob_dir), before + 1);

    // Different bytes expose orphan writes that content deduplication could hide.
    for bytes in [pdf_bytes.as_slice(), b"%PDF-1.4\n%replay\n%%EOF\n"] {
        let status = env
            .post_multipart(&upload_url, boundary, pdf_form(bytes))
            .await?
            .status();
        assert!(
            matches!(
                status,
                StatusCode::CONFLICT | StatusCode::NOT_FOUND | StatusCode::GONE
            ),
            "replaying consumed upload token must fail, got {status}"
        );
        assert_eq!(count_disk_blobs(&env.blob_dir), before + 1);
    }

    let priv_got = env
        .tool_ok(alice_jwt, "get_document", json!({ "id": priv_document_id }))
        .await?;
    let files_arr = json_arr(&priv_got, "files")?;
    assert_eq!(files_arr.len(), 1);
    let uploaded_file_id = json_str(&files_arr[0], "id")?.to_string();
    assert_eq!(files_arr[0]["storage"], "blob");
    assert_eq!(files_arr[0]["size_bytes"], pdf_bytes.len() as u64);
    assert!(files_arr[0].get("external_uri").is_none());

    // get_file -> a page link that needs a sign-in, and a header for programs
    let gf_out = env
        .tool_ok(
            alice_jwt,
            "get_file",
            json!({ "file_id": uploaded_file_id }),
        )
        .await?;
    let dl_url = json_str(&gf_out, "download_url")?.to_string();

    // The page link holds no token. It opens only for a signed-in person with access.
    assert_eq!(dl_url, env.url(&format!("/f/{uploaded_file_id}")));
    let page = format!("/f/{uploaded_file_id}");
    let content = format!("/api/content/files/{uploaded_file_id}?inline=1");
    let signed_out = env.get(&page).await?;
    assert_eq!(signed_out.status(), StatusCode::FOUND);
    assert_eq!(
        header_str(&signed_out, &header::LOCATION)?,
        format!("/login?return_to={page}")
    );
    // A failed sign-in must show its error, not start another sign-in.
    let failed = env.get(&format!("{page}?err=sign_in_canceled")).await?;
    assert_eq!(
        header_str(&failed, &header::LOCATION)?,
        "/?err=sign_in_canceled"
    );
    // Arbitrary unknown ?err= text is not reflected into a console flash redirect.
    let forged = env
        .get(&format!("{page}?err=Your+account+is+locked"))
        .await?;
    assert_eq!(forged.status(), StatusCode::FOUND);
    assert_eq!(
        header_str(&forged, &header::LOCATION)?,
        format!("/login?return_to={page}")
    );
    let alice = env.alice_web().await?;
    let opened = alice.get_status(&page, StatusCode::FOUND).await?;
    assert_eq!(header_str(&opened, &header::LOCATION)?, content);
    let file = alice.get_status(&content, StatusCode::OK).await?;
    assert_eq!(file.bytes().await?.as_ref(), pdf_bytes);
    let bob = env.bob_web().await?;
    for path in [page.as_str(), "/f/not-a-file"] {
        let refused = bob.get_status(path, StatusCode::NOT_FOUND).await?;
        assert!(!refused.text().await?.contains("passport.pdf"));
    }

    // Programs read the file in chunks, with a token in a header instead of the URL.
    let program_url = json_str(&gf_out, "raw_download_url")?.to_string();
    assert_eq!(program_url, env.url("/f/raw"));
    let program_auth = json_str(&gf_out, "raw_download_header")?
        .strip_prefix("Authorization: ")
        .context("header name")?
        .to_string();
    let program = |method: Method| {
        env.http
            .request(method, &program_url)
            .header(header::AUTHORIZATION, &program_auth)
    };
    let last = pdf_bytes.len() - 1;
    for (start, end) in [(0, 19), (20, 39), (40, last)] {
        let chunk = program(Method::GET)
            .header(header::RANGE, format!("bytes={start}-{}", start + 19))
            .send()
            .await?;
        assert_eq!(chunk.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            header_str(&chunk, &header::CONTENT_RANGE)?,
            format!("bytes {start}-{end}/{}", pdf_bytes.len())
        );
        assert_eq!(chunk.bytes().await?.as_ref(), &pdf_bytes[start..=end]);
    }
    let whole = program(Method::GET).send().await?;
    assert_eq!(whole.status(), StatusCode::OK);
    assert!(header_str(&whole, &header::CONTENT_DISPOSITION)?.starts_with("attachment"));
    assert_eq!(whole.bytes().await?.as_ref(), pdf_bytes);
    let head = program(Method::HEAD).send().await?;
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(
        header_str(&head, &header::CONTENT_LENGTH)?,
        pdf_bytes.len().to_string()
    );
    for (request, status) in [
        (env.http.get(&program_url), StatusCode::FORBIDDEN),
        (
            env.http
                .get(&program_url)
                .header(header::COOKIE, &alice.cookie),
            StatusCode::FORBIDDEN,
        ),
        (
            program(Method::GET).header(header::ORIGIN, "https://evil.example"),
            StatusCode::FORBIDDEN,
        ),
        (
            env.http.get(&program_url).bearer_auth("wrong"),
            StatusCode::NOT_FOUND,
        ),
        // Neither link opens with the other one's secret.
        (
            env.http
                .get(&dl_url)
                .header(header::AUTHORIZATION, &program_auth),
            StatusCode::FOUND,
        ),
        (
            env.http.get(&program_url).bearer_auth(&uploaded_file_id),
            StatusCode::NOT_FOUND,
        ),
    ] {
        assert_eq!(request.send().await?.status(), status);
    }

    // A link created before a file restriction must obey it on the next read.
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
    assert_eq!(
        program(Method::GET).send().await?.status(),
        StatusCode::NOT_FOUND
    );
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
    // (even ones already issued), previews and file search cannot open it.
    let protection = format!("/api/content/files/{uploaded_file_id}/protection");
    alice
        .put_status(&protection, json!({"is_secret":true}), StatusCode::OK)
        .await?;
    assert_eq!(
        program(Method::GET).send().await?.status(),
        StatusCode::NOT_FOUND
    );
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
    // A secret file does not need the key for secret fields.
    let mut no_key = (*env.config).clone();
    no_key.secrets.secrets_key = None;
    let pending = env
        .tool_on_replica(Arc::new(no_key), alice_jwt, "get_secret", file_args.clone())
        .await?;
    assert_eq!(pending["status"], "pending");
    assert!(pending.get("download_url").is_none());
    alice.decide_secret(&pending, "once").await?;
    let mut retry = file_args.clone();
    retry["request_id"] = pending["request_id"].clone();
    let first = env.tool_ok(alice_jwt, "get_secret", retry.clone()).await?;
    let duplicate = env.tool_ok(alice_jwt, "get_secret", retry.clone()).await?;
    assert!(first.get("grant_id").is_none());
    let url = json_str(&first, "download_url")?;
    // The program route must neither serve nor spend an approved single-use link.
    let single_use = url
        .trim_end_matches("/secret")
        .rsplit('/')
        .next()
        .context("token")?;
    assert_eq!(
        env.http
            .get(&program_url)
            .bearer_auth(single_use)
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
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

    // Upload a second distinct PDF and soft-archive it via manage_document(archive)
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

    assert_eq!(count_disk_blobs(&env.blob_dir), before + 2);
    Ok((priv_document_id, priv_document_uuid))
}

// Legacy Inline inline data (No Accept-Ranges) + XSS Guard + Inline Image
pub async fn inline_files_and_archive(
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

    // Contents in the database behave like contents in a store, ranges and HEAD included.
    let ipdf_resp = env.download_raw(alice_jwt, inline_pdf_id).await?;
    assert_eq!(ipdf_resp.status(), StatusCode::OK);
    assert_eq!(header_str(&ipdf_resp, &header::ACCEPT_RANGES)?, "bytes");
    assert!(header_str(&ipdf_resp, &header::CONTENT_DISPOSITION)?.starts_with("attachment"));
    assert_eq!(ipdf_resp.bytes().await?.as_ref(), inline_pdf_bytes);
    let alice = env.alice_web().await?;
    let part = env
        .http
        .get(env.url(&format!("/api/content/files/{inline_pdf_id}")))
        .header(header::COOKIE, &alice.cookie)
        .header(header::RANGE, "bytes=9-14")
        .send()
        .await?;
    assert_eq!(part.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        header_str(&part, &header::CONTENT_RANGE)?,
        format!("bytes 9-14/{}", inline_pdf_bytes.len())
    );
    assert_eq!(part.bytes().await?.as_ref(), &inline_pdf_bytes[9..=14]);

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

    env.alice_web()
        .await?
        .put_secret(priv_document_id, json!({"door_code":"RAW-SECRET-ARCHIVED"}))
        .await?;
    let get = json!({"id":priv_document_id,"include_archived":true});
    let shown = env.tool_ok(alice_jwt, "get_document", get.clone()).await?;
    assert_eq!(shown["secret_fields"], json!(["door_code"]));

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
    let shown = env.tool_ok(alice_jwt, "get_document", get).await?;
    assert_eq!(shown["has_secret"], true);
    assert!(shown.get("secret_fields").is_none());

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
    let mut tx = begin_role_tx(pool, "myctx_user", alice_id).await?;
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
        let checksum = myctx_database_tests::store_blob(pool, data).await?;
        let id: Uuid =
            sqlx::query_scalar("SELECT vault.save_file($1, $2, $4, $5, p_description => $3)")
                .bind(priv_document_uuid)
                .bind(filename)
                .bind(desc)
                .bind(mime)
                .bind(checksum)
                .fetch_one(&mut *tx)
                .await?;
        ids.push(id);
    }
    tx.commit().await?;
    Ok((ids[0], ids[1], ids[2], ids[3]))
}
