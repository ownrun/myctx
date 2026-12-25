use anyhow::{Context, Result};
use http::StatusCode;
use myctx_test_support::fixtures::{TestServer, WebClient, json_arr, json_str};
use reqwest::Method;
use serde_json::{Value, json};

async fn earlier_title(web: &WebClient<'_>) -> Result<Value> {
    let rows = web.get_json("/api/secret-approvals").await?;
    let pending = rows
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["decision"] == "pending"))
        .context("no pending request")?;
    Ok(pending["earlier_title"].clone())
}

/// A renamed document shows its earlier title in the request, and its owner sees the read.
pub async fn requests_and_reads(env: &TestServer) -> Result<()> {
    let (alice_jwt, bob_jwt) = (env.alice_jwt()?, env.bob_jwt()?);
    let (alice, bob, kid) = tokio::try_join!(env.alice_web(), env.bob_web(), env.kid_web())?;
    let document = env
        .tool_ok(
            &alice_jwt,
            "save_document",
            json!({ "title": "Draft", "body": "Account.", "reason": "test" }),
        )
        .await?;
    let id = json_str(&document, "id")?;
    let rename = async |token: &str, version: i32, title: &str| {
        let args = json!({
            "id": id, "title": title, "expected_version": version, "reason": "test"
        });
        env.tool_ok(token, "save_document", args).await
    };
    // A rename before the secret exists does not count.
    rename(&alice_jwt, 1, "Bank login").await?;
    alice.put_secret(id, 0, json!({ "pin": "4821" })).await?;
    let ask = json!({ "id": id, "key": "pin", "reason": "test" });
    let own = env.tool_ok(&alice_jwt, "get_secret", ask.clone()).await?;
    assert_eq!(earlier_title(&alice).await?, Value::Null);

    alice
        .post_status(
            &format!("/api/content/documents/{id}/members"),
            json!({ "member": env.bob_role, "role": "write", "confirm_share_secret": true }),
            StatusCode::CREATED,
        )
        .await?;
    // Bob got access after the save. A second rename cannot hide the first.
    rename(&bob_jwt, 2, "Guest network").await?;
    rename(&bob_jwt, 3, "Guest Wi-Fi").await?;
    let pending = env.tool_ok(&bob_jwt, "get_secret", ask).await?;
    assert_eq!(earlier_title(&bob).await?, "Bank login");
    assert_eq!(earlier_title(&alice).await?, "Bank login");
    alice.decide_secret(&own, "deny").await?;
    bob.decide_secret(&pending, "once").await?;
    let read = env
        .tool_ok(
            &bob_jwt,
            "get_secret",
            json!({ "id": id, "key": "pin", "request_id": pending["request_id"] }),
        )
        .await?;
    assert_eq!(read["value"], "4821");
    alice
        .post_status(
            &format!("/api/content/documents/{id}/secret/reveal"),
            json!({}),
            StatusCode::OK,
        )
        .await?;

    let reads_path = format!("/api/content/documents/{id}/secret/reads");
    let reads = alice.get_json(&reads_path).await?;
    let reads = reads.as_array().context("reads")?;
    assert_eq!(reads.len(), 2, "each read appears once: {reads:?}");
    assert_eq!(reads[0]["person"], env.alice_role);
    assert_eq!(reads[0]["agent"], Value::Null);
    assert_eq!(reads[1]["person"], env.bob_role);
    assert_eq!(reads[1]["target"], "pin");
    assert_eq!(reads[1]["is_file"], false);
    assert!(reads[1]["agent"].is_string(), "{reads:?}");
    assert!(!json!(reads).to_string().contains("4821"));
    bob.expect_err(
        Method::GET,
        &reads_path,
        None,
        StatusCode::FORBIDDEN,
        "owner_access_required",
    )
    .await?;
    kid.get_status(&reads_path, StatusCode::NOT_FOUND).await?;
    Ok(())
}

fn rows_skipped(plan: &Value) -> u64 {
    match plan {
        Value::Object(node) => {
            let own = node.get("Rows Removed by Filter").and_then(Value::as_u64);
            own.unwrap_or(0) + node.values().map(rows_skipped).sum::<u64>()
        }
        Value::Array(nodes) => nodes.iter().map(rows_skipped).sum(),
        _ => 0,
    }
}

/// Edits from before the secret was saved must not slow down the list of requests.
pub async fn requests_skip_old_history(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let alice = env.alice_web().await?;
    let args = json!({ "title": "Bank login", "body": "Account.", "reason": "test" });
    let document = env.tool_ok(&jwt, "save_document", args).await?;
    let id = json_str(&document, "id")?;
    sqlx::query(
        "INSERT INTO context.audit_log (changed_at, table_name, action, document_id, space, changed_by, old_data, new_data, changed_fields)
         SELECT now(), table_name, 'UPDATE', document_id, space, changed_by, new_data, new_data, ARRAY['title']
         FROM context.audit_log, generate_series(1, 2000)
         WHERE document_id = $1::uuid AND table_name = 'context.documents'",
    )
    .bind(id)
    .execute(&env.ephemeral_admin_pool)
    .await?;
    alice.put_secret(id, 0, json!({ "pin": "4821" })).await?;
    let ask = json!({ "id": id, "key": "pin", "reason": "test" });
    env.tool_ok(&jwt, "get_secret", ask).await?;

    let query = myctx::store::secrets::APPROVALS.replace("$1", "NULL");
    let mut tx = env.begin_vault_tx(env.alice_id).await?;
    let plan: Value = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "EXPLAIN (ANALYZE, FORMAT JSON) {query}"
    )))
    .fetch_one(&mut *tx)
    .await?;
    let skipped = rows_skipped(&plan);
    assert!(skipped < 100, "read {skipped} old entries: {plan:#}");
    Ok(())
}

/// The setting applies to agents that connect for the first time, not to known ones.
pub async fn new_agents_start_limited(env: &TestServer) -> Result<()> {
    let known = env.alice_jwt()?;
    let alice = env.alice_web().await?;
    env.tool_ok(
        &known,
        "save_document",
        json!({ "title": "Boiler manual", "body": "Reset steps.", "reason": "test" }),
    )
    .await?;
    let found = async |token: &str| -> Result<usize> {
        let args = json!({ "query": "boiler" });
        let res = env.tool_ok(token, "search_documents", args).await?;
        Ok(json_arr(&res, "documents")?.len())
    };
    let path = "/api/agent-defaults";
    assert_eq!(alice.get_json(path).await?["limited"], false);
    alice
        .put_json(path, json!({ "limited": true }), StatusCode::OK)
        .await?;
    assert_eq!(alice.get_json(path).await?["limited"], true);
    assert_eq!(
        env.bob_web().await?.get_json(path).await?["limited"],
        false,
        "the setting belongs to one person"
    );

    let sign = |client: &str| {
        env.rauthy.sign_client_token(
            &env.url("/mcp"),
            "rauthy-sub-alice",
            "context:read context:write",
            client,
        )
    };
    assert_eq!(found(&known).await?, 1);
    let limited = sign("first-new-client")?;
    assert_eq!(found(&limited).await?, 0);
    alice
        .put_json(path, json!({ "limited": false }), StatusCode::OK)
        .await?;
    assert_eq!(found(&limited).await?, 0, "a known agent keeps its limit");
    assert_eq!(found(&sign("second-new-client")?).await?, 1);
    Ok(())
}
