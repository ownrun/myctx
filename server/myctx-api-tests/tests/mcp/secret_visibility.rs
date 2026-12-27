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
    alice.put_secret(id, json!({ "pin": "4821" })).await?;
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
    assert_eq!(reads[0]["reader"], "console");
    assert_eq!(reads[1]["person"], env.bob_role);
    assert_eq!(reads[1]["target"], json!({ "fields": ["pin"] }));
    assert!(reads[1]["reader"]["agent"].is_string(), "{reads:?}");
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

/// The console records a secret file that it opens or previews, but not a request for its headers.
pub async fn opened_files_are_recorded(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let alice = env.alice_web().await?;
    let args = json!({ "title": "Bank login", "body": "Account.", "reason": "test" });
    let document = env.tool_ok(&jwt, "save_document", args).await?;
    let id = json_str(&document, "id")?;
    let secret_file = async |name: &str| -> Result<String> {
        let args = json!({
            "document_id": id, "filename": name, "content_text": "4821", "reason": "test"
        });
        let file = env.tool_ok(&jwt, "upload_file", args).await?;
        let path = format!("/api/content/files/{}", json_str(&file, "id")?);
        alice
            .put_status(
                &format!("{path}/protection"),
                json!({ "is_secret": true }),
                StatusCode::OK,
            )
            .await?;
        Ok(path)
    };
    let opened = secret_file("opened.txt").await?;
    let previewed = secret_file("previewed.txt").await?;
    let reads_path = format!("/api/content/documents/{id}/secret/reads");

    alice
        .req_status(Method::HEAD, &opened, None, StatusCode::OK)
        .await?;
    assert_eq!(alice.get_json(&reads_path).await?, json!([]));

    alice.get_status(&opened, StatusCode::OK).await?;
    let reads = alice.get_json(&reads_path).await?;
    assert_eq!(reads.as_array().map(Vec::len), Some(1), "{reads:?}");
    assert_eq!(reads[0]["target"], json!({ "file": "opened.txt" }));
    assert_eq!(reads[0]["person"], env.alice_role);
    assert_eq!(reads[0]["reader"], "console");

    alice
        .get_status(&format!("{previewed}/text"), StatusCode::OK)
        .await?;
    let reads = alice.get_json(&reads_path).await?;
    assert_eq!(reads.as_array().map(Vec::len), Some(2), "{reads:?}");
    assert_eq!(reads[0]["target"], json!({ "file": "previewed.txt" }));
    Ok(())
}

/// PostgreSQL never gets a readable value, and still knows which approvals a save ends.
pub async fn values_are_encrypted(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let alice = env.alice_web().await?;
    let args = json!({ "title": "Bank login", "body": "Account.", "reason": "test" });
    let document = env.tool_ok(&jwt, "save_document", args).await?;
    let id = json_str(&document, "id")?;
    let reveal = format!("/api/content/documents/{id}/secret/reveal");
    let first = json!({ "pin": "first-pin", "code": { "digits": [4, 2.5] } });
    let saved = alice.put_secret(id, first.clone()).await?;
    assert_eq!(saved["outcome"], "created");

    let ask = json!({ "id": id, "key": "code", "reason": "test" });
    let pending = env.tool_ok(&jwt, "get_secret", ask.clone()).await?;
    // The person sees that this field holds several values.
    let approvals = alice.get_json("/api/secret-approvals").await?;
    assert_eq!(approvals[0]["key"], "code");
    assert_eq!(approvals[0]["nested"], true);
    alice.decide_secret(&pending, "always").await?;

    // Neither saving the same values nor changing another field ends the approval.
    let saved = alice.put_secret(id, first.clone()).await?;
    assert_eq!(saved["outcome"], "unchanged");
    let second = json!({ "pin": "second-pin", "code": { "digits": [4, 2.5] } });
    let saved = alice.put_secret(id, second.clone()).await?;
    assert_eq!(saved["outcome"], "updated");
    let versions = alice
        .get_json(&format!("/api/content/documents/{id}/secret/versions"))
        .await?;
    let states: Vec<_> = versions
        .as_array()
        .context("versions")?
        .iter()
        .map(|version| (&version["name"], &version["state"]))
        .collect();
    assert_eq!(
        states,
        [
            (&json!("pin"), &json!("current")),
            (&json!("code"), &json!("current")),
            (&json!("pin"), &json!("replaced")),
        ]
    );
    let read = env.tool_ok(&jwt, "get_secret", ask.clone()).await?;
    assert_eq!(read["value"], json!({ "digits": [4, 2.5] }));

    let revealed = alice.post_json(&reveal, json!({}), StatusCode::OK).await?;
    assert_eq!(fields(&revealed)?, second);
    let old = json!({ "version_id": versions[2]["id"] });
    let revealed = alice.post_json(&reveal, old, StatusCode::OK).await?;
    assert_eq!(fields(&revealed)?, json!({ "pin": "first-pin" }));

    let stored: Vec<String> = sqlx::query_scalar(
        "SELECT to_jsonb(v)::text FROM vault.field_versions v
         UNION ALL SELECT to_jsonb(a)::text FROM context.audit_log a
         UNION ALL SELECT to_jsonb(l)::text FROM mcp.auth_audit_log l",
    )
    .fetch_all(&env.ephemeral_admin_pool)
    .await?;
    assert!(stored.iter().any(|row| row.contains("v1:")));
    assert!(!stored.iter().any(|row| row.contains("first-pin")
        || row.contains("second-pin")
        || row.contains("digits")));

    // Someone who can write to the database moves one value to another field.
    let ask = json!({ "id": id, "key": "pin", "reason": "test" });
    let mut retry = ask.clone();
    let mut tx = env.ephemeral_admin_pool.begin().await?;
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await?;
    let moved = sqlx::query(
        "UPDATE vault.field_versions pin SET value = code.value
         FROM vault.field_versions code JOIN vault.entries c ON c.id = code.entry_id
         JOIN vault.entries p USING (document_id)
         WHERE c.document_id = $1::uuid AND c.name = 'code' AND p.name = 'pin'
           AND pin.entry_id = p.id AND pin.replaced_at IS NULL AND code.replaced_at IS NULL",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    assert_eq!(moved.rows_affected(), 1);
    tx.commit().await?;
    alice
        .post_status(&reveal, json!({}), StatusCode::INTERNAL_SERVER_ERROR)
        .await?;
    let pending = env.tool_ok(&jwt, "get_secret", ask.clone()).await?;
    alice.decide_secret(&pending, "once").await?;
    retry["request_id"] = pending["request_id"].clone();
    let (failed, ..) = env.call_tool(&jwt, "get_secret", retry).await?;
    assert!(failed);
    // The failed read did not use up the approval.
    let approvals = alice.get_json("/api/secret-approvals").await?;
    assert!(
        approvals
            .as_array()
            .context("approvals")?
            .iter()
            .any(|row| row["key"] == "pin" && row["decision"] == "once"),
        "{approvals}"
    );
    // The person can save the damaged field again.
    alice.put_secret(id, second.clone()).await?;
    let revealed = alice.post_json(&reveal, json!({}), StatusCode::OK).await?;
    assert_eq!(fields(&revealed)?, second);
    // Encrypted text is longer. The largest accepted value must still fit.
    let largest = json!({ "note": "x".repeat(65_536 - r#"note"""#.len()) });
    alice.put_secret(id, largest).await?;

    // A second one does not. The limit is for the whole document.
    let path = format!("/api/content/documents/{id}/secret");
    let more = json!({ "fields": [{ "name": "more", "value": "x".repeat(60_000) }] });
    alice
        .expect_err(
            Method::PUT,
            &path,
            Some(more),
            StatusCode::BAD_REQUEST,
            "invalid_input",
        )
        .await?;
    // The last field can go too.
    alice.put_secret(id, json!({})).await?;
    alice
        .post_status(&reveal, json!({}), StatusCode::NOT_FOUND)
        .await?;

    // Many current fields do not push the earlier values out of the history.
    let many: serde_json::Map<_, _> = (0..250).map(|i| (format!("k{i}"), json!("v"))).collect();
    alice.put_secret(id, json!(many)).await?;
    let versions = alice.get_json(&format!("{path}/versions")).await?;
    let versions = versions.as_array().context("versions")?;
    let current = versions.iter().filter(|row| row["state"] == "current");
    assert_eq!(current.count(), 250);
    assert!(
        versions
            .iter()
            .any(|row| row["name"] == "note" && row["state"] == "removed")
    );
    Ok(())
}

fn fields(revealed: &Value) -> Result<Value> {
    Ok(json_arr(revealed, "fields")?
        .iter()
        .map(|field| Ok((json_str(field, "name")?.to_owned(), field["value"].clone())))
        .collect::<Result<serde_json::Map<_, _>>>()?
        .into())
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
    alice.put_secret(id, json!({ "pin": "4821" })).await?;
    let ask = json!({ "id": id, "key": "pin", "reason": "test" });
    env.tool_ok(&jwt, "get_secret", ask).await?;

    let query = myctx_store::approvals::APPROVALS.replace("$1", "NULL");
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
