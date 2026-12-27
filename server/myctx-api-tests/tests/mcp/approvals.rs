use anyhow::{Context, Result};
use http::{StatusCode, header};
use myctx_test_support::fixtures::{
    FULL_MCP_SCOPES, NewFile, TestServer, WebClient, header_str, json_arr, json_str,
};
use myctx_types::{ApprovalTime, RecordUuid};
use reqwest::Method;
use serde_json::{Value, json};

struct Records {
    document: RecordUuid,
    attached: RecordUuid,
    alone: RecordUuid,
}

/// A sensitive document, a sensitive file on it and a sensitive file alone.
async fn sensitive_records(env: &TestServer) -> Result<Records> {
    let document = env
        .add_document(env.alice_id, &env.alice_space, "Bank login", true)
        .await?;
    let file = async |filename: &str, attach_to: Option<RecordUuid>| {
        let file = NewFile {
            space: &env.alice_space,
            filename,
            mime_type: "text/plain",
            sensitive: true,
            attach_to: attach_to.map(RecordUuid::into_uuid),
        };
        env.add_file(env.alice_id, file, filename.as_bytes()).await
    };
    Ok(Records {
        document,
        attached: file("codes.txt", Some(document)).await?,
        alone: file("passport.txt", None).await?,
    })
}

async fn agent(web: &WebClient<'_>) -> Result<Value> {
    let agents = web.get_json("/api/agents").await?;
    agents.get(0).cloned().context("no assistant")
}

/// One question holds several records. The person allows them, sees them in the list and ends them again.
pub async fn questions_and_approvals(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    let records = sensitive_records(env).await?;
    let ask = json!({
        "read_ids": [records.document, records.alone],
        "edit_ids": [records.attached],
        "reason": "fill in a form"
    });
    let asked = env.retry_on_replica(&jwt, ask.clone()).await?;
    assert_eq!(json_arr(&asked, "records")?.len(), 3);
    assert_eq!(asked["records"][0]["status"], "pending");
    let url = json_str(&asked, "approval_url")?;
    let id = WebClient::approval_id_from_url(url)?;
    let redirect = env.http.get(url).send().await?;
    assert_eq!(redirect.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        header_str(&redirect, &header::LOCATION)?,
        format!("/?question={id}")
    );

    let path = format!("/api/questions/{id}");
    let question = alice.get_json(&path).await?;
    assert_eq!(question["why"], "fill in a form");
    assert_eq!(question["unidentified"], false);
    let rows = json_arr(&question, "records")?;
    assert_eq!(rows.len(), 3);
    let asked_level = |id: RecordUuid| {
        rows.iter()
            .find(|row| row["id"] == json!(id))
            .map(|row| row["asked"].clone())
    };
    assert_eq!(asked_level(records.attached), Some(json!("edit")));
    assert_eq!(asked_level(records.alone), Some(json!("read")));
    // Another person can neither see nor answer it.
    bob.get_status(&path, StatusCode::NOT_FOUND).await?;
    let nothing = json!({ "allow": [] });
    let refused = bob
        .api(Method::POST, &path, Some(nothing.clone()))
        .await?
        .status();
    assert!(refused.is_client_error(), "{refused}");
    let no_token = env
        .sources_api(
            Method::POST,
            &path,
            Some(&alice.cookie),
            None,
            Some(nothing),
        )
        .await?;
    assert_eq!(no_token.status(), StatusCode::FORBIDDEN);

    let answered = alice
        .answer(&asked, Some(ApprovalTime::UntilEnded))
        .await?;
    assert_eq!(json_arr(&answered, "allowed")?.len(), 3);
    let asked = env
        .tool_ok(&jwt, "create_approval_link", ask.clone())
        .await?;
    assert!(asked.get("approval_url").is_none(), "{asked}");
    assert_eq!(asked["records"][0]["status"], "approved");

    let agent = agent(&alice).await?;
    let approvals = format!("/api/agents/{}/approvals", json_str(&agent, "id")?);
    let list = alice.get_json(&approvals).await?;
    assert_eq!(list["total"], 3);
    assert_eq!(bob.get_json(&approvals).await?["total"], 0);
    let one = format!("{approvals}/{}", records.alone);
    alice.delete_json(&one, None, StatusCode::OK).await?;
    assert_eq!(alice.get_json(&approvals).await?["total"], 2);
    alice.delete_json(&approvals, None, StatusCode::OK).await?;
    assert_eq!(alice.get_json(&approvals).await?["total"], 0);

    // A denial holds for a day.
    let asked = env
        .tool_ok(&jwt, "create_approval_link", ask.clone())
        .await?;
    alice.answer(&asked, None).await?;
    let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
    assert_eq!(asked["records"][0]["status"], "denied");
    let list = alice.get_json(&approvals).await?;
    assert_eq!(json_arr(&list, "denied")?.len(), 3);
    Ok(())
}

/// An approval opens a sensitive document and file for this assistant, and nobody else's.
pub async fn approved_records_open(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let alice = env.alice_web().await?;
    let records = sensitive_records(env).await?;
    let document = json!({ "id": records.document });
    let file = json!({ "file_id": records.alone });
    let withheld = env
        .tool_ok(&jwt, "get_document", document.clone())
        .await?;
    assert_eq!(withheld["needs_approval"], true);
    assert_eq!(withheld["title"], "Bank login");
    for key in ["body", "body_total_chars", "version"] {
        assert!(withheld.get(key).is_none(), "{key} in {withheld}");
    }
    let withheld = env.tool_ok(&jwt, "get_file", file.clone()).await?;
    assert_eq!(withheld["needs_approval"], true);
    for key in ["description", "size_bytes", "checksum", "download_url"] {
        assert!(withheld.get(key).is_none(), "{key} in {withheld}");
    }
    let ask = json!({ "read_ids": [records.document, records.alone], "reason": "test" });
    let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
    alice
        .answer(&asked, Some(ApprovalTime::OneDay))
        .await?;
    let opened = env
        .tool_ok(&jwt, "get_document", document.clone())
        .await?;
    assert_eq!(opened["needs_approval"], false);
    assert_eq!(opened["body"], "Bank login");
    let mut page = document.clone();
    page["version"] = json!(1);
    page["body_offset"] = json!(5);
    let page = env.tool_ok(&jwt, "get_document", page).await?;
    assert_eq!(page["body"], "login");
    assert_eq!(page["body_total_chars"], 10);
    assert_eq!(page["is_historical"], true);
    let mut missing = document.clone();
    missing["version"] = json!(9);
    env.tool_err(&jwt, "get_document", missing, "NOT_FOUND")
        .await?;
    let opened = env.tool_ok(&jwt, "get_file", file).await?;
    assert_eq!(opened["mime_type"], "text/plain");
    assert!(opened["raw_download_header"].is_string(), "{opened}");
    let reads = format!("/api/content/records/{}/reads", records.document);
    let reads = alice.get_json(&reads).await?;
    assert_eq!(reads.as_array().map(Vec::len), Some(2), "{reads}");
    assert!(reads[0]["reader"]["agent"].is_string(), "{reads}");
    let other = env.rauthy.sign_client_token(
        &env.url("/mcp"),
        "rauthy-sub-alice",
        FULL_MCP_SCOPES,
        "second-client",
    )?;
    let withheld = env.tool_ok(&other, "get_document", document).await?;
    assert_eq!(withheld["needs_approval"], true);
    assert!(withheld.get("body").is_none(), "{withheld}");
    Ok(())
}

/// Each person names, limits and forgets only their own assistants.
pub async fn agent_names_and_limits(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    let document = env
        .add_document(env.alice_id, &env.alice_space, "Boiler manual", false)
        .await?;
    let search = async || -> Result<Vec<Value>> {
        let args = json!({ "query": "boiler" });
        let found = env.tool_ok(&jwt, "search_documents", args).await?;
        Ok(json_arr(&found, "documents")?.clone())
    };
    assert_eq!(search().await?.len(), 1);
    let id = json_str(&agent(&alice).await?, "id")?.to_owned();
    assert!(!bob.get_json("/api/agents").await?.to_string().contains(&id));

    let name = format!("/api/agents/{id}/name");
    let label = json!({ "name": "  My laptop  " });
    bob.put_status(&name, label.clone(), StatusCode::CONFLICT)
        .await?;
    alice
        .put_status(&name, json!({ "name": "   " }), StatusCode::BAD_REQUEST)
        .await?;
    alice.put_status(&name, label, StatusCode::OK).await?;
    assert_eq!(agent(&alice).await?["name"], "My laptop");

    let path = format!("/api/agents/{id}");
    let limits = |revision: i32, selected: bool, records: Value, circles: Value| {
        json!({
            "revision": revision, "selected": selected, "documents": "edit", "files": "find",
            "records": records, "circles": circles
        })
    };
    let none = limits(0, true, json!([]), json!([]));
    bob.put_status(&path, none.clone(), StatusCode::CONFLICT)
        .await?;
    alice
        .put_status(&path, none.clone(), StatusCode::OK)
        .await?;
    alice.put_status(&path, none, StatusCode::CONFLICT).await?;
    assert!(search().await?.is_empty());
    let one = limits(1, true, json!([document]), json!([]));
    alice.put_status(&path, one, StatusCode::OK).await?;
    assert_eq!(alice.get_json(&path).await?["records"][0]["id"], json!(document));
    assert_eq!(search().await?[0]["id"], json!(document));
    env.tool_err(
        &jwt,
        "manage_document",
        json!({
            "action": "move_space", "id": document, "expected_revision": 1, "target_space": "family",
            "reason": "limited agent cannot change sharing"
        }),
        "INSUFFICIENT_SCOPE",
    )
    .await?;
    let family = limits(2, true, json!([]), json!(["family"]));
    alice.put_status(&path, family, StatusCode::OK).await?;
    env.tool_err(
        &jwt,
        "manage_circle",
        json!({
            "action": "archive", "circle": "family",
            "reason": "limited agent cannot suspend access through a circle"
        }),
        "INSUFFICIENT_SCOPE",
    )
    .await?;
    let mut all = limits(3, false, json!([]), json!([]));
    all["files"] = json!("edit");
    alice.put_status(&path, all, StatusCode::OK).await?;

    // Active registrations stay until their sign-ins end.
    let forget = format!("/api/agents/{id}/forget");
    alice
        .post_status(&forget, json!({}), StatusCode::CONFLICT)
        .await?;
    sqlx::query("UPDATE context.agent_scopes SET expires_at = now() WHERE agent_id = $1")
        .bind(&id)
        .execute(&env.ephemeral_admin_pool)
        .await?;
    let inactive = "/api/agents/inactive";
    assert_eq!(alice.get_json(inactive).await?[0]["agent_id"], id);
    assert_eq!(bob.get_json(inactive).await?, json!([]));
    bob.post_status(&forget, json!({}), StatusCode::CONFLICT)
        .await?;
    alice
        .post_status(&forget, json!({}), StatusCode::OK)
        .await?;
    alice
        .post_status(&forget, json!({}), StatusCode::CONFLICT)
        .await?;
    Ok(())
}

/// The owner sees who opened a sensitive record in the console, but not a request for its headers.
pub async fn opened_records_are_recorded(env: &TestServer) -> Result<()> {
    let (alice, bob, kid) = tokio::try_join!(env.alice_web(), env.bob_web(), env.kid_web())?;
    let records = sensitive_records(env).await?;
    let reads = |id: RecordUuid| format!("/api/content/records/{id}/reads");

    let content = format!("/api/content/files/{}", records.alone);
    alice
        .req_status(Method::HEAD, &content, None, StatusCode::OK)
        .await?;
    assert_eq!(alice.get_json(&reads(records.alone)).await?, json!([]));
    alice.get_status(&content, StatusCode::OK).await?;
    let seen = alice.get_json(&reads(records.alone)).await?;
    assert_eq!(seen.as_array().map(Vec::len), Some(1), "{seen}");
    assert_eq!(seen[0]["person"], env.alice_role);
    assert_eq!(seen[0]["reader"], "console");
    let text = format!("/api/content/files/{}/text", records.attached);
    alice.get_status(&text, StatusCode::OK).await?;
    let seen = alice.get_json(&reads(records.attached)).await?;
    assert_eq!(seen.as_array().map(Vec::len), Some(1), "{seen}");

    let path = format!("/api/content/records/{}", records.document);
    alice
        .post_status(
            &format!("{path}/members"),
            json!({ "member": env.bob_role, "role": "read", "confirm_share_sensitive": true }),
            StatusCode::CREATED,
        )
        .await?;
    bob.get_status(&path, StatusCode::OK).await?;
    let seen = alice.get_json(&reads(records.document)).await?;
    assert_eq!(seen[0]["person"], env.bob_role, "{seen}");
    assert_eq!(bob.get_json(&reads(records.document)).await?, json!([]));
    kid.get_status(&path, StatusCode::NOT_FOUND).await?;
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
