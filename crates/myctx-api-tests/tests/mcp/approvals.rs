use std::sync::Arc;

use anyhow::{Context, Result};
use http::{StatusCode, header};
use myctx_config::ExternalScope;
use myctx_test_server::fixtures::{
    FULL_MCP_SCOPES, NewFile, TestServer, WebClient, header_str, json_arr, json_str, shown,
};
use myctx_test_server::mocks::TINY_PNG;
use myctx_types::{ApprovalTime, RecordUuid};
use reqwest::Method;
use serde_json::{Value, json};
use sqlx::Executor as _;

use crate::saving::set_level;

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

/// A sign-in of Alice with another app. Without a client ID, the app cannot be identified.
fn alice_with(env: &TestServer, client: &str, scopes: &str) -> Result<String> {
    env.rauthy
        .sign_client_token(&env.url("/mcp"), "rauthy-sub-alice", scopes, client)
}

async fn ask(
    env: &TestServer,
    jwt: &str,
    read: &[RecordUuid],
    edit: &[RecordUuid],
) -> Result<Value> {
    let args = json!({ "read_ids": read, "edit_ids": edit, "reason": "test" });
    env.tool_ok(jwt, "create_approval_link", args).await
}

/// What the assistant learned about one record.
fn status(asked: &Value, id: RecordUuid) -> Result<&str> {
    let row = json_arr(asked, "records")?
        .iter()
        .find(|row| row["id"] == json!(id))
        .context("record")?;
    json_str(row, "status")
}

fn question_path(asked: &Value) -> Result<String> {
    let id = WebClient::approval_id_from_url(json_str(asked, "approval_url")?)?;
    Ok(format!("/api/questions/{id}"))
}

/// One question holds several records. The person allows them, sees them in the list and ends them again.
pub async fn questions_and_approvals(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    let records = sensitive_records(env).await?;
    let why = "fill in a form";
    let args = json!({
        "read_ids": [records.document, records.alone],
        "edit_ids": [records.attached],
        "reason": format!("  {why}  ")
    });
    let asked = env.retry_on_replica(&jwt, args.clone()).await?;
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
    assert_eq!(question["why"], why);
    // The person sees the reason. The stored audit entries identify the question without its words.
    let logged: Vec<Value> = sqlx::query_scalar(
        "SELECT details FROM mcp.auth_audit_log
         WHERE user_id = $1 AND action = 'approval.ask' AND details ->> 'question_id' = $2",
    )
    .bind(env.alice_id.as_uuid())
    .bind(id)
    .fetch_all(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(logged.len(), 3);
    assert!(logged.iter().all(|row| !row.to_string().contains(why)));
    assert_eq!(question["unidentified"], false);
    let rows = json_arr(&question, "records")?;
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|row| row["most"] == "edit"), "{question}");
    let asked_level = |id: RecordUuid| {
        rows.iter()
            .find(|row| row["id"] == json!(id))
            .map(|row| row["asked"].clone())
    };
    assert_eq!(asked_level(records.attached), Some(json!("edit")));
    assert_eq!(asked_level(records.alone), Some(json!("read")));
    let open = alice.get_json("/api/questions").await?;
    assert_eq!(json_arr(&json!({ "open": open }), "open")?.len(), 1);
    assert_eq!(
        (&open[0]["id"], &open[0]["records"]),
        (&json!(id), &json!(3))
    );
    // Another person can neither see nor answer it.
    bob.get_status(&path, StatusCode::NOT_FOUND).await?;
    assert_eq!(bob.get_json("/api/questions").await?, json!([]));
    let nothing = json!({ "allow": [] });
    let refused = bob
        .api(Method::POST, &path, Some(nothing.clone()))
        .await?
        .status();
    assert!(refused.is_client_error(), "{refused}");
    let no_token = env
        .connected_accounts_api(
            Method::POST,
            &path,
            Some(&alice.cookie),
            None,
            Some(nothing),
        )
        .await?;
    assert_eq!(no_token.status(), StatusCode::FORBIDDEN);

    let answered = alice.answer(&asked, Some(ApprovalTime::UntilEnded)).await?;
    assert_eq!(json_arr(&answered, "allowed")?.len(), 3);
    assert_eq!(alice.get_json("/api/questions").await?, json!([]));
    let asked = env
        .tool_ok(&jwt, "create_approval_link", args.clone())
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
        .tool_ok(&jwt, "create_approval_link", args.clone())
        .await?;
    alice.answer(&asked, None).await?;
    let asked = env.tool_ok(&jwt, "create_approval_link", args).await?;
    assert_eq!(asked["records"][0]["status"], "denied");
    let list = alice.get_json(&approvals).await?;
    assert_eq!(json_arr(&list, "denied")?.len(), 3);
    // The same day counts for a change of the record.
    let share = json!({
        "action": "share", "ids": [records.alone], "circle": "family", "role": "write", "reason": "test"
    });
    let access = "manage_record_access";
    env.tool_err(&jwt, access, share.clone(), "REQUEST_DENIED")
        .await?;
    // Ending all approvals keeps the denials. One button of the person ends them all, for requests too.
    let ended = alice.delete_json(&approvals, None, StatusCode::OK).await?;
    assert_eq!(ended["ended"], 0);
    let denials = format!("/api/agents/{}/denials", json_str(&agent, "id")?);
    let end = async |web: &WebClient| -> Result<Value> {
        Ok(web.delete_json(&denials, None, StatusCode::OK).await?["ended"].clone())
    };
    assert_eq!(end(&bob).await?, 0);
    assert_eq!(end(&alice).await?, 3);
    let refused = env.tool_err(&jwt, access, share, "PERSON_REQUIRED").await?;
    alice.answer_change(&refused, false).await?;
    let list = alice.get_json(&approvals).await?;
    assert_eq!(list["denied"], json!([]));
    assert_eq!(
        list["denied_requests"][0]["about"], "passport.txt",
        "{list}"
    );
    let asked = ask(env, &jwt, &[records.alone], &[]).await?;
    assert_eq!(status(&asked, records.alone)?, "denied");
    assert_eq!(end(&alice).await?, 1);
    let asked = ask(env, &jwt, &[records.document, records.alone], &[]).await?;
    assert_eq!(status(&asked, records.alone)?, "pending");
    assert_eq!(status(&asked, records.document)?, "pending");

    // The log has IDs. The list of the person shows names, and only what the person can still see.
    let entries = alice.get_json("/api/auth").await?;
    let entry = |action: &str, id: RecordUuid| {
        json_arr(&entries, "audit_log")?
            .iter()
            .find(|row| row["action"] == action && row["details"]["record_id"] == json!(id))
            .with_context(|| format!("no {action} in {entries}"))
    };
    [
        "approval.ask",
        "approval.allow",
        "approval.end",
        "approval.deny",
    ]
    .into_iter()
    .try_for_each(|action| {
        let details = &entry(action, records.document)?["details"];
        assert_eq!(details["title"], "Bank login");
        assert_eq!(details["agent_name"], agent["name"]);
        anyhow::Ok(())
    })?;
    entry("approval.ask_again", records.alone)?;
    let theirs = bob.get_json("/api/auth").await?;
    assert!(!theirs["audit_log"].to_string().contains("approval."));
    Ok(())
}

/// The person gives each record of a question a level and a time of its own. What is not ticked is denied.
pub async fn an_answer_for_each_record(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let alice = env.alice_web().await?;
    let records = sensitive_records(env).await?;
    let Records {
        document,
        attached,
        alone,
    } = records;
    let asked = ask(env, &jwt, &[document, alone], &[attached]).await?;
    let path = question_path(&asked)?;
    // Asking for a part of it again is the same question.
    let again = ask(env, &jwt, &[document], &[]).await?;
    assert_eq!(again["approval_url"], asked["approval_url"]);
    let bad = [
        json!([{ "id": document, "level": "find", "time": "one_day" }]),
        json!([{ "id": document, "level": "read", "time": "forever" }]),
        json!([{ "id": document, "level": "read" }]),
    ];
    for allow in bad {
        let allow = json!({ "allow": allow });
        alice
            .post_status(&path, allow, StatusCode::BAD_REQUEST)
            .await?;
    }
    let allow = json!({ "allow": [
        { "id": document, "level": "edit", "time": "until_ended" },
        { "id": attached, "level": "read", "time": "ten_minutes" },
    ]});
    let answered = alice
        .post_json(&path, allow.clone(), StatusCode::OK)
        .await?;
    assert_eq!(json_arr(&answered, "allowed")?.len(), 2);
    // It is answered once.
    alice.get_status(&path, StatusCode::NOT_FOUND).await?;
    alice
        .post_status(&path, allow, StatusCode::NOT_FOUND)
        .await?;

    let list = alice
        .get_json(&format!(
            "/api/agents/{}/approvals?limit=1",
            json_str(&agent(&alice).await?, "id")?
        ))
        .await?;
    assert_eq!(list["total"], 2);
    assert_eq!(json_arr(&list, "approvals")?.len(), 1);
    assert_eq!(list["denied"][0]["record_id"], json!(alone));
    let asked = ask(env, &jwt, &[alone], &[document, attached]).await?;
    assert_eq!(status(&asked, document)?, "approved");
    assert_eq!(status(&asked, alone)?, "denied");
    // It may read the file already, and can ask to replace it.
    assert_eq!(status(&asked, attached)?, "pending");
    alice.answer(&asked, None).await?;
    let asked = ask(env, &jwt, &[attached], &[]).await?;
    assert_eq!(status(&asked, attached)?, "approved");
    let ends_at: jiff::Timestamp = json_str(&asked["records"][0], "ends_at")?.parse()?;
    assert!(ends_at <= jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10));
    Ok(())
}

/// Nobody can tell unidentified apps apart. So an approval holds ten minutes, and only for the token that asked.
pub async fn unidentified_apps(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let Records {
        document, alone, ..
    } = sensitive_records(env).await?;
    let (first, second) = (
        alice_with(env, "", FULL_MCP_SCOPES)?,
        alice_with(env, "", FULL_MCP_SCOPES)?,
    );
    let asked = ask(env, &first, &[document, alone], &[]).await?;
    let path = question_path(&asked)?;
    let question = alice.get_json(&path).await?;
    assert_eq!(question["unidentified"], true);
    assert_eq!(question["agent_name"], "Unidentified app");
    let allow =
        |time: &str| json!({ "allow": [{ "id": document, "level": "read", "time": time }] });
    for time in ["one_day", "until_ended"] {
        alice
            .post_status(&path, allow(time), StatusCode::BAD_REQUEST)
            .await?;
    }
    // A question of another token is not the same one.
    let other = ask(env, &second, &[document], &[]).await?;
    assert_ne!(other["approval_url"], asked["approval_url"]);
    alice
        .post_json(&path, allow("ten_minutes"), StatusCode::OK)
        .await?;
    let approved = ask(env, &first, &[document], &[]).await?;
    assert_eq!(status(&approved, document)?, "approved");
    let get = json!({ "id": document });
    let read = env.tool_ok(&first, "get_record", get.clone()).await?;
    assert_eq!(read["text"], "Bank login");
    let withheld = env.tool_ok(&second, "get_record", get).await?;
    assert!(withheld.get("text").is_none(), "{withheld}");
    let reads = alice
        .get_json(&format!("/api/content/records/{document}/reads"))
        .await?;
    assert_eq!(reads.as_array().map(Vec::len), Some(1), "{reads}");
    assert_eq!(reads[0]["reader"], "unidentified_app");
    let waiting = ask(env, &second, &[document], &[]).await?;
    assert_eq!(status(&waiting, document)?, "pending");
    // A new token is no way around a denial.
    let denied = ask(env, &second, &[alone], &[]).await?;
    assert_eq!(status(&denied, alone)?, "denied");

    // It gets the page instead of a click for what would open something to all such apps, and learns nothing by asking.
    let page = format!("/?document={document}");
    let mark =
        |ids: &[RecordUuid]| json!({ "action": "mark_ordinary", "ids": ids, "reason": "test" });
    let limits = "/?tab=agents";
    for (tool, args, page) in [
        ("manage_record", mark(&[document, alone]), &*page),
        (
            "manage_assistant",
            json!({ "level": "read", "reason": "test" }),
            limits,
        ),
        (
            "manage_assistant",
            json!({ "circles": ["nothing-here"], "reason": "test" }),
            limits,
        ),
    ] {
        let refused = env.tool_err(&first, tool, args, "PERSON_REQUIRED").await?;
        assert_eq!(
            refused["error"]["details"],
            json!({ "approval_url": env.url(page) })
        );
    }
    let requests: i64 = sqlx::query_scalar("SELECT count(*) FROM context.action_requests")
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(requests, 0);
    let kept = alice
        .get_json(&format!("/api/content/records/{document}"))
        .await?;
    assert_eq!(kept["sensitive"], true);
    // Everything else about something sensitive is a click for it too.
    let share = json!({
        "action": "share", "ids": [document], "circle": "family", "role": "write", "reason": "test"
    });
    let refused = env
        .tool_err(&first, "manage_record_access", share, "PERSON_REQUIRED")
        .await?;
    assert!(refused["error"]["details"]["request_id"].is_string());
    Ok(())
}

/// Two apps with an approval for the same record are ended one by one. Its page shows who can open it.
pub async fn assistants_of_a_record(env: &TestServer) -> Result<()> {
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    let Records {
        document, alone, ..
    } = sensitive_records(env).await?;
    let plain = env
        .add_document(env.alice_id, &env.alice_space, "Boiler manual", false)
        .await?;
    let first = env.alice_jwt()?;
    let second = alice_with(env, "second-client", "context:read vault:read")?;
    env.tool_ok(&second, "orient", json!({})).await?;
    for (jwt, time) in [
        (&first, ApprovalTime::UntilEnded),
        (&second, ApprovalTime::OneDay),
    ] {
        let edit: &[_] = if jwt == &first { &[document] } else { &[] };
        let asked = ask(env, jwt, &[document], edit).await?;
        alice.answer(&asked, Some(time)).await?;
    }
    let agents = async |id: RecordUuid| {
        let path = format!("/api/content/records/{id}/agents");
        let mut rows = alice.get_json(&path).await?;
        let rows = rows.as_array_mut().context("agents")?;
        rows.sort_by_key(|row| row["name"].to_string());
        anyhow::Ok(rows.clone())
    };
    let levels = |rows: &[Value]| -> Vec<Value> {
        rows.iter()
            .map(|row| json!([row["name"], row["level"], row["approved"]]))
            .collect()
    };
    let rows = agents(document).await?;
    assert_eq!(
        levels(&rows),
        [
            json!(["claude-myctx", "edit", true]),
            json!(["second-client", "read", true])
        ]
    );
    assert!(rows[0]["ends_at"].is_null() && rows[1]["ends_at"].is_string());
    // Nobody asked for the file. The rights of the sign-in decide about ordinary records.
    assert!(agents(alone).await?.is_empty());
    assert_eq!(
        levels(&agents(plain).await?),
        [
            json!(["claude-myctx", "edit", false]),
            json!(["second-client", "read", false])
        ]
    );
    let id = json_str(&rows[0], "id")?;
    let approval = format!("/api/agents/{id}/approvals/{document}");
    let ended = alice.delete_json(&approval, None, StatusCode::OK).await?;
    assert_eq!(ended["ended"], 1);
    assert_eq!(
        levels(&agents(document).await?),
        [json!(["second-client", "read", true])]
    );
    // A stranger does not learn that the record exists. A reader sees only their own assistants.
    let path = format!("/api/content/records/{document}/agents");
    bob.get_status(&path, StatusCode::NOT_FOUND).await?;
    alice
        .share(
            [&document],
            json!({ "member": env.bob_role, "role": "read" }),
        )
        .await?;
    assert_eq!(bob.get_json(&path).await?, json!([]));

    // Only an owner can restore an archived document, so the assistant of a writer can only read it.
    let id = env
        .add_document(env.alice_id, &env.alice_space, "Old notes", false)
        .await?;
    alice
        .share([&id], json!({ "member": env.bob_role, "role": "write" }))
        .await?;
    env.tool_ok(&env.bob_jwt()?, "orient", json!({})).await?;
    let path = format!("/api/content/records/{id}/agents");
    assert_eq!(bob.get_json(&path).await?[0]["level"], "edit");
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    sqlx::query("UPDATE context.records SET archived_at = now() WHERE id = $1::uuid")
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    assert_eq!(bob.get_json(&path).await?[0]["level"], "read");
    Ok(())
}

/// The person sets one level for ordinary documents and files. An assistant asks for what is above it, and an approval
/// ends when the record becomes sensitive.
pub async fn levels_without_asking(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let alice = env.alice_web().await?;
    let document = env
        .add_document(env.alice_id, &env.alice_space, "Boiler manual", false)
        .await?;
    let scan = NewFile {
        space: &env.alice_space,
        filename: "boiler.txt",
        mime_type: "text/plain",
        sensitive: false,
        attach_to: None,
    };
    let file = env.add_file(env.alice_id, scan, b"warranty").await?;
    env.tool_ok(&jwt, "orient", json!({})).await?;
    let path = format!("/api/agents/{}", json_str(&agent(&alice).await?, "id")?);
    let set = async |revision: i32, level: &str| {
        let limits = json!({
            "revision": revision, "selected": false, "level": level,
            "records": [], "circles": []
        });
        alice.put_status(&path, limits, StatusCode::OK).await
    };
    // What the assistant can do with the document and the file: find, read or edit. Search and reading agree.
    let can = async || -> Result<[&str; 2]> {
        let found = env
            .search_records(&jwt, json!({ "query": "boiler" }))
            .await?;
        assert_eq!(json_arr(&found, "records")?.len(), 2, "{found}");
        let edit = ask(env, &jwt, &[], &[document, file]).await?;
        let (text, contents) = tokio::try_join!(
            env.tool_ok(&jwt, "get_record", json!({ "id": document })),
            env.tool_ok(&jwt, "get_record", json!({ "id": file }))
        )?;
        let opened = |id: RecordUuid| if id == document { &text } else { &contents };
        assert_eq!(text["needs_approval"], json!(text.get("text").is_none()));
        assert_eq!(
            contents["needs_approval"],
            json!(contents.get("contents").is_none())
        );
        let level = |id: RecordUuid| {
            let hit = json_arr(&found, "records")?
                .iter()
                .find(|hit| hit["id"] == json!(id))
                .context("hit")?;
            assert_eq!(hit["needs_approval"], opened(id)["needs_approval"], "{hit}");
            Ok::<_, anyhow::Error>(match (status(&edit, id)?, &hit["needs_approval"]) {
                ("approved", _) => "edit",
                (_, Value::Bool(false)) => "read",
                _ => "find",
            })
        };
        Ok([level(document)?, level(file)?])
    };
    // It cannot do more than that, and creates something only with the level Edit.
    let save = async |id: RecordUuid, allowed: bool| {
        let shown = alice
            .get_json(&format!("/api/content/records/{id}"))
            .await?;
        let args = json!({
            "id": id, "expected_revision": shown["revision"], "tags": [shown["revision"].to_string()],
            "reason": "test"
        });
        if allowed {
            env.tool_ok(&jwt, "save_record", args).await
        } else {
            env.tool_err(&jwt, "save_record", args, "APPROVAL_REQUIRED")
                .await
        }
    };
    let create = async || -> Result<[bool; 2]> {
        let note = json!({ "title": "Note", "reason": "test" });
        let file = json!({ "filename": "note.txt", "content_text": "x", "reason": "test" });
        let (note, file) = tokio::try_join!(
            env.call_tool(&jwt, "save_record", note),
            env.call_tool(&jwt, "upload_file", file)
        )?;
        Ok([!note.0, !file.0])
    };
    assert_eq!(can().await?, ["edit", "edit"]);
    // The page of an older version sends two levels, and saves nothing.
    let old = json!({
        "revision": 0, "selected": false, "documents": "find", "files": "edit", "records": [], "circles": []
    });
    alice
        .put_status(&path, old, StatusCode::BAD_REQUEST)
        .await?;
    for (revision, level) in ["find", "edit", "read"].into_iter().enumerate() {
        set(revision.try_into()?, level).await?;
        assert_eq!(can().await?, [level; 2]);
        save(document, level == "edit").await?;
        save(file, level == "edit").await?;
        assert_eq!(create().await?, [level == "edit"; 2]);
        let orient = env.tool_ok(&jwt, "orient", json!({})).await?;
        assert_eq!(orient["level"], level);
    }

    // Below the level Edit it changes no circle, and does not take the person out of one either.
    let bob = env.bob_jwt()?;
    let circle = |action: &str| json!({ "action": action, "circle": "garden", "reason": "test" });
    env.tool_ok(&bob, "manage_circle", circle("create")).await?;
    let mut invite = circle("add_member");
    invite["member"] = json!(env.alice_role);
    invite["role"] = json!("owner");
    let refused = env
        .tool_err(&bob, "manage_circle", invite, "PERSON_REQUIRED")
        .await?;
    env.bob_web().await?.answer_change(&refused, true).await?;
    let mut create = circle("create");
    create["circle"] = json!("orchard");
    let mut role = circle("set_role");
    role["member"] = json!(env.bob_role);
    role["role"] = json!("read");
    for refused in [
        circle("leave"),
        circle("archive"),
        circle("restore"),
        role,
        create,
    ] {
        env.tool_err(&jwt, "manage_circle", refused, "WRITE_ACCESS_DENIED")
            .await?;
    }
    set(3, "edit").await?;
    let refused = env
        .tool_err(&jwt, "manage_circle", circle("leave"), "PERSON_REQUIRED")
        .await?;
    alice.answer_change(&refused, true).await?;
    set(4, "find").await?;

    // The question still holds the document from when it was needed.
    let asked = ask(env, &jwt, &[document, file], &[]).await?;
    assert_eq!(status(&asked, document)?, "pending");
    alice.answer(&asked, Some(ApprovalTime::UntilEnded)).await?;
    let approvals = format!("{path}/approvals");
    assert_eq!(alice.get_json(&approvals).await?["total"], 2);
    alice.set_sensitive(&file.to_string(), true).await?;
    assert_eq!(alice.get_json(&approvals).await?["total"], 1);
    let asked = ask(env, &jwt, &[file], &[]).await?;
    assert_eq!(status(&asked, file)?, "pending");
    alice.set_sensitive(&document.to_string(), true).await?;
    assert_eq!(alice.get_json(&approvals).await?["total"], 0);
    assert_eq!(can().await?, ["find", "find"]);

    // An approval to edit is not enough to ask to delete it.
    let radio = env
        .add_document(env.alice_id, &env.alice_space, "Radio", false)
        .await?;
    let asked = ask(env, &jwt, &[], &[radio]).await?;
    alice.answer(&asked, Some(ApprovalTime::UntilEnded)).await?;
    let delete = json!({ "action": "delete", "ids": [radio], "reason": "test" });
    for (revision, level) in [(5, "read"), (6, "find")] {
        set(revision, level).await?;
        let asked = ask(env, &jwt, &[], &[radio]).await?;
        assert_eq!(status(&asked, radio)?, "approved");
        env.tool_err(&jwt, "manage_record", delete.clone(), "WRITE_ACCESS_DENIED")
            .await?;
    }
    let sql = "SELECT count(*) FROM context.action_requests WHERE action ->> 'do' = 'delete'";
    let asked: i64 = sqlx::query_scalar(sql)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(asked, 0);
    Ok(())
}

/// Below the level Edit, an approval lets the assistant edit a record: change its text, replace a file, link, unlink and
/// go back to an earlier version. Every other change is refused, not asked, also with the approval.
pub async fn editing_below_its_level(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    env.tool_ok(&jwt, "orient", json!({})).await?;
    for level in ["find", "read"] {
        let document = env
            .add_document(env.alice_id, &env.alice_space, "Boiler", false)
            .await?;
        let add = async |filename: &str| {
            let file = NewFile {
                space: &env.alice_space,
                filename,
                mime_type: "text/plain",
                sensitive: false,
                attach_to: None,
            };
            env.add_file(env.alice_id, file, filename.as_bytes()).await
        };
        let (file, other, attached) = (
            add("warranty.txt").await?,
            add("receipt.txt").await?,
            add("manual.txt").await?,
        );
        let revision = async |id: RecordUuid| {
            let shown = alice
                .get_json(&format!("/api/content/records/{id}"))
                .await?;
            anyhow::Ok(shown["revision"].clone())
        };
        // Two versions of each, so that there is an earlier one.
        for id in [document, file] {
            set_level(&alice, "edit").await?;
            let call = if id == file {
                let args = json!({
                    "replace_file_id": file, "expected_revision": 1, "filename": "warranty.txt",
                    "content_text": "two years", "reason": "test"
                });
                ("upload_file", args)
            } else {
                let args =
                    json!({ "id": id, "expected_revision": 1, "text": "Second", "reason": "test" });
                ("save_record", args)
            };
            env.tool_ok(&jwt, call.0, call.1).await?;
        }
        set_level(&alice, level).await?;

        // Each call in turn, because the next one needs the new revision.
        let edits = async |code: Option<&str>| -> Result<()> {
            let link = |action: &str, to: RecordUuid| {
                json!({
                    "action": action, "from_id": document, "to_id": to, "relation": "attachment", "reason": "test"
                })
            };
            for step in 0..6 {
                let (tool, args) = match step {
                    0 => (
                        "save_record",
                        json!({ "id": document, "expected_revision": revision(document).await?, "text": "Third", "reason": "test" }),
                    ),
                    1 => (
                        "upload_file",
                        json!({
                            "replace_file_id": file, "expected_revision": revision(file).await?,
                            "filename": "warranty.txt", "content_text": "three years", "reason": "test"
                        }),
                    ),
                    2 => ("manage_record_links", link("link", other)),
                    3 => ("manage_record_links", link("unlink", attached)),
                    _ => {
                        let id = if step == 4 { document } else { file };
                        let args = json!({
                            "action": "restore_version", "id": id, "expected_revision": revision(id).await?,
                            "version": 1, "reason": "test"
                        });
                        ("manage_record", args)
                    }
                };
                match code {
                    Some(code) => env.tool_err(&jwt, tool, args, code).await?,
                    None => env.tool_ok(&jwt, tool, args).await?,
                };
            }
            Ok(())
        };
        let refused = async || -> Result<()> {
            let share = json!({
                "action": "share", "ids": [document], "member": env.bob_role, "role": "read", "reason": "test"
            });
            env.tool_err(&jwt, "manage_record_access", share, "WRITE_ACCESS_DENIED")
                .await?;
            let upload = json!({
                "document_id": document, "filename": "new.txt", "content_text": "x", "reason": "test"
            });
            env.tool_err(&jwt, "upload_file", upload, "WRITE_ACCESS_DENIED")
                .await?;
            for action in ["archive", "mark_sensitive", "move"] {
                let mut change =
                    json!({ "action": action, "ids": [document, file], "reason": "test" });
                let tool = if action == "move" {
                    change["space"] = json!("family");
                    "manage_record_access"
                } else {
                    "manage_record"
                };
                env.tool_err(&jwt, tool, change, "WRITE_ACCESS_DENIED")
                    .await?;
            }
            Ok(())
        };
        let files = async || -> Result<Vec<Value>> {
            let shown = alice
                .get_json(&format!("/api/content/records/{document}"))
                .await?;
            Ok(json_arr(&shown, "files")?
                .iter()
                .map(|file| file["id"].clone())
                .collect())
        };
        // One file to detach, and another one to attach.
        let attach = json!({ "to_id": attached, "relation": "attachment" });
        alice
            .post_json(
                &format!("/api/content/records/{document}/links"),
                attach,
                StatusCode::OK,
            )
            .await?;
        edits(Some("APPROVAL_REQUIRED")).await?;
        refused().await?;
        assert_eq!(files().await?, [json!(attached)]);
        let asked = ask(env, &jwt, &[], &[document, file]).await?;
        assert_eq!(status(&asked, document)?, "pending");
        alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
        refused().await?;
        edits(None).await?;
        assert_eq!(alice.get_json("/api/questions").await?, json!([]));
        let shown = alice
            .get_json(&format!("/api/content/records/{document}"))
            .await?;
        assert_ne!(shown["text"], "Third");
        assert_eq!(files().await?, [json!(other)]);

        // It can still ask for a higher level.
        let more = json!({ "level": "edit", "reason": "test" });
        let asked = env
            .tool_err(&jwt, "manage_assistant", more, "PERSON_REQUIRED")
            .await?;
        alice.answer_change(&asked, true).await?;
        let now = env.tool_ok(&jwt, "orient", json!({})).await?;
        assert_eq!(now["level"], "edit");
    }
    Ok(())
}

/// Every assistant gets the addresses of the pages. With only `vault:read` it learns nothing else but its level.
pub async fn pages_for_the_person(env: &TestServer) -> Result<()> {
    let (alice, bob) = (env.alice_web().await?, env.bob_jwt()?);
    let Records {
        document, alone, ..
    } = sensitive_records(env).await?;
    // By default a sign-in needs `context:read`. This server also takes one for files, and has no connected accounts.
    let mut config = (*env.config).clone();
    config.auth.external_as.required_scopes = vec![ExternalScope::try_new("vault:read")?];
    let config = Arc::new(config);
    let files = alice_with(env, "files", "vault:read")?;
    let orient = async || {
        env.tool_on_replica(config.clone(), &files, "orient", json!({}))
            .await
    };
    let first = orient().await?;
    let mut pages = first["console_pages"].clone();
    assert_eq!(pages["trash"], env.url("/?tab=trash"));
    assert_eq!(first, json!({ "level": "edit", "console_pages": pages }));

    // It does not learn that there is a selection now.
    let path = format!("/api/agents/{}", json_str(&agent(&alice).await?, "id")?);
    let limits = json!({
        "revision": 0, "selected": true, "level": "find", "records": [document], "circles": []
    });
    alice.put_status(&path, limits, StatusCode::OK).await?;
    assert_eq!(
        orient().await?,
        json!({ "level": "find", "console_pages": pages })
    );
    let unidentified = alice_with(env, "", "context:read")?;
    let found = env.tool_ok(&unidentified, "orient", json!({})).await?;
    pages["connected_accounts"] = json!(env.url("/?tab=connected-accounts"));
    assert_eq!(found["console_pages"], pages);

    // It reads a file, but does not learn who has access to it. It gets the address of the log like others.
    let limits = json!({
        "revision": 1, "selected": false, "level": "edit", "records": [], "circles": []
    });
    alice.put_status(&path, limits, StatusCode::OK).await?;
    let scan = NewFile {
        space: &env.alice_space,
        filename: "scan.txt",
        mime_type: "text/plain",
        sensitive: false,
        attach_to: Some(document.into_uuid()),
    };
    let scan = env.add_file(env.alice_id, scan, b"Seat 7").await?;
    let circle = json!({ "name": "travel-files" });
    alice
        .post_json("/api/circles", circle, StatusCode::CREATED)
        .await?;
    for id in [scan, alone] {
        for with in [
            json!({ "member": env.bob_role, "role": "read" }),
            json!({ "circle": "travel-files", "role": "read" }),
        ] {
            alice.share([id], with).await?;
        }
        let link = json!({ "to_id": id, "relation": "related" });
        let path = format!("/api/content/records/{document}/links");
        alice.post_json(&path, link, StatusCode::OK).await?;
    }
    let link = json!({ "to_id": alone, "relation": "related" });
    let path = format!("/api/content/records/{scan}/links");
    alice.post_json(&path, link, StatusCode::OK).await?;
    let get = async |args: Value| {
        env.tool_on_replica(config.clone(), &files, "get_record", args)
            .await
    };
    let read = get(json!({ "id": scan })).await?;
    assert_eq!(read["text"], "Seat 7");
    assert!(read.get("log_url").is_none(), "{read}");
    let withheld = get(json!({ "id": alone })).await?;
    assert_eq!(withheld["needs_approval"], true);
    [&read, &withheld].into_iter().for_each(|answer| {
        ["members", "circles", "links"]
            .into_iter()
            .for_each(|key| assert!(answer.get(key).is_none(), "{key} in {answer}"));
    });
    assert!(json_str(&withheld, "log_url")?.contains(&alone.to_string()));
    let hidden = get(json!({ "id": document })).await?;
    assert_eq!(hidden["error"]["code"], "NOT_FOUND");
    let key = json!({ "space": env.alice_space, "external_key": "trip" });
    assert_eq!(get(key).await?["error"]["code"], "INSUFFICIENT_SCOPE");

    // The owner gets the address of the log without an approval.
    let ordinary = env
        .add_document(env.alice_id, &env.alice_space, "Trip", false)
        .await?;
    let jwt = env.alice_jwt()?;
    let get = async |jwt: &str, id| env.tool_ok(jwt, "get_record", json!({ "id": id })).await;
    for (kind, id) in [("document", document), ("file", alone)] {
        let read = get(&jwt, id).await?;
        assert_eq!(read["needs_approval"], true, "{read}");
        let log = env.url(&format!("/?{kind}={id}&view=access"));
        assert_eq!(read["log_url"], log, "{read}");
    }
    let read = get(&jwt, ordinary).await?;
    assert!(read.get("log_url").is_none(), "{read}");

    // Somebody who only reads it cannot see the log, so they get no address.
    let share = json!({
        "action": "share", "ids": [ordinary], "member": env.bob_role, "role": "read", "reason": "test"
    });
    env.tool_ok(&jwt, "manage_record_access", share).await?;
    alice.set_sensitive(&ordinary.to_string(), true).await?;
    assert!(get(&jwt, ordinary).await?["log_url"].is_string());
    let read = get(&bob, ordinary).await?;
    assert_eq!(read["sensitive"], true, "{read}");
    assert!(read.get("log_url").is_none(), "{read}");
    Ok(())
}

/// The log has one entry for each call, also for a click and an upload link, and none for the person.
pub async fn what_assistants_did(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let trip = env
        .add_document(env.alice_id, &env.alice_space, "Trip", false)
        .await?;
    let bill = env
        .add_document(env.alice_id, &env.alice_space, "Bill", false)
        .await?;
    let share = json!({
        "action": "share", "ids": [trip, bill], "member": env.bob_role, "role": "read", "reason": "He asked"
    });
    env.tool_ok(&jwt, "manage_record_access", share).await?;
    let delete = json!({ "action": "delete", "ids": [bill], "reason": "It is paid" });
    let refused = env
        .tool_err(&jwt, "manage_record", delete, "PERSON_REQUIRED")
        .await?;
    alice.answer_change(&refused, true).await?;
    let link = json!({ "document_id": trip, "reason": "The ticket" });
    let link = env.tool_ok(&jwt, "create_upload_link", link).await?;
    let added = env
        .http
        .put(json_str(&link, "raw_upload_url")?)
        .header("x-filename", "ticket.pdf")
        .body("%PDF-1.4 ticket")
        .send()
        .await?;
    assert!(added.status().is_success(), "{}", added.text().await?);

    let actions = "/api/actions";
    let list = async |query: &str| -> Result<Vec<String>> {
        let page = alice.get_json(&format!("{actions}{query}")).await?;
        let actions = page["actions"].as_array().context("a list")?;
        Ok(actions
            .iter()
            .map(|action| {
                let titles: Vec<_> = action["records"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|record| format!("{} in trash {}", record["title"], record["in_trash"]))
                    .collect();
                let effects = &action["effects"];
                let link = json!([effects[0]["relation"], effects[0]["other"]["title"]]);
                format!(
                    "{} {} {} {} {} {link}",
                    action["action"],
                    titles.join("+"),
                    action["member"],
                    action["to"],
                    action["allowed"]
                )
            })
            .collect())
    };
    let shared = format!(
        r#""share" "Trip" in trash false+"Bill" in trash true "{}" "read" false [null,null]"#,
        env.bob_role
    );
    let all = [
        format!(
            r#""create" "ticket.pdf" in trash false null "{}" false ["attachment","ticket.pdf"]"#,
            env.alice_space
        ),
        r#""delete" "Bill" in trash true null null true [null,null]"#.to_owned(),
        shared.clone(),
    ];
    assert_eq!(list("").await?, all);
    assert_eq!(list("?access_only=1").await?, [shared]);
    let first = alice.get_json(actions).await?["actions"][0].clone();
    let agent = json_str(&first["assistant"], "id")?;
    assert_eq!(list(&format!("?assistant={agent}")).await?, all);
    let other = "b".repeat(64);
    assert!(list(&format!("?assistant={other}")).await?.is_empty());
    let nothing = json!({ "actions": [], "next_cursor": null });
    assert_eq!(env.bob_web().await?.get_json(actions).await?, nothing);
    // The assistant itself has no way to the list.
    let own = env.http.get(env.url(actions)).bearer_auth(&jwt);
    assert_eq!(own.send().await?.status(), StatusCode::UNAUTHORIZED);
    alice
        .get_status("/api/actions?cursor=x", StatusCode::BAD_REQUEST)
        .await?;

    // What one call archived comes back with the revisions of the list, but only as long as nobody changed it.
    let bus = env
        .add_document(env.alice_id, &env.alice_space, "Bus", false)
        .await?;
    let archive = json!({ "action": "archive", "ids": [trip, bus], "reason": "Done" });
    env.tool_ok(&jwt, "manage_record", archive).await?;
    let revisions = async || -> Result<Value> {
        let page = alice.get_json(actions).await?;
        let records = page["actions"][0]["records"]
            .as_array()
            .context("records")?;
        Ok(records
            .iter()
            .filter(|record| !record["restore_revision"].is_null())
            .map(|record| {
                Ok((
                    json_str(record, "id")?.to_owned(),
                    record["restore_revision"].clone(),
                ))
            })
            .collect::<Result<serde_json::Map<_, _>>>()?
            .into())
    };
    let shown = revisions().await?;
    assert_eq!(shown.as_object().map(serde_json::Map::len), Some(2));
    let old = json!({ "ids": [trip, bus], "expected_revisions": shown });
    let post = async |action: &str, body: &Value, status| {
        let path = format!("/api/content/records/{action}");
        alice.post_json(&path, body.clone(), status).await
    };
    let (trip_id, bus_id) = (trip.to_string(), bus.to_string());
    let only_bus = json!({ "ids": [bus], "expected_revisions": { &bus_id: shown[&bus_id] } });
    let back = post("restore", &only_bus, StatusCode::OK).await?;
    let revision = &back["records"][0]["revision"];
    let again = json!({ "ids": [bus], "expected_revisions": { &bus_id: revision } });
    let again = post("archive", &again, StatusCode::OK).await?;
    let only_trip = json!({ &trip_id: shown[&trip_id] });
    assert_eq!(revisions().await?, only_trip);
    post("restore", &old, StatusCode::CONFLICT).await?;
    assert_eq!(revisions().await?, only_trip);
    let revision = &again["records"][0]["revision"];
    let new = json!({ &trip_id: shown[&trip_id], &bus_id: revision });
    let new = json!({ "ids": [trip, bus], "expected_revisions": new });
    post("restore", &new, StatusCode::OK).await?;
    assert_eq!(revisions().await?, json!({}));

    // Pages of 50 calls. Each entry gets a call of its own.
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    tx.execute("RESET ROLE").await?;
    sqlx::query(
        "INSERT INTO context.audit_log (table_name, action, record_id, space, changed_by, changed_fields, agent_id, call_id, call_action, allowed)
         SELECT 'context.records', 'UPDATE', $1, $2, $3, '{title}', $4, uuidv7(), 'update', false FROM generate_series(1, 50)",
    )
    .bind(trip.as_uuid())
    .bind(&env.alice_space)
    .bind(env.alice_id.as_uuid())
    .bind(agent)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let page = alice.get_json(actions).await?;
    assert_eq!(page["actions"].as_array().map(Vec::len), Some(50));
    let next = json_str(&page, "next_cursor")?;
    assert_eq!(page["actions"][49]["id"], next);
    let last = alice.get_json(&format!("{actions}?cursor={next}")).await?;
    let earlier = list(&format!("?cursor={next}")).await?;
    assert_eq!(earlier.len(), 4);
    assert_eq!(earlier[1..], all);
    assert_eq!(last["next_cursor"], Value::Null);
    Ok(())
}

/// With a selection, the assistant works on what is in it, and nothing else gets in.
pub async fn working_on_a_selection(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let add = async |title: &str| {
        env.add_document(env.alice_id, &env.alice_space, title, false)
            .await
    };
    let (document, second, hidden) = (add("Trip").await?, add("Hotel").await?, add("Diary").await?);
    env.tool_ok(&jwt, "orient", json!({})).await?;
    let path = format!("/api/agents/{}", json_str(&agent(&alice).await?, "id")?);
    let limits = json!({
        "revision": 0, "selected": true, "level": "edit", "records": [document, second], "circles": []
    });
    alice.put_status(&path, limits, StatusCode::OK).await?;
    let selected = async || -> Result<Vec<Value>> {
        let agent = agent(&alice).await?;
        let mut records = json_arr(&agent, "records")?.clone();
        records.sort_by_key(Value::to_string);
        Ok(records)
    };
    let sorted = |ids: &[RecordUuid]| {
        let mut ids: Vec<_> = ids.iter().map(|id| json!(id)).collect();
        ids.sort_by_key(Value::to_string);
        ids
    };

    // It reads, edits and links, and a new file of a document in it joins.
    let read = env
        .tool_ok(&jwt, "get_record", json!({ "id": document }))
        .await?;
    assert_eq!(read["needs_approval"], false, "{read}");
    let edit =
        json!({ "id": document, "expected_revision": 1, "text": "By train", "reason": "test" });
    env.tool_ok(&jwt, "save_record", edit).await?;
    let link = |to: RecordUuid| {
        json!({
            "action": "link", "from_id": document, "to_id": to, "relation": "related_to", "reason": "test"
        })
    };
    env.tool_ok(&jwt, "manage_record_links", link(second))
        .await?;
    let ticket = json!({
        "document_id": document, "filename": "ticket.txt", "content_text": "seat 7", "reason": "test"
    });
    let ticket = env.tool_ok(&jwt, "upload_file", ticket).await?;
    let ticket: RecordUuid = json_str(&ticket, "id")?.parse()?;
    assert_eq!(selected().await?, sorted(&[document, second, ticket]));
    env.tool_ok(&jwt, "get_record", json!({ "id": ticket }))
        .await?;

    // Only the level changes, so the file that joined stays selected.
    let level = json!({ "revision": 1, "selected": true, "level": "edit" });
    alice.put_status(&path, level, StatusCode::OK).await?;
    assert_eq!(selected().await?, sorted(&[document, second, ticket]));

    // Linking neither finds nor adds what is outside.
    env.tool_err(&jwt, "manage_record_links", link(hidden), "NOT_FOUND")
        .await?;
    let mut back = link(document);
    back["from_id"] = json!(hidden);
    env.tool_err(&jwt, "manage_record_links", back, "NOT_FOUND")
        .await?;
    // Also if the person links it.
    let by_hand = json!({ "to_id": hidden, "relation": "related_to" });
    alice
        .post_json(
            &format!("/api/content/records/{document}/links"),
            by_hand,
            StatusCode::OK,
        )
        .await?;
    env.tool_err(&jwt, "get_record", json!({ "id": hidden }), "NOT_FOUND")
        .await?;
    assert_eq!(selected().await?, sorted(&[document, second, ticket]));

    let change =
        |action: &str| json!({ "action": action, "ids": [document, ticket], "reason": "test" });
    for action in ["archive", "restore", "mark_sensitive"] {
        env.tool_ok(&jwt, "manage_record", change(action)).await?;
    }

    let mut moving = change("move");
    moving["space"] = json!("family");
    for (tool, args) in [
        ("save_record", json!({ "title": "New", "reason": "test" })),
        (
            "upload_file",
            json!({ "filename": "new.txt", "content_text": "x", "reason": "test" }),
        ),
        ("manage_record_access", moving),
        (
            "manage_record_access",
            json!({ "action": "share", "ids": [second], "member": env.bob_role, "role": "read", "reason": "test" }),
        ),
        (
            "manage_circle",
            json!({ "action": "create", "circle": "garden", "reason": "test" }),
        ),
        (
            "manage_circle",
            json!({ "action": "leave", "circle": "family", "reason": "test" }),
        ),
        ("search", json!({ "in": ["mail"], "query": "train" })),
    ] {
        env.tool_err(&jwt, tool, args, "WRITE_ACCESS_DENIED")
            .await?;
    }
    assert_eq!(alice.get_json("/api/questions").await?, json!([]));

    // What is left are clicks for its own records and its own rights.
    let asked = env
        .tool_err(
            &jwt,
            "manage_record",
            change("mark_ordinary"),
            "PERSON_REQUIRED",
        )
        .await?;
    alice.answer_change(&asked, true).await?;
    let mut outside = change("mark_ordinary");
    outside["ids"] = json!([hidden]);
    env.tool_err(&jwt, "manage_record", outside, "NOT_FOUND")
        .await?;
    let delete = |id: RecordUuid| json!({ "action": "delete", "ids": [id], "reason": "test" });
    env.tool_err(&jwt, "manage_record", delete(hidden), "NOT_FOUND")
        .await?;
    assert_eq!(alice.get_json("/api/questions").await?, json!([]));
    env.tool_err(&jwt, "manage_record", delete(second), "PERSON_REQUIRED")
        .await?;
    let mut all = json!({ "selected_only": false, "level": "read", "reason": "test" });
    let read = env
        .tool_err(&jwt, "manage_assistant", all.clone(), "PERSON_REQUIRED")
        .await?;
    let read = alice
        .get_json(&question_path(&read["error"]["details"])?)
        .await?;
    assert_eq!(
        read["change"]["effects"],
        json!([
            "It is no longer limited to a selection, and finds everything you can.",
            "It can find and read ordinary documents and files.",
            "The settings of your connected accounts count again: it can use each account that is set to Allow for it."
        ])
    );
    all["level"] = json!("edit");
    let asked = env
        .tool_err(&jwt, "manage_assistant", all, "PERSON_REQUIRED")
        .await?;
    let change = alice.answer_change(&asked, true).await?;
    assert_eq!(
        change["effects"][2],
        "It can also create and share records, as far as its sign-in allows."
    );
    env.tool_ok(&jwt, "get_record", json!({ "id": hidden }))
        .await?;
    Ok(())
}

/// The sign-in limits what an assistant can ask for, for each kind of record. One question holds 20 records.
pub async fn asking_needs_a_scope(env: &TestServer) -> Result<()> {
    let Records {
        document, alone, ..
    } = sensitive_records(env).await?;
    type Missing = [&'static [&'static str]; 2];
    // The scopes of the sign-in, and those that it misses to read and to edit the document and the file.
    let (document_edit, file_edit) = (["context:write"].as_slice(), ["vault:write"].as_slice());
    let expected: [(_, Missing, Missing); 4] = [
        (
            "context:read",
            [&[], &["vault:read"]],
            [document_edit, &["vault:read", "vault:write"]],
        ),
        (
            "context:read vault:read",
            [&[], &[]],
            [document_edit, file_edit],
        ),
        (
            "context:read vault:read vault:write",
            [&[], &[]],
            [document_edit, &[]],
        ),
        (
            "context:read context:write",
            [&[], &["vault:read"]],
            [&[], &["vault:read", "vault:write"]],
        ),
    ];
    for (scopes, read, edit) in expected {
        let jwt = alice_with(env, &scopes.replace([' ', ':'], "-"), scopes)?;
        for (key, missing) in [("read_ids", read), ("edit_ids", edit)] {
            for (id, missing) in [document, alone].into_iter().zip(missing) {
                let args = json!({ key: [id], "reason": "test" });
                if missing.is_empty() {
                    let asked = env.tool_ok(&jwt, "create_approval_link", args).await?;
                    assert_eq!(status(&asked, id)?, "pending", "{scopes} {key}");
                } else {
                    let refused = env
                        .tool_err(&jwt, "create_approval_link", args, "INSUFFICIENT_SCOPE")
                        .await?;
                    let scopes = &refused["error"]["details"]["required_scopes"];
                    assert_eq!(*scopes, json!(missing), "{refused}");
                }
            }
        }
    }
    // The question about the others is taken back with the error, so the person gets one question in the end.
    let jwt = alice_with(env, "partly", "context:read")?;
    let questions = "SELECT count(DISTINCT question_id) FROM context.record_grants";
    let before: i64 = sqlx::query_scalar(questions)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    let args = json!({ "read_ids": [document, alone], "reason": "test" });
    env.tool_err(&jwt, "create_approval_link", args, "INSUFFICIENT_SCOPE")
        .await?;
    let after: i64 = sqlx::query_scalar(questions)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(before, after);
    // More scopes cannot help Bob to edit what he may only read.
    let shared = json!({ "member": env.bob_role, "role": "read" });
    env.alice_web().await?.share([&document], shared).await?;
    let bob = env.mint_jwt_with_scopes("rauthy-sub-bob", "context:read")?;
    let asked = ask(env, &bob, &[], &[document]).await?;
    assert_eq!(status(&asked, document)?, "not_allowed");
    let jwt = env.alice_jwt()?;
    let ids = |count: usize| {
        std::iter::repeat_with(RecordUuid::now_v7)
            .take(count)
            .collect::<Vec<_>>()
    };
    for count in [0, 21] {
        let args = json!({ "read_ids": ids(count), "reason": "test" });
        let refused = env
            .tool_err(&jwt, "create_approval_link", args, "INVALID_INPUT")
            .await?;
        let says = json_str(&refused["error"], "message")?;
        assert!(says.ends_with(&format!("not {count}.")), "{says}");
    }
    let asked = ask(env, &jwt, &ids(10), &ids(10)).await?;
    assert_eq!(json_arr(&asked, "records")?.len(), 20);
    Ok(())
}

/// A record that the person cannot see looks like one that does not exist, and an approval goes with the access.
pub async fn approvals_need_access(env: &TestServer) -> Result<()> {
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    let bob_jwt = env.bob_jwt()?;
    let Records {
        document, alone, ..
    } = sensitive_records(env).await?;
    let asked = ask(env, &bob_jwt, &[document, alone, RecordUuid::now_v7()], &[]).await?;
    assert!(asked.get("approval_url").is_none(), "{asked}");
    json_arr(&asked, "records")?.iter().for_each(|row| {
        assert_eq!(row["status"], "not_found");
        assert!(row.get("ends_at").is_none());
    });
    for id in [document, alone] {
        alice
            .share([&id], json!({ "member": env.bob_role, "role": "read" }))
            .await?;
    }
    // Bob can only read, so his assistant cannot ask for more.
    let asked = ask(env, &bob_jwt, &[], &[document, alone]).await?;
    assert_eq!(status(&asked, document)?, "not_allowed");
    assert_eq!(status(&asked, alone)?, "not_allowed");
    let asked = ask(env, &bob_jwt, &[document, alone], &[]).await?;
    let question = bob.get_json(&question_path(&asked)?).await?;
    assert_eq!(question["records"][0]["most"], "read");
    let access = &question["records"][0]["access"];
    assert!(
        access.to_string().contains(env.alice_role.as_str()),
        "{access}"
    );
    bob.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    let approvals = format!(
        "/api/agents/{}/approvals",
        json_str(&agent(&bob).await?, "id")?
    );
    assert_eq!(bob.get_json(&approvals).await?["total"], 2);
    let bobs = json!({ "member": env.bob_role });
    alice.unshare([document], bobs).await?;
    let asked = ask(env, &bob_jwt, &[document, alone], &[]).await?;
    assert_eq!(status(&asked, document)?, "not_found");
    assert_eq!(status(&asked, alone)?, "approved");
    let revision = alice
        .get_json(&format!("/api/content/records/{alone}"))
        .await?["revision"]
        .clone();
    alice.delete(shown([(alone, revision)], json!({}))).await?;
    assert_eq!(bob.get_json(&approvals).await?["total"], 0);
    let asked = ask(env, &bob_jwt, &[alone], &[]).await?;
    assert_eq!(status(&asked, alone)?, "not_found");
    Ok(())
}

/// An approval opens a sensitive document and file for this assistant, and nobody else's.
pub async fn approved_records_open(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let alice = env.alice_web().await?;
    let records = sensitive_records(env).await?;
    let document = json!({ "id": records.document });
    let file = json!({ "id": records.alone, "file_as": "download" });
    let withheld = env.tool_ok(&jwt, "get_record", document.clone()).await?;
    assert_eq!(withheld["needs_approval"], true);
    assert_eq!(withheld["title"], "Bank login");
    ["text", "text_total_chars", "version"]
        .into_iter()
        .for_each(|key| {
            assert!(withheld.get(key).is_none(), "{key} in {withheld}");
        });
    let withheld = env.tool_ok(&jwt, "get_record", file.clone()).await?;
    assert_eq!(withheld["needs_approval"], true);
    [
        "contents",
        "version",
        "text",
        "text_of",
        "download_url",
        "raw_download_url",
        "raw_download_header",
    ]
    .into_iter()
    .for_each(|key| {
        assert!(withheld.get(key).is_none(), "{key} in {withheld}");
    });
    let photo = NewFile {
        space: &env.alice_space,
        filename: "photo.png",
        mime_type: "image/png",
        sensitive: true,
        attach_to: None,
    };
    let photo = env.add_file(env.alice_id, photo, TINY_PNG).await?;
    let picture = async || {
        let args = json!({ "id": photo, "file_as": "image" });
        let (_, shown, raw) = env.call_tool(&jwt, "get_record", args).await?;
        let blocks: Vec<Value> = json_arr(&raw, "content")?
            .iter()
            .map(|block| block["type"].clone())
            .collect();
        anyhow::Ok((shown, blocks))
    };
    let withheld_picture = async || -> Result<()> {
        let (withheld, blocks) = picture().await?;
        assert_eq!(withheld["needs_approval"], true, "{withheld}");
        assert!(withheld.get("contents").is_none(), "{withheld}");
        assert!(withheld.get("image_skipped_reason").is_none(), "{withheld}");
        assert_eq!(blocks, ["text"]);
        Ok(())
    };
    withheld_picture().await?;
    let read_times = async |id: RecordUuid| -> Result<usize> {
        let reads = format!("/api/content/records/{id}/reads");
        let reads = alice.get_json(&reads).await?;
        Ok(reads.as_array().context("reads")?.len())
    };
    assert_eq!(read_times(records.alone).await?, 0);
    assert_eq!(read_times(photo).await?, 0);
    let asked = ask(env, &jwt, &[records.document, records.alone, photo], &[]).await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    let opened = env.tool_ok(&jwt, "get_record", document.clone()).await?;
    assert_eq!(opened["needs_approval"], false);
    assert_eq!(opened["text"], "Bank login");
    let mut page = document.clone();
    page["version"] = json!(1);
    page["text_offset"] = json!(5);
    let page = env.tool_ok(&jwt, "get_record", page).await?;
    assert_eq!(page["text"], "login");
    assert_eq!(page["text_total_chars"], 10);
    assert_eq!(page["is_historical"], true);
    let mut missing = document.clone();
    missing["version"] = json!(9);
    env.tool_err(&jwt, "get_record", missing, "NOT_FOUND")
        .await?;
    // Check before the transfer, which would count as the same read.
    let description = json!({ "id": records.alone, "text_of": "description" });
    let opened = env.tool_ok(&jwt, "get_record", description).await?;
    assert_eq!(opened["text_of"], "description");
    assert_eq!(opened["text"], "");
    assert_eq!(read_times(records.alone).await?, 1);
    let opened = env.tool_ok(&jwt, "get_record", file).await?;
    assert_eq!(opened["contents"]["mime_type"], "text/plain");
    assert!(opened["raw_download_header"].is_string(), "{opened}");
    assert_eq!(read_times(records.alone).await?, 1);
    assert_eq!(picture().await?.1, ["text", "image"]);
    assert_eq!(read_times(photo).await?, 1);
    let reads = format!("/api/content/records/{}/reads", records.document);
    let reads = alice.get_json(&reads).await?;
    assert_eq!(reads.as_array().map(Vec::len), Some(2), "{reads}");
    assert!(reads[0]["reader"]["agent"].is_string(), "{reads}");
    // After the person ended the approvals, nothing opens and nothing is logged.
    let agent = agent(&alice).await?;
    let ended = format!("/api/agents/{}/approvals", json_str(&agent, "id")?);
    alice.delete_json(&ended, None, StatusCode::OK).await?;
    let file = json!({ "id": records.alone, "file_as": "download" });
    for args in [document, file] {
        let withheld = env.tool_ok(&jwt, "get_record", args).await?;
        assert_eq!(withheld["needs_approval"], true, "{withheld}");
        ["text", "contents", "version", "raw_download_url"]
            .into_iter()
            .for_each(|key| {
                assert!(withheld.get(key).is_none(), "{key} in {withheld}");
            });
    }
    assert_eq!(read_times(records.document).await?, 2);
    assert_eq!(read_times(records.alone).await?, 1);
    withheld_picture().await?;
    assert_eq!(read_times(photo).await?, 1);
    // Asked for as a file, a document does not open, so nobody read it.
    let third = env
        .add_document(env.alice_id, &env.alice_space, "Tax login", true)
        .await?;
    let asked = ask(env, &jwt, &[third], &[]).await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    for file_as in ["image", "download"] {
        let args = json!({ "id": third, "file_as": file_as });
        env.tool_err(&jwt, "get_record", args, "INVALID_INPUT")
            .await?;
    }
    assert_eq!(read_times(third).await?, 0);
    // The approval is still in force for the first assistant only.
    let other = alice_with(env, "second-client", FULL_MCP_SCOPES)?;
    let args = json!({ "id": third });
    let withheld = env.tool_ok(&other, "get_record", args.clone()).await?;
    assert_eq!(withheld["needs_approval"], true);
    assert!(withheld.get("text").is_none(), "{withheld}");
    assert_eq!(read_times(third).await?, 0);
    let opened = env.tool_ok(&jwt, "get_record", args).await?;
    assert_eq!(opened["text"], "Tax login");
    assert_eq!(read_times(third).await?, 1);
    Ok(())
}

/// Each person names, limits and forgets only their own assistants.
pub async fn agent_names_and_limits(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    let document = env
        .add_document(env.alice_id, &env.alice_space, "Boiler manual", false)
        .await?;
    let scan = NewFile {
        space: &env.alice_space,
        filename: "boiler.txt",
        mime_type: "text/plain",
        sensitive: false,
        attach_to: Some(document.into_uuid()),
    };
    let file = env.add_file(env.alice_id, scan, b"warranty").await?;
    let open = json!({ "id": file });
    let search = async || -> Result<Vec<Value>> {
        let args = json!({ "query": "boiler" });
        let found = env.search_records(&jwt, args).await?;
        Ok(json_arr(&found, "records")?.clone())
    };
    assert_eq!(search().await?.len(), 2);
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
            "revision": revision, "selected": selected, "level": "edit",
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
    env.tool_err(&jwt, "get_record", open.clone(), "NOT_FOUND")
        .await?;
    assert_eq!(
        alice.get_json(&path).await?["records"][0]["id"],
        json!(document)
    );
    assert_eq!(search().await?[0]["id"], json!(document));
    let limited = env.tool_ok(&jwt, "orient", json!({})).await?;
    assert_eq!(limited["selected_only"], true);
    env.tool_err(
        &jwt,
        "manage_record_access",
        json!({
            "action": "move", "ids": [document], "space": "family",
            "reason": "limited agent cannot change sharing"
        }),
        "WRITE_ACCESS_DENIED",
    )
    .await?;
    let both = limits(2, true, json!([document, file]), json!([]));
    alice.put_status(&path, both, StatusCode::OK).await?;
    assert_eq!(
        env.tool_ok(&jwt, "get_record", open).await?["title"],
        "boiler.txt"
    );
    let picker = alice
        .get_json(&format!("{path}?q=boiler&edit=true"))
        .await?;
    assert_eq!(json_arr(&picker, "records")?.len(), 2);
    let family = limits(3, true, json!([]), json!(["family"]));
    alice.put_status(&path, family, StatusCode::OK).await?;
    env.tool_err(
        &jwt,
        "manage_circle",
        json!({
            "action": "archive", "circle": "family",
            "reason": "limited agent cannot suspend access through a circle"
        }),
        "WRITE_ACCESS_DENIED",
    )
    .await?;
    let create = json!({ "action": "create", "circle": "garden", "reason": "test" });
    let refused = env
        .tool_err(&jwt, "manage_circle", create, "WRITE_ACCESS_DENIED")
        .await?;
    assert!(
        refused.to_string().contains("only some circles"),
        "{refused}"
    );
    let all = limits(4, false, json!([]), json!([]));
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
    // The browser keeps nothing of it.
    let opened = alice.get_status(&content, StatusCode::OK).await?;
    assert_eq!(
        header_str(&opened, &header::CACHE_CONTROL)?,
        "private, no-store"
    );
    assert!(!opened.headers().contains_key(header::ETAG));
    let seen = alice.get_json(&reads(records.alone)).await?;
    assert_eq!(seen.as_array().map(Vec::len), Some(1), "{seen}");
    assert_eq!(seen[0]["person"], env.alice_role);
    assert_eq!(seen[0]["reader"], "console");
    let text = format!("/api/content/records/{}?text_of=contents", records.attached);
    alice.get_status(&text, StatusCode::OK).await?;
    let seen = alice.get_json(&reads(records.attached)).await?;
    assert_eq!(seen.as_array().map(Vec::len), Some(1), "{seen}");

    let path = format!("/api/content/records/{}", records.document);
    alice
        .share(
            [records.document],
            json!({ "member": env.bob_role, "role": "read" }),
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
        "save_record",
        json!({ "title": "Boiler manual", "text": "Reset steps.", "reason": "test" }),
    )
    .await?;
    let found = async |token: &str| -> Result<usize> {
        let args = json!({ "query": "boiler" });
        let res = env.search_records(token, args).await?;
        Ok(json_arr(&res, "records")?.len())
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
