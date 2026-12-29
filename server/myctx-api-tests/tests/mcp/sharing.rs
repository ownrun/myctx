//! Who may share, move and archive documents and files, and a document together with its files.
use anyhow::{Context, Result};
use http::{Method, StatusCode};
use myctx_test_support::fixtures::{NewFile, TestServer, WebClient, json_arr, json_str};
use myctx_types::{ApprovalTime, RecordKind, RecordUuid};
use serde_json::{Value, json};

use crate::saving::set_levels;
use crate::trash::{add, add_scan, seen};

fn path(id: RecordUuid) -> String {
    format!("/api/content/records/{id}")
}

/// Also if it is archived.
async fn record(web: &WebClient<'_>, id: RecordUuid) -> Result<Value> {
    web.get_json(&format!("{}?include_archived=true", path(id)))
        .await
}

/// The calls for one record that need its owner.
fn owner_calls(env: &TestServer, id: RecordUuid, revision: &Value) -> [(&'static str, Value); 4] {
    [
        (
            "manage_record_access",
            json!({ "id": id, "action": "add_member", "member": env.kid_role, "role": "read", "reason": "test" }),
        ),
        (
            "manage_record_access",
            json!({ "id": id, "action": "link_circle", "circle": "family", "reason": "test" }),
        ),
        (
            "manage_record",
            json!({ "id": id, "action": "move_space", "target_space": "family", "expected_revision": revision, "reason": "test" }),
        ),
        (
            "manage_record",
            json!({ "id": id, "action": "archive", "expected_revision": revision, "reason": "test" }),
        ),
    ]
}

pub async fn owner_actions(env: &TestServer) -> Result<()> {
    let (alice, bob) = (env.alice_web().await?, env.bob_web().await?);
    let (alice_jwt, bob_jwt) = (env.alice_jwt()?, env.bob_jwt()?);
    let write_scope = |kind| match kind {
        RecordKind::Document => "context:write",
        RecordKind::File => "vault:write",
    };
    for (kind, other) in [
        (RecordKind::Document, RecordKind::File),
        (RecordKind::File, RecordKind::Document),
    ] {
        let id = add(env, kind, "Alarm").await?;
        let revision = async || anyhow::Ok(record(&alice, id).await?["revision"].clone());
        let shared = json!({ "member": env.bob_role, "role": "write" });
        alice
            .post_status(
                &format!("{}/members", path(id)),
                shared,
                StatusCode::CREATED,
            )
            .await?;

        // A writer owns nothing, and the right for the other kind does not count.
        let scopes = format!(
            "context:read vault:read sharing:write {}",
            write_scope(other)
        );
        let wrong_kind = env.mint_jwt_with_scopes("rauthy-sub-alice", &scopes)?;
        for (tool, args) in owner_calls(env, id, &json!(1)) {
            env.tool_err(&bob_jwt, tool, args.clone(), "OWNER_ACCESS_REQUIRED")
                .await?;
            let refused = env
                .tool_err(&wrong_kind, tool, args, "INSUFFICIENT_SCOPE")
                .await?;
            let needed = json_arr(&refused["error"]["details"], "required_scopes")?;
            assert!(needed.contains(&json!(write_scope(kind))), "{refused}");
        }

        // The person can take away the right to change one kind.
        let agents = alice.get_json("/api/agents").await?;
        let agent = format!("/api/agents/{}", json_str(&agents[0], "id")?);
        let set = async |documents: &str, files: &str| {
            let now = alice.get_json("/api/agents").await?[0]["revision"].clone();
            let limits = json!({
                "revision": now, "selected": false, "documents": documents, "files": files,
                "records": [], "circles": []
            });
            alice.put_status(&agent, limits, StatusCode::OK).await
        };
        match kind {
            RecordKind::Document => set("read", "edit").await?,
            RecordKind::File => set("edit", "read").await?,
        };
        for (tool, args) in owner_calls(env, id, &json!(1)) {
            env.tool_err(&alice_jwt, tool, args, "WRITE_ACCESS_DENIED")
                .await?;
        }
        set("edit", "edit").await?;

        for (tool, args) in owner_calls(env, id, &json!(1)) {
            let mut args = args;
            if tool == "manage_record" {
                args["expected_revision"] = revision().await?;
            }
            // The move adds the link to the circle by itself.
            if args["action"] == "move_space" {
                alice
                    .delete_json(
                        &format!("{}/circles/family", path(id)),
                        None,
                        StatusCode::OK,
                    )
                    .await?;
            }
            env.tool_ok(&alice_jwt, tool, args).await?;
        }
        let args = json!({
            "id": id, "action": "restore", "expected_revision": revision().await?, "reason": "test"
        });
        env.tool_ok(&alice_jwt, "manage_record", args).await?;

        // Only an owner in the console makes it sensitive.
        let sensitive = format!("{}/sensitive", path(id));
        let on = json!({ "expected_revision": revision().await?, "sensitive": true });
        bob.expect_err(
            Method::PUT,
            &sensitive,
            Some(on.clone()),
            StatusCode::FORBIDDEN,
            "owner_access_required",
        )
        .await?;
        let assistant = env
            .http
            .put(env.url(&sensitive))
            .bearer_auth(&alice_jwt)
            .json(&on)
            .send()
            .await?;
        assert_eq!(assistant.status(), StatusCode::UNAUTHORIZED);
        alice.put_json(&sensitive, on, StatusCode::OK).await?;

        // An approval to edit does not cover who sees a sensitive record. The person allows each change of that once.
        let args = json!({ "edit_ids": [id], "reason": "test" });
        let asked = env
            .tool_ok(&alice_jwt, "create_approval_link", args)
            .await?;
        alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
        let mut calls = owner_calls(env, id, &revision().await?).to_vec();
        calls[0].1["action"] = json!("remove_member");
        calls[0].1.as_object_mut().map(|args| args.remove("role"));
        calls[1].1["action"] = json!("set_circle_access");
        calls[1].1["access"] = json!("read");
        calls[2].1["target_space"] = json!(env.alice_space);
        let archive = calls.pop();
        for (tool, args) in calls {
            let before = revision().await?;
            let refused = env
                .tool_err(&alice_jwt, tool, args.clone(), "PERSON_REQUIRED")
                .await?;
            assert_eq!(revision().await?, before);
            alice.answer_change(&refused, true).await?;
            env.tool_ok(&alice_jwt, tool, args).await?;
        }
        let shown = record(&alice, id).await?;
        assert_eq!(shown["space"], json!(env.alice_space), "{shown}");

        // Archiving takes access away, so the assistant may do it. Bringing it back needs the person.
        let (tool, mut args) = archive.context("archive")?;
        args["expected_revision"] = revision().await?;
        env.tool_ok(&alice_jwt, tool, args.clone()).await?;
        args["action"] = json!("restore");
        args["expected_revision"] = revision().await?;
        let refused = env
            .tool_err(&alice_jwt, tool, args.clone(), "PERSON_REQUIRED")
            .await?;
        alice.answer_change(&refused, true).await?;
        env.tool_ok(&alice_jwt, tool, args).await?;
        assert!(record(&alice, id).await?["archived_at"].is_null());

        let mut args = json!({
            "id": id, "action": "mark_ordinary", "expected_revision": revision().await?, "reason": "test"
        });
        let refused = env
            .tool_err(&alice_jwt, tool, args.clone(), "PERSON_REQUIRED")
            .await?;
        alice.answer_change(&refused, true).await?;
        assert_eq!(record(&alice, id).await?["sensitive"], json!(false));
        // Repeating the call uses up the answer, so making it ordinary once more needs a new one.
        env.tool_ok(&alice_jwt, tool, args.clone()).await?;
        alice.set_sensitive(&id.to_string(), true).await?;
        args["expected_revision"] = revision().await?;
        env.tool_err(&alice_jwt, tool, args, "PERSON_REQUIRED")
            .await?;
    }
    Ok(())
}

/// The person sees what the server would do, and allows exactly that or nothing.
pub async fn asking_for_a_change(env: &TestServer) -> Result<()> {
    let (alice, bob, jwt) = (
        env.alice_web().await?,
        env.bob_web().await?,
        env.alice_jwt()?,
    );
    let id = add(env, RecordKind::Document, "Alarm").await?;
    alice.set_sensitive(&id.to_string(), true).await?;
    let share = |member: &str, role: &str| json!({ "id": id, "action": "add_member", "member": member, "role": role, "reason": "Bob waters the plants" });
    let access = "manage_record_access";
    let question = |refused: &Value| -> Result<String> {
        let url = json_str(&refused["error"]["details"], "approval_url")?;
        Ok(format!(
            "/api/questions/{}",
            WebClient::approval_id_from_url(url)?
        ))
    };

    // What cannot work is refused at once, so the person gets no question about it.
    env.tool_err(&jwt, access, share("nobody", "read"), "NOT_FOUND")
        .await?;
    assert_eq!(alice.get_json("/api/questions").await?, json!([]));

    let refused = env
        .tool_err(
            &jwt,
            access,
            share(&env.bob_role, "read"),
            "PERSON_REQUIRED",
        )
        .await?;
    let path_of = question(&refused)?;
    // Asking again gives the same link.
    let again = env
        .tool_err(
            &jwt,
            access,
            share(&env.bob_role, "read"),
            "PERSON_REQUIRED",
        )
        .await?;
    assert_eq!(question(&again)?, path_of);
    let open = alice.get_json("/api/questions").await?;
    assert_eq!(open.as_array().map(Vec::len), Some(1), "{open}");
    assert!(open[0]["records"].is_null(), "{open}");
    let shown = alice.get_json(&path_of).await?;
    assert_eq!(shown["why"], "Bob waters the plants");
    let title = json_str(&shown["change"], "title")?;
    assert!(title.starts_with("Share \"Alarm\" with "), "{title}");
    assert!(title.contains(&*env.bob_role), "{title}");
    assert!(
        shown["change"]["effects"][0]
            .as_str()
            .is_some_and(|line| line.ends_with(" can only read it.")),
        "{shown}"
    );
    // Looking changes nothing, and nobody else sees the question.
    bob.get_status(&path(id), StatusCode::NOT_FOUND).await?;
    bob.get_status(&path_of, StatusCode::NOT_FOUND).await?;
    bob.post_status(
        &path_of,
        json!({ "seen": shown["change"]["seen"] }),
        StatusCode::NOT_FOUND,
    )
    .await?;

    // A stale revision is refused before anybody is asked.
    let old =
        json!({ "id": id, "action": "mark_ordinary", "expected_revision": 1, "reason": "test" });
    env.tool_err(&jwt, "manage_record", old, "VERSION_CONFLICT")
        .await?;

    // Meanwhile the record changed. The old page allows nothing, and the question stays open.
    alice.set_sensitive(&id.to_string(), false).await?;
    alice.set_sensitive(&id.to_string(), true).await?;
    let old = json!({ "seen": shown["change"]["seen"] });
    alice
        .post_status(&path_of, old, StatusCode::CONFLICT)
        .await?;
    bob.get_status(&path(id), StatusCode::NOT_FOUND).await?;
    alice.answer_change(&refused, true).await?;
    bob.get_status(&path(id), StatusCode::OK).await?;
    alice.get_status(&path_of, StatusCode::NOT_FOUND).await?;

    // It is told once that this is done. If the person takes it back, the same call asks again.
    let done = env
        .tool_ok(&jwt, access, share(&env.bob_role, "read"))
        .await?;
    assert_eq!(done["status"], "done", "{done}");
    let direct = format!("{}/members/{}", path(id), env.bob_role);
    alice.delete_json(&direct, None, StatusCode::OK).await?;
    let again = env
        .tool_err(
            &jwt,
            access,
            share(&env.bob_role, "read"),
            "PERSON_REQUIRED",
        )
        .await?;
    // Somebody was faster, so there is nothing left to allow. The person can still close the question.
    let bobs = json!({ "member": env.bob_role, "role": "read", "confirm_share_sensitive": true });
    alice
        .post_status(&format!("{}/members", path(id)), bobs, StatusCode::CREATED)
        .await?;
    let gone = alice.get_json(&question(&again)?).await?;
    assert!(gone["change"]["seen"].is_null(), "{gone}");
    alice
        .post_json(&question(&again)?, json!({}), StatusCode::OK)
        .await?;
    sqlx::query("DELETE FROM context.action_requests")
        .execute(&env.ephemeral_admin_pool)
        .await?;

    // A no counts for the whole record, also if the assistant asks for something else.
    let refused = env
        .tool_err(
            &jwt,
            access,
            share(&env.kid_role, "read"),
            "PERSON_REQUIRED",
        )
        .await?;
    alice.answer_change(&refused, false).await?;
    let leave =
        json!({ "id": id, "action": "remove_member", "member": env.bob_role, "reason": "test" });
    let denied = env.tool_err(&jwt, access, leave, "PERSON_REQUIRED").await?;
    assert_eq!(denied["error"]["details"]["status"], "denied", "{denied}");
    assert!(denied["error"]["details"]["approval_url"].is_null());
    bob.get_status(&path(id), StatusCode::OK).await?;
    assert_eq!(alice.get_json("/api/questions").await?, json!([]));

    // Who left cannot find it any more, but the assistant still learns that it is done.
    let joint = add(env, RecordKind::Document, "Joint").await?;
    alice.set_sensitive(&joint.to_string(), true).await?;
    let owner = json!({ "member": env.bob_role, "role": "owner", "confirm_share_sensitive": true });
    alice
        .post_status(
            &format!("{}/members", path(joint)),
            owner,
            StatusCode::CREATED,
        )
        .await?;
    let leave = json!({ "id": joint, "action": "leave", "reason": "test" });
    let refused = env
        .tool_err(&jwt, access, leave.clone(), "PERSON_REQUIRED")
        .await?;
    let change = alice.answer_change(&refused, true).await?;
    assert_eq!(change["effects"], json!(["You can no longer open it."]));
    let done = env.tool_ok(&jwt, access, leave).await?;
    assert_eq!(done["status"], "done", "{done}");

    // An old page to make something ordinary does not even send the new text to PostgreSQL. Without this function,
    // that would be an internal error and not a conflict.
    let diary = add(env, RecordKind::Document, "Diary").await?;
    alice.set_sensitive(&diary.to_string(), true).await?;
    let mark = async || -> Result<Value> {
        let revision = record(&alice, diary).await?["revision"].clone();
        Ok(
            json!({ "id": diary, "action": "mark_ordinary", "expected_revision": revision, "reason": "test" }),
        )
    };
    let refused = env
        .tool_err(&jwt, "manage_record", mark().await?, "PERSON_REQUIRED")
        .await?;
    let page = question(&refused)?;
    let old = alice.get_json(&page).await?["change"]["seen"].clone();
    let edit = json!({ "body": "Written later", "expected_revision": record(&alice, diary).await?["revision"] });
    alice
        .req_json(Method::PATCH, &path(diary), Some(edit), StatusCode::OK)
        .await?;
    let rename = async |from: &str, to: &str| {
        let sql =
            format!("ALTER FUNCTION context.{from}(uuid[], integer[], boolean) RENAME TO {to}");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&env.ephemeral_admin_pool)
            .await
    };
    rename("texts_to_convert", "texts_to_convert_later").await?;
    alice
        .post_status(&page, json!({ "seen": old }), StatusCode::CONFLICT)
        .await?;
    rename("texts_to_convert_later", "texts_to_convert").await?;
    assert_eq!(record(&alice, diary).await?["sensitive"], true);
    alice.answer_change(&refused, true).await?;
    let shown = record(&alice, diary).await?;
    assert_eq!(
        (&shown["sensitive"], &shown["body"]),
        (&json!(false), &json!("Written later"))
    );

    // A circle that shows something sensitive opens to more people only if the person allows it.
    let safe = add(env, RecordKind::Document, "Safe").await?;
    alice.set_sensitive(&safe.to_string(), true).await?;
    alice
        .post_status(
            "/api/circles",
            json!({ "name": "vaults" }),
            StatusCode::CREATED,
        )
        .await?;
    alice
        .post_status(
            &format!("{}/circles", path(safe)),
            json!({ "circle": "vaults", "access": "read", "confirm_share_sensitive": true }),
            StatusCode::CREATED,
        )
        .await?;
    let circle = |action: &str| json!({ "circle": "vaults", "action": action, "reason": "test" });
    let mut invite = circle("add_member");
    invite["member"] = json!(env.bob_role);
    invite["role"] = json!("read");
    let refused = env
        .tool_err(&jwt, "manage_circle", invite, "PERSON_REQUIRED")
        .await?;
    bob.get_status(&path(safe), StatusCode::NOT_FOUND).await?;
    let change = alice.answer_change(&refused, true).await?;
    assert!(
        change["effects"][0]
            .as_str()
            .is_some_and(|line| line.contains("also what is sensitive")),
        "{change}"
    );
    bob.get_status(&path(safe), StatusCode::OK).await?;
    env.tool_ok(&jwt, "manage_circle", circle("archive"))
        .await?;
    bob.get_status(&path(safe), StatusCode::NOT_FOUND).await?;
    let refused = env
        .tool_err(&jwt, "manage_circle", circle("restore"), "PERSON_REQUIRED")
        .await?;
    let change = alice.answer_change(&refused, true).await?;
    assert!(change.to_string().contains(&*env.bob_role), "{change}");
    bob.get_status(&path(safe), StatusCode::OK).await?;

    // The log shows who asked and who allowed it.
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM mcp.auth_audit_log WHERE action LIKE 'request.%' ORDER BY occurred_at",
    )
    .fetch_all(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(
        actions,
        [
            "request.ask",
            "request.allow",
            "request.ask",
            "request.deny",
            "request.ask",
            "request.deny",
            "request.ask",
            "request.allow",
            "request.ask",
            "request.allow",
            "request.ask",
            "request.allow",
            "request.ask",
            "request.allow",
        ]
    );
    Ok(())
}

/// An assistant changes nothing about assistants and reads no log before the person allows it.
pub async fn asking_about_assistants(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let id = add(env, RecordKind::Document, "Alarm").await?;
    let tool = "manage_assistant";
    let call = |action: &str| json!({ "action": action, "reason": "test" });
    let ask = async |args: &Value| {
        env.tool_err(&jwt, tool, args.clone(), "PERSON_REQUIRED")
            .await
    };

    // The log holds only who opened something sensitive, so there is nothing to ask for.
    let mut reads = call("list_reads");
    reads["record_id"] = json!(id);
    env.tool_err(&jwt, tool, reads.clone(), "INVALID_INPUT")
        .await?;
    alice.set_sensitive(&id.to_string(), true).await?;
    alice.get_status(&path(id), StatusCode::OK).await?;
    alice.answer_change(&ask(&reads).await?, true).await?;
    let read = env.tool_ok(&jwt, tool, reads.clone()).await?;
    assert_eq!(read["reads"][0]["member"], json!(env.alice_role), "{read}");
    // It gets this once.
    ask(&reads).await?;

    let refused = ask(&call("list")).await?;
    let change = alice.answer_change(&refused, true).await?;
    assert!(!change.to_string().contains("Alarm"), "{change}");
    let list = env.tool_ok(&jwt, tool, call("list")).await?;
    let own = json_arr(&list, "assistants")?
        .iter()
        .find(|assistant| assistant["you"] == true)
        .context("its own entry")?
        .clone();
    assert_eq!(own["document_level"], "edit", "{own}");

    let sign_ins = call("list_sign_ins");
    alice.answer_change(&ask(&sign_ins).await?, true).await?;
    env.tool_ok(&jwt, tool, sign_ins).await?;
    let link = env.tool_ok(&jwt, tool, call("sign_out")).await?;
    assert_eq!(link["console_url"], env.url("/?tab=auth"));

    // An approval that ends.
    let end = call("end_approvals");
    env.tool_err(&jwt, tool, end.clone(), "NOT_FOUND").await?;
    let args = json!({ "read_ids": [id], "reason": "test" });
    let asked = env.tool_ok(&jwt, "create_approval_link", args).await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    let change = alice.answer_change(&ask(&end).await?, true).await?;
    assert_eq!(
        change["effects"],
        json!(["It has to ask again for \"Alarm\"."])
    );
    let note = env.tool_ok(&jwt, "get_record", json!({ "id": id })).await?;
    assert_eq!(note["needs_approval"], true, "{note}");

    // The page shows the old and the new limits. What is left out stays.
    let mut limits = call("set_access");
    env.tool_err(&jwt, tool, limits.clone(), "INVALID_INPUT")
        .await?;
    limits["document_level"] = json!("edit");
    env.tool_err(&jwt, tool, limits.clone(), "INVALID_INPUT")
        .await?;
    limits["document_level"] = json!("read");
    limits["record_ids"] = json!([id]);
    let change = alice.answer_change(&ask(&limits).await?, true).await?;
    assert_eq!(
        change["effects"],
        json!([
            "It can find and read ordinary documents. Until now: find, read and change.",
            "It can still find, read and change ordinary files.",
            format!("It finds only \"Alarm\" in {}.", env.alice_space),
        ])
    );
    let done = env.tool_ok(&jwt, tool, limits).await?;
    assert_eq!(done["status"], "done");
    let now = env.tool_ok(&jwt, "orient", json!({})).await?;
    assert_eq!(
        (
            &now["document_level"],
            &now["file_level"],
            &now["selected_only"]
        ),
        (&json!("read"), &json!("edit"), &json!(true))
    );
    // It cannot find out which circles and records there are by asking for them.
    let hidden = add(env, RecordKind::Document, "Hidden").await?;
    alice
        .post_status(
            "/api/circles",
            json!({ "name": "vaults" }),
            StatusCode::CREATED,
        )
        .await?;
    let mut answers = Vec::new();
    for (field, name) in [
        ("circles", json!("vaults")),
        ("circles", json!("nothing-here")),
        ("record_ids", json!(hidden)),
        ("record_ids", json!(RecordUuid::now_v7())),
    ] {
        let mut limits = call("set_access");
        limits[field] = json!([name]);
        answers.push(env.tool_err(&jwt, tool, limits, "NOT_FOUND").await?);
    }
    assert!(
        answers.iter().all(|answer| *answer == answers[0]),
        "{answers:?}"
    );
    assert_eq!(alice.get_json("/api/questions").await?, json!([]));
    // What it finds, it can name.
    let mut more = call("set_access");
    more["record_ids"] = json!([id]);
    more["document_level"] = json!("edit");
    ask(&more).await?;

    // It learns nothing about the others now.
    let mut other = call("end_approvals");
    other["assistant"] = json!("0".repeat(64));
    env.tool_err(&jwt, tool, other, "INVALID_INPUT").await?;
    Ok(())
}

/// The person sees all limits of the other assistant, and an old page changes nothing.
pub async fn asking_about_another_assistant(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let id = add(env, RecordKind::Document, "Alarm").await?;
    let other = env.rauthy.sign_client_token(
        &env.url("/mcp"),
        "rauthy-sub-alice",
        "context:read context:write",
        "another-app",
    )?;
    env.tool_ok(&other, "orient", json!({})).await?;
    let agents = alice.get_json("/api/agents").await?;
    let other = json_str(&agents[0], "id")?;
    assert_eq!(agents.as_array().map(Vec::len), Some(1), "{agents}");
    let agent = format!("/api/agents/{other}");
    let limit = async |selected: bool, records: Value| -> Result<()> {
        let limits = json!({
            "revision": alice.get_json(&agent).await?["revision"], "selected": selected,
            "documents": "read", "files": "read", "records": records, "circles": []
        });
        alice.put_status(&agent, limits, StatusCode::OK).await?;
        Ok(())
    };
    let level = async || -> Result<Value> {
        let agents = alice.get_json("/api/agents").await?;
        let mut agents = agents.as_array().into_iter().flatten();
        let agent = agents.find(|agent| agent["id"] == *other);
        Ok(agent.context("the other assistant")?["documents"].clone())
    };
    limit(true, json!([id])).await?;

    let wanted = json!({
        "action": "set_access", "assistant": other, "document_level": "edit", "reason": "test"
    });
    let ask = async || {
        env.tool_err(&jwt, "manage_assistant", wanted.clone(), "PERSON_REQUIRED")
            .await
    };
    let refused = ask().await?;
    let url = json_str(&refused["error"]["details"], "approval_url")?;
    let page = format!("/api/questions/{}", WebClient::approval_id_from_url(url)?);
    let old = alice.get_json(&page).await?["change"].clone();
    let line = "It can find, read and change ordinary documents. Until now: find and read.";
    assert_eq!(
        old["effects"],
        json!([
            line,
            "It can still find and read ordinary files.",
            format!("It still finds only \"Alarm\" in {}.", env.alice_space)
        ])
    );

    // The page looks the same after the person saved the same settings again, but the answer is for the old ones.
    limit(true, json!([id])).await?;
    let same = alice.get_json(&page).await?["change"].clone();
    assert_eq!(same["effects"], old["effects"]);
    alice
        .post_status(&page, json!({ "seen": old["seen"] }), StatusCode::CONFLICT)
        .await?;

    // Without the selection the same level opens everything.
    limit(false, json!([])).await?;
    alice
        .post_status(&page, json!({ "seen": same["seen"] }), StatusCode::CONFLICT)
        .await?;
    assert_eq!(level().await?, "read");
    let change = alice.answer_change(&refused, true).await?;
    assert_eq!(
        change["effects"],
        json!([
            line,
            "It can still find and read ordinary files.",
            "It still finds everything you can."
        ])
    );
    assert_eq!(level().await?, "edit");
    Ok(())
}

pub async fn a_document_with_its_files(env: &TestServer) -> Result<()> {
    const ACCESS: &str = "/api/content/records/access";
    let (alice, bob, kid) = (
        env.alice_web().await?,
        env.bob_web().await?,
        env.kid_web().await?,
    );
    let document = add(env, RecordKind::Document, "Insurance").await?;
    let policy = add_scan(env, "a-policy.txt", Some(document)).await?;
    let codes = add_scan(env, "b-codes.txt", Some(document)).await?;
    let shown = add_scan(env, "c-shown.txt", Some(document)).await?;
    let private = add_scan(env, "private.txt", None).await?;
    alice.set_sensitive(&codes.to_string(), true).await?;
    let files = [policy, codes, shown];
    let unshared = |with: &str| format!("{}/unshared-files?{with}", path(document));
    let member = |id| json!({ "ids": [id], "member": env.bob_role, "role": "read" });
    alice
        .post_json(ACCESS, member(shown), StatusCode::OK)
        .await?;

    // Sharing the document leaves the files alone, and says which ones.
    let answer = alice
        .post_json(
            &format!("{}/members", path(document)),
            json!({ "member": env.bob_role, "role": "read" }),
            StatusCode::CREATED,
        )
        .await?;
    let left = json!([
        { "id": policy, "title": "a-policy.txt", "sensitive": false },
        { "id": codes, "title": "b-codes.txt", "sensitive": true }
    ]);
    assert_eq!(answer["files_not_shared"], left);
    let offer = alice
        .get_json(&unshared(&format!("member={}", env.bob_role)))
        .await?;
    assert_eq!(
        json_arr(&offer, "files")?
            .iter()
            .map(|file| (&file["id"], &file["shared"], &file["can_stop"]))
            .collect::<Vec<_>>(),
        [
            (&json!(policy), &json!(false), &json!(false)),
            (&json!(codes), &json!(false), &json!(false)),
            (&json!(shown), &json!(true), &json!(true))
        ]
    );
    alice
        .get_status(&unshared(""), StatusCode::BAD_REQUEST)
        .await?;
    // Bob cannot share them, so nothing is offered to him.
    let offer = bob.get_json(&unshared("circle=family")).await?;
    assert_eq!(offer["files"], json!([]));

    // What can change with the document says where else it is and who else sees it, also only to its owner.
    let other = add(env, RecordKind::Document, "Claims").await?;
    let link = json!({ "to_id": shown, "relation": "attachment" });
    alice
        .post_json(&format!("{}/links", path(other)), link, StatusCode::OK)
        .await?;
    let attached = format!("{}/attached", path(document));
    let own = alice.get_json(&attached).await?;
    assert_eq!(own.as_array().map(Vec::len), Some(3), "{own}");
    assert_eq!(
        own[2],
        json!({
            "id": shown, "title": "c-shown.txt", "sensitive": false, "revision": 1,
            "archived": false, "also_on": ["Claims"], "shared_with": [env.bob_role]
        })
    );
    assert_eq!(bob.get_json(&attached).await?, json!([]));

    // All or none.
    let mut share = json!({ "ids": files, "member": env.bob_role, "role": "read" });
    alice
        .expect_err(
            Method::POST,
            ACCESS,
            Some(share.clone()),
            StatusCode::CONFLICT,
            "sensitive_share_confirmation_required",
        )
        .await?;
    bob.get_status(&path(policy), StatusCode::NOT_FOUND).await?;
    share["confirm_share_sensitive"] = json!(true);
    alice.post_json(ACCESS, share, StatusCode::OK).await?;
    let detail = bob.get_json(&path(document)).await?;
    assert_eq!(json_arr(&detail, "files")?.len(), 3);
    let not_his = json!({ "ids": files, "member": env.kid_role, "role": "read" });
    bob.expect_err(
        Method::POST,
        ACCESS,
        Some(not_his),
        StatusCode::FORBIDDEN,
        "owner_access_required",
    )
    .await?;
    for bad in [
        json!({ "ids": [], "member": env.bob_role, "role": "read" }),
        json!({ "ids": [policy], "member": env.bob_role }),
        json!({ "ids": [policy], "member": env.bob_role, "role": "read", "circle": "family" }),
    ] {
        alice
            .post_status(ACCESS, bad, StatusCode::BAD_REQUEST)
            .await?;
    }

    // What Bob has of Alice, page by page, and never what only one of them can see.
    let list = format!("/api/content/records?with={}", env.bob_role);
    let all = alice.get_json(&list).await?;
    assert_eq!(json_arr(&all, "records")?.len(), 4);
    assert!(!all.to_string().contains(&private.to_string()));
    let page = alice.get_json(&format!("{list}&limit=3")).await?;
    assert_eq!(page["next_offset"], 3);
    let page = alice.get_json(&format!("{list}&limit=3&offset=3")).await?;
    assert_eq!(json_arr(&page, "records")?.len(), 1);
    assert!(page["next_offset"].is_null());
    let of_alice = format!("/api/content/records?with={}", env.alice_role);
    let seen = bob.get_json(&of_alice).await?;
    assert_eq!(json_arr(&seen, "records")?.len(), 4);
    assert_eq!(kid.get_json(&of_alice).await?["records"], json!([]));

    // Without a name it lists what others share with the person, never their own records.
    let everything = [document, policy, codes, shown];
    let shared_with = async |web: &WebClient| -> Result<usize> {
        let list = web.get_json("/api/content/records").await?.to_string();
        Ok(everything
            .iter()
            .filter(|id| list.contains(&id.to_string()))
            .count())
    };
    assert_eq!(shared_with(&bob).await?, 4);
    assert_eq!(shared_with(&alice).await?, 0);
    assert_eq!(shared_with(&kid).await?, 0);

    // An assistant that stops sharing the document learns which files stay visible. It can ask for the sensitive one too.
    let jwt = env.alice_jwt()?;
    let mut access = json!({
        "id": document, "action": "remove_member", "member": env.bob_role, "reason": "test"
    });
    let stopped = env
        .tool_ok(&jwt, "manage_record_access", access.clone())
        .await?;
    assert_eq!(stopped["files_still_shared"]["count"], 3, "{stopped}");
    let files = json_arr(&stopped["files_still_shared"], "files")?;
    assert!(
        files.iter().all(|file| file["cannot_share"].is_null()),
        "{stopped}"
    );
    assert!(
        files
            .iter()
            .any(|file| file["id"] == json!(codes) && file["sensitive"] == true),
        "{stopped}"
    );
    access["action"] = json!("add_member");
    access["role"] = json!("read");
    let shared = env.tool_ok(&jwt, "manage_record_access", access).await?;
    assert!(shared.get("files_still_shared").is_none(), "{shared}");

    // Bob is not in this circle, but sees that the document is.
    let club = json!({ "action": "create", "circle": "club", "reason": "test" });
    env.tool_ok(&jwt, "manage_circle", club).await?;
    let to_club = json!({ "ids": [document], "circle": "club" });
    alice
        .post_json(ACCESS, to_club.clone(), StatusCode::OK)
        .await?;
    let of_club = bob.get_json("/api/content/records?with=club").await?;
    assert_eq!(json_arr(&of_club, "records")?.len(), 1, "{of_club}");
    alice
        .delete_json(ACCESS, Some(to_club), StatusCode::OK)
        .await?;

    let stop = json!({ "ids": everything, "member": env.bob_role });
    bob.req_status(
        Method::DELETE,
        ACCESS,
        Some(json!({ "ids": everything, "member": env.alice_role })),
        StatusCode::FORBIDDEN,
    )
    .await?;
    alice
        .delete_json(ACCESS, Some(stop), StatusCode::OK)
        .await?;
    for id in everything {
        bob.get_status(&path(id), StatusCode::NOT_FOUND).await?;
    }
    alice
        .post_json(
            ACCESS,
            json!({ "ids": [document, policy], "circle": "family" }),
            StatusCode::OK,
        )
        .await?;
    kid.get_status(&path(policy), StatusCode::OK).await?;
    let of_family = alice.get_json("/api/content/records?with=family").await?;
    assert_eq!(json_arr(&of_family, "records")?.len(), 2);
    alice
        .delete_json(
            ACCESS,
            Some(json!({ "ids": [document, policy], "circle": "family" })),
            StatusCode::OK,
        )
        .await?;
    kid.get_status(&path(policy), StatusCode::NOT_FOUND).await?;
    Ok(())
}

/// Files change with their document only if the request names them.
pub async fn changes_with_files(env: &TestServer) -> Result<()> {
    let (alice, bob) = (env.alice_web().await?, env.bob_web().await?);
    let document = add(env, RecordKind::Document, "Car").await?;
    let title = add_scan(env, "title.txt", Some(document)).await?;
    let photo = add_scan(env, "photo.txt", Some(document)).await?;
    let other = add_scan(env, "other.txt", None).await?;
    let get = async |id: RecordUuid| record(&alice, id).await;

    let space = format!("{}/space", path(document));
    let wrong = json!({ "space": "family", "expected_revision": 1, "also": [seen(other, 1)] });
    alice
        .put_status(&space, wrong, StatusCode::BAD_REQUEST)
        .await?;
    assert_eq!(get(document).await?["space"], env.alice_space);

    // What the person saw must still be there, for the document and for each file.
    let shown = alice
        .get_json(&format!("{}/attached", path(document)))
        .await?;
    let shown: Vec<_> = shown
        .as_array()
        .into_iter()
        .flatten()
        .map(|file| (file["title"].clone(), file["revision"].clone()))
        .collect();
    assert_eq!(
        shown,
        [
            (json!("photo.txt"), json!(1)),
            (json!("title.txt"), json!(1))
        ]
    );
    let newer = json!({
        "replace_file_id": title, "expected_revision": 1, "filename": "title.txt",
        "content_text": "The new owner", "reason": "test"
    });
    env.tool_ok(&env.alice_jwt()?, "upload_file", newer).await?;
    let old = |file: Value| json!({ "expected_revision": 1, "also": [file] });
    let with = |mut body: Value, key: &str, value: Value| {
        body[key] = value;
        body
    };
    for (method, action, body) in [
        (Method::POST, "archive", old(seen(title, 1))),
        (Method::POST, "delete", old(seen(title, 1))),
        (
            Method::PUT,
            "sensitive",
            with(old(seen(title, 1)), "sensitive", json!(true)),
        ),
        (
            Method::PUT,
            "space",
            with(old(seen(title, 1)), "space", json!("family")),
        ),
        (
            Method::PUT,
            "space",
            json!({ "expected_revision": 7, "space": "family" }),
        ),
    ] {
        let path = format!("{}/{action}", path(document));
        alice
            .expect_err(
                method,
                &path,
                Some(body),
                StatusCode::CONFLICT,
                "version_conflict",
            )
            .await?;
    }
    let kept = get(document).await?;
    assert_eq!(kept["revision"], 1, "{kept}");
    assert!(kept["archived_at"].is_null(), "{kept}");
    let moved = alice
        .put_json(
            &space,
            json!({ "space": "family", "expected_revision": 1, "also": [seen(title, 2)] }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(moved["files_not_shared"][0]["id"], json!(photo));
    assert_eq!(json_arr(&moved, "files_not_shared")?.len(), 1);
    assert_eq!(get(title).await?["space"], "family");
    assert_eq!(get(photo).await?["space"], env.alice_space);
    // Bob can write in the circle now, but he owns neither of them.
    let revision = moved["revision"].clone();
    let now = get(title).await?["revision"].clone();
    let also = json!({ "expected_revision": revision, "also": [seen(title, now)] });
    bob.post_status(
        &format!("{}/archive", path(document)),
        also.clone(),
        StatusCode::BAD_REQUEST,
    )
    .await?;

    let archived = alice
        .post_json(&format!("{}/archive", path(document)), also, StatusCode::OK)
        .await?;
    assert!(get(title).await?["archived_at"].is_string());
    assert!(get(photo).await?["archived_at"].is_null());
    let now = get(title).await?["revision"].clone();
    let restored = alice
        .post_json(
            &format!("{}/restore", path(document)),
            json!({ "expected_revision": archived["revision"], "also": [seen(title, now)] }),
            StatusCode::OK,
        )
        .await?;
    assert!(get(title).await?["archived_at"].is_null());

    // An archived document still shows the files that went with it. If they stay behind, the assistant hears it.
    let mut also = Vec::new();
    for id in [title, photo] {
        also.push(seen(id, get(id).await?["revision"].clone()));
    }
    let change = json!({ "expected_revision": restored["revision"], "also": also });
    let archived = alice
        .post_json(
            &format!("{}/archive", path(document)),
            change,
            StatusCode::OK,
        )
        .await?;
    assert_eq!(json_arr(&get(document).await?, "files")?.len(), 2);
    let jwt = env.alice_jwt()?;
    let open = json!({ "id": document });
    let opened = env.tool_ok(&jwt, "get_record", open).await?;
    assert!(opened["files"][0]["archived_at"].is_string(), "{opened}");
    let restore = json!({
        "id": document, "action": "restore", "expected_revision": archived["revision"], "reason": "test"
    });
    let restored = env.tool_ok(&jwt, "manage_record", restore).await?;
    assert_eq!(restored["files_archived"]["count"], 2, "{restored}");
    assert_eq!(get(document).await?["files"], json!([]));
    for id in [title, photo] {
        let revision = &get(id).await?["revision"];
        let restore = json!({ "id": id, "action": "restore", "expected_revision": revision, "reason": "test" });
        let file = env.tool_ok(&jwt, "manage_record", restore).await?;
        assert!(file.get("files_archived").is_none(), "{file}");
    }

    // A document can have thousands of files, and the request names all of them.
    let many: Vec<_> = std::iter::repeat_with(|| seen(RecordUuid::now_v7(), 1))
        .take(3000)
        .collect();
    for (method, action) in [
        (Method::POST, "archive"),
        (Method::POST, "restore"),
        (Method::POST, "delete"),
        (Method::PUT, "sensitive"),
        (Method::PUT, "space"),
    ] {
        let body = json!({
            "expected_revision": restored["revision"], "also": many, "sensitive": true, "space": "family"
        });
        let body = body
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(key, _)| match key.as_str() {
                "sensitive" | "space" => key.as_str() == action,
                _ => true,
            })
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        alice
            .req_status(
                method,
                &format!("{}/{action}", path(document)),
                Some(Value::Object(body)),
                StatusCode::BAD_REQUEST,
            )
            .await?;
    }

    let photo_seen = seen(photo, get(photo).await?["revision"].clone());
    alice
        .put_json(
            &format!("{}/sensitive", path(document)),
            json!({ "expected_revision": restored["revision"], "sensitive": true, "also": [photo_seen] }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(get(document).await?["sensitive"], true);
    assert_eq!(get(photo).await?["sensitive"], true);
    assert_eq!(get(title).await?["sensitive"], false);
    Ok(())
}

pub async fn attaching(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let (alice_jwt, bob_jwt) = (env.alice_jwt()?, env.bob_jwt()?);
    let document = add(env, RecordKind::Document, "Bike").await?;
    let bill = add_scan(env, "bill.txt", None).await?;
    let hidden = add_scan(env, "hidden.txt", None).await?;
    for id in [document, bill] {
        let role = if id == document { "write" } else { "read" };
        let shared = json!({ "member": env.bob_role, "role": role });
        alice
            .post_status(
                &format!("{}/members", path(id)),
                shared,
                StatusCode::CREATED,
            )
            .await?;
    }
    let call = |action: &str, file: RecordUuid| {
        json!({
            "action": action, "from_id": document, "to_id": file, "relation": "attachment", "reason": "test"
        })
    };
    const LINKS: &str = "manage_record_links";

    // Bob writes the document and finds one of the files. That is enough, also for the way back.
    env.tool_err(&bob_jwt, LINKS, call("link", hidden), "NOT_FOUND")
        .await?;
    env.tool_ok(&bob_jwt, LINKS, call("link", bill)).await?;
    env.tool_ok(&bob_jwt, LINKS, call("unlink", bill)).await?;
    // Attaching gives nobody access, and the answer to an owner says who misses the file.
    let attached = env.tool_ok(&alice_jwt, LINKS, call("link", hidden)).await?;
    assert_eq!(attached["cannot_see"]["members"], json!([env.bob_role]));
    env.tool_err(&bob_jwt, "get_file", json!({ "id": hidden }), "NOT_FOUND")
        .await?;
    // Somebody who may not share it gets no names.
    let no_sharing = env.mint_jwt_with_scopes(
        "rauthy-sub-alice",
        "context:read context:write vault:read vault:write",
    )?;
    let attached = env
        .tool_ok(&no_sharing, LINKS, call("link", hidden))
        .await?;
    assert!(attached.get("cannot_see").is_none(), "{attached}");

    // An archived circle shows nobody anything: Bob misses a file that only it has, and it misses nothing itself.
    let club = json!({ "action": "create", "circle": "club", "reason": "test" });
    env.tool_ok(&alice_jwt, "manage_circle", club).await?;
    let invite = json!({
        "action": "add_member", "circle": "club", "member": env.bob_role, "role": "read", "reason": "test"
    });
    env.tool_ok(&alice_jwt, "manage_circle", invite).await?;
    let old = add_scan(env, "old.txt", None).await?;
    for id in [document, old] {
        let share =
            json!({ "id": id, "action": "link_circle", "circle": "club", "reason": "test" });
        env.tool_ok(&alice_jwt, "manage_record_access", share)
            .await?;
    }
    let attached = env.tool_ok(&alice_jwt, LINKS, call("link", old)).await?;
    assert!(attached.get("cannot_see").is_none(), "{attached}");
    let archive = json!({ "action": "archive", "circle": "club", "reason": "test" });
    env.tool_ok(&alice_jwt, "manage_circle", archive).await?;
    for file in [old, hidden] {
        let attached = env.tool_ok(&alice_jwt, LINKS, call("link", file)).await?;
        assert_eq!(
            attached["cannot_see"],
            json!({ "members": [env.bob_role], "circles": [] })
        );
    }

    let no_files =
        env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read context:write vault:read")?;
    env.tool_err(&no_files, LINKS, call("link", bill), "INSUFFICIENT_SCOPE")
        .await?;
    alice.set_sensitive(&document.to_string(), true).await?;
    for action in ["link", "unlink"] {
        env.tool_err(&alice_jwt, LINKS, call(action, hidden), "APPROVAL_REQUIRED")
            .await?;
    }
    let args = json!({ "edit_ids": [document], "reason": "test" });
    let asked = env
        .tool_ok(&alice_jwt, "create_approval_link", args)
        .await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    env.tool_ok(&alice_jwt, LINKS, call("unlink", hidden))
        .await?;

    // Asking the person helps only where an approval works: not without the scope, and not for an archived document.
    let from_file = json!({
        "action": "link", "from_id": bill, "to_id": document, "relation": "related", "reason": "test"
    });
    env.tool_err(&no_files, LINKS, from_file, "INSUFFICIENT_SCOPE")
        .await?;
    let revision = &record(&alice, document).await?["revision"];
    let seen = json!({ "expected_revision": revision });
    let archive = format!("{}/archive", path(document));
    alice.post_json(&archive, seen, StatusCode::OK).await?;
    env.tool_err(
        &alice_jwt,
        LINKS,
        call("unlink", hidden),
        "DOCUMENT_ARCHIVED",
    )
    .await?;
    Ok(())
}

/// An assistant shares a document and its files in one call, and sees what one person can see.
pub async fn many_at_once(env: &TestServer) -> Result<()> {
    let (alice, bob) = (env.alice_web().await?, env.bob_web().await?);
    let (jwt, bob_jwt) = (env.alice_jwt()?, env.bob_jwt()?);
    let document = add(env, RecordKind::Document, "House").await?;
    let plan = add_scan(env, "plan.txt", Some(document)).await?;
    let codes = add_scan(env, "codes.txt", None).await?;
    alice.set_sensitive(&codes.to_string(), true).await?;
    let call = |action: &str, ids: &[RecordUuid]| {
        let mut call = json!({ "ids": ids, "action": action, "reason": "test" });
        match action {
            "add_member" => {
                call["member"] = json!(env.bob_role);
                call["role"] = json!("read");
            }
            "remove_member" => call["member"] = json!(env.bob_role),
            _ => call["circle"] = json!("family"),
        }
        call
    };
    let share = async |call: Value| env.tool_ok(&jwt, "manage_record_access", call).await;
    let with = async |jwt: &str, name: &str, more: Value| -> Result<Vec<Value>> {
        let mut args = more;
        args["shared_with"] = json!(name);
        let found = env.tool_ok(jwt, "search_records", args).await?;
        Ok(json_arr(&found, "records")?
            .iter()
            .map(|hit| hit["id"].clone())
            .collect())
    };

    // One that the assistant cannot share leaves all as they are.
    for refused in [codes, RecordUuid::now_v7()] {
        let call = call("add_member", &[document, plan, refused]);
        let (failed, answer, _) = env.call_tool(&jwt, "manage_record_access", call).await?;
        assert!(failed, "{answer}");
        bob.get_status(&path(document), StatusCode::NOT_FOUND)
            .await?;
    }
    alice
        .post_status(
            &format!("{}/members", path(plan)),
            json!({ "member": env.bob_role, "role": "write" }),
            StatusCode::CREATED,
        )
        .await?;
    let shared = share(call("add_member", &[document, plan])).await?;
    assert_eq!(shared["already_shared_ids"], json!([plan]), "{shared}");
    assert_eq!(with(&jwt, &env.bob_role, json!({})).await?.len(), 2);
    assert_eq!(with(&bob_jwt, &env.bob_role, json!({})).await?.len(), 2);
    assert_eq!(
        with(&jwt, &env.alice_role, json!({})).await?,
        [] as [Value; 0]
    );
    let mut pages = with(&jwt, &env.bob_role, json!({ "limit": 1 })).await?;
    pages.extend(with(&jwt, &env.bob_role, json!({ "limit": 1, "offset": 1 })).await?);
    pages.sort_by_key(Value::to_string);
    let mut both = [json!(document), json!(plan)];
    both.sort_by_key(Value::to_string);
    assert_eq!(pages, both);
    for (args, code) in [
        (json!({ "shared_with": "nobody" }), "NOT_FOUND"),
        (
            json!({ "shared_with": env.bob_role, "query": "House" }),
            "INVALID_INPUT",
        ),
    ] {
        env.tool_err(&jwt, "search_records", args, code).await?;
    }

    // The circle shows the file to Bob too, so he keeps it when the assistant stops the direct share.
    share(call("link_circle", &[plan])).await?;
    let one = json!({ "id": document, "action": "remove_member", "member": env.bob_role, "reason": "test" });
    let stopped = share(one).await?;
    let file = &stopped["files_still_shared"]["files"][0];
    assert_eq!(
        (&file["id"], &file["cannot_stop"]),
        (&json!(plan), &json!(true))
    );
    let stopped = share(call("remove_member", &[document, plan])).await?;
    assert_eq!(stopped["not_shared_ids"], json!([document]), "{stopped}");
    record(&bob, plan).await?;
    share(call("unlink_circle", &[plan])).await?;
    bob.get_status(&path(plan), StatusCode::NOT_FOUND).await?;

    let hidden = env
        .add_document(env.bob_id, &env.bob_role, "Hidden", false)
        .await?;
    let call_hidden = call("remove_member", &[plan, hidden]);
    env.tool_err(&jwt, "manage_record_access", call_hidden, "NOT_FOUND")
        .await?;
    let too_many: Vec<_> = std::iter::repeat_with(RecordUuid::now_v7)
        .take(101)
        .collect();
    let mut both = call("add_member", &[plan]);
    both["id"] = json!(document);
    let mut leave = call("remove_member", &[plan]);
    leave["action"] = json!("leave");
    let neither =
        json!({ "action": "add_member", "member": env.bob_role, "role": "read", "reason": "test" });
    for wrong in [
        call("add_member", &[]),
        call("add_member", &too_many),
        both,
        leave,
        neither,
    ] {
        env.tool_err(&jwt, "manage_record_access", wrong, "INVALID_INPUT")
            .await?;
    }
    Ok(())
}

/// An assistant changes a document together with the attached files that it names.
pub async fn assistants_change_files_too(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let document = add(env, RecordKind::Document, "Boat").await?;
    let engine = add_scan(env, "engine.txt", Some(document)).await?;
    let sails = add_scan(env, "sails.txt", Some(document)).await?;
    let other = add_scan(env, "other.txt", None).await?;
    let get = async |id: RecordUuid| record(&alice, id).await;
    let change = async |action: &str, ids: Value| -> Result<Value> {
        let revision = get(document).await?["revision"].clone();
        let mut call = json!({
            "id": document, "file_ids": ids, "action": action, "expected_revision": revision, "reason": "test"
        });
        if action == "move_space" {
            call["target_space"] = json!("family");
        }
        Ok(call)
    };
    let apply = async |action: &str| -> Result<Value> {
        let call = change(action, json!([engine])).await?;
        env.tool_ok(&jwt, "manage_record", call).await
    };

    let wrong = change("archive", json!([engine, other])).await?;
    env.tool_err(&jwt, "manage_record", wrong, "INVALID_INPUT")
        .await?;
    let mut wrong = change("archive", json!([engine])).await?;
    wrong["expected_revision"].take();
    env.tool_err(&jwt, "manage_record", wrong, "INVALID_INPUT")
        .await?;
    // A file of somebody else stays, although it is on the document.
    let of_bob = NewFile {
        space: &env.bob_role,
        filename: "bob.txt",
        mime_type: "text/plain",
        sensitive: false,
        attach_to: None,
    };
    let of_bob = env.add_file(env.bob_id, of_bob, b"bob").await?;
    let share = json!({ "member": env.alice_role, "role": "write" });
    env.bob_web()
        .await?
        .post_status(
            &format!("{}/members", path(of_bob)),
            share,
            StatusCode::CREATED,
        )
        .await?;
    let link = json!({ "to_id": of_bob, "relation": "attachment" });
    alice
        .post_json(&format!("{}/links", path(document)), link, StatusCode::OK)
        .await?;
    let wrong = change("archive", json!([engine, of_bob])).await?;
    env.tool_err(&jwt, "manage_record", wrong, "INVALID_INPUT")
        .await?;
    for id in [document, engine, of_bob] {
        assert!(get(id).await?["archived_at"].is_null());
    }
    // The right to change files is missing in the sign-in, and then in the settings. The document comes first, and
    // stays when the file is refused.
    let documents_only = env.mint_jwt_with_scopes(
        "rauthy-sub-alice",
        "context:read context:write vault:read sharing:write",
    )?;
    let before = (get(document).await?, get(engine).await?);
    for action in ["archive", "move_space", "mark_sensitive"] {
        let call = change(action, json!([engine])).await?;
        env.tool_err(
            &documents_only,
            "manage_record",
            call.clone(),
            "INSUFFICIENT_SCOPE",
        )
        .await?;
        set_levels(&alice, "edit", "read").await?;
        env.tool_err(&jwt, "manage_record", call, "WRITE_ACCESS_DENIED")
            .await?;
        set_levels(&alice, "edit", "edit").await?;
    }
    assert_eq!((get(document).await?, get(engine).await?), before);
    let link = json!({ "to_id": of_bob, "relation": "attachment" });
    alice
        .delete_json(
            &format!("{}/links", path(document)),
            Some(link),
            StatusCode::OK,
        )
        .await?;

    let archived = apply("archive").await?;
    let stays = &archived["files_not_archived"];
    assert_eq!(stays["count"], 1, "{archived}");
    assert_eq!(stays["files"][0]["id"], json!(sails), "{archived}");
    assert_eq!(stays["files"][0]["revision"], get(sails).await?["revision"]);
    assert!(get(engine).await?["archived_at"].is_string());
    assert!(get(sails).await?["archived_at"].is_null());
    // The document is archived already, but an assistant that knows only an old one does not archive its files.
    let mut again = change("archive", json!([engine, sails])).await?;
    let revision = again["expected_revision"].clone();
    again["expected_revision"] = json!(1);
    env.tool_err(&jwt, "manage_record", again.clone(), "VERSION_CONFLICT")
        .await?;
    assert!(get(sails).await?["archived_at"].is_null());
    again["expected_revision"] = revision;
    let done = env.tool_ok(&jwt, "manage_record", again.clone()).await?;
    assert_eq!(done["changed"], true, "{done}");
    // A retry finds everything done, also with an old revision.
    again["expected_revision"] = json!(1);
    let retried = env.tool_ok(&jwt, "manage_record", again).await?;
    assert_eq!(retried["changed"], false, "{retried}");
    let restored = apply("restore").await?;
    assert_eq!(restored["files_archived"]["count"], 1, "{restored}");
    let mut old = change("restore", json!([sails])).await?;
    old["expected_revision"] = json!(1);
    env.tool_err(&jwt, "manage_record", old, "VERSION_CONFLICT")
        .await?;
    assert!(get(sails).await?["archived_at"].is_string());
    let call = change("restore", json!([sails])).await?;
    let restored = env.tool_ok(&jwt, "manage_record", call).await?;
    assert!(restored.get("files_archived").is_none(), "{restored}");
    assert!(get(engine).await?["archived_at"].is_null());

    let moved = apply("move_space").await?;
    assert_eq!(
        moved["files_not_shared"]["files"][0]["id"],
        json!(sails),
        "{moved}"
    );
    assert_eq!(get(engine).await?["space"], "family");
    assert_eq!(get(sails).await?["space"], env.alice_space);
    let mut old = change("move_space", json!([sails])).await?;
    old["expected_revision"] = json!(1);
    env.tool_err(&jwt, "manage_record", old, "VERSION_CONFLICT")
        .await?;
    assert_eq!(get(sails).await?["space"], env.alice_space);

    let marked = apply("mark_sensitive").await?;
    assert_eq!(marked["files_not_sensitive"]["count"], 1, "{marked}");
    assert_eq!(get(engine).await?["sensitive"], true);
    assert_eq!(get(sails).await?["sensitive"], false);
    // The rest can follow later, when the document is sensitive already. The assistant must know it as it is now.
    let mut call = change("mark_sensitive", json!([engine, sails])).await?;
    let revision = call["expected_revision"].clone();
    call["expected_revision"] = json!(1);
    env.tool_err(&jwt, "manage_record", call.clone(), "VERSION_CONFLICT")
        .await?;
    assert_eq!(get(sails).await?["sensitive"], false);
    call["expected_revision"] = revision;
    let marked = env.tool_ok(&jwt, "manage_record", call.clone()).await?;
    assert!(marked.get("files_not_sensitive").is_none(), "{marked}");
    let done = get(sails).await?;
    assert_eq!(done["sensitive"], true);
    call["expected_revision"] = json!(1);
    env.tool_ok(&jwt, "manage_record", call).await?;
    assert_eq!(get(sails).await?["revision"], done["revision"]);
    Ok(())
}
