//! Who may share, move and archive documents and files, one or several at once.
use std::time::Duration;

use anyhow::{Context, Result};
use http::{Method, StatusCode};
use myctx_caller::Caller;
use myctx_requests::{Requests, take_assistants, take_reads};
use myctx_test_support::fixtures::{TestServer, WebClient, json_arr, json_str, shown};
use myctx_types::{AgentId, ApprovalTime, EffectiveScopes, RecordKind, RecordUuid};
use serde_json::{Value, json};

use crate::saving::set_levels;
use crate::trash::{add, add_scan};

fn path(id: RecordUuid) -> String {
    format!("/api/content/records/{id}")
}

/// Also if it is archived.
async fn record(web: &WebClient<'_>, id: RecordUuid) -> Result<Value> {
    web.get_json(&format!("{}?include_archived=true", path(id)))
        .await
}

/// The calls for one record that need its owner.
fn owner_calls(env: &TestServer, id: RecordUuid) -> [(&'static str, Value); 4] {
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
            json!({ "ids": [id], "action": "move_space", "target_space": "family", "reason": "test" }),
        ),
        (
            "manage_record",
            json!({ "ids": [id], "action": "archive", "reason": "test" }),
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
        for (tool, args) in owner_calls(env, id) {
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
        for (tool, args) in owner_calls(env, id) {
            env.tool_err(&alice_jwt, tool, args, "WRITE_ACCESS_DENIED")
                .await?;
        }
        set("edit", "edit").await?;

        for (tool, args) in owner_calls(env, id) {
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
            "ids": [id], "action": "restore", "reason": "test"
        });
        env.tool_ok(&alice_jwt, "manage_record", args).await?;

        // Only an owner in the console makes it sensitive.
        let sensitive = "/api/content/records/sensitive";
        let on = shown([(id, revision().await?)], json!({ "sensitive": true }));
        bob.expect_err(
            Method::PUT,
            sensitive,
            Some(on.clone()),
            StatusCode::FORBIDDEN,
            "owner_access_required",
        )
        .await?;
        let assistant = env
            .http
            .put(env.url(sensitive))
            .bearer_auth(&alice_jwt)
            .json(&on)
            .send()
            .await?;
        assert_eq!(assistant.status(), StatusCode::UNAUTHORIZED);
        alice.put_json(sensitive, on, StatusCode::OK).await?;

        // An approval to edit does not cover who sees a sensitive record. The person allows each change of that once.
        let args = json!({ "edit_ids": [id], "reason": "test" });
        let asked = env
            .tool_ok(&alice_jwt, "create_approval_link", args)
            .await?;
        alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
        let mut calls = owner_calls(env, id).to_vec();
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
        env.tool_ok(&alice_jwt, tool, args.clone()).await?;
        args["action"] = json!("restore");
        let refused = env
            .tool_err(&alice_jwt, tool, args.clone(), "PERSON_REQUIRED")
            .await?;
        alice.answer_change(&refused, true).await?;
        env.tool_ok(&alice_jwt, tool, args).await?;
        assert!(record(&alice, id).await?["archived_at"].is_null());

        let args = json!({
            "ids": [id], "action": "mark_ordinary", "reason": "test"
        });
        let refused = env
            .tool_err(&alice_jwt, tool, args.clone(), "PERSON_REQUIRED")
            .await?;
        alice.answer_change(&refused, true).await?;
        assert_eq!(record(&alice, id).await?["sensitive"], json!(false));
        // Repeating the call uses up the answer, so making it ordinary once more needs a new one.
        env.tool_ok(&alice_jwt, tool, args.clone()).await?;
        alice.set_sensitive(&id.to_string(), true).await?;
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
    let mark = json!({ "ids": [diary], "action": "mark_ordinary", "reason": "test" });
    let refused = env
        .tool_err(&jwt, "manage_record", mark, "PERSON_REQUIRED")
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

    // Whatever a tool does, the server reads this only once for each click.
    let agent = AgentId::try_new(json_str(&own, "id")?)?;
    let scopes = EffectiveScopes::console_full().with_agent(Some(agent));
    #[expect(clippy::disallowed_methods, reason = "a test")]
    let caller = Caller::new(env.alice_id, scopes, "test");
    let requests = Requests::new(env.pools.clone());
    let unasked = take_reads(&requests, &caller, id).await?;
    assert!(unasked.is_none(), "{unasked:?}");
    alice
        .answer_change(&ask(&call("list")).await?, true)
        .await?;
    for allowed in [true, false] {
        let list = take_assistants(&requests, &caller, None, 1).await?;
        assert_eq!(list.is_some(), allowed);
    }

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

/// Documents and files are equal records. A call changes those that it names, all or none.
pub async fn changing_several(env: &TestServer) -> Result<()> {
    const RECORDS: &str = "/api/content/records";
    let (alice, bob) = (env.alice_web().await?, env.bob_web().await?);
    let document = add(env, RecordKind::Document, "Car").await?;
    let title = add_scan(env, "title.txt", Some(document)).await?;
    let photo = add_scan(env, "photo.txt", Some(document)).await?;
    // This one is on no document.
    let loose = add_scan(env, "loose.txt", None).await?;
    let get = async |id: RecordUuid| record(&alice, id).await;
    let now = async |ids: &[RecordUuid]| -> Result<Vec<(RecordUuid, Value)>> {
        let mut seen = Vec::new();
        for id in ids {
            seen.push((*id, get(*id).await?["revision"].clone()));
        }
        Ok(seen)
    };
    let actions = [
        (Method::POST, "archive", json!({})),
        (Method::POST, "delete", json!({})),
        (Method::PUT, "sensitive", json!({ "sensitive": true })),
        (Method::PUT, "space", json!({ "space": "family" })),
    ];
    let all = [document, title, photo, loose];
    let states = async || -> Result<Vec<Value>> {
        let mut states = Vec::new();
        for id in all {
            states.push(get(id).await?);
        }
        Ok(states)
    };

    let offered = alice
        .get_json(&format!("{}/attached", path(document)))
        .await?;
    let offered: Vec<_> = offered
        .as_array()
        .into_iter()
        .flatten()
        .map(|file| (file["title"].clone(), file["revision"].clone()))
        .collect();
    assert_eq!(
        offered,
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

    // One that changed since, belongs to Bob, is hidden or missing: the others stay as they are too.
    let of_bob = env
        .add_document(env.bob_id, &env.bob_role, "Garage", false)
        .await?;
    let member = json!({ "member": env.alice_role, "role": "write" });
    bob.post_status(
        &format!("{}/members", path(of_bob)),
        member,
        StatusCode::CREATED,
    )
    .await?;
    let hidden = env
        .add_document(env.bob_id, &env.bob_role, "Hidden", false)
        .await?;
    let before = states().await?;
    for (method, action, more) in &actions {
        let url = format!("{RECORDS}/{action}");
        let refused = async |other: RecordUuid, status, code| {
            let body = shown([(document, 1), (loose, 1), (other, 1)], more.clone());
            alice
                .expect_err(method.clone(), &url, Some(body), status, code)
                .await
        };
        refused(title, StatusCode::CONFLICT, "version_conflict").await?;
        // Also if the changed one is named twice.
        let mut twice = shown([(document, 1), (title, 1)], more.clone());
        twice["ids"] = json!([title, document, title]);
        alice
            .expect_err(
                method.clone(),
                &url,
                Some(twice),
                StatusCode::CONFLICT,
                "version_conflict",
            )
            .await?;
        refused(of_bob, StatusCode::FORBIDDEN, "owner_access_required").await?;
        let of_others = refused(hidden, StatusCode::NOT_FOUND, "not_found").await?;
        let nothing = RecordUuid::now_v7();
        let missing = refused(nothing, StatusCode::NOT_FOUND, "not_found").await?;
        // What is hidden looks like what does not exist.
        assert_eq!(
            of_others.to_string().replace(&hidden.to_string(), ""),
            missing.to_string().replace(&nothing.to_string(), "")
        );
        let too_many = std::iter::repeat_with(|| (RecordUuid::now_v7(), 1)).take(101);
        let mut stranger = shown([(document, 1)], more.clone());
        stranger["expected_revisions"] = json!({ document.to_string(): 1, loose.to_string(): 1 });
        for wrong in [
            shown(too_many, more.clone()),
            shown([(document, 1); 0], more.clone()),
            stranger,
        ] {
            alice
                .req_status(method.clone(), &url, Some(wrong), StatusCode::BAD_REQUEST)
                .await?;
        }
    }
    // Without the revisions of the page, nobody deletes a record or makes it ordinary.
    for (method, action, more) in [
        (Method::POST, "delete", json!({})),
        (Method::PUT, "sensitive", json!({ "sensitive": false })),
    ] {
        let url = format!("{RECORDS}/{action}");
        for known in [json!({}), json!({ document.to_string(): 1 })] {
            let mut body = shown([(document, 1), (loose, 1)], more.clone());
            body["expected_revisions"] = known;
            alice
                .req_status(method.clone(), &url, Some(body), StatusCode::BAD_REQUEST)
                .await?;
        }
    }
    assert_eq!(states().await?, before);

    // A name that comes twice counts once.
    let mut twice = shown(
        now(&[document, title, loose]).await?,
        json!({ "space": "family" }),
    );
    twice["ids"] = json!([loose, document, title, document]);
    let space = format!("{RECORDS}/space");
    let moved = alice.put_json(&space, twice, StatusCode::OK).await?;
    let moved = json_arr(&moved, "records")?;
    assert_eq!(moved.len(), 3);
    assert!(
        moved.iter().all(|record| record["changed"] == true),
        "{moved:?}"
    );
    for id in [document, title, loose] {
        assert_eq!(get(id).await?["space"], "family");
    }
    assert_eq!(get(photo).await?["space"], env.alice_space);
    // Bob can write in the circle now, but he owns none of them.
    let three = shown(now(&[document, title, loose]).await?, json!({}));
    let archive = format!("{RECORDS}/archive");
    bob.post_status(&archive, three.clone(), StatusCode::FORBIDDEN)
        .await?;

    alice
        .post_json(&archive, three.clone(), StatusCode::OK)
        .await?;
    // A repeated call finds everything done, also with old revisions.
    let again = alice
        .post_json(&archive, three.clone(), StatusCode::OK)
        .await?;
    assert!(
        json_arr(&again, "records")?
            .iter()
            .all(|record| record["changed"] == false),
        "{again}"
    );
    // But it changes nothing else with them.
    let mut four = three;
    four["ids"] = json!(all);
    alice
        .post_status(&archive, four, StatusCode::CONFLICT)
        .await?;
    assert!(get(photo).await?["archived_at"].is_null());

    let four = shown(now(&all).await?, json!({}));
    let archived = alice.post_json(&archive, four, StatusCode::OK).await?;
    let changed: Vec<_> = json_arr(&archived, "records")?
        .iter()
        .filter(|record| record["changed"] == true)
        .map(|record| record["id"].clone())
        .collect();
    assert_eq!(changed, [json!(photo)]);

    // An archived document still shows its archived files. If they stay behind, the assistant hears it.
    assert_eq!(json_arr(&get(document).await?, "files")?.len(), 2);
    let jwt = env.alice_jwt()?;
    let open = json!({ "id": document });
    let opened = env.tool_ok(&jwt, "get_record", open).await?;
    assert!(opened["files"][0]["archived_at"].is_string(), "{opened}");
    let restore = |ids: &[RecordUuid]| json!({ "ids": ids, "action": "restore", "reason": "test" });
    let restored = env
        .tool_ok(&jwt, "manage_record", restore(&[document]))
        .await?;
    assert_eq!(restored["files_archived"]["count"], 2, "{restored}");
    assert_eq!(get(document).await?["files"], json!([]));
    let files = shown(now(&[title, photo, loose]).await?, json!({}));
    alice
        .post_json(&format!("{RECORDS}/restore"), files, StatusCode::OK)
        .await?;
    assert_eq!(json_arr(&get(document).await?, "files")?.len(), 2);

    let sensitive = format!("{RECORDS}/sensitive");
    let two = shown(now(&[document, photo]).await?, json!({ "sensitive": true }));
    alice.put_json(&sensitive, two, StatusCode::OK).await?;
    for (id, expected) in [(document, true), (photo, true), (title, false)] {
        assert_eq!(get(id).await?["sensitive"], expected);
    }
    // Moving asks if any of them is sensitive.
    let home = json!({ "space": "family" });
    let mixed = shown(now(&[title, photo]).await?, home);
    alice
        .expect_err(
            Method::PUT,
            &space,
            Some(mixed),
            StatusCode::CONFLICT,
            "sensitive_share_confirmation_required",
        )
        .await?;
    let two = shown(
        now(&[document, photo]).await?,
        json!({ "sensitive": false }),
    );
    alice.put_json(&sensitive, two, StatusCode::OK).await?;
    assert_eq!(get(photo).await?["sensitive"], false);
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
    let seen = shown([(document, revision.clone())], json!({}));
    let archive = "/api/content/records/archive";
    alice.post_json(archive, seen, StatusCode::OK).await?;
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

/// An assistant names documents and files in one list, and all of them change or none.
pub async fn assistants_change_several(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let document = add(env, RecordKind::Document, "Boat").await?;
    let engine = add_scan(env, "engine.txt", Some(document)).await?;
    let sails = add_scan(env, "sails.txt", Some(document)).await?;
    // This one is on no document.
    let loose = add_scan(env, "loose.txt", None).await?;
    let get = async |id: RecordUuid| record(&alice, id).await;
    let call = |action: &str, ids: &[RecordUuid]| {
        let mut call = json!({ "ids": ids, "action": action, "reason": "test" });
        if action == "move_space" {
            call["target_space"] = json!("family");
        }
        call
    };
    let refused = async |jwt: &str, call: Value, code: &str| {
        env.tool_err(jwt, "manage_record", call, code).await
    };
    let apply = async |action: &str| {
        env.tool_ok(
            &jwt,
            "manage_record",
            call(action, &[engine, loose, document]),
        )
        .await
    };
    let changed = |done: &Value| -> Result<Vec<bool>> {
        json_arr(done, "records")?
            .iter()
            .map(|record| record["changed"].as_bool().context("changed"))
            .collect()
    };

    // Alice can write in the first one of Bob, and does not know of the other.
    let of_bob = env
        .add_document(env.bob_id, &env.bob_role, "Harbour", false)
        .await?;
    let share = json!({ "member": env.alice_role, "role": "write" });
    env.bob_web()
        .await?
        .post_status(
            &format!("{}/members", path(of_bob)),
            share,
            StatusCode::CREATED,
        )
        .await?;
    let hidden = env
        .add_document(env.bob_id, &env.bob_role, "Hidden", false)
        .await?;
    let documents_only = env.mint_jwt_with_scopes(
        "rauthy-sub-alice",
        "context:read context:write vault:read sharing:write",
    )?;
    let too_many: Vec<_> = std::iter::repeat_with(RecordUuid::now_v7)
        .take(101)
        .collect();
    let before = (get(document).await?, get(engine).await?);
    for action in ["archive", "move_space", "mark_sensitive"] {
        for (other, code) in [
            (of_bob, "OWNER_ACCESS_REQUIRED"),
            (hidden, "NOT_FOUND"),
            (RecordUuid::now_v7(), "NOT_FOUND"),
        ] {
            let error = refused(&jwt, call(action, &[document, engine, other]), code).await?;
            // It says which one to leave out.
            assert!(error.to_string().contains(&other.to_string()), "{error}");
            assert!(!error.to_string().contains(&engine.to_string()), "{error}");
        }
        for wrong in [call(action, &[]), call(action, &too_many)] {
            refused(&jwt, wrong, "INVALID_INPUT").await?;
        }
        // The right to change files is missing in the sign-in, and then in the settings. The document stays too.
        let both = call(action, &[document, engine]);
        refused(&documents_only, both.clone(), "INSUFFICIENT_SCOPE").await?;
        set_levels(&alice, "edit", "read").await?;
        refused(&jwt, both, "WRITE_ACCESS_DENIED").await?;
        set_levels(&alice, "edit", "edit").await?;
    }
    // These actions name no revision, and only `restore_version` takes a single `id`.
    let mut revision = call("archive", &[document]);
    revision["expected_revision"] = json!(1);
    let mut single = call("archive", &[document]);
    single["id"] = json!(document);
    let neither = json!({ "action": "archive", "reason": "test" });
    let versions = json!({
        "action": "restore_version", "ids": [document], "id": document, "expected_revision": 1,
        "version": 1, "reason": "test"
    });
    for wrong in [revision, single, neither, versions] {
        refused(&jwt, wrong, "INVALID_INPUT").await?;
    }
    assert_eq!((get(document).await?, get(engine).await?), before);

    let archived = apply("archive").await?;
    assert_eq!(changed(&archived)?, [true; 3]);
    let stays = &archived["files_not_archived"];
    assert_eq!(stays["count"], 1, "{archived}");
    assert_eq!(stays["files"][0]["id"], json!(sails), "{archived}");
    assert!(get(sails).await?["archived_at"].is_null());
    for id in [document, engine, loose] {
        assert!(get(id).await?["archived_at"].is_string());
    }
    // A retry finds everything done.
    assert_eq!(changed(&apply("archive").await?)?, [false; 3]);
    refused(
        &jwt,
        call("move_space", &[sails, engine]),
        "DOCUMENT_ARCHIVED",
    )
    .await?;
    assert_eq!(get(sails).await?["space"], env.alice_space);
    let restored = env
        .tool_ok(&jwt, "manage_record", call("restore", &[document, sails]))
        .await?;
    assert_eq!(restored["files_archived"]["count"], 1, "{restored}");
    let restored = apply("restore").await?;
    assert!(restored.get("files_archived").is_none(), "{restored}");

    let moved = apply("move_space").await?;
    let hidden_there = &moved["files_not_shared"];
    assert_eq!(hidden_there["count"], 1, "{moved}");
    assert_eq!(hidden_there["files"][0]["id"], json!(sails), "{moved}");
    assert_eq!(get(engine).await?["space"], "family");
    assert_eq!(get(sails).await?["space"], env.alice_space);

    let marked = apply("mark_sensitive").await?;
    assert_eq!(marked["files_not_sensitive"]["count"], 1, "{marked}");
    assert_eq!(get(engine).await?["sensitive"], true);
    assert_eq!(get(sails).await?["sensitive"], false);

    // Only the person can change what is sensitive. But an assistant that may not change files, or documents, at all
    // gets no question for a list with one, sensitive or not and wherever it is in the list.
    let files_only = env.mint_jwt_with_scopes(
        "rauthy-sub-alice",
        "context:read vault:read vault:write sharing:write",
    )?;
    let questions = async || alice.get_json("/api/questions").await;
    let ordinary_document = add(env, RecordKind::Document, "Harbour fees").await?;
    for (jwt, sensitive, others) in [
        (&documents_only, document, [engine, sails]),
        (&files_only, engine, [document, ordinary_document]),
    ] {
        for other in others {
            for action in ["mark_ordinary", "move_space"] {
                let mut call = call(action, &[sensitive, other]);
                // Each of them would change.
                if action == "move_space" {
                    call["target_space"] = json!(env.alice_space);
                }
                refused(jwt, call, "INSUFFICIENT_SCOPE").await?;
            }
        }
    }
    let both = [document, engine];
    apply("archive").await?;
    for jwt in [&documents_only, &files_only] {
        refused(jwt, call("restore", &both), "INSUFFICIENT_SCOPE").await?;
    }
    // The settings of the person count in the same way.
    set_levels(&alice, "edit", "read").await?;
    refused(&jwt, call("restore", &both), "WRITE_ACCESS_DENIED").await?;
    set_levels(&alice, "read", "edit").await?;
    refused(&jwt, call("restore", &both), "WRITE_ACCESS_DENIED").await?;
    set_levels(&alice, "edit", "edit").await?;
    assert_eq!(questions().await?, json!([]));
    let back = json!({ "ids": [document, engine, loose] });
    alice
        .post_json("/api/content/records/restore", back, StatusCode::OK)
        .await?;

    // The person allows the whole list at once. The document does not have to be in it, and the order does not count.
    let ordinary = call("mark_ordinary", &[loose, engine]);
    let other_way = call("mark_ordinary", &[engine, loose]);
    let link = |asked: &Value| asked["error"]["details"]["approval_url"].clone();
    let asked = refused(&jwt, ordinary.clone(), "PERSON_REQUIRED").await?;
    assert!(link(&asked).is_string(), "{asked}");
    let again = refused(&jwt, other_way, "PERSON_REQUIRED").await?;
    assert_eq!(link(&again), link(&asked));
    // A server from before this change did not sort the list either.
    let mut unsorted = [engine, loose];
    unsorted.sort_unstable();
    unsorted.reverse();
    sqlx::query(
        "UPDATE context.action_requests SET action = jsonb_set(action, '{ids}', $1), records = $2",
    )
    .bind(json!(unsorted))
    .bind(unsorted.map(RecordUuid::into_uuid))
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let again = refused(&jwt, ordinary.clone(), "PERSON_REQUIRED").await?;
    assert_eq!(link(&again), link(&asked));
    assert_eq!(questions().await?.as_array().map(Vec::len), Some(1));
    let change = alice.answer_change(&asked, true).await?;
    assert_eq!(json_arr(&change, "records")?.len(), 2, "{change}");
    for (id, sensitive) in [(document, true), (engine, false), (loose, false)] {
        assert_eq!(get(id).await?["sensitive"], sensitive);
    }
    // The repeated call uses up the answer, also in another order than the stored one.
    let answers = async || {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM context.action_requests")
            .fetch_one(&env.ephemeral_admin_pool)
            .await
    };
    assert_eq!(answers().await?, 1);
    env.tool_ok(&jwt, "manage_record", ordinary).await?;
    assert_eq!(answers().await?, 0);
    Ok(())
}

/// Wait until somebody waits for a lock of this transaction.
async fn somebody_waits_for(env: &TestServer, holder: &mut sqlx::PgConnection) -> Result<()> {
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(holder)
        .await?;
    while !sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND $1 = ANY(pg_blocking_pids(pid)))",
    )
    .bind(holder)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Ok(())
}

/// Two records of Bob in the order of their locks.
async fn two_of_bob(env: &TestServer, space: &str) -> Result<[RecordUuid; 2]> {
    let mut ids = [
        env.add_document(env.bob_id, space, "Rent", false).await?,
        env.add_document(env.bob_id, space, "Lease", false).await?,
    ];
    ids.sort_unstable();
    Ok(ids)
}

/// Bob shares a record of his with Alice.
async fn share_with_alice(env: &TestServer, id: RecordUuid, role: &str) -> Result<()> {
    let alice = json!({ "member": env.alice_role, "role": role });
    let members = format!("{}/members", path(id));
    env.bob_web()
        .await?
        .post_status(&members, alice, StatusCode::CREATED)
        .await?;
    Ok(())
}

const LOCK_RECORD: &str = "SELECT FROM context.records WHERE id = $1 FOR UPDATE NOWAIT";

/// Bob can write to the circle, but does not own it. Archiving it locks the circle and then the approvals.
pub async fn moving_locks_the_circle_first(env: &TestServer) -> Result<()> {
    let [id, _] = two_of_bob(env, "family").await?;
    let bob = env.bob_web().await?;
    let member = format!("/api/circles/family/members/{}", env.bob_role);
    let write = Some(json!({ "role": "write" }));
    bob.req_status(Method::PUT, &member, write, StatusCode::OK)
        .await?;
    let body = shown([(id, 1)], json!({ "space": env.bob_role }));
    bob.req_status(
        Method::PUT,
        "/api/content/records/space",
        Some(body),
        StatusCode::OK,
    )
    .await?;
    let revision = record(&bob, id).await?["revision"]
        .as_i64()
        .context("revision")?;
    let mut archiving = env.ephemeral_admin_pool.begin().await?;
    sqlx::query("SELECT FROM context.circles WHERE name = 'family' FOR UPDATE")
        .execute(&mut *archiving)
        .await?;
    let archive = async {
        somebody_waits_for(env, &mut archiving).await?;
        sqlx::query(LOCK_RECORD)
            .bind(id.as_uuid())
            .execute(&mut *archiving)
            .await
            .context("the move holds the record")?;
        archiving.rollback().await?;
        anyhow::Ok(())
    };
    let body = json!({ "ids": [id], "expected_revisions": { id.to_string(): revision }, "space": "family" });
    let change = bob.req_status(
        Method::PUT,
        "/api/content/records/space",
        Some(body),
        StatusCode::OK,
    );
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(archive, change)
    })
    .await??;
    Ok(())
}

/// Alice owns the circle and Bob both records, she only the second one. Taking them out locks both by ID.
pub async fn the_owner_of_a_circle_locks_in_order(env: &TestServer) -> Result<()> {
    let ids = two_of_bob(env, "family").await?;
    share_with_alice(env, ids[1], "owner").await?;
    let alice = env.alice_web().await?;
    let mut changing = env.ephemeral_admin_pool.begin().await?;
    sqlx::query(LOCK_RECORD)
        .bind(ids[0].as_uuid())
        .execute(&mut *changing)
        .await?;
    let other = async {
        somebody_waits_for(env, &mut changing).await?;
        sqlx::query(LOCK_RECORD)
            .bind(ids[1].as_uuid())
            .execute(&mut *changing)
            .await
            .context("Alice holds the second record")?;
        changing.rollback().await?;
        anyhow::Ok(())
    };
    let change = alice.req_status(
        Method::DELETE,
        "/api/content/records/access",
        Some(json!({ "ids": ids, "circle": "family" })),
        StatusCode::OK,
    );
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(other, change)
    })
    .await??;
    Ok(())
}

/// Taking away one access locks the record first, like the call for several records. Otherwise each could wait for the other.
pub async fn taking_one_access_away_locks_the_record_first(env: &TestServer) -> Result<()> {
    let [id, _] = two_of_bob(env, "family").await?;
    share_with_alice(env, id, "read").await?;
    let member = format!("{}/members/{}", path(id), env.alice_role);
    // Bob owns the record, and Alice the circle.
    for (person, url, access) in [
        (
            env.bob_web().await?,
            member,
            "SELECT FROM context.record_members WHERE record_id = $1 AND role = 'read' FOR UPDATE NOWAIT",
        ),
        (
            env.alice_web().await?,
            format!("{}/circles/family", path(id)),
            "SELECT FROM context.record_circles WHERE record_id = $1 FOR UPDATE NOWAIT",
        ),
    ] {
        let mut changing = env.ephemeral_admin_pool.begin().await?;
        sqlx::query(LOCK_RECORD)
            .bind(id.as_uuid())
            .execute(&mut *changing)
            .await?;
        let other = async {
            somebody_waits_for(env, &mut changing).await?;
            let locked = sqlx::query(access)
                .bind(id.as_uuid())
                .execute(&mut *changing)
                .await
                .with_context(|| format!("{url} holds the access"))?;
            assert_eq!(locked.rows_affected(), 1);
            changing.rollback().await?;
            anyhow::Ok(())
        };
        let change = person.req_status(Method::DELETE, &url, Some(json!({})), StatusCode::OK);
        tokio::time::timeout(Duration::from_secs(20), async {
            tokio::try_join!(other, change)
        })
        .await??;
    }
    Ok(())
}

/// Alice waits for the lock of the first record, and becomes an owner of the second one meanwhile. She has no lock for that.
pub async fn a_new_owner_tries_again(env: &TestServer) -> Result<()> {
    let ids = two_of_bob(env, &env.bob_role).await?;
    share_with_alice(env, ids[0], "owner").await?;
    share_with_alice(env, ids[1], "read").await?;
    let (alice, bob) = (env.alice_web().await?, env.bob_web().await?);
    let mut changing = env.ephemeral_admin_pool.begin().await?;
    sqlx::query(LOCK_RECORD)
        .bind(ids[0].as_uuid())
        .execute(&mut *changing)
        .await?;
    let member = format!("{}/members/{}", path(ids[1]), env.alice_role);
    let promote = async {
        somebody_waits_for(env, &mut changing).await?;
        let owner = Some(json!({ "role": "owner" }));
        bob.req_status(Method::PUT, &member, owner, StatusCode::OK)
            .await?;
        changing.rollback().await?;
        anyhow::Ok(())
    };
    let archive = |expected| {
        let body = shown(ids.map(|id| (id, 1)), json!({}));
        let url = "/api/content/records/archive";
        alice.req_status(Method::POST, url, Some(body), expected)
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(promote, archive(StatusCode::CONFLICT))
    })
    .await??;
    for id in ids {
        assert!(record(&alice, id).await?["archived_at"].is_null());
    }
    archive(StatusCode::OK).await?;
    Ok(())
}

/// Run `change`, which touches the approvals of Bob for both records (`ids`, sorted), while somebody else holds one of them. It has to
/// wait for that one without holding the other.
async fn while_approvals_end<T>(
    env: &TestServer,
    ids: Vec<RecordUuid>,
    change: impl Future<Output = Result<T>>,
) -> Result<()> {
    // The approval of the second record comes first.
    let mut approvals = [uuid::Uuid::now_v7(), uuid::Uuid::now_v7()];
    approvals.sort_unstable();
    let [first, second] = approvals;
    for (approval, record) in [(second, ids[0]), (first, ids[1])] {
        sqlx::query(
            "INSERT INTO context.record_grants (id, user_id, agent_id, record_id, asked, level, granted_at)
             SELECT $1, user_id, agent_id, $2, 'read', 'read', now() FROM context.agents WHERE user_id = $3 LIMIT 1",
        )
        .bind(approval)
        .bind(record.as_uuid())
        .bind(env.bob_id.as_uuid())
        .execute(&env.ephemeral_admin_pool)
        .await?;
    }

    let lock = "SELECT FROM context.record_grants WHERE id = $1 FOR UPDATE NOWAIT";
    let mut ending = env.ephemeral_admin_pool.begin().await?;
    let locked = sqlx::query(lock).bind(first).execute(&mut *ending).await?;
    assert_eq!(locked.rows_affected(), 1);
    let end = async {
        somebody_waits_for(env, &mut ending).await?;
        sqlx::query(lock)
            .bind(second)
            .execute(&mut *ending)
            .await
            .context("the change holds the second approval while it waits")?;
        ending.rollback().await?;
        anyhow::Ok(())
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(end, change)
    })
    .await
    .context("the change did not wait")??;
    Ok(())
}

/// Whoever ends approvals locks them by ID. A change of several records does the same, or each could wait for the other.
pub async fn approvals_are_locked_in_one_order(env: &TestServer) -> Result<()> {
    const RECORDS: &str = "/api/content/records";
    let alice = env.alice_web().await?;
    env.tool_ok(&env.bob_jwt()?, "orient", json!({})).await?;
    for (method, action, more) in [
        (Method::PUT, "space", json!({ "space": env.alice_space })),
        (Method::PUT, "sensitive", json!({ "sensitive": true })),
        (Method::DELETE, "access", json!({})),
        (Method::POST, "delete", json!({})),
    ] {
        let mut ids = Vec::new();
        for title in ["Rent", "Lease"] {
            let id = env
                .add_document(env.alice_id, "family", title, false)
                .await?;
            let bob = json!({ "member": env.bob_role, "role": "read" });
            alice
                .post_status(&format!("{}/members", path(id)), bob, StatusCode::CREATED)
                .await?;
            ids.push(id);
        }
        ids.sort_unstable();
        let body = if action == "access" {
            json!({ "ids": ids, "member": env.bob_role })
        } else {
            shown(ids.iter().map(|id| (*id, 1)), more)
        };
        let url = format!("{RECORDS}/{action}");
        let change = alice.req_status(method, &url, Some(body), StatusCode::OK);
        while_approvals_end(env, ids, change)
            .await
            .context(action)?;
    }
    Ok(())
}

/// The first record goes home with Bob. The second stays, because Alice owns it too. Both approvals can end.
pub async fn leaving_a_circle_locks_approvals_in_order(env: &TestServer) -> Result<()> {
    let bob = env.bob_web().await?;
    env.tool_ok(&env.bob_jwt()?, "orient", json!({})).await?;
    let [home, stays] = two_of_bob(env, "family").await?;
    share_with_alice(env, stays, "owner").await?;
    let url = format!("/api/circles/family/members/{}", env.bob_role);
    let leave = bob.req_status(Method::DELETE, &url, None, StatusCode::OK);
    while_approvals_end(env, vec![home, stays], leave).await?;
    assert_eq!(record(&bob, home).await?["space"], json!(env.bob_role));
    assert_eq!(record(&bob, stays).await?["space"], "family");
    Ok(())
}
