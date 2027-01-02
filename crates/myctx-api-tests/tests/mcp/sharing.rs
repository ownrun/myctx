//! Who may share, move and archive documents and files, one or several at once.
use std::time::Duration;

use anyhow::{Context, Result};
use http::{Method, StatusCode};
use myctx_test_server::fixtures::{
    NewFile, RECORD_ACCESS, TestServer, WebClient, json_arr, json_str, named, shown,
};
use myctx_types::{ApprovalTime, RecordKind, RecordUuid};
use serde_json::{Value, json};

use crate::saving::set_level;
use crate::trash::{add, add_scan};

pub fn path(id: RecordUuid) -> String {
    format!("/api/content/records/{id}")
}

async fn record(web: &WebClient<'_>, id: RecordUuid) -> Result<Value> {
    web.get_json(&path(id)).await
}

/// The calls for one record that need its owner.
fn owner_calls(env: &TestServer, id: RecordUuid) -> [(&'static str, Value); 4] {
    [
        (
            "manage_record_access",
            json!({ "ids": [id], "action": "share", "member": env.kid_role, "role": "read", "reason": "test" }),
        ),
        (
            "manage_record_access",
            json!({ "ids": [id], "action": "share", "circle": "family", "role": "write", "reason": "test" }),
        ),
        (
            "manage_record_access",
            json!({ "ids": [id], "action": "move", "space": "family", "reason": "test" }),
        ),
        (
            "manage_record",
            json!({ "ids": [id], "action": "archive", "reason": "test" }),
        ),
    ]
}

/// Somebody shares a document that is being shared the same way. That waits for the first one, and then has nothing to do.
pub async fn sharing_at_once(env: &TestServer) -> Result<()> {
    let db = &env.ephemeral_admin_pool;
    let alice_jwt = env.alice_jwt()?;
    let id = add(env, RecordKind::Document, "Alarm").await?;
    for (insert, with, name) in [
        (
            "INSERT INTO context.record_members (record_id, user_id, role)
             SELECT $1, id, 'read' FROM context.users WHERE username = $2",
            "member",
            env.kid_role.as_str(),
        ),
        (
            "INSERT INTO context.record_circles (record_id, circle, access) VALUES ($1, $2, 'read')",
            "circle",
            "family",
        ),
    ] {
        let mut first = db.begin().await?;
        let added = sqlx::query(insert)
            .bind(id.as_uuid())
            .bind(name)
            .execute(&mut *first)
            .await?;
        assert_eq!(added.rows_affected(), 1);
        let commit_once_blocked = async {
            while !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT FROM pg_stat_activity
                 WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0)",
            )
            .fetch_one(db)
            .await?
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            first.commit().await?;
            anyhow::Ok(())
        };
        let mut second =
            json!({ "ids": [id], "action": "share", "role": "read", "reason": "test" });
        second[with] = json!(name);
        let ((), shared) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::try_join!(
                commit_once_blocked,
                env.tool_ok(&alice_jwt, "manage_record_access", second)
            )
        })
        .await
        .context("the second one did not wait")??;
        assert_eq!(shared["records"][0]["changed"], false, "{shared}");
    }
    Ok(())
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
        alice.share([id], shared).await?;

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

        // The person can take away the right to change something.
        set_level(&alice, "read").await?;
        for (tool, args) in owner_calls(env, id) {
            env.tool_err(&alice_jwt, tool, args, "WRITE_ACCESS_DENIED")
                .await?;
        }
        set_level(&alice, "edit").await?;

        for (tool, args) in owner_calls(env, id) {
            // The move adds the link to the circle by itself.
            if args["action"] == "move" {
                alice.unshare([id], json!({ "circle": "family" })).await?;
            }
            env.tool_ok(&alice_jwt, tool, args).await?;
        }
        // While it is archived, shares that are there can change. It does not move and gets no new ones.
        for (who, name) in [("member", &*env.kid_role), ("circle", "family")] {
            let mut args = json!({ "ids": [id], "action": "set_role", "reason": "test" });
            args[who] = json!(name);
            for to in ["write", "read"] {
                args["role"] = json!(to);
                env.tool_ok(&alice_jwt, "manage_record_access", args.clone())
                    .await?;
            }
        }
        let away = json!({
            "ids": [id], "action": "move", "space": env.alice_space, "reason": "test"
        });
        env.tool_err(&alice_jwt, "manage_record_access", away, "RECORD_ARCHIVED")
            .await?;
        for sensitive in [true, false] {
            alice.set_sensitive(&id.to_string(), sensitive).await?;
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

        // Taking access away and letting somebody write who reads it already needs nobody.
        for change in [
            json!({ "action": "unshare", "member": env.kid_role }),
            json!({ "action": "set_role", "member": env.bob_role, "role": "read" }),
            json!({ "action": "set_role", "member": env.bob_role, "role": "write" }),
            json!({ "action": "set_role", "circle": "family", "role": "read" }),
            json!({ "action": "set_role", "circle": "family", "role": "write" }),
        ] {
            let mut args = change;
            args["ids"] = json!([id]);
            args["reason"] = json!("test");
            env.tool_ok(&alice_jwt, "manage_record_access", args)
                .await?;
        }

        // An approval to edit does not cover who else gets a sensitive record. The person allows each change of that once.
        let args = json!({ "edit_ids": [id], "reason": "test" });
        let asked = env
            .tool_ok(&alice_jwt, "create_approval_link", args)
            .await?;
        alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
        let mut calls = owner_calls(env, id).to_vec();
        let archive = calls.pop();
        calls[2].1["space"] = json!(env.alice_space);
        calls.remove(1);
        for (tool, args) in calls {
            let before = revision().await?;
            let refused = env
                .tool_err(&alice_jwt, tool, args.clone(), "PERSON_REQUIRED")
                .await?;
            assert_eq!(revision().await?, before);
            alice.answer_change(&refused, true).await?;
            let done = result_of(env, &alice_jwt, tool, &refused).await?;
            assert_eq!(done["records"][0]["changed"], true, "{done}");
        }
        let shown = record(&alice, id).await?;
        assert_eq!(shown["space"], json!(env.alice_space), "{shown}");

        // Neither archiving nor restoring changes who can open it, so the assistant may do both.
        let (tool, mut args) = archive.context("archive")?;
        let archived = env.tool_ok(&alice_jwt, tool, args.clone()).await?;
        assert_eq!(archived["records"][0]["changed"], true);
        assert_eq!(archived["records"][0]["revision"], revision().await?);
        args["action"] = json!("restore");
        let restored = env.tool_ok(&alice_jwt, tool, args).await?;
        assert_eq!(restored["records"][0]["changed"], true);
        assert_eq!(restored["records"][0]["revision"], revision().await?);
        assert!(record(&alice, id).await?["archived_at"].is_null());

        let args = json!({
            "ids": [id], "action": "mark_ordinary", "reason": "test"
        });
        let refused = env
            .tool_err(&alice_jwt, tool, args.clone(), "PERSON_REQUIRED")
            .await?;
        assert_eq!(record(&alice, id).await?["sensitive"], true);
        alice.answer_change(&refused, true).await?;
        let ordinary = record(&alice, id).await?;
        assert_eq!(ordinary["sensitive"], false);
        let done = result_of(env, &alice_jwt, tool, &refused).await?;
        assert_eq!(done["records"][0]["changed"], true);
        assert_eq!(done["records"][0]["revision"], ordinary["revision"]);
        // Already ordinary, so this needs no click and keeps the revision.
        let again = env.tool_ok(&alice_jwt, tool, args.clone()).await?;
        let mut expected = done["records"].clone();
        expected[0]["changed"] = json!(false);
        assert_eq!(again, json!({ "records": expected }));
        // The answer is used up, so making it ordinary once more needs a new one.
        alice.set_sensitive(&id.to_string(), true).await?;
        env.tool_err(&alice_jwt, tool, args, "PERSON_REQUIRED")
            .await?;

        // Ending a share works without a restore too. Then nobody can share it with him again before one.
        let args = json!({ "ids": [id], "action": "archive", "reason": "test" });
        env.tool_ok(&alice_jwt, tool, args).await?;
        let opened = path(id);
        bob.get_status(&opened, StatusCode::OK).await?;
        let bobs = json!({ "member": env.bob_role });
        alice.unshare([id], bobs).await?;
        bob.get_status(&opened, StatusCode::NOT_FOUND).await?;
        let again = json!({ "member": env.bob_role, "role": "read" });
        alice
            .expect_err(
                Method::POST,
                RECORD_ACCESS,
                Some(named([id], again)?),
                StatusCode::CONFLICT,
                "record_archived",
            )
            .await?;
    }
    Ok(())
}

/// The page of a `PERSON_REQUIRED`.
pub fn question(refused: &Value) -> Result<String> {
    let url = json_str(&refused["error"]["details"], "approval_url")?;
    Ok(format!(
        "/api/questions/{}",
        WebClient::approval_id_from_url(url)?
    ))
}

fn request_id(refused: &Value) -> Value {
    refused["error"]["details"]["request_id"].clone()
}

/// What an assistant learns after the person allowed it.
pub async fn result_of(env: &TestServer, jwt: &str, tool: &str, refused: &Value) -> Result<Value> {
    env.tool_ok(jwt, tool, only_result(tool, refused)).await
}

/// The other arguments do not matter, but the schema wants some of them.
fn only_result(tool: &str, refused: &Value) -> Value {
    let mut call = json!({ "reason": "test", "request_id": request_id(refused) });
    match tool {
        "manage_assistant" => {}
        "manage_record_access" => {
            call["action"] = json!("leave");
            call["ids"] = json!([]);
        }
        _ => call["action"] = json!("archive"),
    }
    if tool == "manage_circle" {
        call["circle"] = json!("vaults");
    }
    call
}

/// The rule is the same for a document and a file, so one call about both gives one reason.
pub async fn only_an_owner_can_share(env: &TestServer) -> Result<()> {
    let note = add(env, RecordKind::Document, "Garden").await?;
    let plan = add(env, RecordKind::File, "Plan").await?;
    let write = json!({ "member": env.bob_role, "role": "write" });
    env.alice_web().await?.share([note, plan], write).await?;
    for with in [
        json!({ "member": env.kid_role }),
        json!({ "circle": "family" }),
    ] {
        let mut call =
            json!({ "action": "share", "ids": [note, plan], "role": "read", "reason": "test" });
        call.as_object_mut()
            .context("call")?
            .extend(with.as_object().context("with")?.clone());
        let refused = env
            .tool_err(
                &env.bob_jwt()?,
                "manage_record_access",
                call,
                "OWNER_ACCESS_REQUIRED",
            )
            .await?;
        let text = json_str(&refused["error"], "message")?;
        assert_eq!(
            text.matches("Only an owner can share it: ").count(),
            1,
            "{text}"
        );
        assert!(!text.contains("document"), "{text}");
        assert!(
            [note, plan].iter().all(|id| text.contains(&id.to_string())),
            "{text}"
        );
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
    let share = |member: &str, role: &str| json!({ "ids": [id], "action": "share", "member": member, "role": role, "reason": "Bob waters the plants" });
    let access = "manage_record_access";

    // What cannot work is refused at once, so the person gets no question about it.
    env.tool_err(&jwt, access, share("nobody", "read"), "INVALID_INPUT")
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
    let reason = "It needs you, because it is about something sensitive.";
    assert_eq!(shown["change"]["reason"], reason);
    let listed = &shown["change"]["records"][0];
    assert_eq!(
        (
            &listed["sensitive"],
            &listed["by_assistant"],
            &listed["title_before"]
        ),
        (&json!(true), &Value::Null, &Value::Null)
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

    // The ID returns the result as often as the assistant asks. If the person takes the access back, only a call
    // without it asks again.
    let revision = record(&alice, id).await?["revision"].clone();
    let done = result_of(env, &jwt, access, &refused).await?;
    assert_eq!(
        done,
        json!({ "allowed": true, "records": [
            { "id": id, "kind": "document", "title": "Alarm", "revision": revision, "changed": true }
        ] })
    );
    let bobs = json!({ "member": env.bob_role });
    alice.unshare([id], bobs).await?;
    assert_eq!(result_of(env, &jwt, access, &refused).await?, done);
    bob.get_status(&path(id), StatusCode::NOT_FOUND).await?;
    let again = env
        .tool_err(
            &jwt,
            access,
            share(&env.bob_role, "read"),
            "PERSON_REQUIRED",
        )
        .await?;
    // Somebody was faster, so there is nothing left to allow. The person can still close the question.
    let bobs = json!({ "member": env.bob_role, "role": "read" });
    alice.share([id], bobs).await?;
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
    let link = json!({ "ids": [id], "action": "share", "circle": "family", "role": "write", "reason": "test" });
    let denied = env.tool_err(&jwt, access, link, "REQUEST_DENIED").await?;
    let details = &denied["error"]["details"];
    assert!(details["ends_at"].is_string(), "{denied}");
    let agents = alice.get_json("/api/agents").await?;
    let console = format!("/?tab=agents&agent={}", json_str(&agents[0], "id")?);
    assert_eq!(details["console_url"], env.url(&console));
    assert!(details["approval_url"].is_null() && details["request_id"].is_null());
    let mut same = share(&env.kid_role, "read");
    same["request_id"] = request_id(&refused);
    let result = env.tool_err(&jwt, access, same, "REQUEST_DENIED").await?;
    assert_eq!(result["error"]["details"], *details);
    bob.get_status(&path(id), StatusCode::OK).await?;
    assert_eq!(alice.get_json("/api/questions").await?, json!([]));

    // Who left cannot find it any more, but the assistant still learns that it is done.
    let joint = add(env, RecordKind::Document, "Joint").await?;
    alice.set_sensitive(&joint.to_string(), true).await?;
    let owner = json!({ "member": env.bob_role, "role": "owner" });
    alice.share([joint], owner).await?;
    let leave = json!({ "ids": [joint], "action": "leave", "reason": "test" });
    let refused = env
        .tool_err(&jwt, access, leave.clone(), "PERSON_REQUIRED")
        .await?;
    let change = alice.answer_change(&refused, true).await?;
    assert_eq!(change["effects"], json!(["You can no longer open it."]));
    assert_eq!(
        change["lasting"],
        json!(["You cannot give yourself access to it again. Only an owner can."])
    );
    let done = result_of(env, &jwt, access, &refused).await?;
    assert_eq!(done["records"], json!([{ "id": joint }]), "{done}");

    // A page that would not do what it showed does not even send the text to PostgreSQL. Without this function, that would
    // be an internal error and not a conflict.
    let diary = add(env, RecordKind::Document, "Diary").await?;
    alice.set_sensitive(&diary.to_string(), true).await?;
    let mark = json!({ "ids": [diary], "action": "mark_ordinary", "reason": "test" });
    let refused = env
        .tool_err(&jwt, "manage_record", mark, "PERSON_REQUIRED")
        .await?;
    let page = question(&refused)?;
    let old = alice.get_json(&page).await?["change"]["seen"].clone();
    let bobs = json!({ "member": env.bob_role, "role": "read" });
    alice.share([diary], bobs).await?;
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
    assert_eq!(record(&alice, diary).await?["sensitive"], false);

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
        .share([safe], json!({ "circle": "vaults", "role": "read" }))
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
    assert_eq!(change["records"][0]["title"], "Safe", "{change}");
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

/// An assistant can ask for other limits of its own.
pub async fn asking_about_assistants(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let id = add(env, RecordKind::Document, "Alarm").await?;
    let tool = "manage_assistant";
    let call = || json!({ "reason": "test" });
    let ask = async |args: &Value| {
        env.tool_err(&jwt, tool, args.clone(), "PERSON_REQUIRED")
            .await
    };

    // The page shows the old and the new limits. What is left out stays.
    let mut limits = call();
    env.tool_err(&jwt, tool, limits.clone(), "INVALID_INPUT")
        .await?;
    limits["level"] = json!("edit");
    // It has that already. The person sees it, and can only deny it.
    let same = alice.get_json(&question(&ask(&limits).await?)?).await?;
    assert!(same["change"]["seen"].is_null(), "{same}");
    limits["level"] = json!("read");
    limits["record_ids"] = json!([id]);
    let refused = ask(&limits).await?;
    let change = alice.answer_change(&refused, true).await?;
    assert_eq!(
        change["effects"],
        json!([
            "It can find and read ordinary documents and files. Until now: find, read and change.",
            format!("It finds only \"Alarm\" in {}.", env.alice_space),
            "It cannot see or use your connected accounts.",
        ])
    );
    // It still gets the result with its new limits.
    let done = result_of(env, &jwt, tool, &refused).await?;
    assert_eq!(done, json!({ "allowed": true, "records": [] }));
    let now = env.tool_ok(&jwt, "orient", json!({})).await?;
    assert_eq!(
        (&now["level"], &now["selected_only"]),
        (&json!("read"), &json!(true))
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
    // It always gets a link. Only the person learns what is not there, and can only deny that.
    let missing = RecordUuid::now_v7();
    for (field, name, problem) in [
        ("circles", json!("vaults"), None),
        (
            "circles",
            json!("nothing-here"),
            Some("nothing-here".into()),
        ),
        ("record_ids", json!(hidden), None),
        ("record_ids", json!(missing), Some(missing.to_string())),
    ] {
        let mut limits = call();
        limits[field] = json!([name]);
        let refused = ask(&limits).await?;
        let details = refused["error"]["details"].as_object().context("details")?;
        assert_eq!(
            details.keys().collect::<Vec<_>>(),
            ["approval_url", "ends_at", "request_id"],
            "{refused}"
        );
        let shown = alice.get_json(&question(&refused)?).await?["change"].clone();
        assert_eq!(shown["seen"].is_null(), problem.is_some(), "{shown}");
        if let Some(problem) = problem {
            assert!(shown["effects"].to_string().contains(&problem), "{shown}");
        }
    }
    // Another order is the same request.
    let mut several = call();
    several["circles"] = json!(["vaults", "family"]);
    let first = question(&ask(&several).await?)?;
    several["circles"] = json!(["family", "vaults", "family"]);
    assert_eq!(question(&ask(&several).await?)?, first);
    // Its errors name the field that is wrong, and a list may be empty.
    for (ids, problem) in [
        (vec!["nothing"; 1], "Invalid UUID for `record_ids`."),
        (
            vec!["nothing"; 101],
            "`record_ids` can have up to 100 UUIDs, not 101.",
        ),
    ] {
        let mut wrong = call();
        wrong["record_ids"] = json!(ids);
        let refused = env.tool_err(&jwt, tool, wrong, "INVALID_INPUT").await?;
        assert_eq!(refused["error"]["message"], problem);
    }
    // A selection does not go together with everything.
    let mut both = call();
    both["selected_only"] = json!(false);
    both["circles"] = json!(["vaults"]);
    env.tool_err(&jwt, tool, both, "INVALID_INPUT").await?;
    Ok(())
}

/// The page also says what stays, because the same level opens much more without a selection.
pub async fn asking_for_another_level(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let id = add(env, RecordKind::Document, "Alarm").await?;
    env.tool_ok(&jwt, "orient", json!({})).await?;
    let own = json_str(&alice.get_json("/api/agents").await?[0], "id")?.to_string();
    let agent = format!("/api/agents/{own}");
    let wrong_query = alice
        .get_status(&format!("{agent}?offset=many"), StatusCode::BAD_REQUEST)
        .await?;
    assert_eq!(wrong_query.json::<Value>().await?["code"], "invalid_input");
    let wanted = json!({ "level": "edit", "reason": "test" });
    for (selected, records, stays) in [
        (
            true,
            json!([id]),
            format!("It still finds only \"Alarm\" in {}.", env.alice_space),
        ),
        (
            false,
            json!([]),
            "It still finds everything you can.".into(),
        ),
    ] {
        let limits = json!({
            "revision": alice.get_json(&agent).await?["revision"], "selected": selected,
            "level": "read", "records": records, "circles": []
        });
        alice.put_status(&agent, limits, StatusCode::OK).await?;
        let refused = env
            .tool_err(&jwt, "manage_assistant", wanted.clone(), "PERSON_REQUIRED")
            .await?;
        let change = alice.answer_change(&refused, true).await?;
        let line =
            "It can find, read and change ordinary documents and files. Until now: find and read.";
        assert_eq!(change["effects"], json!([line, stays]));
        let now = env.tool_ok(&jwt, "orient", json!({})).await?;
        assert_eq!(
            (&now["level"], &now["selected_only"]),
            (&json!("edit"), &json!(selected))
        );
    }
    Ok(())
}

pub async fn a_document_with_its_files(env: &TestServer) -> Result<()> {
    const ACCESS: &str = RECORD_ACCESS;
    let (alice, bob, kid) = (
        env.alice_web().await?,
        env.bob_web().await?,
        env.kid_web().await?,
    );
    let document = add(env, RecordKind::Document, "Insurance").await?;
    // Not in the order of their titles, which the answers have.
    let codes = add_scan(env, "b-codes.txt", Some(document)).await?;
    let policy = add_scan(env, "a-policy.txt", Some(document)).await?;
    let shown = add_scan(env, "c-shown.txt", Some(document)).await?;
    let private = add_scan(env, "private.txt", None).await?;
    alice.set_sensitive(&codes.to_string(), true).await?;
    let files = [policy, codes, shown];
    let member = |id| json!({ "ids": [id], "member": env.bob_role, "role": "read" });
    alice
        .post_json(ACCESS, member(shown), StatusCode::OK)
        .await?;

    // Sharing the document leaves the files alone, and says which ones.
    let answer = alice
        .share(
            [document],
            json!({ "member": env.bob_role, "role": "read" }),
        )
        .await?;
    let left = json!([
        { "id": policy, "title": "a-policy.txt", "sensitive": false, "archived_at": null, "cannot_change": false },
        { "id": codes, "title": "b-codes.txt", "sensitive": true, "archived_at": null, "cannot_change": false }
    ]);
    assert_eq!(answer["files_left_out"], left);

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
    let share = json!({ "member": env.bob_role, "role": "read" });
    alice
        .expect_err(
            Method::POST,
            ACCESS,
            Some(named(files, share.clone())?),
            StatusCode::CONFLICT,
            "person_required",
        )
        .await?;
    bob.get_status(&path(policy), StatusCode::NOT_FOUND).await?;
    alice.share(files, share).await?;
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
    let list = format!("/api/content/records?shared_with={}", env.bob_role);
    let all = alice.get_json(&list).await?;
    assert_eq!(json_arr(&all, "records")?.len(), 4);
    assert!(!all.to_string().contains(&private.to_string()));
    let page = alice.get_json(&format!("{list}&limit=3")).await?;
    let cursor = json_str(&page, "next_cursor")?;
    let page = alice
        .get_json(&format!("{list}&limit=3&cursor={cursor}"))
        .await?;
    assert_eq!(json_arr(&page, "records")?.len(), 1);
    assert!(page["next_cursor"].is_null());
    let of_alice = format!("/api/content/records?shared_with={}", env.alice_role);
    let seen = bob.get_json(&of_alice).await?;
    assert_eq!(json_arr(&seen, "records")?.len(), 4);
    assert_eq!(kid.get_json(&of_alice).await?["records"], json!([]));

    // With their own name it lists what others share with the person, never their own records.
    let everything = [document, policy, codes, shown];
    let shared_with = async |web: &WebClient, name: &str| -> Result<usize> {
        let path = format!("/api/content/records?shared_with={name}");
        let list = web.get_json(&path).await?.to_string();
        Ok(everything
            .iter()
            .filter(|id| list.contains(&id.to_string()))
            .count())
    };
    assert_eq!(shared_with(&bob, &env.bob_role).await?, 4);
    assert_eq!(shared_with(&alice, &env.alice_role).await?, 0);
    assert_eq!(shared_with(&kid, &env.kid_role).await?, 0);
    // An archived one leaves the everyday list, but not the answer to what somebody can open.
    let revision = record(&alice, policy).await?["revision"].clone();
    let archived =
        json!({ "ids": [policy], "expected_revisions": { policy.to_string(): revision } });
    alice
        .post_status("/api/content/records/archive", archived, StatusCode::OK)
        .await?;
    assert_eq!(shared_with(&bob, &env.bob_role).await?, 3);
    for (web, with) in [(&alice, &list), (&bob, &of_alice)] {
        let seen = web.get_json(with).await?;
        let seen = json_arr(&seen, "records")?;
        let found = seen.iter().find(|row| row["id"] == json!(policy));
        assert!(found.context("policy")?["archived_at"].is_string());
    }

    // An assistant that stops sharing the document learns which files stay visible. It can ask for the sensitive one too.
    let jwt = env.alice_jwt()?;
    let mut access = json!({
        "ids": [document], "action": "unshare", "member": env.bob_role, "reason": "test"
    });
    let stopped = env
        .tool_ok(&jwt, "manage_record_access", access.clone())
        .await?;
    let files = json_arr(&stopped, "files_left_out")?;
    assert_eq!(files.len(), 3, "{stopped}");
    assert!(
        files.iter().all(|file| file["cannot_change"].is_null()
            && file["archived_at"].is_string() == (file["id"] == json!(policy))),
        "{stopped}"
    );
    assert!(
        files
            .iter()
            .any(|file| file["id"] == json!(codes) && file["sensitive"] == true),
        "{stopped}"
    );
    access["action"] = json!("share");
    access["role"] = json!("read");
    let shared = env.tool_ok(&jwt, "manage_record_access", access).await?;
    assert!(shared.get("files_left_out").is_none(), "{shared}");

    // The console learns the same, and offers to stop sharing them too.
    let bobs = json!({ "member": env.bob_role });
    let stopped = alice.unshare([document], bobs).await?;
    let still_open = json_arr(&stopped, "files_left_out")?;
    assert_eq!(still_open.len(), 3, "{stopped}");
    assert!(
        still_open.iter().all(|file| file["cannot_change"] == false),
        "{stopped}"
    );
    alice
        .post_json(ACCESS, member(document), StatusCode::OK)
        .await?;

    // Bob is not in this circle, but sees that the document is.
    let club = json!({ "action": "create", "circle": "club", "reason": "test" });
    env.tool_ok(&jwt, "manage_circle", club).await?;
    alice
        .share([document], json!({ "circle": "club", "role": "read" }))
        .await?;
    let of_club = bob
        .get_json("/api/content/records?shared_with=club")
        .await?;
    assert_eq!(json_arr(&of_club, "records")?.len(), 1, "{of_club}");
    let archived = bob
        .get_json("/api/content/records?shared_with=club&archived=only")
        .await?;
    assert_eq!(archived["records"], json!([]));
    alice
        .unshare([document], json!({ "circle": "club" }))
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
    let restore = json!({ "action": "restore", "ids": [policy], "reason": "test" });
    env.tool_ok(&jwt, "manage_record", restore).await?;
    alice
        .post_json(
            ACCESS,
            json!({ "ids": [document, policy], "circle": "family", "role": "read" }),
            StatusCode::OK,
        )
        .await?;
    kid.get_status(&path(policy), StatusCode::OK).await?;
    let of_family = alice
        .get_json("/api/content/records?shared_with=family")
        .await?;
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
    bob.share([of_bob], member).await?;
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

    // The files of a document stay on it, archived or not. If they stay behind, the assistant hears it.
    assert_eq!(json_arr(&get(document).await?, "files")?.len(), 2);
    let jwt = env.alice_jwt()?;
    let open = json!({ "id": document });
    let opened = env.tool_ok(&jwt, "get_record", open).await?;
    assert!(opened["files"][0]["archived_at"].is_string(), "{opened}");
    let restore = |ids: &[RecordUuid]| json!({ "ids": ids, "action": "restore", "reason": "test" });
    let restored = env
        .tool_ok(&jwt, "manage_record", restore(&[document]))
        .await?;
    let left = json_arr(&restored, "files_left_out")?;
    assert_eq!(left.len(), 2, "{restored}");
    assert!(
        left.iter().all(|file| file["archived_at"].is_string()),
        "{restored}"
    );
    assert_eq!(restored["records"][0]["title"], "Car", "{restored}");
    assert_eq!(restored["records"][0]["kind"], "document", "{restored}");
    let left = get(document).await?;
    let left = json_arr(&left, "files")?;
    assert_eq!(left.len(), 2);
    assert!(left.iter().all(|file| file["archived_at"].is_string()));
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
            "person_required",
        )
        .await?;
    let two = shown(
        now(&[document, photo]).await?,
        json!({ "sensitive": false }),
    );
    alice.change(Method::PUT, &sensitive, two).await?;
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
        alice.share([id], shared).await?;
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
    env.tool_err(&bob_jwt, "get_record", json!({ "id": hidden }), "NOT_FOUND")
        .await?;
    // Nor does he learn that it is attached, and it stays.
    let unseen = env.tool_err(&bob_jwt, LINKS, call("unlink", hidden), "NOT_FOUND");
    assert_eq!(unseen.await?["error"]["message"], "Link not found.");
    assert_eq!(
        json_arr(&record(&alice, document).await?, "files")?.len(),
        1
    );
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
        let share = json!({ "ids": [id], "action": "share", "circle": "club", "role": "write", "reason": "test" });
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
    env.tool_err(&alice_jwt, LINKS, call("unlink", old), "RECORD_ARCHIVED")
        .await?;
    // Nor for an ordinary one. Other records can still link to it, and end that.
    alice.set_sensitive(&document.to_string(), false).await?;
    for (action, from, to, allowed) in [
        ("link", document, bill, false),
        ("link", bill, document, true),
        ("unlink", bill, document, true),
    ] {
        let args = json!({
            "action": action, "from_id": from, "to_id": to, "relation": "related", "reason": "test"
        });
        if allowed {
            env.tool_ok(&alice_jwt, LINKS, args).await?;
        } else {
            env.tool_err(&alice_jwt, LINKS, args, "RECORD_ARCHIVED")
                .await?;
        }
    }
    env.tool_err(&alice_jwt, LINKS, call("unlink", old), "RECORD_ARCHIVED")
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
            "share" => {
                call["member"] = json!(env.bob_role);
                call["role"] = json!("read");
            }
            _ => call["member"] = json!(env.bob_role),
        }
        call
    };
    let family = |action: &str, ids: &[RecordUuid]| {
        let mut call =
            json!({ "ids": ids, "action": action, "circle": "family", "reason": "test" });
        if action == "share" {
            call["role"] = json!("write");
        }
        call
    };
    let share = async |call: Value| env.tool_ok(&jwt, "manage_record_access", call).await;
    let with = async |jwt: &str, name: &str| -> Result<Vec<Value>> {
        let args = json!({ "shared_with": name });
        let found = env.search_records(jwt, args).await?;
        Ok(json_arr(&found, "records")?
            .iter()
            .map(|hit| hit["id"].clone())
            .collect())
    };

    // One that the assistant cannot share leaves all as they are.
    for refused in [codes, RecordUuid::now_v7()] {
        let call = call("share", &[document, plan, refused]);
        let (failed, answer, _) = env.call_tool(&jwt, "manage_record_access", call).await?;
        assert!(failed, "{answer}");
        bob.get_status(&path(document), StatusCode::NOT_FOUND)
            .await?;
    }
    alice
        .share([plan], json!({ "member": env.bob_role, "role": "write" }))
        .await?;
    let shared = share(call("share", &[document, plan])).await?;
    assert_eq!(shared["kept"], json!([plan]), "{shared}");
    assert_eq!(with(&jwt, &env.bob_role).await?.len(), 2);
    assert_eq!(with(&bob_jwt, &env.bob_role).await?.len(), 2);
    assert_eq!(with(&jwt, &env.alice_role).await?, [] as [Value; 0]);
    let mut one = json!({ "shared_with": env.bob_role, "limit": 1 });
    let mut pages = Vec::new();
    for _ in 0..2 {
        let found = env.search_records(&jwt, one.clone()).await?;
        pages.push(found["records"][0]["id"].clone());
        one["cursor"] = found["next_cursor"].clone();
    }
    pages.sort_by_key(Value::to_string);
    let mut both = [json!(document), json!(plan)];
    both.sort_by_key(Value::to_string);
    assert_eq!(pages, both);
    for (args, code) in [
        (json!({ "shared_with": "nobody" }), "NOT_FOUND"),
        (json!({ "shared_with": " " }), "INVALID_INPUT"),
        (
            json!({ "shared_with": env.bob_role, "query": "House" }),
            "INVALID_INPUT",
        ),
    ] {
        env.tool_err(&jwt, "search", args, code).await?;
    }
    // The mailbox would answer as if nobody had limited the search.
    let both = json!({ "shared_with": env.bob_role, "in": ["myctx", "mail"] });
    let refused = env.tool_err(&jwt, "search", both, "INVALID_INPUT").await?;
    let says = json_str(&refused["error"], "message")?;
    assert!(says.contains("works only in `myctx`"), "{says}");

    // The circle shows the file to Bob too, so he keeps it when the assistant stops the direct share.
    share(family("share", &[plan])).await?;
    let one =
        json!({ "ids": [document], "action": "unshare", "member": env.bob_role, "reason": "test" });
    let stopped = share(one).await?;
    let file = &stopped["files_left_out"][0];
    assert_eq!(
        (&file["id"], &file["cannot_change"]),
        (&json!(plan), &json!(true))
    );
    let stopped = share(call("unshare", &[document, plan])).await?;
    let changed: Vec<_> = json_arr(&stopped, "records")?
        .iter()
        .map(|record| (record["id"].clone(), record["changed"].clone()))
        .collect();
    let expected = [(json!(document), json!(false)), (json!(plan), json!(true))];
    assert!(
        expected.iter().all(|one| changed.contains(one)),
        "{stopped}"
    );
    record(&bob, plan).await?;
    share(family("unshare", &[plan])).await?;
    bob.get_status(&path(plan), StatusCode::NOT_FOUND).await?;

    let hidden = env
        .add_document(env.bob_id, &env.bob_role, "Hidden", false)
        .await?;
    let call_hidden = call("unshare", &[plan, hidden]);
    env.tool_err(&jwt, "manage_record_access", call_hidden, "NOT_FOUND")
        .await?;
    let too_many: Vec<_> = std::iter::repeat_with(RecordUuid::now_v7)
        .take(101)
        .collect();
    let mut both = call("share", &[plan]);
    both["circle"] = json!("family");
    let mut leave = call("unshare", &[plan]);
    leave["action"] = json!("leave");
    for wrong in [call("share", &[]), call("share", &too_many), both, leave] {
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
        if action == "move" {
            call["space"] = json!("family");
        }
        call
    };
    let tool = |call: &Value| match call["action"].as_str() {
        Some("move") => "manage_record_access",
        _ => "manage_record",
    };
    let refused =
        async |jwt: &str, call: Value, code: &str| env.tool_err(jwt, tool(&call), call, code).await;
    let apply = async |action: &str| {
        let call = call(action, &[engine, loose, document]);
        env.tool_ok(&jwt, tool(&call), call).await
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
    env.bob_web().await?.share([of_bob], share).await?;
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
    for action in [
        "archive",
        "move",
        "mark_sensitive",
        "mark_ordinary",
        "delete",
    ] {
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
        // The right to change files is missing in the sign-in, and then every right to change in the settings. The document stays too.
        let both = call(action, &[document, engine]);
        refused(&documents_only, both.clone(), "INSUFFICIENT_SCOPE").await?;
        set_level(&alice, "read").await?;
        refused(&jwt, both, "WRITE_ACCESS_DENIED").await?;
        set_level(&alice, "edit").await?;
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
    let stays = json_arr(&archived, "files_left_out")?;
    assert_eq!(stays.len(), 1, "{archived}");
    assert_eq!(stays[0]["id"], json!(sails), "{archived}");
    assert!(get(sails).await?["archived_at"].is_null());
    for id in [document, engine, loose] {
        assert!(get(id).await?["archived_at"].is_string());
    }
    // A retry finds everything done.
    assert_eq!(changed(&apply("archive").await?)?, [false; 3]);
    refused(&jwt, call("move", &[sails, engine]), "RECORD_ARCHIVED").await?;
    assert_eq!(get(sails).await?["space"], env.alice_space);
    let restored = env
        .tool_ok(&jwt, "manage_record", call("restore", &[document, sails]))
        .await?;
    assert_eq!(
        json_arr(&restored, "files_left_out")?.len(),
        1,
        "{restored}"
    );
    let restored = apply("restore").await?;
    assert!(restored.get("files_left_out").is_none(), "{restored}");

    let moved = apply("move").await?;
    let left = json_arr(&moved, "files_left_out")?;
    assert_eq!(left.len(), 1, "{moved}");
    assert_eq!(left[0]["id"], json!(sails), "{moved}");
    assert_eq!(get(engine).await?["space"], "family");
    assert_eq!(get(sails).await?["space"], env.alice_space);

    let marked = apply("mark_sensitive").await?;
    assert_eq!(json_arr(&marked, "files_left_out")?.len(), 1, "{marked}");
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
            for action in ["mark_ordinary", "move"] {
                let mut call = call(action, &[sensitive, other]);
                // Each of them would change.
                if action == "move" {
                    call["space"] = json!(env.alice_space);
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
    set_level(&alice, "read").await?;
    refused(&jwt, call("restore", &both), "WRITE_ACCESS_DENIED").await?;
    set_level(&alice, "edit").await?;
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
    let done = result_of(env, &jwt, "manage_record", &asked).await?;
    assert_eq!(changed(&done)?, [true; 2]);
    Ok(())
}

/// Wait until somebody waits for a lock of this transaction.
pub async fn somebody_waits_for(env: &TestServer, holder: &mut sqlx::PgConnection) -> Result<()> {
    waits_for(env, holder, 1).await
}

async fn waits_for(env: &TestServer, holder: &mut sqlx::PgConnection, count: i64) -> Result<()> {
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(holder)
        .await?;
    while !sqlx::query_scalar::<_, bool>(
        "SELECT count(DISTINCT pid) >= $2 FROM pg_locks WHERE NOT granted AND $1 = ANY(pg_blocking_pids(pid))",
    )
    .bind(holder)
    .bind(count)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Ok(())
}

/// An assistant cannot hide what the person allows: the page has the title from before, and the sensitive records first.
pub async fn the_page_names_what_matters_first(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let plain = add(env, RecordKind::Document, "Aquarium").await?;
    let codes = add(env, RecordKind::Document, "Safe code").await?;
    let rename = async |title: &str| -> Result<()> {
        let revision = &record(&alice, codes).await?["revision"];
        let save =
            json!({ "id": codes, "title": title, "expected_revision": revision, "reason": "test" });
        env.tool_ok(&jwt, "save_record", save).await?;
        Ok(())
    };
    // Also if it changes it twice.
    rename("Draft").await?;
    rename("Shopping").await?;
    alice.set_sensitive(&codes.to_string(), true).await?;
    let share = json!({
        "ids": [plain, codes], "action": "share", "member": env.bob_role, "role": "owner", "reason": "test"
    });
    let access = "manage_record_access";
    let refused = env.tool_err(&jwt, access, share, "PERSON_REQUIRED").await?;
    let look = async || {
        let shown = alice.get_json(&question(&refused)?).await?;
        anyhow::Ok(shown["change"].clone())
    };
    let change = look().await?;
    let named: Vec<_> = json_arr(&change, "records")?
        .iter()
        .map(|record| {
            (
                &record["title"],
                &record["sensitive"],
                &record["title_before"],
            )
        })
        .collect();
    assert_eq!(
        named,
        [
            (&json!("Shopping"), &json!(true), &json!("Safe code")),
            (&json!("Aquarium"), &json!(false), &Value::Null),
        ]
    );
    assert!(change["records"][0]["by_assistant"].is_string(), "{change}");
    let lasting = json!([format!(
        "You cannot take them away from {} again.",
        person_label(&change)?
    )]);
    assert_eq!(change["lasting"], lasting, "{change}");
    // A change of the assistant from long ago is not worth it.
    sqlx::query("UPDATE context.record_versions SET created_at = created_at - interval '8 days' WHERE record_id = $1")
        .bind(codes.as_uuid())
        .execute(&env.ephemeral_admin_pool)
        .await?;
    let later = look().await?;
    assert!(later["records"][0]["title_before"].is_null(), "{later}");
    assert!(later["records"][0]["by_assistant"].is_string(), "{later}");

    // Deleting an earlier version shows that version.
    let revision = &record(&alice, codes).await?["revision"];
    let delete = json!({ "ids": [codes], "action": "delete", "version": 1, "reason": "test" });
    let refused = env
        .tool_err(&jwt, "manage_record", delete, "PERSON_REQUIRED")
        .await?;
    let shown = alice.get_json(&question(&refused)?).await?;
    assert_eq!(shown["change"]["records"][0]["version"], 1, "{shown}");

    // Making it ordinary is about the record that the assistant asked for, not about a later one.
    let mark = json!({ "ids": [codes], "action": "mark_ordinary", "reason": "test" });
    let refused = env
        .tool_err(&jwt, "manage_record", mark, "PERSON_REQUIRED")
        .await?;
    let page = question(&refused)?;
    let change = alice.get_json(&page).await?["change"].clone();
    assert!(
        change["effects"][0]
            .as_str()
            .is_some_and(|line| line.contains("share it with anybody on this server")),
        "{change}"
    );
    assert_eq!(json_arr(&change, "lasting")?.len(), 1, "{change}");
    let edit = json!({ "text": "Written later", "expected_revision": revision });
    alice
        .req_json(Method::PATCH, &path(codes), Some(edit), StatusCode::OK)
        .await?;
    let seen = json!({ "seen": change["seen"] });
    alice
        .post_status(&page, seen, StatusCode::NOT_FOUND)
        .await?;
    env.tool_err(
        &jwt,
        "manage_record",
        only_result("manage_record", &refused),
        "NOT_FOUND",
    )
    .await?;
    assert_eq!(record(&alice, codes).await?["sensitive"], true);
    Ok(())
}

/// `Bob (bob)`, from the title of the change.
fn person_label(change: &Value) -> Result<&str> {
    json_str(change, "title")?
        .strip_prefix("Make ")
        .and_then(|rest| rest.split(" an owner of ").next())
        .context("a name in the title")
}

/// Of two answers at once, one counts.
pub async fn two_answers_at_once(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let id = add(env, RecordKind::Document, "Alarm").await?;
    alice.set_sensitive(&id.to_string(), true).await?;
    let share = json!({
        "action": "share", "ids": [id], "circle": "family", "role": "write", "reason": "test"
    });
    let refused = env
        .tool_err(&jwt, "manage_record_access", share, "PERSON_REQUIRED")
        .await?;
    let page = question(&refused)?;
    let seen = json!({ "seen": alice.get_json(&page).await?["change"]["seen"] });
    // Both wait for the lock of the person, so each has seen the request open.
    let mut held = env.ephemeral_admin_pool.begin().await?;
    sqlx::query(LOCK_PERSON)
        .bind(env.alice_id.as_uuid())
        .execute(&mut *held)
        .await?;
    let answer = async || {
        let response = alice.api(Method::POST, &page, Some(seen.clone())).await?;
        anyhow::Ok(response.status())
    };
    let release = async {
        waits_for(env, &mut held, 2).await?;
        held.rollback().await?;
        anyhow::Ok(())
    };
    let (first, second, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(answer(), answer(), release)
    })
    .await??;
    let mut both = [first, second];
    both.sort_unstable();
    assert_eq!(both, [StatusCode::OK, StatusCode::NOT_FOUND]);
    let allowed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mcp.auth_audit_log WHERE action = 'request.allow'",
    )
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(allowed, 1);
    Ok(())
}

/// A click that waits while the person changes the limits allows nothing afterwards.
pub async fn an_answer_during_new_limits(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let id = add(env, RecordKind::Document, "Alarm").await?;
    alice.set_sensitive(&id.to_string(), true).await?;
    let share = json!({
        "action": "share", "ids": [id], "circle": "family", "role": "write", "reason": "test"
    });
    let refused = env
        .tool_err(&jwt, "manage_record_access", share, "PERSON_REQUIRED")
        .await?;
    let page = question(&refused)?;
    let seen = json!({ "seen": alice.get_json(&page).await?["change"]["seen"] });
    // What saving new limits does: the lock of the person, and then the settings.
    let mut saving = env.ephemeral_admin_pool.begin().await?;
    sqlx::query(LOCK_PERSON)
        .bind(env.alice_id.as_uuid())
        .execute(&mut *saving)
        .await?;
    sqlx::query("UPDATE context.agents SET access_revision = access_revision + 1")
        .execute(&mut *saving)
        .await?;
    let save = async {
        waits_for(env, &mut saving, 1).await?;
        saving.commit().await?;
        anyhow::Ok(())
    };
    let answer = alice.post_status(&page, seen, StatusCode::NOT_FOUND);
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(save, answer)
    })
    .await??;
    let linked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM context.record_circles WHERE record_id = $1")
            .bind(id.as_uuid())
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(linked, 0);
    let result = only_result("manage_record_access", &refused);
    env.tool_err(&jwt, "manage_record_access", result, "NOT_FOUND")
        .await?;
    Ok(())
}

/// The assistant asks while the person denies the same. It does not get a second link.
pub async fn asking_during_an_answer(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let id = add(env, RecordKind::Document, "Alarm").await?;
    alice.set_sensitive(&id.to_string(), true).await?;
    let share = json!({
        "action": "share", "ids": [id], "circle": "family", "role": "write", "reason": "test"
    });
    let access = "manage_record_access";
    let refused = env
        .tool_err(&jwt, access, share.clone(), "PERSON_REQUIRED")
        .await?;
    let mut denying = env.ephemeral_admin_pool.begin().await?;
    sqlx::query(LOCK_PERSON)
        .bind(env.alice_id.as_uuid())
        .execute(&mut *denying)
        .await?;
    sqlx::query(
        "UPDATE context.action_requests SET denied_at = now(), answer_until = now() + interval '1 day' WHERE id = $1::uuid",
    )
    .bind(request_id(&refused).as_str())
    .execute(&mut *denying)
    .await?;
    let deny = async {
        waits_for(env, &mut denying, 1).await?;
        denying.commit().await?;
        anyhow::Ok(())
    };
    let ask = env.tool_err(&jwt, access, share, "REQUEST_DENIED");
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(deny, ask)
    })
    .await??;
    let requests: i64 = sqlx::query_scalar("SELECT count(*) FROM context.action_requests")
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(requests, 1);
    Ok(())
}

/// The earlier title is the last one that a person has saved, whatever assistants did in between.
pub async fn the_earlier_title_is_the_one_of_the_person(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let (person, assistant) = (false, true);
    let cases = [
        (
            add(env, RecordKind::Document, "Shopping").await?,
            vec![
                (assistant, json!({ "text": "Milk" })),
                (person, json!({ "title": "Safe code" })),
                (assistant, json!({ "title": "Shopping" })),
            ],
            json!("Safe code"),
        ),
        (
            add(env, RecordKind::File, "safe-code.txt").await?,
            vec![(assistant, json!({ "title": "shopping.txt" }))],
            json!("safe-code.txt"),
        ),
        (
            {
                let new = json!({ "title": "Bank account", "text": "1", "reason": "test" });
                let added = env.tool_ok(&jwt, "save_record", new).await?;
                RecordUuid::parse(json_str(&added, "id")?)?
            },
            vec![
                (person, json!({ "text": "2" })),
                (assistant, json!({ "title": "Shopping" })),
            ],
            json!("Bank account"),
        ),
        // Alice knows about her own new title.
        (
            add(env, RecordKind::Document, "Tax return").await?,
            vec![
                (assistant, json!({ "text": "Paid" })),
                (person, json!({ "title": "Taxes" })),
            ],
            Value::Null,
        ),
    ];
    for (id, changes, before) in cases {
        for (by_assistant, mut change) in changes {
            change["expected_revision"] = record(&alice, id).await?["revision"].clone();
            if by_assistant {
                change["id"] = json!(id);
                change["reason"] = json!("test");
                env.tool_ok(&jwt, "save_record", change).await?;
            } else {
                alice
                    .req_json(Method::PATCH, &path(id), Some(change), StatusCode::OK)
                    .await?;
            }
        }
        alice.set_sensitive(&id.to_string(), true).await?;
        let share = json!({ "action": "share", "ids": [id], "member": env.bob_role, "role": "read", "reason": "test" });
        let refused = env
            .tool_err(&jwt, "manage_record_access", share, "PERSON_REQUIRED")
            .await?;
        let shown = alice.get_json(&question(&refused)?).await?;
        assert_eq!(
            shown["change"]["records"][0]["title_before"], before,
            "{shown}"
        );
    }
    Ok(())
}

/// Nobody but the assistant that asked gets a result. With 5 open links there is no 6th.
pub async fn who_gets_a_result(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let access = "manage_record_access";
    let share = async |title: &str| -> Result<(RecordUuid, Value)> {
        let id = add(env, RecordKind::Document, title).await?;
        alice.set_sensitive(&id.to_string(), true).await?;
        let call = json!({ "action": "share", "ids": [id], "member": env.bob_role, "role": "read", "reason": "test" });
        Ok((id, call))
    };
    let (document, call) = share("Passport").await?;
    let file = add_scan(env, "scan.txt", Some(document)).await?;
    let refused = env.tool_err(&jwt, access, call, "PERSON_REQUIRED").await?;
    for title in ["Visa", "Alarm", "Diary", "Lease"] {
        let (_, call) = share(title).await?;
        env.tool_err(&jwt, access, call, "PERSON_REQUIRED").await?;
    }
    let (_, call) = share("Bank").await?;
    let many = env
        .tool_err(&jwt, access, call, "TOO_MANY_REQUESTS")
        .await?;
    assert_eq!(
        many["error"]["details"],
        json!({ "console_url": env.url("/?tab=agents") })
    );

    alice.answer_change(&refused, true).await?;
    let done = result_of(env, &jwt, access, &refused).await?;
    assert_eq!(
        done["files_left_out"],
        json!([{ "id": file, "title": "scan.txt", "sensitive": false }])
    );
    let other = env.rauthy.sign_client_token(
        &env.url("/mcp"),
        "rauthy-sub-alice",
        "context:read context:write vault:read vault:write sharing:write",
        "another-app",
    )?;
    for jwt in [other, env.bob_jwt()?] {
        env.tool_err(
            &jwt,
            "manage_assistant",
            only_result("manage_assistant", &refused),
            "NOT_FOUND",
        )
        .await?;
    }
    Ok(())
}

/// Alice allows a deletion while she shares the record in another tab. The page did not show the new person.
pub async fn sharing_during_an_answer(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let id = add(env, RecordKind::Document, "Alarm").await?;
    alice.set_sensitive(&id.to_string(), true).await?;
    let before = record(&alice, id).await?;
    let delete = json!({ "ids": [id], "action": "delete", "reason": "test" });
    let refused = env
        .tool_err(&jwt, "manage_record", delete, "PERSON_REQUIRED")
        .await?;
    let page = question(&refused)?;
    let seen = json!({ "seen": alice.get_json(&page).await?["change"]["seen"] });
    let mut sharing = env.begin_user_tx(env.alice_id).await?;
    sqlx::query(
        "INSERT INTO context.record_members (record_id, user_id, role) VALUES ($1, $2, 'read')",
    )
    .bind(id.as_uuid())
    .bind(env.bob_id.as_uuid())
    .execute(&mut *sharing)
    .await?;
    let share = async {
        somebody_waits_for(env, &mut sharing).await?;
        sharing.commit().await?;
        anyhow::Ok(())
    };
    let answer = alice.post_status(&page, seen, StatusCode::CONFLICT);
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(share, answer)
    })
    .await??;
    let now = record(&alice, id).await?;
    assert_eq!(now["revision"], before["revision"]);
    Ok(())
}

/// Bob takes home what only he owns. The page shows the sensitive ones first, and counts what it does not show.
pub async fn what_leaves_a_circle_with_a_member(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let member = format!("/api/circles/family/members/{}", env.bob_role);
    let write = json!({ "role": "write" });
    // Both own the circle, so only Bob can change his role.
    env.bob_web()
        .await?
        .change(Method::PUT, &member, write)
        .await?;
    env.add_document(env.alice_id, "family", "Alarm", false)
        .await?;
    env.add_document(env.bob_id, "family", "Zoo code", true)
        .await?;
    let add = "SELECT context.add_record('document', 'family', 'Note ' || n, p_body => 'x') FROM generate_series(1, $1) n";
    let mut tx = env.begin_user_tx(env.bob_id).await?;
    sqlx::query(add).bind(101).execute(&mut *tx).await?;
    tx.commit().await?;

    // Also if the account of the member is disabled.
    sqlx::query("UPDATE context.users SET enabled = false WHERE id = $1")
        .bind(env.bob_id.as_uuid())
        .execute(&env.ephemeral_admin_pool)
        .await?;
    let remove = json!({ "action": "remove_member", "circle": "family", "member": env.bob_role, "reason": "test" });
    let refused = env
        .tool_err(&jwt, "manage_circle", remove, "PERSON_REQUIRED")
        .await?;
    let page = question(&refused)?;
    let look = async || anyhow::Ok(alice.get_json(&page).await?["change"].clone());
    let change = look().await?;
    let records = json_arr(&change, "records")?;
    assert_eq!(records.len(), 100);
    assert_eq!(records[0]["title"], "Zoo code", "{change}");
    let more = |count: u8| format!("There are {count} more, which are not listed.");
    assert!(
        json_arr(&change, "effects")?.contains(&json!(more(2))),
        "{change}"
    );
    sqlx::query("UPDATE context.users SET enabled = true WHERE id = $1")
        .bind(env.bob_id.as_uuid())
        .execute(&env.ephemeral_admin_pool)
        .await?;

    // Another record takes the place of one that the page does not list, so it looks the same.
    let mut swap = env.begin_user_tx(env.bob_id).await?;
    sqlx::query("DELETE FROM context.record_circles WHERE record_id = (SELECT id FROM context.records WHERE title = 'Note 99')")
        .execute(&mut *swap)
        .await?;
    sqlx::query("SELECT context.add_record('document', 'family', 'Note 999', p_body => 'x')")
        .execute(&mut *swap)
        .await?;
    swap.commit().await?;
    let seen = json!({ "seen": change["seen"] });
    alice.post_status(&page, seen, StatusCode::CONFLICT).await?;
    let mut change = change;
    let mut now = look().await?;
    let old = [&mut change, &mut now].map(|page| page["seen"].take());
    assert_eq!(now, change);
    assert_ne!(old[0], old[1]);

    // Bob adds one more while Alice allows it. Nothing leaves that the page did not show.
    let mut adding = env.begin_user_tx(env.bob_id).await?;
    sqlx::query(add).bind(1).execute(&mut *adding).await?;
    let finish = async {
        somebody_waits_for(env, &mut adding).await?;
        adding.commit().await?;
        anyhow::Ok(())
    };
    let seen = json!({ "seen": old[1] });
    let answer = alice.post_status(&page, seen, StatusCode::CONFLICT);
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(finish, answer)
    })
    .await??;

    let change = alice.answer_change(&refused, true).await?;
    assert!(
        json_arr(&change, "effects")?.contains(&json!(more(3))),
        "{change}"
    );
    let left: Vec<String> = sqlx::query_scalar(
        "SELECT r.title::text FROM context.record_circles l JOIN context.records r ON r.id = l.record_id WHERE l.circle = 'family'",
    )
    .fetch_all(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(left, ["Alarm"]);
    Ok(())
}

/// Nobody finds a record in the trash, but it leaves the circle with its owner like the others.
pub async fn the_trash_keeps_nobody_in_a_circle(env: &TestServer) -> Result<()> {
    let (alice, bob) = (env.alice_web().await?, env.bob_web().await?);
    let (alice_jwt, bob_jwt) = (env.alice_jwt()?, env.bob_jwt()?);
    alice
        .post_json(
            "/api/circles",
            json!({ "name": "hut" }),
            StatusCode::CREATED,
        )
        .await?;
    let member = format!("/api/circles/hut/members/{}", env.bob_role);
    let leave = json!({ "action": "leave", "circle": "hut", "reason": "test" });
    let remove = json!({ "action": "remove_member", "circle": "hut", "member": env.bob_role, "reason": "test" });
    for (web, jwt, call) in [(&bob, &bob_jwt, leave), (&alice, &alice_jwt, remove)] {
        for in_console in [true, false] {
            alice.invite("hut", &env.bob_role, "write").await?;
            let id = env.add_document(env.bob_id, "hut", "Rent", false).await?;
            bob.delete(shown([(id, 1)], json!({}))).await?;
            if in_console {
                web.change(Method::DELETE, &member, json!({})).await?;
            } else {
                let refused = env
                    .tool_err(jwt, "manage_circle", call.clone(), "PERSON_REQUIRED")
                    .await?;
                web.answer_change(&refused, true).await?;
            }
            let left: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM context.record_circles WHERE circle = 'hut'",
            )
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
            assert_eq!(left, 0);
        }
    }
    Ok(())
}

/// An owner removes Bob while his assistant tries to leave. It waits for the circle first, like the owner, or each
/// could wait for the other.
pub async fn leaving_locks_the_circle_first(env: &TestServer) -> Result<()> {
    let jwt = env.bob_jwt()?;
    env.tool_ok(&jwt, "orient", json!({})).await?;
    let mut owner = env.ephemeral_admin_pool.begin().await?;
    sqlx::query("SELECT FROM context.circles WHERE name = 'family' FOR UPDATE")
        .execute(&mut *owner)
        .await?;
    let remove = async {
        somebody_waits_for(env, &mut owner).await?;
        sqlx::query("SELECT FROM context.circle_members WHERE circle = 'family' AND user_id = $1 FOR UPDATE NOWAIT")
            .bind(env.bob_id.as_uuid())
            .execute(&mut *owner)
            .await
            .context("the assistant holds the membership while it waits")?;
        owner.rollback().await?;
        anyhow::Ok(())
    };
    let leave = json!({ "action": "leave", "circle": "family", "reason": "test" });
    let leave = env.tool_err(&jwt, "manage_circle", leave, "PERSON_REQUIRED");
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(remove, leave)
    })
    .await
    .context("leaving did not wait")??;
    Ok(())
}

/// The server finds Bob by his name, so nobody can take that name before the change is made.
pub async fn nobody_is_renamed_during_an_answer(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let id = add(env, RecordKind::Document, "Alarm").await?;
    alice.set_sensitive(&id.to_string(), true).await?;
    let share = json!({
        "action": "share", "ids": [id], "member": env.bob_role, "role": "read", "reason": "test"
    });
    let refused = env
        .tool_err(&jwt, "manage_record_access", share, "PERSON_REQUIRED")
        .await?;
    let page = question(&refused)?;
    let seen = json!({ "seen": alice.get_json(&page).await?["change"]["seen"] });
    let mut held = env.ephemeral_admin_pool.begin().await?;
    sqlx::query(LOCK_RECORD)
        .bind(id.as_uuid())
        .execute(&mut *held)
        .await?;
    let rename = async {
        somebody_waits_for(env, &mut held).await?;
        // The lock of a new username.
        let renamed = sqlx::query("SELECT FROM context.users WHERE id = $1 FOR UPDATE NOWAIT")
            .bind(env.bob_id.as_uuid())
            .execute(&env.ephemeral_admin_pool)
            .await;
        held.rollback().await?;
        let code = renamed
            .as_ref()
            .err()
            .and_then(sqlx::Error::as_database_error);
        assert_eq!(
            code.and_then(|err| err.code()).as_deref(),
            Some("55P03"),
            "{renamed:?}"
        );
        anyhow::Ok(())
    };
    let answer = alice.post_status(&page, seen, StatusCode::OK);
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(rename, answer)
    })
    .await??;
    Ok(())
}

/// Nobody can take something back from an owner, or put back what they do not own. So the person allows that also for
/// something ordinary.
pub async fn owners_and_what_is_not_yours(env: &TestServer) -> Result<()> {
    const ACCESS: &str = "manage_record_access";
    const CIRCLE: &str = "manage_circle";
    let (alice, bob) = (env.alice_web().await?, env.bob_web().await?);
    let (jwt, bob_jwt) = (env.alice_jwt()?, env.bob_jwt()?);
    let with_reason = |mut args: Value| {
        args["reason"] = json!("test");
        args
    };
    let at_once = async |tool: &str, args: Value| env.tool_ok(&jwt, tool, with_reason(args)).await;
    // The page, after the person allowed it.
    let click = async |tool: &str, args: Value| -> Result<Value> {
        let args = with_reason(args);
        let refused = env.tool_err(&jwt, tool, args, "PERSON_REQUIRED").await?;
        let change = alice.answer_change(&refused, true).await?;
        result_of(env, &jwt, tool, &refused).await?;
        Ok(change)
    };
    let owners = async |id: RecordUuid| -> Result<Vec<String>> {
        let sql = "SELECT u.username FROM context.record_members m JOIN context.users u ON u.id = m.user_id
                   WHERE m.record_id = $1 AND m.role = 'owner' ORDER BY m.user_id = $2 DESC, 1";
        Ok(sqlx::query_scalar(sql)
            .bind(id.as_uuid())
            .bind(env.alice_id.as_uuid())
            .fetch_all(&env.ephemeral_admin_pool)
            .await?)
    };
    let new_owner = "It needs you, because nobody can take away what somebody owns.";
    let (own, both) = (
        vec![env.alice_role.clone()],
        vec![env.alice_role.clone(), env.bob_role.clone()],
    );

    // Joint ownership. Turning it off takes nothing from anybody.
    at_once(CIRCLE, json!({ "action": "create", "circle": "parents" })).await?;
    let invite = json!({ "action": "add_member", "circle": "parents", "member": env.bob_role, "role": "owner" });
    let change = click(CIRCLE, invite).await?;
    assert_eq!(change["reason"], new_owner, "{change}");
    assert_eq!(change["records"], json!([]), "{change}");
    let joint = json!({ "action": "update", "circle": "parents", "joint_ownership": true, "description": "Ours" });
    let change = click(CIRCLE, joint.clone()).await?;
    assert_eq!(
        change["title"],
        "Turn on joint ownership of the circle parents"
    );
    assert_eq!(change["reason"], new_owner, "{change}");
    let effects = change["effects"].to_string();
    assert!(
        effects.contains(&env.bob_role) && effects.contains("Ours"),
        "{change}"
    );
    let off = json!({ "action": "update", "circle": "parents", "joint_ownership": false });
    let updated = at_once(CIRCLE, off).await?;
    assert_eq!(updated["description"], "Ours");
    assert_eq!(updated["joint_ownership"], false);
    click(CIRCLE, joint.clone()).await?;
    at_once(CIRCLE, json!({ "action": "create", "circle": "garage" })).await?;
    for args in [
        json!({ "action": "add_member", "circle": "garage", "member": env.bob_role, "role": "owner" }),
        json!({ "action": "update", "circle": "garage", "joint_ownership": true }),
    ] {
        click(CIRCLE, args).await?;
    }
    let in_circle = async |circle: &str| -> Result<i64> {
        let sql = "SELECT count(*) FROM context.record_circles WHERE circle = $1";
        Ok(sqlx::query_scalar(sql)
            .bind(circle)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?)
    };
    // It is on, so only the description changes.
    let mut joint = joint;
    joint["description"] = json!("Our documents");
    let updated = at_once(CIRCLE, joint).await?;
    assert_eq!(updated["description"], "Our documents");
    assert_eq!(updated["joint_ownership"], true);
    assert_eq!(updated["my_role"], "owner");

    for kind in [RecordKind::Document, RecordKind::File] {
        let id = add(env, kind, "Alarm").await?;
        let other = add(env, kind, "Boiler").await?;

        // Nobody new owns what a circle only reads.
        let link = |access: &str| json!({ "action": "share", "ids": [id], "circle": "parents", "role": access });
        at_once(ACCESS, link("read")).await?;
        at_once(
            ACCESS,
            json!({ "action": "unshare", "ids": [id], "circle": "parents" }),
        )
        .await?;
        assert_eq!(owners(id).await?, own);
        // A writer cannot ask for more, and a no changes nothing.
        let owner = |ids: &[RecordUuid]| json!({ "action": "share", "ids": ids, "member": env.bob_role, "role": "owner", "reason": "test" });
        env.tool_err(&bob_jwt, ACCESS, owner(&[id]), "NOT_FOUND")
            .await?;
        let refused = env
            .tool_err(&jwt, ACCESS, owner(&[other]), "PERSON_REQUIRED")
            .await?;
        alice.answer_change(&refused, false).await?;
        env.tool_err(&jwt, ACCESS, owner(&[other]), "REQUEST_DENIED")
            .await?;
        assert_eq!(owners(other).await?, own);
        sqlx::query("DELETE FROM context.action_requests")
            .execute(&env.ephemeral_admin_pool)
            .await?;

        // What the person cannot find is the same as what does not exist.
        let hidden = add_for_bob(env, kind).await?;
        let unknown = env
            .tool_err(&jwt, ACCESS, owner(&[RecordUuid::now_v7()]), "NOT_FOUND")
            .await?;
        assert_eq!(
            env.tool_err(&jwt, ACCESS, owner(&[hidden]), "NOT_FOUND")
                .await?,
            unknown
        );

        // Bob can read one of them already, and becomes an owner of both.
        let read =
            json!({ "action": "share", "ids": [id], "member": env.bob_role, "role": "read" });
        at_once(ACCESS, read).await?;
        let two = env
            .tool_err(&jwt, ACCESS, owner(&[id, other]), "PERSON_REQUIRED")
            .await?;
        let shown = alice.get_json(&question(&two)?).await?["change"].clone();
        let title = json_str(&shown, "title")?;
        assert!(
            title.starts_with("Make ") && title.ends_with(" an owner of 2 records"),
            "{title}"
        );
        let remove = json!({ "action": "unshare", "ids": [id], "member": env.bob_role });
        at_once(ACCESS, remove).await?;
        sqlx::query("DELETE FROM context.action_requests")
            .execute(&env.ephemeral_admin_pool)
            .await?;

        let change = click(ACCESS, link("write")).await?;
        assert_eq!(change["reason"], new_owner, "{change}");
        let lasting = change["lasting"].to_string();
        assert!(lasting.contains(&env.bob_role), "{change}");
        assert_eq!(owners(id).await?, both);
        // One of them needs the click, so both wait. Bob owns the first one already.
        let third = add(env, kind, "Radio").await?;
        let link =
            json!({ "action": "share", "ids": [id, third], "circle": "garage", "role": "write" });
        let before = in_circle("garage").await?;
        let refused = env
            .tool_err(&jwt, ACCESS, with_reason(link), "PERSON_REQUIRED")
            .await?;
        assert_eq!(in_circle("garage").await?, before);
        alice.answer_change(&refused, true).await?;
        assert_eq!(in_circle("garage").await?, before + 2);
        assert_eq!(owners(third).await?, both);
        let into = json!({ "action": "move", "ids": [other], "space": "parents" });
        let change = click(ACCESS, into).await?;
        assert!(
            change["lasting"].to_string().contains(&env.bob_role),
            "{change}"
        );
        assert_eq!(owners(other).await?, both);
        // All owners of the circle own it now, so nobody new does.
        let back = json!({ "action": "move", "ids": [other], "space": env.alice_space });
        at_once(ACCESS, back.clone()).await?;
        let into = json!({ "action": "move", "ids": [other], "space": "parents" });
        at_once(ACCESS, into).await?;
        // It stays there, so the page is about the other one.
        let fourth = add(env, kind, "Lamp").await?;
        let into = json!({ "action": "move", "ids": [other, fourth], "space": "parents" });
        let change = click(ACCESS, into).await?;
        assert_eq!(
            change["title"],
            format!("Move \"Lamp\" from {} to parents", env.alice_space)
        );
        let same = json!("Nothing changes for \"Boiler\".");
        assert!(json_arr(&change, "effects")?.contains(&same), "{change}");
        at_once(ACCESS, back).await?;

        // Somebody who reads it becomes an owner.
        let kid = |action: &str, role: &str| json!({ "action": action, "ids": [id], "member": env.kid_role, "role": role });
        at_once(ACCESS, kid("share", "read")).await?;
        at_once(ACCESS, kid("set_role", "write")).await?;
        let change = click(ACCESS, kid("set_role", "owner")).await?;
        assert_eq!(change["reason"], new_owner, "{change}");

        // Stepping down, and then leaving.
        let step =
            json!({ "action": "set_role", "ids": [id], "member": env.alice_role, "role": "read" });
        let change = click(ACCESS, step).await?;
        assert_eq!(
            change["title"],
            "Change your own role for \"Alarm\" from owner to read"
        );
        assert_eq!(
            change["lasting"],
            json!(["You cannot make yourself an owner of it again. Only an owner can."])
        );
        let leave = json!({ "action": "leave", "ids": [id] });
        click(ACCESS, leave).await?;
        assert!(!owners(id).await?.contains(&env.alice_role));

        // Alice owns the circle, but not what Bob shows there. She can take it out, and cannot put it back.
        let his = env
            .add_document(env.bob_id, &env.bob_role, "Lease", false)
            .await?;
        let family = json!({ "circle": "family", "role": "write" });
        bob.share([his], family.clone()).await?;
        alice.share([other], family).await?;
        let out =
            |ids: &[RecordUuid]| json!({ "action": "unshare", "ids": ids, "circle": "family" });
        let there = in_circle("family").await?;
        let refused = env
            .tool_err(
                &jwt,
                ACCESS,
                with_reason(out(&[other, his])),
                "PERSON_REQUIRED",
            )
            .await?;
        assert_eq!(in_circle("family").await?, there);
        alice.answer_change(&refused, true).await?;
        assert_eq!(in_circle("family").await?, there - 2);
        for (web, id) in [(&bob, his), (&alice, other)] {
            web.share([id], json!({ "circle": "family", "role": "write" }))
                .await?;
        }
        let change = click(ACCESS, out(&[his, third])).await?;
        assert_eq!(change["title"], "Take \"Lease\" out of the circle family");
        let same = json!("Nothing changes for \"Radio\".");
        assert!(json_arr(&change, "effects")?.contains(&same), "{change}");
        assert_eq!(
            change["reason"],
            "It needs you, because you do not own this, so you cannot put it back."
        );
        alice.get_status(&path(his), StatusCode::NOT_FOUND).await?;
        bob.get_status(&path(his), StatusCode::OK).await?;
        at_once(ACCESS, out(&[other])).await?;
    }

    // The last owner cannot step down, so nobody is asked. After somebody else owns the circle too, the person can.
    let role = |circle: &str, member: &str, role: &str| json!({ "action": "set_role", "circle": circle, "member": member, "role": role });
    at_once(CIRCLE, json!({ "action": "create", "circle": "garden" })).await?;
    let step = role("garden", &env.alice_role, "read");
    env.tool_err(
        &jwt,
        CIRCLE,
        with_reason(step.clone()),
        "LAST_OWNER_PROTECTED",
    )
    .await?;
    let invite = json!({ "action": "add_member", "circle": "garden", "member": env.bob_role, "role": "read" });
    at_once(CIRCLE, invite).await?;
    at_once(CIRCLE, role("garden", &env.bob_role, "write")).await?;
    let change = click(CIRCLE, role("garden", &env.bob_role, "owner")).await?;
    assert_eq!(change["reason"], new_owner, "{change}");
    let change = click(CIRCLE, step).await?;
    assert_eq!(
        change["title"],
        "Step down as an owner of the circle garden"
    );
    assert_eq!(
        change["reason"],
        "It needs you, because you give up a right that you cannot take back."
    );
    let now = env.tool_ok(&jwt, "orient", json!({})).await?;
    let garden = json_arr(&now, "circles")?
        .iter()
        .find(|circle| circle["name"] == "garden")
        .context("garden")?;
    assert_eq!(garden["my_role"], "read", "{now}");
    Ok(())
}

pub async fn add_for_bob(env: &TestServer, kind: RecordKind) -> Result<RecordUuid> {
    if kind == RecordKind::Document {
        return env
            .add_document(env.bob_id, &env.bob_role, "Will", false)
            .await;
    }
    let file = NewFile {
        space: &env.bob_role,
        filename: "will.txt",
        mime_type: "text/plain",
        sensitive: false,
        attach_to: None,
    };
    env.add_file(env.bob_id, file, b"will").await
}

/// Two records of Bob in the order of their locks.
pub async fn two_of_bob(env: &TestServer, space: &str) -> Result<[RecordUuid; 2]> {
    let mut ids = [
        env.add_document(env.bob_id, space, "Rent", false).await?,
        env.add_document(env.bob_id, space, "Lease", false).await?,
    ];
    ids.sort_unstable();
    Ok(ids)
}

/// Bob shares a record of his with Alice.
pub async fn share_with_alice(env: &TestServer, id: RecordUuid, role: &str) -> Result<()> {
    let alice = json!({ "member": env.alice_role, "role": role });
    env.bob_web().await?.share([id], alice).await?;
    Ok(())
}

/// The first lock of an answer, a question and new limits.
const LOCK_PERSON: &str = "SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 507))";
pub const LOCK_RECORD: &str = "SELECT FROM context.records WHERE id = $1 FOR UPDATE NOWAIT";

/// Bob can write to the circle, but does not own it. Archiving it locks the circle and then the approvals.
pub async fn moving_locks_the_circle_first(env: &TestServer) -> Result<()> {
    let [id, _] = two_of_bob(env, "family").await?;
    let bob = env.bob_web().await?;
    let member = format!("/api/circles/family/members/{}", env.bob_role);
    let write = json!({ "role": "write" });
    bob.change(Method::PUT, &member, write).await?;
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
    let change = alice.unshare(ids, json!({ "circle": "family" }));
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(other, change)
    })
    .await??;
    Ok(())
}

/// Changing or taking away one access locks the record first, like the call for several records. Otherwise each could wait for the other.
pub async fn taking_one_access_away_locks_the_record_first(env: &TestServer) -> Result<()> {
    let [id, _] = two_of_bob(env, "family").await?;
    share_with_alice(env, id, "read").await?;
    // Bob owns the record, and Alice the circle.
    for (person, method, body, access) in [
        (
            env.bob_web().await?,
            Method::PUT,
            json!({ "circle": "family", "role": "read" }),
            "SELECT FROM context.record_circles WHERE record_id = $1 FOR UPDATE NOWAIT",
        ),
        (
            env.bob_web().await?,
            Method::POST,
            json!({ "circle": "family", "role": "write" }),
            "SELECT FROM context.record_circles WHERE record_id = $1 FOR UPDATE NOWAIT",
        ),
        (
            env.bob_web().await?,
            Method::POST,
            json!({ "member": env.alice_role, "role": "write" }),
            "SELECT FROM context.record_members WHERE record_id = $1 AND role = 'read' FOR UPDATE NOWAIT",
        ),
        (
            env.bob_web().await?,
            Method::PUT,
            json!({ "member": env.alice_role, "role": "read" }),
            "SELECT FROM context.record_members WHERE record_id = $1 AND role = 'write' FOR UPDATE NOWAIT",
        ),
        (
            env.bob_web().await?,
            Method::DELETE,
            json!({ "member": env.alice_role }),
            "SELECT FROM context.record_members WHERE record_id = $1 AND role = 'read' FOR UPDATE NOWAIT",
        ),
        (
            env.alice_web().await?,
            Method::DELETE,
            json!({ "circle": "family" }),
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
                .with_context(|| format!("{method} {body} holds the access"))?;
            assert_eq!(locked.rows_affected(), 1);
            changing.rollback().await?;
            anyhow::Ok(())
        };
        let change = person.change(method.clone(), RECORD_ACCESS, named([id], body.clone())?);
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
    let promote = async {
        somebody_waits_for(env, &mut changing).await?;
        let owner = json!({ "member": env.alice_role, "role": "owner" });
        bob.set_role([ids[1]], owner).await?;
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
            alice.share([id], bob).await?;
            ids.push(id);
        }
        ids.sort_unstable();
        let body = if action == "access" {
            json!({ "ids": ids, "member": env.bob_role })
        } else {
            shown(ids.iter().map(|id| (*id, 1)), more)
        };
        let url = format!("{RECORDS}/{action}");
        let change = alice.change(method, &url, body);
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
    let leave = bob.change(Method::DELETE, &url, json!({}));
    while_approvals_end(env, vec![home, stays], leave).await?;
    assert_eq!(record(&bob, home).await?["space"], json!(env.bob_role));
    assert_eq!(record(&bob, stays).await?["space"], "family");
    Ok(())
}
