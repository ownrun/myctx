//! How an assistant shares, stops sharing and moves documents and files with `manage_record_access`.
use std::time::Duration;

use anyhow::{Context, Result};
use http::{Method, StatusCode};
use myctx_test_server::fixtures::{RECORD_ACCESS, TestServer, json_arr, json_str, named, shown};
use myctx_types::{RecordKind, RecordUuid};
use serde_json::{Value, json};

use crate::saving::{set_level, set_limits};
use crate::sharing::{
    LOCK_RECORD, add_for_bob, path, question, result_of, share_with_alice, somebody_waits_for,
    two_of_bob,
};
use crate::trash::{add, add_scan};

const ACCESS: &str = "manage_record_access";

/// A call for these records.
fn call(action: &str, ids: &[RecordUuid], more: Value) -> Value {
    let mut call = more;
    call["action"] = json!(action);
    call["ids"] = json!(ids);
    call["reason"] = json!("test");
    call
}

/// The role of the member or circle, straight from the table.
async fn role(env: &TestServer, id: RecordUuid, with: &Value) -> Result<Option<String>> {
    let sql = "SELECT m.role::text FROM context.record_members m JOIN context.users u ON u.id = m.user_id
               WHERE m.record_id = $1 AND u.username = $2
               UNION ALL SELECT access::text FROM context.record_circles WHERE record_id = $1 AND circle = $3";
    Ok(sqlx::query_scalar(sql)
        .bind(id.as_uuid())
        .bind(with["member"].as_str())
        .bind(with["circle"].as_str())
        .fetch_optional(&env.ephemeral_admin_pool)
        .await?)
}

fn with_role(with: &Value, role: &str) -> Value {
    let mut with = with.clone();
    with["role"] = json!(role);
    with
}

/// `share` never takes anything away, `set_role` does.
pub async fn sharing_only_adds(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    for kind in [RecordKind::Document, RecordKind::File] {
        for with in [
            json!({ "member": env.bob_role }),
            json!({ "circle": "family" }),
        ] {
            let id = add(env, kind, "Alarm").await?;
            let change = async |action: &str, role: &str| {
                let call = call(action, &[id], with_role(&with, role));
                env.tool_ok(&jwt, ACCESS, call).await
            };
            let now = async || role(env, id, &with).await;

            let missing = call("set_role", &[id], with_role(&with, "read"));
            env.tool_err(&jwt, ACCESS, missing, "NOT_FOUND").await?;
            assert_eq!(now().await?, None);

            let shared = change("share", "read").await?;
            assert_eq!(shared["records"][0]["id"], json!(id), "{shared}");
            assert_eq!(shared["records"][0]["kind"], json!(kind), "{shared}");
            assert_eq!(shared["records"][0]["changed"], true, "{shared}");
            let effects = shared["effects"].to_string();
            assert!(effects.contains("can only read it."), "{shared}");
            let raised = change("share", "write").await?;
            assert_eq!(raised["records"][0]["changed"], true, "{raised}");
            assert_eq!(now().await?.as_deref(), Some("write"));

            let same = change("share", "write").await?;
            assert_eq!(same["records"][0]["changed"], false, "{same}");
            assert_eq!(
                (&same["effects"], &same["kept"]),
                (&Value::Null, &Value::Null)
            );
            let lower = change("share", "read").await?;
            assert_eq!(lower["records"][0]["changed"], false, "{lower}");
            assert_eq!(lower["kept"], json!([id]), "{lower}");
            assert!(lower["effects"].is_null(), "{lower}");
            assert_eq!(now().await?.as_deref(), Some("write"));

            let lowered = change("set_role", "read").await?;
            assert_eq!(lowered["records"][0]["changed"], true, "{lowered}");
            assert_eq!(now().await?.as_deref(), Some("read"));

            let stop = call("unshare", &[id], with.clone());
            let stopped = env.tool_ok(&jwt, ACCESS, stop.clone()).await?;
            let effects = stopped["effects"].to_string();
            assert!(effects.contains("can no longer open it."), "{stopped}");
            assert_eq!(now().await?, None);
            let again = env.tool_ok(&jwt, ACCESS, stop).await?;
            assert_eq!(again["records"][0]["changed"], false, "{again}");
            assert!(again["effects"].is_null(), "{again}");
        }

        // An owner stays an owner.
        let id = add(env, kind, "Alarm").await?;
        let bob = json!({ "member": env.bob_role });
        let alice = env.alice_web().await?;
        alice.share([id], with_role(&bob, "owner")).await?;
        let lower = call("share", &[id], with_role(&bob, "write"));
        let lower = env.tool_ok(&jwt, ACCESS, lower).await?;
        assert_eq!(lower["kept"], json!([id]), "{lower}");
        assert_eq!(role(env, id, &bob).await?.as_deref(), Some("owner"));
    }
    Ok(())
}

/// Sharing in the console gives at least the role too.
pub async fn sharing_in_the_console_only_adds(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    for with in [
        json!({ "member": env.bob_role }),
        json!({ "circle": "family" }),
    ] {
        let id = add(env, RecordKind::Document, "Alarm").await?;
        for (asked, now) in [("read", "read"), ("write", "write"), ("read", "write")] {
            let shared = alice.share([id], with_role(&with, asked)).await?;
            assert_eq!(role(env, id, &with).await?.as_deref(), Some(now));
            let kept = if asked == now { json!([]) } else { json!([id]) };
            assert_eq!(shared["kept"], kept, "{shared}");
        }
        let lower = alice.set_role([id], with_role(&with, "read")).await?;
        assert_eq!(lower["records"][0]["changed"], true, "{lower}");
        assert_eq!(role(env, id, &with).await?.as_deref(), Some("read"));
    }
    Ok(())
}

/// Make one change in the console, and the same as an assistant, to something else of the same kind. Both have to ask the
/// person with the same words, or neither. It says whether they asked, and the person always allows it.
async fn asks_the_same(
    env: &TestServer,
    (method, path, mut body): (Method, &str, Value),
    (tool, call): (&str, Value),
    same_name: impl Fn(&Value) -> String,
) -> Result<bool> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let answer = alice.api(method.clone(), path, Some(body.clone())).await?;
    let (status, answer) = (answer.status(), answer.json::<Value>().await?);
    if status.is_success() {
        let done = env.tool_ok(&jwt, tool, call).await?;
        // MCP leaves out an empty list, and a circle has no effects.
        let effects = |answer: &Value| answer.get("effects").cloned().unwrap_or(json!([]));
        assert_eq!(effects(&answer), effects(&done), "{path}: {answer}");
        return Ok(false);
    }
    assert_eq!(status, StatusCode::CONFLICT, "{path}: {answer}");
    assert_eq!(answer["code"], "person_required", "{path}: {answer}");
    let look = &answer["error"]["details"];
    // The person saw something else, so it asks the same again and changes nothing.
    body["seen"] = json!("f".repeat(64));
    let other = alice
        .expect_err(
            method.clone(),
            path,
            Some(body.clone()),
            StatusCode::CONFLICT,
            "person_required",
        )
        .await?;
    assert_eq!(other["error"]["details"], *look, "{path}");
    let refused = env.tool_err(&jwt, tool, call, "PERSON_REQUIRED").await?;
    let change = alice.answer_change(&refused, true).await?;
    ["title", "reason", "effects", "lasting"]
        .into_iter()
        .for_each(|key| assert_eq!(same_name(&look[key]), same_name(&change[key]), "{path}"));
    body["seen"] = look["seen"].clone();
    let done = alice.api(method, path, Some(body)).await?;
    assert!(done.status().is_success(), "{path}: {}", done.text().await?);
    Ok(true)
}

/// The console asks the person exactly where an assistant needs a click, with the same words.
pub async fn the_console_asks_like_an_assistant(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    // The same steps for two records: one in the console, and one by the assistant.
    let same = async |step: &str, console, assistant, with: Value| {
        let (method, path) = match step {
            "share" => (Method::POST, RECORD_ACCESS),
            "set_role" => (Method::PUT, RECORD_ACCESS),
            "unshare" => (Method::DELETE, RECORD_ACCESS),
            "leave" => (Method::POST, "/api/content/records/leave"),
            _ => (Method::PUT, "/api/content/records/space"),
        };
        let body = named([console], with.clone())?;
        let call = call(step, &[assistant], with);
        asks_the_same(env, (method, path, body), (ACCESS, call), Value::to_string).await
    };

    let console = add(env, RecordKind::Document, "Alarm").await?;
    let assistant = add(env, RecordKind::Document, "Alarm").await?;
    let bob = json!({ "member": env.bob_role });
    let me = json!({ "member": env.alice_role });
    let family = json!({ "circle": "family" });
    for (step, with, asks) in [
        ("share", with_role(&bob, "read"), false),
        ("share", with_role(&bob, "write"), false),
        ("set_role", with_role(&bob, "read"), false),
        ("unshare", bob.clone(), false),
        ("share", with_role(&bob, "read"), false),
        ("share", with_role(&family, "read"), false),
        ("set_role", with_role(&family, "write"), false),
        ("move", json!({ "space": "family" }), false),
        ("sensitive", json!({}), false),
        // Also into the own space of the person.
        ("move", json!({ "space": env.alice_space }), true),
        ("share", with_role(&family, "read"), true),
        ("share", with_role(&family, "write"), false),
        ("set_role", with_role(&family, "read"), false),
        ("set_role", with_role(&family, "write"), false),
        ("unshare", family.clone(), false),
        ("share", with_role(&bob, "write"), false),
        ("set_role", with_role(&bob, "read"), false),
        ("set_role", with_role(&bob, "write"), false),
        ("set_role", with_role(&bob, "owner"), true),
        ("set_role", with_role(&me, "write"), true),
        ("leave", json!({}), true),
    ] {
        if step == "sensitive" {
            for id in [console, assistant] {
                alice.set_sensitive(&id.to_string(), true).await?;
            }
            continue;
        }
        let asked = same(step, console, assistant, with.clone()).await?;
        assert_eq!(asked, asks, "{step} {with}");
    }

    // Alice owns the circle, but not these records of Bob.
    let console = add_for_bob(env, RecordKind::Document).await?;
    let assistant = add_for_bob(env, RecordKind::Document).await?;
    let bob = env.bob_web().await?;
    bob.share([console, assistant], with_role(&family, "read"))
        .await?;
    assert!(same("unshare", console, assistant, family).await?);
    Ok(())
}

/// Alice keeps access through her circle, but it can have the record since the second version only.
pub async fn who_leaves_can_lose_earlier_versions(env: &TestServer) -> Result<()> {
    let (alice, bob) = (env.alice_web().await?, env.bob_web().await?);
    let early = "You can still open it, but no longer the versions from before your other access.";
    let nothing = "Nobody gets or loses access now.";
    for (circle_first, said, left) in [(false, early, 1), (true, nothing, 2)] {
        let id = add_for_bob(env, RecordKind::Document).await?;
        share_with_alice(env, id, "read").await?;
        let family = json!({ "circle": "family", "role": "read" });
        if circle_first {
            bob.share([id], family.clone()).await?;
        }
        let revision = bob.get_json(&path(id)).await?["revision"].clone();
        let save =
            json!({ "id": id, "expected_revision": revision, "text": "Second", "reason": "test" });
        env.tool_ok(&env.bob_jwt()?, "save_record", save).await?;
        if !circle_first {
            bob.share([id], family).await?;
        }
        let versions = async || {
            let history = alice.get_json(&format!("{}/versions", path(id))).await?;
            anyhow::Ok(json_arr(&history, "versions")?.len())
        };
        assert_eq!(versions().await?, 2);
        let leave = "/api/content/records/leave";
        let mut body = named([id], json!({}))?;
        let asked = alice
            .expect_err(
                Method::POST,
                leave,
                Some(body.clone()),
                StatusCode::CONFLICT,
                "person_required",
            )
            .await?;
        let look = &asked["error"]["details"];
        assert_eq!(look["effects"], json!([said]), "{look}");
        body["seen"] = look["seen"].clone();
        alice.post_json(leave, body, StatusCode::OK).await?;
        assert_eq!(versions().await?, left);
    }
    Ok(())
}

/// So it does for a deletion, for making a record ordinary, and for circles.
pub async fn the_console_asks_like_an_assistant_elsewhere(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let console = add(env, RecordKind::Document, "Alarm").await?;
    let assistant = add(env, RecordKind::Document, "Alarm").await?;
    for id in [console, assistant] {
        let body = json!({ "id": id, "expected_revision": 1, "text": "Newer", "reason": "test" });
        env.tool_ok(&jwt, "save_record", body).await?;
        alice.set_sensitive(&id.to_string(), true).await?;
    }
    let first = format!("{}/versions/1/delete", path(console));
    for (action, method, address) in [
        (
            "mark_ordinary",
            Method::PUT,
            "/api/content/records/sensitive",
        ),
        ("version", Method::POST, first.as_str()),
        ("delete", Method::POST, "/api/content/records/delete"),
    ] {
        let revision = alice.get_json(&path(console)).await?["revision"].clone();
        let mut call = json!({ "action": action, "ids": [assistant], "reason": "test" });
        let body = match action {
            "mark_ordinary" => shown([(console, revision)], json!({ "sensitive": false })),
            "version" => {
                call["action"] = json!("delete");
                call["version"] = json!(1);
                json!({ "expected_revision": revision })
            }
            _ => shown([(console, revision)], json!({})),
        };
        let console = (method, address, body);
        assert!(asks_the_same(env, console, ("manage_record", call), Value::to_string).await?);
    }

    let secret = add(env, RecordKind::Document, "Safe").await?;
    alice.set_sensitive(&secret.to_string(), true).await?;
    for name in ["hut-1", "hut-2"] {
        let circle = json!({ "name": name });
        alice
            .post_json("/api/circles", circle, StatusCode::CREATED)
            .await?;
    }
    let bob = &env.bob_role;
    let members = "/api/circles/hut-1/members";
    let member = format!("{members}/{bob}");
    let me = format!("{members}/{}", env.alice_role);
    let read = json!({ "member": bob, "role": "read" });
    let owner = json!({ "member": env.kid_role, "role": "owner" });
    for (action, method, path, more, asks) in [
        ("add_member", Method::POST, members, read.clone(), false),
        // Nothing in the circle is sensitive yet.
        ("add_member", Method::POST, members, owner, true),
        (
            "set_role",
            Method::PUT,
            &member,
            json!({ "role": "write" }),
            false,
        ),
        (
            "update",
            Method::PUT,
            "/api/circles/hut-1",
            json!({ "joint_ownership": true }),
            true,
        ),
        ("remove_member", Method::DELETE, &member, json!({}), true),
        ("share", Method::POST, "", json!({}), true),
        ("add_member", Method::POST, members, read, true),
        (
            "archive",
            Method::POST,
            "/api/circles/hut-1/archive",
            json!({}),
            false,
        ),
        (
            "restore",
            Method::POST,
            "/api/circles/hut-1/restore",
            json!({}),
            true,
        ),
        (
            "set_role",
            Method::PUT,
            &member,
            json!({ "role": "owner" }),
            true,
        ),
        // Alice steps down.
        (
            "set_role",
            Method::PUT,
            &me,
            json!({ "role": "write" }),
            true,
        ),
        ("leave", Method::DELETE, &me, json!({}), true),
    ] {
        if action == "share" {
            for circle in ["hut-1", "hut-2"] {
                let with = json!({ "circle": circle, "role": "read" });
                alice.share([secret], with).await?;
            }
            continue;
        }
        let mut call = more.clone();
        call["action"] = json!(action);
        call["circle"] = json!("hut-2");
        call["reason"] = json!("test");
        if matches!(action, "set_role" | "remove_member") {
            call["member"] = json!(if path == me { &env.alice_role } else { bob });
        }
        let same_name = |text: &Value| text.to_string().replace("hut-2", "hut-1");
        let console = (method, path, more);
        let asked = asks_the_same(env, console, ("manage_circle", call), same_name).await?;
        assert_eq!(asked, asks, "{action} {path}");
    }
    Ok(())
}

/// A confirmation counts only for what the page showed, and a change only for the revisions that it showed.
pub async fn the_console_does_what_the_person_saw(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let id = add(env, RecordKind::Document, "Alarm").await?;
    let bob = json!({ "member": env.bob_role });
    alice.set_sensitive(&id.to_string(), true).await?;
    let ask = async |body: &Value, code: &str| {
        let (path, body) = (RECORD_ACCESS, Some(body.clone()));
        let refused = alice
            .expect_err(Method::POST, path, body, StatusCode::CONFLICT, code)
            .await?;
        anyhow::Ok(refused["error"]["details"]["seen"].clone())
    };
    let mut share = named([id], with_role(&bob, "read"))?;
    share["seen"] = ask(&share, "person_required").await?;
    let old = share["seen"].clone();
    // It is another revision now.
    alice.set_sensitive(&id.to_string(), false).await?;
    alice.set_sensitive(&id.to_string(), true).await?;
    share["seen"] = ask(&share, "person_required").await?;
    assert_ne!(share["seen"], old);
    assert_eq!(role(env, id, &bob).await?, None);

    let now = alice.get_json(&path(id)).await?["revision"].clone();
    share["expected_revisions"] = json!({ id.to_string(): 1 });
    ask(&share, "version_conflict").await?;
    assert_eq!(role(env, id, &bob).await?, None);
    share["expected_revisions"] = json!({ id.to_string(): now });
    alice
        .post_json(RECORD_ACCESS, share, StatusCode::OK)
        .await?;
    assert_eq!(role(env, id, &bob).await?.as_deref(), Some("read"));

    // The fields of the old addresses are errors, so nobody believes that they still work.
    for (old, value) in [
        ("confirm_share_sensitive", json!(true)),
        ("access", json!("read")),
    ] {
        let mut body = named([id], with_role(&json!({ "circle": "family" }), "read"))?;
        body[old] = value;
        alice
            .post_status(RECORD_ACCESS, body, StatusCode::BAD_REQUEST)
            .await?;
    }
    for (method, path, field) in [
        (Method::PUT, "/api/content/records/space", "space"),
        (Method::POST, RECORD_ACCESS, "member"),
        (Method::POST, RECORD_ACCESS, "circle"),
    ] {
        let mut body = named([id], json!({}))?;
        body[field] = json!("bad name");
        let refused = alice
            .expect_err(
                method,
                path,
                Some(body),
                StatusCode::BAD_REQUEST,
                "invalid_input",
            )
            .await?;
        assert_eq!(refused["error"]["code"], "invalid_input", "{refused}");
    }
    Ok(())
}

/// If one record changes, the revisions of all count. If none does, there is nothing to look at.
pub async fn a_call_that_changes_little(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let there = env
        .add_document(env.alice_id, "family", "Rent", false)
        .await?;
    let here = add(env, RecordKind::Document, "Alarm").await?;
    let other = async |id| {
        let now = alice.get_json(&path(id)).await?["revision"].as_i64();
        anyhow::Ok(json!(now.context("revision")? + 1))
    };
    let space = "/api/content/records/space";
    let body = |shown: Value| {
        let mut body = named([there, here], json!({ "space": "family" }))?;
        body["expected_revisions"] = shown;
        anyhow::Ok(body)
    };
    let shown = json!({ there.to_string(): other(there).await? });
    alice
        .expect_err(
            Method::PUT,
            space,
            Some(body(shown)?),
            StatusCode::CONFLICT,
            "version_conflict",
        )
        .await?;
    assert_ne!(alice.get_json(&path(here)).await?["space"], "family");
    let never = json!({ there.to_string(): 0 });
    let refused = alice
        .expect_err(
            Method::PUT,
            space,
            Some(body(never)?),
            StatusCode::BAD_REQUEST,
            "invalid_input",
        )
        .await?;
    let message = json_str(&refused["error"], "message")?;
    assert!(message.contains("`expected_revisions`"), "{message}");
    alice.change(Method::PUT, space, body(json!({}))?).await?;
    let shown =
        json!({ there.to_string(): other(there).await?, here.to_string(): other(here).await? });
    let again = body(shown)?;
    let again = alice.put_json(space, again, StatusCode::OK).await?;
    assert_eq!(again["records"][0]["changed"], false, "{again}");

    // An account that is not there any more has no name for a question.
    let gone = named([here], json!({ "member": "nobody" }))?;
    let stopped = alice
        .delete_json(RECORD_ACCESS, Some(gone), StatusCode::OK)
        .await?;
    assert_eq!(stopped["records"][0]["changed"], false, "{stopped}");
    Ok(())
}

/// Somebody who can open a sensitive record already can get another role without a click, and the answer names them.
pub async fn a_role_for_something_sensitive(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let id = add(env, RecordKind::Document, "Alarm").await?;
    let bob = json!({ "member": env.bob_role });
    env.tool_ok(&jwt, ACCESS, call("share", &[id], with_role(&bob, "read")))
        .await?;
    alice.set_sensitive(&id.to_string(), true).await?;
    let raise = call("set_role", &[id], with_role(&bob, "write"));
    let raised = env.tool_ok(&jwt, ACCESS, raise).await?;
    let said = format!("Bob ({}) can read and change it.", env.bob_role);
    assert_eq!(raised["effects"], json!([said]), "{raised}");
    assert_eq!(alice.get_json("/api/questions").await?, json!([]));

    // One new grant still stops the whole batch, including the role change.
    alice.set_role([id], with_role(&bob, "read")).await?;
    let other = add(env, RecordKind::Document, "Code").await?;
    // Bob already reads the other record through the circle. Giving him a direct share is new.
    alice
        .share([other], json!({ "circle": "family", "role": "read" }))
        .await?;
    alice.set_sensitive(&other.to_string(), true).await?;
    env.bob_web().await?.get_json(&path(other)).await?;
    assert_eq!(role(env, other, &bob).await?, None);
    let body = named([id, other], with_role(&bob, "write"))?;
    alice
        .expect_err(
            Method::POST,
            RECORD_ACCESS,
            Some(body),
            StatusCode::CONFLICT,
            "person_required",
        )
        .await?;
    assert_eq!(role(env, id, &bob).await?.as_deref(), Some("read"));
    assert_eq!(role(env, other, &bob).await?, None);
    Ok(())
}

/// Raising a role needs an active circle and an enabled account, like sharing for the first time.
pub async fn raising_needs_the_same_as_sharing(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let id = add(env, RecordKind::Document, "Alarm").await?;
    for (with, sql, name) in [
        (
            json!({ "member": env.bob_role }),
            "UPDATE context.users SET enabled = false WHERE username = $1",
            env.bob_role.as_str(),
        ),
        (
            json!({ "circle": "family" }),
            "UPDATE context.circles SET archived_at = now() WHERE name = $1",
            "family",
        ),
    ] {
        let read = call("share", &[id], with_role(&with, "read"));
        env.tool_ok(&jwt, ACCESS, read).await?;
        let ended = sqlx::query(sql)
            .bind(name)
            .execute(&env.ephemeral_admin_pool)
            .await?;
        assert_eq!(ended.rows_affected(), 1);

        let raise = call("share", &[id], with_role(&with, "write"));
        env.tool_err(&jwt, ACCESS, raise, "INVALID_INPUT").await?;
        let raise = named([id], with_role(&with, "write"))?;
        alice
            .post_status(RECORD_ACCESS, raise, StatusCode::BAD_REQUEST)
            .await?;
        assert_eq!(role(env, id, &with).await?.as_deref(), Some("read"));
    }
    Ok(())
}

/// Two calls that wait for `id` and then for each other.
async fn at_once(env: &TestServer, id: RecordUuid, calls: [Value; 2]) -> Result<[Value; 2]> {
    let jwt = env.alice_jwt()?;
    let mut held = env.ephemeral_admin_pool.begin().await?;
    // Those that take the same weak lock would go on together.
    sqlx::query("SELECT FROM context.records WHERE id = $1 FOR SHARE")
        .bind(id.as_uuid())
        .execute(&mut *held)
        .await?;
    let release = async {
        // The second one waits for the first, not for this transaction.
        while !sqlx::query_scalar::<_, bool>(
            "SELECT count(*) = 2 FROM pg_stat_activity
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(&env.ephemeral_admin_pool)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        held.rollback().await?;
        anyhow::Ok(())
    };
    let [first, second] = calls;
    let (first, second, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(
            env.tool_ok(&jwt, ACCESS, first),
            env.tool_ok(&jwt, ACCESS, second),
            release
        )
    })
    .await??;
    Ok([first, second])
}

/// Whichever comes first, nobody loses the higher role.
pub async fn the_higher_role_stays(env: &TestServer) -> Result<()> {
    for with in [
        json!({ "member": env.bob_role }),
        json!({ "circle": "family" }),
    ] {
        for order in [["read", "write"], ["write", "read"]] {
            let id = add(env, RecordKind::Document, "Alarm").await?;
            let calls = order.map(|role| call("share", &[id], with_role(&with, role)));
            let done = at_once(env, id, calls).await?;
            order.into_iter().zip(done).for_each(|(asked, done)| {
                let changed = done["records"][0]["changed"] == true;
                assert!(changed || asked == "read", "{done}");
                assert_eq!(done["effects"].is_null(), !changed, "{done}");
                let kept = if changed { Value::Null } else { json!([id]) };
                assert_eq!(done["kept"], kept, "{done}");
            });
            assert_eq!(role(env, id, &with).await?.as_deref(), Some("write"));
        }
    }

    // Whatever the order of the IDs, the locks have one.
    let mut two = [
        add(env, RecordKind::Document, "Alarm").await?,
        add(env, RecordKind::File, "Boiler").await?,
    ];
    two.sort_unstable();
    let (bob, kid) = (
        json!({ "member": env.bob_role }),
        json!({ "member": env.kid_role }),
    );
    let calls = [
        call("share", &two, with_role(&bob, "read")),
        call("share", &[two[1], two[0]], with_role(&kid, "read")),
    ];
    at_once(env, two[0], calls).await?;
    for (id, with) in two.iter().flat_map(|id| [(*id, &bob), (*id, &kid)]) {
        assert_eq!(role(env, id, with).await?.as_deref(), Some("read"));
    }
    Ok(())
}

/// The one that waits does not tell what the other one did meanwhile.
pub async fn effects_name_only_the_own_change(env: &TestServer) -> Result<()> {
    let id = add(env, RecordKind::Document, "Alarm").await?;
    let members = [&env.bob_role, &env.kid_role];
    let calls =
        members.map(|member| call("share", &[id], json!({ "member": member, "role": "read" })));
    let done = at_once(env, id, calls).await?;
    members.iter().zip(&done).try_for_each(|(member, shared)| {
        let effects = json_arr(shared, "effects")?;
        assert_eq!(effects.len(), 1, "{shared}");
        let line = effects[0].as_str().context("a sentence")?;
        assert!(
            line.contains(member.as_str()) && line.ends_with(" can only read it."),
            "{shared}"
        );
        anyhow::Ok(())
    })
}

/// The person allows only what the page showed. Somebody edits the document while the click waits.
pub async fn a_click_does_not_share_a_newer_text(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let id = add(env, RecordKind::Document, "Alarm").await?;
    let bob = json!({ "member": env.bob_role });
    let ask = call("share", &[id], with_role(&bob, "owner"));
    let asked = env.tool_err(&jwt, ACCESS, ask, "PERSON_REQUIRED").await?;
    let page = question(&asked)?;
    let seen = json!({ "seen": alice.get_json(&page).await?["change"]["seen"] });
    let mut editing = env.ephemeral_admin_pool.begin().await?;
    let edited = sqlx::query("UPDATE context.records SET title = 'Alarm 4826' WHERE id = $1")
        .bind(id.as_uuid())
        .execute(&mut *editing)
        .await?;
    assert_eq!(edited.rows_affected(), 1);
    let edit = async {
        somebody_waits_for(env, &mut editing).await?;
        editing.commit().await?;
        anyhow::Ok(())
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(edit, alice.post_status(&page, seen, StatusCode::CONFLICT))
    })
    .await??;
    assert_eq!(role(env, id, &bob).await?, None);
    // The question is still there, with the new title.
    let change = alice.answer_change(&asked, true).await?;
    assert_eq!(change["records"][0]["title"], "Alarm 4826", "{change}");
    assert_eq!(role(env, id, &bob).await?.as_deref(), Some("owner"));
    Ok(())
}

/// While a change waits for the lock of `first`, somebody else can still take the one of `later`.
async fn waits_only_for<T>(
    env: &TestServer,
    first: RecordUuid,
    (later, id): (&'static str, RecordUuid),
    change: impl Future<Output = Result<T>>,
) -> Result<()> {
    let mut changing = env.ephemeral_admin_pool.begin().await?;
    sqlx::query(LOCK_RECORD)
        .bind(first.as_uuid())
        .execute(&mut *changing)
        .await?;
    let other = async {
        somebody_waits_for(env, &mut changing).await?;
        let locked = sqlx::query(later)
            .bind(id.as_uuid())
            .execute(&mut *changing)
            .await
            .context("the change holds the later lock")?;
        assert_eq!(locked.rows_affected(), 1);
        changing.rollback().await?;
        anyhow::Ok(())
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(other, change)
    })
    .await??;
    Ok(())
}

/// Leaving and moving lock the records by ID before anything else, also those that Alice does not own.
pub async fn leaving_and_moving_lock_in_order(env: &TestServer) -> Result<()> {
    let (alice, bob, jwt) = (
        env.alice_web().await?,
        env.bob_web().await?,
        env.alice_jwt()?,
    );
    // She reads the first one and owns the second one.
    let ids = two_of_bob(env, &env.bob_role).await?;
    share_with_alice(env, ids[0], "read").await?;
    share_with_alice(env, ids[1], "owner").await?;
    let leave = call("leave", &ids, json!({}));
    let asked = env.tool_err(&jwt, ACCESS, leave, "PERSON_REQUIRED");
    waits_only_for(env, ids[0], (LOCK_RECORD, ids[1]), asked).await?;
    let member = "SELECT FROM context.record_members WHERE record_id = $1 AND role = 'read' FOR UPDATE NOWAIT";
    let left = alice.leave([ids[0]]);
    waits_only_for(env, ids[0], (member, ids[0]), left).await?;

    // She can change the first one through a circle, and reads the second one.
    let ids = two_of_bob(env, &env.bob_role).await?;
    let family = json!({ "circle": "family", "role": "write" });
    bob.share([ids[0]], family).await?;
    share_with_alice(env, ids[1], "read").await?;
    let into = call("move", &ids, json!({ "space": env.alice_space }));
    let refused = env.tool_err(&jwt, ACCESS, into, "OWNER_ACCESS_REQUIRED");
    waits_only_for(env, ids[0], (LOCK_RECORD, ids[1]), refused).await
}

/// Alice allows that she leaves a circle, and the page says that everything stays. Meanwhile Bob, who stays, gives up a
/// record of the circle, so it would leave too.
pub async fn a_click_takes_no_other_record_out_of_a_circle(env: &TestServer) -> Result<()> {
    let (alice, bob, jwt) = (
        env.alice_web().await?,
        env.bob_web().await?,
        env.alice_jwt()?,
    );
    // Kid is an owner of the record from outside the circle, so it only stays in the circle with Bob.
    let kid = format!("/api/circles/family/members/{}", env.kid_role);
    alice.change(Method::DELETE, &kid, json!({})).await?;
    let owner = json!({ "role": "owner" });
    let member = format!("/api/circles/family/members/{}", env.bob_role);
    alice.change(Method::PUT, &member, owner).await?;
    let id = env
        .add_document(env.bob_id, "family", "Rent", false)
        .await?;
    let kid = json!({ "member": env.kid_role, "role": "owner" });
    bob.share([id], kid).await?;
    let leave = json!({ "action": "leave", "circle": "family", "reason": "test" });
    let asked = env
        .tool_err(&jwt, "manage_circle", leave, "PERSON_REQUIRED")
        .await?;
    let page = question(&asked)?;
    let change = alice.get_json(&page).await?["change"].clone();
    let stays = json!("Everything stays in the circle, except what is in the trash.");
    assert!(json_arr(&change, "effects")?.contains(&stays), "{change}");

    let mut held = env.ephemeral_admin_pool.begin().await?;
    let locked = sqlx::query(
        "SELECT FROM context.circle_members WHERE circle = 'family' AND user_id = $1 FOR UPDATE",
    )
    .bind(env.alice_id.as_uuid())
    .execute(&mut *held)
    .await?;
    assert_eq!(locked.rows_affected(), 1);
    let gives_up = async {
        somebody_waits_for(env, &mut held).await?;
        let read = json!({ "member": env.bob_role, "role": "read" });
        bob.set_role([id], read).await?;
        held.rollback().await?;
        anyhow::Ok(())
    };
    let seen = json!({ "seen": change["seen"] });
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(
            gives_up,
            alice.post_status(&page, seen, StatusCode::CONFLICT)
        )
    })
    .await??;
    let family = json!({ "circle": "family" });
    assert!(role(env, id, &family).await?.is_some());
    // The page says it now.
    let change = alice.answer_change(&asked, true).await?;
    assert_eq!(change["records"][0]["id"], json!(id), "{change}");
    assert_eq!(role(env, id, &family).await?, None);
    Ok(())
}

/// Bob still has the record through a circle that Alice does not see, so nothing says that he lost it.
pub async fn effects_do_not_promise_too_much(env: &TestServer) -> Result<()> {
    let (alice, kid, jwt) = (
        env.alice_web().await?,
        env.kid_web().await?,
        env.alice_jwt()?,
    );
    let id = add(env, RecordKind::Document, "Alarm").await?;
    let owner = json!({ "member": env.kid_role, "role": "owner" });
    alice.share([id], owner).await?;
    let circle = json!({ "name": "team", "description": "" });
    kid.post_status("/api/circles", circle, StatusCode::CREATED)
        .await?;
    let bob = json!({ "member": env.bob_role });
    let invite = with_role(&bob, "read");
    kid.post_status("/api/circles/team/members", invite, StatusCode::CREATED)
        .await?;
    let link = json!({ "circle": "team", "role": "read" });
    kid.share([id], link).await?;

    let share = call("share", &[id], with_role(&bob, "read"));
    env.tool_ok(&jwt, ACCESS, share).await?;
    let stopped = env
        .tool_ok(&jwt, ACCESS, call("unshare", &[id], bob.clone()))
        .await?;
    let effects = stopped["effects"].to_string();
    assert!(
        effects.contains("loses this access to it, but"),
        "{stopped}"
    );
    env.bob_web()
        .await?
        .get_status(&path(id), StatusCode::OK)
        .await?;
    Ok(())
}

/// The result after a click has what a call at once has, without `effects`.
pub async fn a_click_gives_the_same_answer(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let mut ids = [
        add(env, RecordKind::Document, "Alarm").await?,
        add(env, RecordKind::Document, "Boiler").await?,
    ];
    ids.sort_unstable();
    for id in ids {
        alice.set_sensitive(&id.to_string(), true).await?;
    }
    let [kept, shared] = ids;
    let own = add_scan(env, "scan.txt", Some(shared)).await?;
    // Alice can find this one, but it is not hers.
    let of_bob = add_for_bob(env, RecordKind::File).await?;
    share_with_alice(env, of_bob, "read").await?;
    let link = json!({ "to_id": of_bob, "relation": "attachment" });
    alice
        .post_status(&format!("{}/links", path(shared)), link, StatusCode::OK)
        .await?;
    // Somebody who can see neither file.
    let kid = json!({ "member": env.kid_role });
    let ask = call("share", &ids, with_role(&kid, "read"));
    let asked = env.tool_err(&jwt, ACCESS, ask, "PERSON_REQUIRED").await?;
    // Meanwhile they can edit the first one, and that stays.
    alice.share([kept], with_role(&kid, "write")).await?;
    let change = alice.answer_change(&asked, true).await?;
    assert!(
        change["effects"]
            .to_string()
            .contains("Nothing changes for "),
        "{change}"
    );
    assert_eq!(role(env, kept, &kid).await?.as_deref(), Some("write"));
    assert_eq!(role(env, shared, &kid).await?.as_deref(), Some("read"));

    let done = result_of(env, &jwt, ACCESS, &asked).await?;
    assert_eq!(done["kept"], json!([kept]), "{done}");
    let changed: Vec<_> = json_arr(&done, "records")?
        .iter()
        .map(|record| (&record["id"], &record["changed"]))
        .collect();
    assert_eq!(
        changed,
        [
            (&json!(kept), &json!(false)),
            (&json!(shared), &json!(true))
        ]
    );
    assert!(done["effects"].is_null(), "{done}");
    let stuck: Vec<_> = json_arr(&done, "files_left_out")?
        .iter()
        .map(|file| (&file["id"], &file["cannot_change"]))
        .collect();
    assert_eq!(
        stuck,
        [(&json!(own), &Value::Null), (&json!(of_bob), &json!(true))]
    );

    // The same call at once.
    alice.set_sensitive(&shared.to_string(), false).await?;
    alice.set_sensitive(&kept.to_string(), false).await?;
    alice
        .unshare([shared], json!({ "member": env.kid_role }))
        .await?;
    let at_once = call("share", &ids, with_role(&kid, "read"));
    let at_once = env.tool_ok(&jwt, ACCESS, at_once).await?;
    assert_eq!(at_once["kept"], done["kept"], "{at_once}");
    assert_eq!(at_once["files_left_out"], done["files_left_out"]);
    Ok(())
}

/// Whoever may not change something learns nothing about it from a change that is not needed, also not about its files.
pub async fn nothing_to_do_is_no_way_around(env: &TestServer) -> Result<()> {
    let (alice, jwt, bob_jwt) = (env.alice_web().await?, env.alice_jwt()?, env.bob_jwt()?);
    let (bob, kid) = (
        json!({ "member": env.bob_role }),
        json!({ "member": env.kid_role }),
    );
    let family = json!({ "circle": "family" });
    let id = add(env, RecordKind::Document, "Alarm").await?;
    let file = add_scan(env, "scan.txt", Some(id)).await?;
    for with in [with_role(&bob, "write"), with_role(&family, "read")] {
        env.tool_ok(&jwt, ACCESS, call("share", &[id], with))
            .await?;
    }
    share_file(env, file).await?;
    let refused = async |jwt: &str, call: Value, code: &str| -> Result<()> {
        let refused = env.tool_err(jwt, ACCESS, call, code).await?;
        let text = refused.to_string();
        assert!(
            !text.contains("scan.txt") && !text.contains(&file.to_string()),
            "{text}"
        );
        for web in [env.alice_web().await?, env.bob_web().await?] {
            assert_eq!(web.get_json("/api/questions").await?, json!([]));
        }
        Ok(())
    };

    // Bob does not own it. For the circle, neither does the kid, who is not in it either.
    refused(
        &bob_jwt,
        call("unshare", &[id], kid.clone()),
        "OWNER_ACCESS_REQUIRED",
    )
    .await?;
    let garden = json!({ "circle": "garden" });
    refused(
        &bob_jwt,
        call("unshare", &[id], garden),
        "OWNER_ACCESS_REQUIRED",
    )
    .await?;

    // Alice owns it, but her assistant may not change it. It is all like this already.
    let calls = || {
        [
            call("share", &[id], with_role(&bob, "write")),
            call("share", &[id], with_role(&bob, "read")),
            call("share", &[id], with_role(&family, "read")),
            call("unshare", &[id], kid.clone()),
            call("move", &[id], json!({ "space": env.alice_space })),
        ]
    };
    set_level(&alice, "read").await?;
    for call in calls() {
        refused(&jwt, call, "WRITE_ACCESS_DENIED").await?;
    }
    set_level(&alice, "edit").await?;
    let files_only = env.mint_jwt_with_scopes(
        "rauthy-sub-alice",
        "context:read vault:read vault:write sharing:write",
    )?;
    for call in calls() {
        refused(&files_only, call, "INSUFFICIENT_SCOPE").await?;
    }
    // A file that is there already, next to a document that would need a click.
    let secret = add(env, RecordKind::Document, "Safe code").await?;
    alice.set_sensitive(&secret.to_string(), true).await?;
    let there = add(env, RecordKind::File, "Boiler").await?;
    let into = |ids: &[RecordUuid]| call("move", ids, json!({ "space": "family" }));
    env.tool_ok(&jwt, ACCESS, into(&[there])).await?;
    let documents_only = env.mint_jwt_with_scopes(
        "rauthy-sub-alice",
        "context:read vault:read context:write sharing:write",
    )?;
    refused(
        &documents_only,
        into(&[secret, there]),
        "INSUFFICIENT_SCOPE",
    )
    .await?;
    // An archived one says what the assistant lacks, not that it is archived.
    let archive = json!({ "action": "archive", "ids": [there], "reason": "test" });
    env.tool_ok(&jwt, "manage_record", archive).await?;
    refused(&documents_only, into(&[there]), "INSUFFICIENT_SCOPE").await
}

/// Let the kid see a file, so that a call that stops sharing would list it.
async fn share_file(env: &TestServer, file: RecordUuid) -> Result<()> {
    let kid = json!({ "member": env.kid_role, "role": "read" });
    env.alice_web().await?.share([file], kid).await?;
    Ok(())
}

/// One that is not found, one that is not theirs and one in the archive.
pub async fn a_move_names_all_that_stay(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let of_bob = add_for_bob(env, RecordKind::Document).await?;
    share_with_alice(env, of_bob, "read").await?;
    let archived = add(env, RecordKind::Document, "Alarm").await?;
    let archive = json!({ "action": "archive", "ids": [archived], "reason": "test" });
    env.tool_ok(&jwt, "manage_record", archive).await?;
    let own = add(env, RecordKind::Document, "Boiler").await?;
    let missing = RecordUuid::now_v7();
    // The person would have to allow this one, but nobody is asked while others cannot move.
    let secret = add(env, RecordKind::Document, "Safe code").await?;
    let alice = env.alice_web().await?;
    alice.set_sensitive(&secret.to_string(), true).await?;
    let ids = [of_bob, archived, own, secret, missing];
    let into = call("move", &ids, json!({ "space": "family" }));
    let refused = env.tool_err(&jwt, ACCESS, into, "NOT_FOUND").await?;
    assert_eq!(
        refused["error"]["details"]["failed"],
        json!([missing, of_bob, archived]),
        "{refused}"
    );
    assert_eq!(alice.get_json("/api/questions").await?, json!([]));
    // Nor beside one that the app may not move.
    let file = add(env, RecordKind::File, "Boiler").await?;
    let no_files = env.mint_jwt_with_scopes(
        "rauthy-sub-alice",
        "context:read context:write sharing:write",
    )?;
    let into = call("move", &[secret, file], json!({ "space": "family" }));
    env.tool_err(&no_files, ACCESS, into, "INSUFFICIENT_SCOPE")
        .await?;
    assert_eq!(alice.get_json("/api/questions").await?, json!([]));
    let shown = alice.get_json(&path(own)).await?;
    assert_eq!(shown["space"], env.alice_space);
    Ok(())
}

/// One error names all that cannot change, and says no more than a call for each of them would.
pub async fn an_error_names_all_records(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let own = add(env, RecordKind::Document, "Alarm").await?;
    let file = add(env, RecordKind::File, "Boiler").await?;
    let secret = add(env, RecordKind::Document, "Safe code").await?;
    alice.set_sensitive(&secret.to_string(), true).await?;
    let of_bob = add_for_bob(env, RecordKind::Document).await?;
    share_with_alice(env, of_bob, "write").await?;
    let (bob, kid, family) = (
        json!({ "member": env.bob_role }),
        json!({ "member": env.kid_role }),
        json!({ "circle": "family" }),
    );
    for with in [&bob, &family] {
        let share = call("share", &[own, file], with_role(with, "read"));
        env.tool_ok(&jwt, ACCESS, share).await?;
    }

    // In the order of their IDs, so that a missing one comes before a hidden one too.
    let early = RecordUuid::now_v7();
    let hidden = [
        add_for_bob(env, RecordKind::Document).await?,
        add_for_bob(env, RecordKind::File).await?,
    ];
    let late = RecordUuid::now_v7();
    let me = json!({ "member": env.alice_role });
    let state = async || -> Result<Vec<Option<String>>> {
        let mut state = Vec::new();
        for id in [own, file, secret, of_bob] {
            for with in [&bob, &kid, &family, &me] {
                state.push(role(env, id, with).await?);
            }
            let space = "SELECT space::text FROM context.records WHERE id = $1";
            let space = sqlx::query_scalar(space).bind(id.as_uuid());
            state.push(Some(space.fetch_one(&env.ephemeral_admin_pool).await?));
        }
        Ok(state)
    };
    let before = state().await?;
    for (action, more) in [
        ("share", with_role(&kid, "read")),
        ("set_role", with_role(&bob, "write")),
        ("unshare", bob.clone()),
        ("unshare", family.clone()),
        ("leave", json!({})),
        ("move", json!({ "space": "family" })),
    ] {
        // The same answer for all pairs, apart from the IDs.
        let answer = async |two: [RecordUuid; 2]| -> Result<String> {
            // Nobody can leave what only they own, so that would be in the list too.
            let ids = match action {
                "leave" => vec![two[0], of_bob, two[1]],
                _ => vec![two[0], own, two[1], file],
            };
            let refused = env
                .tool_err(&jwt, ACCESS, call(action, &ids, more.clone()), "NOT_FOUND")
                .await?;
            assert_eq!(
                refused["error"]["details"]["failed"],
                json!(two),
                "{action}: {refused}"
            );
            let text = refused.to_string();
            Ok(text
                .replace(&two[0].to_string(), "ONE")
                .replace(&two[1].to_string(), "TWO"))
        };
        let missing = answer([early, late]).await?;
        for two in [hidden, [early, hidden[0]], [hidden[1], late]] {
            assert_eq!(answer(two).await?, missing, "{action}");
        }
        assert_eq!(state().await?, before, "{action}");
        if action == "leave" {
            continue;
        }

        let ids = [own, of_bob, hidden[0]];
        let refused = env
            .tool_err(&jwt, ACCESS, call(action, &ids, more.clone()), "NOT_FOUND")
            .await?;
        // One of Bob's in a circle can be taken out of it by its owner, but this one is in none.
        let message = json_str(&refused["error"], "message")?;
        assert!(
            message.contains(&hidden[0].to_string()),
            "{action}: {message}"
        );
        assert!(!message.contains(&own.to_string()), "{action}: {message}");
        assert_eq!(
            message.contains(&of_bob.to_string()),
            more["circle"].is_null(),
            "{action}: {message}"
        );
    }

    // The person is not asked about one of them while another cannot change at all.
    let ids = [secret, late];
    let share = call("share", &ids, with_role(&kid, "read"));
    let refused = env.tool_err(&jwt, ACCESS, share, "NOT_FOUND").await?;
    let failed = &refused["error"]["details"]["failed"];
    assert_eq!(failed, &json!([late]), "{refused}");
    assert_eq!(state().await?, before);
    assert_eq!(alice.get_json("/api/questions").await?, json!([]));
    Ok(())
}

/// The limits of the assistant come first. It cannot ask for what the person could allow, because asking does not help.
pub async fn limited_assistants_cannot_ask(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    for kind in [RecordKind::Document, RecordKind::File] {
        let id = add(env, kind, "Alarm").await?;
        let secret = add(env, kind, "Safe code").await?;
        let (bob, family) = (
            json!({ "member": env.bob_role }),
            json!({ "circle": "family" }),
        );
        for with in [&bob, &family] {
            let share = call("share", &[id, secret], with_role(with, "read"));
            env.tool_ok(&jwt, ACCESS, share).await?;
        }
        alice.set_sensitive(&secret.to_string(), true).await?;
        // Several of them would need a click.
        let calls = || {
            [id, secret].into_iter().flat_map(|id| {
                [
                    ("share", with_role(&bob, "owner")),
                    (
                        "share",
                        with_role(&json!({ "member": env.kid_role }), "read"),
                    ),
                    ("set_role", with_role(&bob, "owner")),
                    ("set_role", with_role(&family, "write")),
                    ("unshare", bob.clone()),
                    ("unshare", family.clone()),
                    ("leave", json!({})),
                    ("move", json!({ "space": "family" })),
                ]
                .map(|(action, more)| call(action, &[id], more))
            })
        };
        let refused = async |jwt: &str, code: &str| -> Result<()> {
            for call in calls() {
                env.tool_err(jwt, ACCESS, call, code).await?;
            }
            assert_eq!(alice.get_json("/api/questions").await?, json!([]));
            Ok(())
        };

        for level in ["find", "read"] {
            set_level(&alice, level).await?;
            refused(&jwt, "WRITE_ACCESS_DENIED").await?;
        }
        // With a selection it edits only these, and shares none.
        set_limits(&alice, "edit", &[&id.to_string(), &secret.to_string()]).await?;
        refused(&jwt, "WRITE_ACCESS_DENIED").await?;
        set_level(&alice, "edit").await?;
        // The right for the other kind does not count.
        let other = match kind {
            RecordKind::Document => "vault:write",
            RecordKind::File => "context:write",
        };
        for scopes in [
            format!("context:read vault:read sharing:write {other}"),
            "context:read vault:read context:write vault:write".into(),
        ] {
            let jwt = env.mint_jwt_with_scopes("rauthy-sub-alice", &scopes)?;
            refused(&jwt, "INSUFFICIENT_SCOPE").await?;
        }
        for with in [&bob, &family] {
            assert_eq!(role(env, id, with).await?.as_deref(), Some("read"));
            assert_eq!(role(env, secret, with).await?.as_deref(), Some("read"));
        }
    }
    Ok(())
}

/// Nobody can move something into a circle where they only read.
pub async fn moving_needs_write_there(env: &TestServer) -> Result<()> {
    let (bob, alice_jwt) = (env.bob_jwt()?, env.alice_jwt()?);
    let create = json!({ "action": "create", "circle": "garden", "reason": "test" });
    let twice = async |call: Value, text: &str| -> Result<()> {
        env.tool_ok(&alice_jwt, "manage_circle", call.clone())
            .await?;
        let refused = env
            .tool_err(&alice_jwt, "manage_circle", call, "CONFLICT")
            .await?;
        assert_eq!(refused["error"]["message"], text);
        Ok(())
    };
    twice(create, "A circle with this name already exists.").await?;
    let invite = json!({
        "action": "add_member", "circle": "garden", "member": env.bob_role, "role": "read", "reason": "test"
    });
    twice(invite, "Member is already in this circle.").await?;
    for kind in [RecordKind::Document, RecordKind::File] {
        let id = add_for_bob(env, kind).await?;
        let space = async || -> Result<Value> {
            let shown = env.bob_web().await?.get_json(&path(id)).await?;
            Ok(shown["space"].clone())
        };
        let into = |space: &str| call("move", &[id], json!({ "space": space }));
        env.tool_err(&bob, ACCESS, into("garden"), "SPACE_ACCESS_DENIED")
            .await?;
        assert_eq!(space().await?, json!(env.bob_role));
        let moved = env.tool_ok(&bob, ACCESS, into("family")).await?;
        assert_eq!(moved["records"][0]["changed"], true, "{moved}");
        assert!(json_arr(&moved, "effects")?.len() > 1, "{moved}");
        assert_eq!(space().await?, "family");
    }
    // The person is not asked for something that cannot work: the circle is archived.
    let alice = env.alice_web().await?;
    let secret = add(env, RecordKind::Document, "Safe code").await?;
    alice.set_sensitive(&secret.to_string(), true).await?;
    let archived = sqlx::query("UPDATE context.circles SET archived_at = now() WHERE name = $1")
        .bind("garden")
        .execute(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(archived.rows_affected(), 1);
    let into = call("move", &[secret], json!({ "space": "garden" }));
    env.tool_err(&alice_jwt, ACCESS, into, "SPACE_ACCESS_DENIED")
        .await?;
    assert_eq!(alice.get_json("/api/questions").await?, json!([]));
    Ok(())
}

/// An old call does nothing, and says how to do it now.
pub async fn old_names_are_refused(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let id = add(env, RecordKind::Document, "Alarm").await?;
    for (tool, arguments, new) in [
        (
            "manage_record",
            json!({ "action": "move_space", "ids": [id], "target_space": "family", "reason": "test" }),
            "`action: move`",
        ),
        (
            ACCESS,
            json!({ "action": "add_member", "id": id, "member": env.bob_role, "role": "read", "reason": "test" }),
            "`share`",
        ),
        (
            ACCESS,
            json!({ "action": "share", "ids": [id], "id": id, "member": env.bob_role, "role": "read", "reason": "test" }),
            "`ids`",
        ),
        (
            "manage_record",
            json!({ "action": "archive", "ids": [id], "target_space": "family", "reason": "test" }),
            "`action: move`",
        ),
        (
            ACCESS,
            json!({ "action": "share", "ids": [id], "circle": "family", "access": "read", "reason": "test" }),
            "`role`",
        ),
        (
            "manage_circle",
            json!({ "action": "invite", "circle": "family", "member": env.bob_role, "role": "read", "reason": "test" }),
            "`add_member`",
        ),
        (
            "save_record",
            json!({ "title": "Trip", "co_owners": [env.bob_role], "reason": "test" }),
            "`action: share`",
        ),
        ("get_file", json!({ "file_id": id }), "`get_record`"),
        (
            "get_record",
            json!({ "id": id, "body_offset": 5 }),
            "`text_offset`",
        ),
    ] {
        let refused = env.tool_err(&jwt, tool, arguments, "INVALID_INPUT").await?;
        let message = json_str(&refused["error"], "message")?;
        assert!(message.contains(new), "{message}");
    }
    let shown = env.alice_web().await?.get_json(&path(id)).await?;
    assert_eq!(shown["space"], env.alice_space);
    assert!(shown["archived_at"].is_null(), "{shown}");
    let shared: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM context.record_members WHERE record_id = $1)
              + (SELECT count(*) FROM context.record_circles WHERE record_id = $1)",
    )
    .bind(id.as_uuid())
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(shared, 1);
    Ok(())
}

/// Whoever can open the document hears nothing about a new file on it. So the assistant does, and can share it too.
pub async fn an_upload_says_who_cannot_see_it(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let document = add(env, RecordKind::Document, "Trip").await?;
    let bob = with_role(&json!({ "member": env.bob_role }), "read");
    env.tool_ok(&jwt, ACCESS, call("share", &[document], bob.clone()))
        .await?;
    let upload = json!({
        "document_id": document, "filename": "map.txt", "content_text": "Left", "reason": "test"
    });
    let file = env.tool_ok(&jwt, "upload_file", upload).await?;
    let only_bob = json!({ "members": [env.bob_role], "circles": [] });
    assert_eq!(file["cannot_see"], only_bob, "{file}");
    let mut share = call("share", &[], bob);
    share["ids"] = json!([file["id"]]);
    let shared = env.tool_ok(&jwt, ACCESS, share).await?;
    assert_eq!(shared["records"][0]["title"], "map.txt", "{shared}");
    Ok(())
}

/// A request that an assistant made before an update still opens. Its share also raises a role now, and the page says so.
pub async fn open_requests_stay(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let id = add(env, RecordKind::Document, "Alarm").await?;
    let bob = json!({ "member": env.bob_role });
    let ask = call("share", &[id], with_role(&bob, "owner"));
    let asked = env.tool_err(&jwt, ACCESS, ask, "PERSON_REQUIRED").await?;
    // Exactly what the server stored before. The person has a column of their own.
    let stored: Value = sqlx::query_scalar("SELECT action FROM context.action_requests")
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    let before = json!({ "do": "share", "ids": [id], "with": { "member": [null, "owner"] } });
    assert_eq!(stored, before);
    // Meanwhile he can read it.
    let member = json!({ "member": env.bob_role, "role": "read" });
    alice.share([id], member).await?;
    let change = alice.answer_change(&asked, true).await?;
    let title = json_str(&change, "title")?;
    assert!(
        title.starts_with("Make ") && title.ends_with(" an owner of \"Alarm\""),
        "{change}"
    );
    let owner = "becomes an owner: can change, share and delete it.";
    let effects = change["effects"].to_string();
    assert!(effects.contains(owner), "{change}");
    assert_eq!(role(env, id, &bob).await?.as_deref(), Some("owner"));

    // The page of an old change of a role, about somebody who can still edit it through a circle.
    let family = with_role(&json!({ "circle": "family" }), "write");
    env.tool_ok(&jwt, ACCESS, call("share", &[id], family))
        .await?;
    let step = call(
        "set_role",
        &[id],
        with_role(&json!({ "member": env.alice_role }), "read"),
    );
    let asked = env.tool_err(&jwt, ACCESS, step, "PERSON_REQUIRED").await?;
    let stored: Value = sqlx::query_scalar(
        "SELECT action FROM context.action_requests WHERE action ->> 'do' = 'set_member_role'",
    )
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    let before = json!({ "do": "set_member_role", "ids": [id], "member": null, "role": "read" });
    assert_eq!(stored, before);
    let change = alice.answer_change(&asked, true).await?;
    assert_eq!(
        change["title"], "Change your own role for \"Alarm\" from owner to read",
        "{change}"
    );
    let edits = "You can only read and change it, and no longer share or delete it.";
    let effects = json_arr(&change, "effects")?;
    assert!(effects.contains(&json!(edits)), "{change}");
    assert_eq!(
        change["lasting"],
        json!(["You cannot make yourself an owner of it again. Only an owner can."])
    );
    let shown = alice.api(Method::GET, &path(id), None).await?;
    assert_eq!(shown.status(), StatusCode::OK);
    let me = json!({ "member": env.alice_role });
    let left = role(env, id, &me).await?.context("still a member")?;
    assert_eq!(left, "read");
    Ok(())
}
