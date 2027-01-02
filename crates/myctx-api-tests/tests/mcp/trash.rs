//! The trash. Its owners reach it in the console. For everybody else, a deleted record never existed.
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use http::{Method, StatusCode};
use myctx_database::access::assistant_action::AssistantAction;
use myctx_database::access::rights::RecordsToChange;
use myctx_database::changes::{ConsoleAnswer, answer_request, change_in_console, open_request};
use myctx_database::{Caller, Database};
use myctx_test_server::fixtures::{NewFile, TestServer, WebClient, json_arr, json_str, shown};
use myctx_types::{ApprovalTime, EffectiveScopes, QuestionUuid, RecordKind, RecordUuid};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::sharing::{question, result_of, somebody_waits_for};

pub async fn add(env: &TestServer, kind: RecordKind, title: &str) -> Result<RecordUuid> {
    match kind {
        RecordKind::Document => {
            env.add_document(env.alice_id, &env.alice_space, title, false)
                .await
        }
        RecordKind::File => add_scan(env, title, None).await,
    }
}

pub async fn add_scan(
    env: &TestServer,
    filename: &str,
    attach_to: Option<RecordUuid>,
) -> Result<RecordUuid> {
    let file = NewFile {
        space: &env.alice_space,
        filename,
        mime_type: "text/plain",
        sensitive: false,
        attach_to: attach_to.map(RecordUuid::into_uuid),
    };
    env.add_file(env.alice_id, file, filename.as_bytes()).await
}

async fn trash(web: &WebClient<'_>) -> Result<Vec<Value>> {
    Ok(json_arr(&web.get_json("/api/trash").await?, "entries")?.clone())
}

pub async fn records_in_the_trash(env: &TestServer) -> Result<()> {
    let (alice, bob) = (env.alice_web().await?, env.bob_web().await?);
    let (alice_jwt, bob_jwt) = (env.alice_jwt()?, env.bob_jwt()?);
    let tool = "get_record";
    let cases = [
        (RecordKind::Document, "Boiler"),
        (RecordKind::File, "boiler.txt"),
    ];
    for (number, (kind, title)) in cases.into_iter().enumerate() {
        let id = add(env, kind, title).await?;
        let path = format!("/api/content/records/{id}");
        let delete = "/api/content/records/delete";
        let shared = json!({ "member": env.bob_role, "role": "write" });
        alice.share([id], shared).await?;
        let open = json!({ "id": id });
        env.tool_ok(&bob_jwt, tool, open.clone()).await?;

        // Only an owner, only in the console, and only the revision they saw.
        let seen = shown([(id, 1)], json!({}));
        bob.expect_err(
            Method::POST,
            delete,
            Some(seen.clone()),
            StatusCode::FORBIDDEN,
            "owner_access_required",
        )
        .await?;
        let assistant = env
            .http
            .post(env.url(delete))
            .bearer_auth(&alice_jwt)
            .json(&seen)
            .send()
            .await?;
        assert_eq!(assistant.status(), StatusCode::UNAUTHORIZED);
        let old = shown([(id, 7)], json!({}));
        alice.post_status(delete, old, StatusCode::CONFLICT).await?;
        assert_eq!(trash(&alice).await?.len(), 0);
        let deleted = alice.delete(seen).await?;

        // Its owner reads until when it can come back. For others it is like one that never existed.
        let not_found = async |web: &WebClient<'_>, path: &str| {
            let resp = web.get_status(path, StatusCode::NOT_FOUND).await?;
            anyhow::Ok(resp.json::<Value>().await?)
        };
        let to_owner = not_found(&alice, &path).await?;
        assert_eq!(
            to_owner["error"]["details"],
            json!({ "purge_at": deleted["purge_at"] })
        );
        let nothing = format!("/api/content/records/{}", Uuid::now_v7());
        assert_eq!(
            not_found(&bob, &path).await?,
            not_found(&bob, &nothing).await?
        );
        for jwt in [&alice_jwt, &bob_jwt] {
            env.tool_err(jwt, tool, open.clone(), "NOT_FOUND").await?;
            let search = json!({ "query": title, "archived": "include" });
            let found = env.search_records(jwt, search).await?;
            assert!(!found.to_string().contains(&id.to_string()), "{found}");
            let args = json!({
                "action": "restore", "ids": [id], "reason": "test"
            });
            env.tool_err(jwt, "manage_record", args, "NOT_FOUND")
                .await?;
            let args = json!({ "ids": [id], "action": "leave", "reason": "test" });
            env.tool_err(jwt, "manage_record_access", args, "NOT_FOUND")
                .await?;
        }

        let found = trash(&alice).await?;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0]["id"], json!(id));
        assert_eq!(found[0]["kind"], json!(kind));
        assert_eq!(found[0]["title"], title);
        assert_eq!(found[0]["deleted_by"], env.alice_role);
        assert_eq!(found[0]["purge_at"], deleted["purge_at"]);
        assert_eq!(found[0]["other_owners"], false);
        assert!(found[0]["version_id"].is_null() && found[0]["deleted_at"].is_string());
        assert_eq!(trash(&bob).await?.len(), 0);

        // Asking who can open it then restores nothing.
        let who = format!("/api/trash/{id}/who-can-open");
        bob.get_status(&who, StatusCode::NOT_FOUND).await?;
        let line = format!("You and Bob ({}) can open it.", env.bob_role);
        assert_eq!(alice.get_json(&who).await?, json!({ "who_can_open": line }));
        alice.get_status(&path, StatusCode::NOT_FOUND).await?;
        assert_eq!(trash(&alice).await?, found);

        let restore = format!("/api/trash/{id}/restore");
        let delete_now = format!("/api/trash/{id}/delete-now");
        let seen = json!({ "purge_at": deleted["purge_at"] });
        for (forbidden, body) in [(&restore, json!({})), (&delete_now, seen.clone())] {
            bob.post_status(forbidden, body, StatusCode::NOT_FOUND)
                .await?;
        }
        alice.post_json(&restore, json!({}), StatusCode::OK).await?;
        assert_eq!(trash(&alice).await?.len(), 0);
        env.tool_ok(&bob_jwt, tool, open).await?;
        // It is no longer there.
        for (gone, body) in [(&restore, json!({})), (&delete_now, seen.clone())] {
            alice.post_status(gone, body, StatusCode::NOT_FOUND).await?;
        }

        // After "delete now", it only waits for the purge, and the console counts it without its title.
        let revision = alice.get_json(&path).await?["revision"].clone();
        let again = alice.delete(shown([(id, revision)], json!({}))).await?;
        // Somebody confirms "delete now" for the first deletion, which he saw before the restore.
        alice
            .expect_err(
                Method::POST,
                &delete_now,
                Some(seen),
                StatusCode::CONFLICT,
                "version_conflict",
            )
            .await?;
        assert_eq!(trash(&alice).await?.len(), 1);
        let seen = json!({ "purge_at": again["purge_at"] });
        alice.post_json(&delete_now, seen, StatusCode::OK).await?;
        alice
            .post_status(&restore, json!({}), StatusCode::NOT_FOUND)
            .await?;
        assert_eq!(
            not_found(&alice, &path).await?,
            not_found(&bob, &path).await?
        );
        let left = alice.get_json("/api/trash").await?;
        assert_eq!(left["entries"], json!([]));
        assert_eq!(left["overdue"]["records"], number + 1);
        assert!(left["overdue"]["since"].is_string());
        assert_eq!(bob.get_json("/api/trash").await?["overdue"]["records"], 0);
    }
    Ok(())
}

/// Also a file that is on no document. All or none is tested with the other actions on several records.
pub async fn several_at_once(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let document = add(env, RecordKind::Document, "House").await?;
    let plan = add_scan(env, "plan.txt", Some(document)).await?;
    let deed = add_scan(env, "deed.txt", Some(document)).await?;
    let loose = add_scan(env, "loose.txt", None).await?;
    let path = |id: RecordUuid| format!("/api/content/records/{id}");
    let three = shown([(loose, 1), (document, 1), (plan, 1)], json!({}));
    alice.delete(three).await?;
    assert_eq!(trash(&alice).await?.len(), 3);
    alice.get_status(&path(plan), StatusCode::NOT_FOUND).await?;
    // The other file stays, and does not tell where it was.
    let kept = alice.get_json(&path(deed)).await?;
    assert!(!kept.to_string().contains("House"), "{kept}");

    for id in [document, plan] {
        alice
            .post_json(
                &format!("/api/trash/{id}/restore"),
                json!({}),
                StatusCode::OK,
            )
            .await?;
    }
    let restored = alice.get_json(&path(document)).await?;
    assert_eq!(json_arr(&restored, "files")?.len(), 2);
    Ok(())
}

pub async fn an_earlier_version_in_the_trash(env: &TestServer) -> Result<()> {
    let (alice, bob) = (env.alice_web().await?, env.bob_web().await?);
    let jwt = env.alice_jwt()?;
    for kind in [RecordKind::Document, RecordKind::File] {
        let id = add(env, kind, "notes.txt").await?;
        let path = format!("/api/content/records/{id}");
        let shared = json!({ "member": env.bob_role, "role": "write" });
        alice.share([id], shared).await?;
        match kind {
            RecordKind::Document => {
                let args = json!({
                    "id": id, "expected_revision": 1, "text": "Newer", "reason": "test"
                });
                env.tool_ok(&jwt, "save_record", args).await?;
            }
            RecordKind::File => {
                let args = json!({
                    "replace_file_id": id, "expected_revision": 1, "filename": "notes.txt",
                    "content_text": "Newer", "reason": "test"
                });
                env.tool_ok(&jwt, "upload_file", args).await?;
            }
        }
        let revision = alice.get_json(&path).await?["revision"].clone();
        let seen = json!({ "expected_revision": revision });
        let first = format!("{path}/versions/1");
        for action in ["delete", "restore"] {
            for wrong in [0, -1] {
                let body = json!({ "expected_revision": wrong });
                let refused = alice
                    .post_json(&format!("{first}/{action}"), body, StatusCode::BAD_REQUEST)
                    .await?;
                assert_eq!(refused["error"]["code"], "invalid_input");
                assert_eq!(
                    refused["error"]["message"],
                    format!("`expected_revision` must be >= 1, not {wrong}.")
                );
            }
        }
        let delete = format!("{first}/delete");
        alice
            .expect_err(
                Method::POST,
                &delete,
                Some(json!({ "expected_revision": 1 })),
                StatusCode::CONFLICT,
                "version_conflict",
            )
            .await?;
        bob.post_status(&delete, seen.clone(), StatusCode::FORBIDDEN)
            .await?;
        // The current version goes only with the record.
        alice
            .post_status(
                &format!("{path}/versions/2/delete"),
                seen.clone(),
                StatusCode::NOT_FOUND,
            )
            .await?;
        alice.change(Method::POST, &delete, seen).await?;

        alice
            .get_status(&format!("{path}?version=1"), StatusCode::NOT_FOUND)
            .await?;
        alice.get_status(&path, StatusCode::OK).await?;
        let found = trash(&alice).await?;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0]["version"], 1);
        let link = format!("/f/{}", json_str(&found[0], "version_id")?);
        alice.get_status(&link, StatusCode::NOT_FOUND).await?;
        let version = json!({ "version_id": json_str(&found[0], "version_id")? });
        let restore = format!("/api/trash/{id}/restore");
        bob.post_status(&restore, version.clone(), StatusCode::NOT_FOUND)
            .await?;
        // The record itself is not in the trash.
        alice
            .post_status(&restore, json!({}), StatusCode::NOT_FOUND)
            .await?;
        alice.post_json(&restore, version, StatusCode::OK).await?;
        alice
            .get_status(&format!("{path}?version=1"), StatusCode::OK)
            .await?;
        assert_eq!(trash(&alice).await?.len(), 0);
    }
    Ok(())
}

/// Alice learns the names that she sees on the access list. Bob shows her note to a circle that she is not in.
pub async fn who_can_open_after_a_restore(env: &TestServer) -> Result<()> {
    let (alice, bob) = (env.alice_web().await?, env.bob_web().await?);
    let id = add(env, RecordKind::Document, "Song").await?;
    let path = format!("/api/content/records/{id}");
    let save = |revision: &Value, body: &str| json!({ "id": id, "expected_revision": revision, "text": body, "reason": "test" });
    let jwt = env.alice_jwt()?;
    let readers_of = async |path: &str, version: usize| -> Result<(Value, Value)> {
        let history = alice.get_json(&format!("{path}/versions")).await?;
        let versions = json_arr(&history, "versions")?;
        let found = versions.iter().find(|row| row["version"] == version);
        let line = found.context("version")?["new_readers"].clone();
        Ok((history["who_can_open"].clone(), line))
    };
    let readers = async |version: usize| readers_of(&path, version).await;
    env.tool_ok(&jwt, "save_record", save(&json!(1), "Second"))
        .await?;
    let only_you = json!("Only you can open it.");
    assert_eq!(readers(1).await?, (only_you.clone(), Value::Null));

    let owner = json!({ "member": env.bob_role, "role": "owner" });
    alice.share([id], owner).await?;
    bob.post_status(
        "/api/circles",
        json!({ "name": "band" }),
        StatusCode::CREATED,
    )
    .await?;
    bob.post_status(
        "/api/circles/band/members",
        json!({ "member": env.kid_role, "role": "read" }),
        StatusCode::CREATED,
    )
    .await?;
    bob.share([id], json!({ "circle": "band", "role": "read" }))
        .await?;
    let bob_and_band = format!("Bob ({}) and the members of the circle band", env.bob_role);
    let everybody = json!(format!("You, {bob_and_band} can open it."));
    let late = json!(format!(
        "{bob_and_band} cannot read this version now, but can after you restore it."
    ));
    assert_eq!(readers(1).await?, (everybody.clone(), late));
    // They saw the second one while it was current. Alice cannot know who joined the circle later.
    let revision = alice.get_json(&path).await?["revision"].clone();
    let saved = env
        .tool_ok(&jwt, "save_record", save(&revision, "Third"))
        .await?;
    let joined = json!(
        "The members of the circle band who joined later cannot read this version now, but can after you restore it."
    );
    assert_eq!(readers(2).await?, (everybody.clone(), joined));

    // The first version comes back only for Alice, and the record for everybody.
    let mut seen = json!({ "expected_revision": saved["revision"] });
    alice
        .change(Method::POST, &format!("{path}/versions/1/delete"), seen)
        .await?;
    let version = trash(&alice).await?[0]["version_id"].clone();
    let version = version.as_str().context("version_id")?;
    let who = format!("/api/trash/{id}/who-can-open");
    let one = format!("{who}?version_id={version}");
    assert_eq!(alice.get_json(&one).await?["who_can_open"], only_you);
    bob.get_status(&one, StatusCode::NOT_FOUND).await?;
    // The question restored nothing.
    assert_eq!(trash(&alice).await?[0]["version_id"], version);
    alice
        .get_status(&format!("{path}?version=1"), StatusCode::NOT_FOUND)
        .await?;
    // The members of the circle could read the second one, but nothing tells Alice who was in it then.
    seen = json!({ "expected_revision": alice.get_json(&path).await?["revision"] });
    alice
        .change(Method::POST, &format!("{path}/versions/2/delete"), seen)
        .await?;
    let found = trash(&alice).await?;
    let second = found.iter().find(|entry| entry["version"] == 2);
    let version = json_str(second.context("version 2")?, "version_id")?;
    assert_eq!(
        alice
            .get_json(&format!("{who}?version_id={version}"))
            .await?["who_can_open"],
        json!(format!(
            "You, {bob_and_band} who were in it before can open it."
        ))
    );
    seen = shown(
        [(id, alice.get_json(&path).await?["revision"].clone())],
        json!({}),
    );
    alice.delete(seen).await?;
    assert_eq!(alice.get_json(&who).await?["who_can_open"], everybody);
    // An archived circle opens nothing, also for somebody who is not in it.
    bob.post_json("/api/circles/band/archive", json!({}), StatusCode::OK)
        .await?;
    let only_bob = json!(format!("You and Bob ({}) can open it.", env.bob_role));
    assert_eq!(alice.get_json(&who).await?["who_can_open"], only_bob);

    // Alice is in this circle, so she sees who was in it before the first version was replaced and who came later. A
    // later share of his own takes nothing from the kid.
    let id = add(env, RecordKind::Document, "Hymn").await?;
    let path = format!("/api/content/records/{id}");
    let join = async |member: &str| {
        let body = json!({ "member": member, "role": "read" });
        alice
            .post_status("/api/circles/choir/members", body, StatusCode::CREATED)
            .await
    };
    alice
        .post_status(
            "/api/circles",
            json!({ "name": "choir" }),
            StatusCode::CREATED,
        )
        .await?;
    join(&env.kid_role).await?;
    let choir = json!({ "action": "share", "ids": [id], "circle": "choir", "role": "read", "reason": "test" });
    env.tool_ok(&jwt, "manage_record_access", choir).await?;
    let save = json!({ "id": id, "expected_revision": 1, "text": "Second", "reason": "test" });
    env.tool_ok(&jwt, "save_record", save).await?;
    join(&env.bob_role).await?;
    let own = json!({ "action": "share", "ids": [id], "member": env.kid_role, "role": "read", "reason": "test" });
    env.tool_ok(&jwt, "manage_record_access", own).await?;
    let late = format!(
        "Bob ({}) cannot read this version now, but can after you restore it.",
        env.bob_role
    );
    assert_eq!(readers_of(&path, 1).await?.1, json!(late));
    Ok(())
}

/// Alice attaches the file to one more document while she is asked about its deletion.
pub async fn a_deletion_names_the_documents_that_lose_the_file(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let boiler = add(env, RecordKind::Document, "Boiler").await?;
    let flat = add(env, RecordKind::Document, "Flat").await?;
    let scan = add_scan(env, "scan.txt", Some(boiler)).await?;
    let mut body = shown([(scan, 1)], json!({}));
    let ask = async |body: &Value| {
        let (body, conflict) = (Some(body.clone()), StatusCode::CONFLICT);
        let url = "/api/content/records/delete";
        let asked = alice
            .expect_err(Method::POST, url, body, conflict, "person_required")
            .await?;
        anyhow::Ok(asked["error"]["details"].clone())
    };
    let look = ask(&body).await?;
    let one = json!("Also taken off: \"Boiler\".");
    assert!(json_arr(&look, "effects")?.contains(&one), "{look}");
    body["seen"] = look["seen"].clone();

    let link = json!({ "to_id": scan, "relation": "attachment" });
    alice
        .post_status(
            &format!("/api/content/records/{flat}/links"),
            link,
            StatusCode::OK,
        )
        .await?;
    let look = ask(&body).await?;
    let both = json!("Also taken off: \"Boiler\" and \"Flat\".");
    assert!(json_arr(&look, "effects")?.contains(&both), "{look}");

    // A document that is deleted too loses nothing.
    let look = ask(&shown([(scan, 1), (boiler, 1), (flat, 1)], json!({}))).await?;
    assert!(!look["effects"].to_string().contains("taken off"), "{look}");
    Ok(())
}

/// Bob gets the record while Alice confirms that she deletes it. She has not seen yet that he loses it.
pub async fn a_deletion_waits_for_new_readers(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let id = add(env, RecordKind::Document, "Boiler").await?;
    let delete = "/api/content/records/delete";
    let mut body = shown([(id, 1)], json!({}));
    let ask = async |body: &Value| {
        let (body, conflict) = (Some(body.clone()), StatusCode::CONFLICT);
        alice
            .expect_err(Method::POST, delete, body, conflict, "person_required")
            .await
    };
    let look = ask(&body).await?;
    body["seen"] = look["error"]["details"]["seen"].clone();
    let mut sharing = env.ephemeral_admin_pool.begin().await?;
    sqlx::query("SELECT FROM context.records WHERE id = $1 FOR UPDATE")
        .bind(id.as_uuid())
        .execute(&mut *sharing)
        .await?;
    sqlx::query(
        "INSERT INTO context.record_members (record_id, user_id, role) VALUES ($1, $2, 'read')",
    )
    .bind(id.as_uuid())
    .bind(env.bob_id.as_uuid())
    .execute(&mut *sharing)
    .await?;
    let finish = async {
        somebody_waits_for(env, &mut sharing).await?;
        sharing.commit().await?;
        anyhow::Ok(())
    };
    let ((), again) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(finish, ask(&body))
    })
    .await
    .context("the deletion did not wait")??;
    let effects = again["error"]["details"]["effects"].to_string();
    assert!(effects.contains(&env.bob_role), "{again}");
    assert_eq!(trash(&alice).await?.len(), 0);
    Ok(())
}

/// Every owner has the days in the trash to restore a record, so one of them cannot end them.
pub async fn delete_now_with_another_owner(env: &TestServer) -> Result<()> {
    let (alice, bob) = (env.alice_web().await?, env.bob_web().await?);
    let id = add(env, RecordKind::Document, "Lease").await?;
    let path = format!("/api/content/records/{id}");
    let owner = json!({ "member": env.bob_role, "role": "owner" });
    alice.share([id], owner).await?;
    let revision = alice.get_json(&path).await?["revision"].clone();
    let seen = shown([(id, revision)], json!({}));
    let deleted = alice.delete(seen).await?;
    assert_eq!(trash(&alice).await?[0]["other_owners"], true);
    alice
        .expect_err(
            Method::POST,
            &format!("/api/trash/{id}/delete-now"),
            Some(json!({ "purge_at": deleted["purge_at"] })),
            StatusCode::FORBIDDEN,
            "cannot_modify_co_owner",
        )
        .await?;
    bob.post_json(
        &format!("/api/trash/{id}/restore"),
        json!({}),
        StatusCode::OK,
    )
    .await?;
    alice.get_json(&path).await?;
    Ok(())
}

/// An assistant asks, and the person deletes with one click.
pub async fn an_assistant_asks_to_delete(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let tool = "manage_record";
    let call = |ids: &[RecordUuid]| json!({ "action": "delete", "ids": ids, "reason": "Sold" });
    let page = |id: RecordUuid| format!("/api/content/records/{id}");
    let boiler = add(env, RecordKind::Document, "Boiler").await?;
    let scan = add_scan(env, "scan.txt", Some(boiler)).await?;
    let bill = add_scan(env, "bill.txt", Some(boiler)).await?;
    // Alice can only read this one. It stays too.
    let photo = add_scan(env, "photo.txt", Some(boiler)).await?;
    let bob = json!({ "member": env.bob_role, "role": "owner" });
    alice.share([photo], bob).await?;
    let read = json!({ "member": env.alice_role, "role": "read" });
    alice.set_role([photo], read).await?;
    let shared = json!({ "member": env.bob_role, "role": "write" });
    alice.share([boiler], shared).await?;

    // Only an owner, with the scopes for each record. Nobody gets a question about it.
    let no_files = env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read context:write")?;
    for (jwt, ids) in [
        (env.bob_jwt()?, vec![boiler]),
        (no_files, vec![boiler, scan]),
    ] {
        let (failed, refused, _) = env.call_tool(&jwt, tool, call(&ids)).await?;
        assert!(failed, "{refused}");
        assert!(
            refused["error"]["details"]["approval_url"].is_null(),
            "{refused}"
        );
    }
    let mut current = call(&[boiler, scan]);
    current["version"] = json!(1);
    env.tool_err(&jwt, tool, current, "INVALID_INPUT").await?;
    let mut current = call(&[boiler]);
    current["version"] = json!(1);
    env.tool_err(&jwt, tool, current, "NOT_FOUND").await?;
    assert_eq!(trash(&alice).await?.len(), 0);

    let refused = env
        .tool_err(&jwt, tool, call(&[boiler, scan]), "PERSON_REQUIRED")
        .await?;
    let shown = alice.get_json(&question(&refused)?).await?["change"].clone();
    assert_eq!(shown["title"], "Delete 2 records", "{shown}");
    assert_eq!(
        shown["reason"], "It needs you, because it deletes something.",
        "{shown}"
    );
    let effects = shown["effects"].to_string();
    [
        "An owner can restore them from the trash for 30 days.",
        "Attached files stay: \\\"bill.txt\\\" and \\\"photo.txt\\\".",
        "can no longer open",
    ]
    .iter()
    .for_each(|line| assert!(effects.contains(line), "{line}: {effects}"));
    assert_eq!(
        shown["lasting"],
        json!(["After 30 days nobody can restore them."])
    );
    // Asking deletes nothing.
    alice.get_status(&page(boiler), StatusCode::OK).await?;
    let archive = json!({ "action": "archive", "ids": [bill], "reason": "test" });
    env.tool_ok(&jwt, tool, archive).await?;
    alice.answer_change(&refused, true).await?;
    for (id, status) in [
        (boiler, StatusCode::NOT_FOUND),
        (scan, StatusCode::NOT_FOUND),
        (bill, StatusCode::OK),
    ] {
        alice.get_status(&page(id), status).await?;
    }
    let found = trash(&alice).await?;
    assert_eq!(found.len(), 2);
    let done = result_of(env, &jwt, tool, &refused).await?;
    assert_eq!(done["records"], json!([{ "id": boiler }, { "id": scan }]));
    let stay: Vec<_> = json_arr(&done, "files_left_out")?
        .iter()
        .map(|file| (&file["id"], file["archived_at"].is_string()))
        .collect();
    assert_eq!(stay, [(&json!(bill), true), (&json!(photo), false)]);
    assert!(
        found
            .iter()
            .any(|entry| entry["purge_at"] == done["purge_at"]),
        "{done} {found:?}"
    );

    // A sensitive one, without an approval to open it. After a no it stays.
    let alarm = add(env, RecordKind::Document, "Alarm").await?;
    alice.set_sensitive(&alarm.to_string(), true).await?;
    let refused = env
        .tool_err(&jwt, tool, call(&[alarm]), "PERSON_REQUIRED")
        .await?;
    alice.answer_change(&refused, false).await?;
    env.tool_err(&jwt, tool, call(&[alarm]), "REQUEST_DENIED")
        .await?;
    alice.get_status(&page(alarm), StatusCode::OK).await?;

    // The person cannot allow it for a text that came later.
    let refused = env
        .tool_err(&jwt, tool, call(&[bill]), "PERSON_REQUIRED")
        .await?;
    alice.set_sensitive(&bill.to_string(), true).await?;
    alice
        .get_status(&question(&refused)?, StatusCode::NOT_FOUND)
        .await?;
    let (failed, gone, _) = env
        .call_tool(
            &jwt,
            tool,
            json!({
                "action": "archive", "reason": "test",
                "request_id": refused["error"]["details"]["request_id"]
            }),
        )
        .await?;
    assert!(failed && gone["error"]["code"] == "NOT_FOUND", "{gone}");
    alice.get_status(&page(bill), StatusCode::OK).await?;
    Ok(())
}

pub async fn an_assistant_asks_to_delete_a_version(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let id = add(env, RecordKind::Document, "Boiler").await?;
    let path = format!("/api/content/records/{id}");
    let edit = json!({ "id": id, "expected_revision": 1, "text": "Newer", "reason": "test" });
    env.tool_ok(&jwt, "save_record", edit).await?;
    let delete = |version: i32| json!({ "action": "delete", "ids": [id], "version": version, "reason": "test" });
    // The current one goes only with the record.
    env.tool_err(&jwt, "manage_record", delete(2), "NOT_FOUND")
        .await?;
    let refused = env
        .tool_err(&jwt, "manage_record", delete(1), "PERSON_REQUIRED")
        .await?;
    let shown = alice.get_json(&question(&refused)?).await?["change"].clone();
    assert_eq!(shown["title"], "Delete version 1 of \"Boiler\"", "{shown}");
    alice
        .get_status(&format!("{path}?version=1"), StatusCode::OK)
        .await?;
    assert!(trash(&alice).await?.is_empty());
    alice.answer_change(&refused, true).await?;
    alice.get_status(&path, StatusCode::OK).await?;
    alice
        .get_status(&format!("{path}?version=1"), StatusCode::NOT_FOUND)
        .await?;
    let found = trash(&alice).await?;
    assert_eq!((found.len(), &found[0]["version"]), (1, &json!(1)));
    let done = result_of(env, &jwt, "manage_record", &refused).await?;
    assert_eq!(done["purge_at"], found[0]["purge_at"]);
    assert_eq!(done["records"][0]["title"], "Boiler");
    assert_eq!(done["records"][0]["changed"], true);
    assert_eq!(
        done["records"][0]["revision"],
        alice.get_json(&path).await?["revision"]
    );
    let logged: Vec<Option<i32>> = sqlx::query_scalar(
        "SELECT (details ->> 'version')::integer FROM mcp.auth_audit_log WHERE action LIKE 'request.%'",
    )
    .fetch_all(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(logged, [Some(1), Some(1)]);
    Ok(())
}

/// Without days in the trash a deletion is final, so an assistant never gets a click for it.
pub async fn an_assistant_never_deletes_for_good(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let id = add(env, RecordKind::Document, "Boiler").await?;
    let call = json!({ "action": "delete", "ids": [id], "reason": "test" });
    let mut config = (*env.config).clone();
    config.server.trash_days = 0;
    let config = Arc::new(config);
    let refused = env
        .tool_on_replica(config.clone(), &jwt, "manage_record", call.clone())
        .await?;
    assert_eq!(refused["error"]["code"], "PERSON_REQUIRED", "{refused}");
    assert_eq!(
        refused["error"]["details"],
        json!({ "approval_url": env.url(&format!("/?document={id}")) })
    );
    assert_eq!(alice.get_json("/api/questions").await?, json!([]));

    // A request from before the setting changed.
    let asked = env
        .tool_err(&jwt, "manage_record", call.clone(), "PERSON_REQUIRED")
        .await?;
    assert!(
        asked["error"]["details"]["request_id"].is_string(),
        "{asked}"
    );
    let again = env
        .tool_on_replica(config, &jwt, "manage_record", call)
        .await?;
    assert_eq!(again["error"]["details"], refused["error"]["details"]);
    let open: Uuid = sqlx::query_scalar("SELECT id FROM context.action_requests")
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    let open = QuestionUuid::from_non_nil(open)?;
    let days = |days| Database::new(env.pools.clone(), env.keys.clone(), days);
    #[expect(
        clippy::disallowed_methods,
        reason = "the console of Alice, with other settings"
    )]
    let person = Caller::new(env.alice_id, EffectiveScopes::console_full(), "console-ui");
    let request = open_request(&days(0), &person, open).await?;
    assert!(request.is_some_and(|request| request.change.is_none()));
    // Also not on a page that was open before.
    let seen = open_request(&days(3), &person, open)
        .await?
        .and_then(|request| request.change)
        .context("change")?
        .digest()?;
    assert!(
        answer_request(&days(0), &person, open, Some(seen))
            .await
            .is_err()
    );
    let page = format!("/api/content/records/{id}");
    alice.get_status(&page, StatusCode::OK).await?;
    // The person can in the console, which says it.
    let delete = AssistantAction::Delete {
        ids: vec![id],
        version: None,
    };
    let shown = RecordsToChange::new(&[id], [(id, 1)].into())?;
    let look = change_in_console(&days(0), &person, &delete, Some(&shown), None).await?;
    let ConsoleAnswer::Look { change, .. } = look else {
        anyhow::bail!("it did not ask: {look:?}");
    };
    assert_eq!(change.title, "Delete \"Boiler\" for good");
    assert_eq!(
        change.lasting,
        ["This server has no trash, so nobody can restore it."]
    );
    Ok(())
}

/// Whatever an assistant tries with the ID of a deleted record, it gets the answer for one that never existed.
pub async fn an_assistant_cannot_tell(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let jwt = env.alice_jwt()?;
    let other = add(env, RecordKind::Document, "House").await?;
    // Each tool with the fields of one call. ID stands for the record.
    let calls = [
        ("get_record", json!({ "id": "ID" })),
        ("get_record", json!({ "id": "ID", "file_as": "download" })),
        ("search", json!({ "document_id": "ID" })),
        (
            "save_record",
            json!({ "id": "ID", "expected_revision": 1, "title": "New", "reason": "test" }),
        ),
        (
            "upload_file",
            json!({ "document_id": "ID", "filename": "a.txt", "content_text": "a", "reason": "test" }),
        ),
        (
            "upload_file",
            json!({ "replace_file_id": "ID", "expected_revision": 1, "filename": "a.txt", "content_text": "a", "reason": "test" }),
        ),
        (
            "create_upload_link",
            json!({ "document_id": "ID", "reason": "test" }),
        ),
        (
            "create_upload_link",
            json!({ "replace_file_id": "ID", "expected_revision": 1, "reason": "test" }),
        ),
        (
            "create_approval_link",
            json!({ "read_ids": ["ID"], "reason": "test" }),
        ),
        (
            "create_approval_link",
            json!({ "edit_ids": ["ID"], "reason": "test" }),
        ),
        (
            "manage_record",
            json!({ "action": "archive", "ids": ["ID"], "reason": "test" }),
        ),
        (
            "manage_record",
            json!({ "action": "delete", "ids": ["ID"], "reason": "test" }),
        ),
        (
            "manage_record",
            json!({ "action": "restore", "ids": ["ID"], "reason": "test" }),
        ),
        (
            "manage_record",
            json!({ "action": "mark_sensitive", "ids": ["ID"], "reason": "test" }),
        ),
        (
            "manage_record",
            json!({ "action": "mark_ordinary", "ids": ["ID"], "reason": "test" }),
        ),
        (
            "manage_record_access",
            json!({ "action": "move", "ids": ["ID"], "space": "family", "reason": "test" }),
        ),
        (
            "manage_record",
            json!({ "action": "restore_version", "id": "ID", "expected_revision": 1, "version": 1, "reason": "test" }),
        ),
        (
            "manage_record_links",
            json!({ "action": "link", "from_id": other, "to_id": "ID", "relation": "related", "reason": "test" }),
        ),
        (
            "manage_record_links",
            json!({ "action": "unlink", "from_id": "ID", "to_id": other, "relation": "related", "reason": "test" }),
        ),
        (
            "manage_record_access",
            json!({ "action": "share", "ids": ["ID"], "member": env.bob_role, "role": "read", "reason": "test" }),
        ),
        (
            "manage_record_access",
            json!({ "action": "unshare", "ids": ["ID"], "member": env.bob_role, "reason": "test" }),
        ),
        (
            "manage_record_access",
            json!({ "action": "share", "ids": ["ID"], "circle": "family", "role": "write", "reason": "test" }),
        ),
        (
            "manage_record_access",
            json!({ "action": "unshare", "ids": ["ID"], "circle": "family", "reason": "test" }),
        ),
        (
            "manage_record_access",
            json!({ "action": "set_role", "ids": ["ID"], "member": env.bob_role, "role": "read", "reason": "test" }),
        ),
        (
            "manage_record_access",
            json!({ "action": "set_role", "ids": ["ID"], "circle": "family", "role": "write", "reason": "test" }),
        ),
        (
            "manage_record_access",
            json!({ "action": "leave", "ids": ["ID"], "reason": "test" }),
        ),
    ];
    let answer = async |tool: &str, args: &Value, id: RecordUuid| -> Result<(bool, String)> {
        let id = id.to_string();
        let args = serde_json::from_str(&args.to_string().replace("ID", &id))?;
        let (refused, answer, _) = env.call_tool(&jwt, tool, args).await?;
        Ok((refused, answer.to_string().replace(&id, "ID")))
    };
    for (kind, sensitive) in [
        (RecordKind::Document, false),
        (RecordKind::Document, true),
        (RecordKind::File, false),
        (RecordKind::File, true),
    ] {
        let id = add(env, kind, "Boiler").await?;
        if sensitive {
            alice.set_sensitive(&id.to_string(), true).await?;
            // Its approval ends with the deletion.
            let ask = json!({ "edit_ids": [id], "reason": "test" });
            let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
            alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
        }
        let path = format!("/api/content/records/{id}");
        let revision = alice.get_json(&path).await?["revision"].clone();
        let seen = shown([(id, revision)], json!({}));
        alice.delete(seen).await?;
        let never = RecordUuid::now_v7();
        for (tool, args) in &calls {
            assert_eq!(
                answer(tool, args, id).await?,
                answer(tool, args, never).await?,
                "{kind:?}, sensitive: {sensitive}, {tool} {args}"
            );
        }
        // The links differ, and only 5 can be open.
        if matches!((kind, sensitive), (RecordKind::Document, true)) {
            for id in [id, never] {
                let limits = json!({ "selected_only": true, "record_ids": [id], "reason": "test" });
                env.tool_err(&jwt, "manage_assistant", limits, "PERSON_REQUIRED")
                    .await?;
            }
        }
        let start = env.tool_ok(&jwt, "orient", json!({})).await?;
        assert!(!start.to_string().contains(&id.to_string()), "{start}");
    }
    Ok(())
}
