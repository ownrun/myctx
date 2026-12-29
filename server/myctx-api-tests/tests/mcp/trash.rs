//! The trash. Its owners reach it in the console. For everybody else, a deleted record never existed.
use anyhow::Result;
use http::{Method, StatusCode};
use myctx_test_support::fixtures::{NewFile, TestServer, WebClient, json_arr, json_str, shown};
use myctx_types::{ApprovalTime, RecordKind, RecordUuid};
use serde_json::{Value, json};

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
    let cases = [
        (RecordKind::Document, "Boiler", "get_record"),
        (RecordKind::File, "boiler.txt", "get_file"),
    ];
    for (number, (kind, title, tool)) in cases.into_iter().enumerate() {
        let id = add(env, kind, title).await?;
        let path = format!("/api/content/records/{id}");
        let delete = "/api/content/records/delete";
        let shared = json!({ "member": env.bob_role, "role": "write" });
        alice
            .post_status(&format!("{path}/members"), shared, StatusCode::CREATED)
            .await?;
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
        let deleted = alice.post_json(delete, seen, StatusCode::OK).await?;

        alice.get_status(&path, StatusCode::NOT_FOUND).await?;
        bob.get_status(&path, StatusCode::NOT_FOUND).await?;
        for jwt in [&alice_jwt, &bob_jwt] {
            env.tool_err(jwt, tool, open.clone(), "NOT_FOUND").await?;
            let search = json!({ "query": title, "include_archived": true });
            let found = env.tool_ok(jwt, "search_records", search).await?;
            assert!(!found.to_string().contains(&id.to_string()), "{found}");
            let args = json!({
                "action": "restore", "ids": [id], "reason": "test"
            });
            env.tool_err(jwt, "manage_record", args, "NOT_FOUND")
                .await?;
            let args = json!({ "id": id, "action": "leave", "reason": "test" });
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
        let again = alice
            .post_json(delete, shown([(id, revision)], json!({})), StatusCode::OK)
            .await?;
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
    alice
        .post_json("/api/content/records/delete", three, StatusCode::OK)
        .await?;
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
        alice
            .post_status(&format!("{path}/members"), shared, StatusCode::CREATED)
            .await?;
        match kind {
            RecordKind::Document => {
                let args = json!({
                    "id": id, "expected_revision": 1, "body": "Newer", "reason": "test"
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
        bob.post_status(
            &format!("{first}/delete"),
            seen.clone(),
            StatusCode::FORBIDDEN,
        )
        .await?;
        // The current version goes only with the record.
        alice
            .post_status(
                &format!("{path}/versions/2/delete"),
                seen.clone(),
                StatusCode::NOT_FOUND,
            )
            .await?;
        alice
            .post_json(&format!("{first}/delete"), seen, StatusCode::OK)
            .await?;

        alice.get_status(&first, StatusCode::NOT_FOUND).await?;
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
        alice.get_status(&first, StatusCode::OK).await?;
        assert_eq!(trash(&alice).await?.len(), 0);
    }
    Ok(())
}

/// Every owner has the days in the trash to restore a record, so one of them cannot end them.
pub async fn delete_now_with_another_owner(env: &TestServer) -> Result<()> {
    let (alice, bob) = (env.alice_web().await?, env.bob_web().await?);
    let id = add(env, RecordKind::Document, "Lease").await?;
    let path = format!("/api/content/records/{id}");
    let owner = json!({ "member": env.bob_role, "role": "owner" });
    alice
        .post_status(&format!("{path}/members"), owner, StatusCode::CREATED)
        .await?;
    let revision = alice.get_json(&path).await?["revision"].clone();
    let seen = shown([(id, revision)], json!({}));
    let deleted = alice
        .post_json("/api/content/records/delete", seen, StatusCode::OK)
        .await?;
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

/// Whatever an assistant tries with the ID of a deleted record, it gets the answer for one that never existed.
pub async fn an_assistant_cannot_tell(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let jwt = env.alice_jwt()?;
    let other = add(env, RecordKind::Document, "House").await?;
    // Each tool with the fields of one call. ID stands for the record.
    let calls = [
        ("get_record", json!({ "id": "ID" })),
        ("get_file", json!({ "id": "ID" })),
        ("search_files", json!({ "document_id": "ID" })),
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
            "manage_record",
            json!({ "action": "move_space", "ids": ["ID"], "target_space": "family", "reason": "test" }),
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
            json!({ "action": "add_member", "id": "ID", "member": env.bob_role, "role": "read", "reason": "test" }),
        ),
        (
            "manage_record_access",
            json!({ "action": "remove_member", "id": "ID", "member": env.bob_role, "reason": "test" }),
        ),
        (
            "manage_record_access",
            json!({ "action": "link_circle", "id": "ID", "circle": "family", "reason": "test" }),
        ),
        (
            "manage_record_access",
            json!({ "action": "unlink_circle", "id": "ID", "circle": "family", "reason": "test" }),
        ),
        (
            "manage_record_access",
            json!({ "action": "leave", "id": "ID", "reason": "test" }),
        ),
        (
            "manage_assistant",
            json!({ "action": "list_reads", "record_id": "ID", "reason": "test" }),
        ),
        (
            "manage_assistant",
            json!({ "action": "end_approvals", "record_id": "ID", "reason": "test" }),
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
        alice
            .post_json("/api/content/records/delete", seen, StatusCode::OK)
            .await?;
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
                let limits = json!({ "action": "set_access", "selected_only": true, "record_ids": [id], "reason": "test" });
                env.tool_err(&jwt, "manage_assistant", limits, "PERSON_REQUIRED")
                    .await?;
            }
        }
        let start = env.tool_ok(&jwt, "orient", json!({})).await?;
        assert!(!start.to_string().contains(&id.to_string()), "{start}");
    }
    Ok(())
}
