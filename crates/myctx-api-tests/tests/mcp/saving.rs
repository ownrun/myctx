//! Creating and changing documents and files, their versions, and who may do it.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::body::{Body, to_bytes};
use http::{StatusCode, header};
use myctx_config::ExternalScope;
use myctx_database::Database;
use myctx_test_server::fixtures::{
    FULL_MCP_SCOPES, NewFile, TestServer, WebClient, assert_no_store_headers, json_arr, json_str,
    shown,
};
use myctx_types::{ApprovalTime, RecordUuid};
use reqwest::Method;
use serde_json::{Value, json};
use sqlx::Executor as _;
use tower::ServiceExt as _;
use uuid::Uuid;

use crate::sharing::somebody_waits_for;

async fn add_file(
    env: &TestServer,
    filename: &str,
    mime_type: &str,
    sensitive: bool,
) -> Result<RecordUuid> {
    let file = NewFile {
        space: &env.alice_space,
        filename,
        mime_type,
        sensitive,
        attach_to: None,
    };
    env.add_file(env.alice_id, file, filename.as_bytes()).await
}

async fn share(alice: &WebClient<'_>, id: RecordUuid, person: &str, role: &str) -> Result<()> {
    let with = json!({ "member": person, "role": role });
    alice.share([id], with).await?;
    Ok(())
}

/// The tables with a row that holds this word in a readable form, also as bytes.
async fn tables_with(env: &TestServer, word: &str) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT tablename::text FROM pg_tables WHERE schemaname IN ('context', 'mcp', 'ingest')
           AND query_to_xml(format('SELECT 1 AS hit FROM %I.%I t WHERE t::text ILIKE ANY (ARRAY[%L, %L]) LIMIT 1',
             schemaname, tablename, '%' || $1 || '%', '%' || encode(convert_to($1, 'UTF8'), 'hex') || '%'),
             false, true, '')::text LIKE '%<hit>%'
         ORDER BY 1",
    )
    .bind(word)
    .fetch_all(&env.ephemeral_admin_pool)
    .await?)
}

/// What an assistant may do without asking.
pub async fn set_level(alice: &WebClient<'_>, level: &str) -> Result<()> {
    set_limits(alice, level, &[]).await
}

/// With `records`, the assistant finds only these.
pub async fn set_limits(alice: &WebClient<'_>, level: &str, records: &[&str]) -> Result<()> {
    let agent = alice.get_json("/api/agents").await?;
    let path = format!("/api/agents/{}", json_str(&agent[0], "id")?);
    let revision = &alice.get_json(&path).await?["revision"];
    let limits = json!({
        "revision": revision, "selected": !records.is_empty(), "level": level,
        "records": records, "circles": []
    });
    alice.put_status(&path, limits, StatusCode::OK).await?;
    Ok(())
}

fn new_title(id: RecordUuid, revision: i32) -> Value {
    json!({ "id": id, "expected_revision": revision, "title": "New name", "reason": "test" })
}

/// The person takes a record away from the assistant while it marks that record as sensitive.
pub async fn marking_what_the_assistant_loses(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let save = async |title: &str| {
        let save = json!({ "title": title, "text": "marigold", "reason": "test" });
        let saved = env.tool_ok(&jwt, "save_record", save).await?;
        anyhow::Ok(json_str(&saved, "id")?.to_owned())
    };
    let (lost, stays) = (save("Router").await?, save("Recipe").await?);
    set_limits(&alice, "edit", &[&lost, &stays]).await?;
    // The change of the text comes after the last check of the access.
    let mut held = env.ephemeral_admin_pool.begin().await?;
    let locked =
        sqlx::query("SELECT FROM context.record_texts WHERE record_id = $1::uuid FOR UPDATE")
            .bind(&lost)
            .execute(&mut *held)
            .await?;
    assert_eq!(locked.rows_affected(), 1);
    let limit = async {
        somebody_waits_for(env, &mut held).await?;
        set_limits(&alice, "edit", &[&stays]).await?;
        held.rollback().await?;
        anyhow::Ok(())
    };
    let mark = json!({ "action": "mark_sensitive", "ids": [lost], "reason": "test" });
    let mark = env.tool_err(&jwt, "manage_record", mark, "NOT_FOUND");
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(limit, mark)
    })
    .await??;
    let page = alice
        .get_json(&format!("/api/content/records/{lost}"))
        .await?;
    assert_eq!(
        (&page["sensitive"], &page["revision"]),
        (&json!(false), &json!(1)),
        "{page}"
    );
    Ok(())
}

/// An assistant saves a long text and finds and reads its end. The console changes it.
pub async fn a_long_text(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let body = format!("{}lighthouse", "quiet garden path ".repeat(56_000));
    let saved = env
        .tool_ok(
            &jwt,
            "save_record",
            json!({ "space": env.alice_space, "title": "Diary", "text": body, "reason": "test" }),
        )
        .await?;
    let id = json_str(&saved, "id")?;
    let found = env
        .search_records(&jwt, json!({ "query": "lighthouse" }))
        .await?;
    let hit = &json_arr(&found, "records")?[0];
    assert_eq!(hit["id"], id);
    assert!(
        json_str(hit, "snippet")?.contains("**lighthouse**"),
        "{hit}"
    );
    let end = env
        .tool_ok(
            &jwt,
            "get_record",
            json!({ "id": id, "text_offset": body.len() - 10 }),
        )
        .await?;
    assert_eq!(end["text"], "lighthouse");

    let path = format!("/api/content/records/{id}");
    let change = json!({ "expected_revision": 1, "text": format!("{body} keeper") });
    let response = alice
        .req_status(Method::PATCH, &path, Some(change), StatusCode::OK)
        .await?;
    let changed: Value = response.json().await?;
    assert_eq!(changed["text_truncated"], false);
    assert!(json_str(&changed, "text")?.ends_with("lighthouse keeper"));
    Ok(())
}

fn replace(id: RecordUuid, revision: i32, old: &str, new: &str) -> Value {
    json!({ "id": id, "expected_revision": revision, "edits": [{ "old_text": old, "new_text": new }], "reason": "test" })
}

/// Two assistants change different parts of the version that both have read. The second one has to read again.
async fn only_one_wins(env: &TestServer, jwt: &str, edits: [Value; 2]) -> Result<()> {
    let [first, second] = edits;
    let results = tokio::try_join!(
        env.call_tool(jwt, "save_record", first),
        env.call_tool(jwt, "save_record", second),
    )?;
    let (won, lost) = match (results.0, results.1) {
        ((false, won, _), (true, lost, _)) | ((true, lost, _), (false, won, _)) => (won, lost),
        both => anyhow::bail!("not exactly one was saved: {both:?}"),
    };
    assert_eq!(won["outcome"], "updated", "{won}");
    assert_eq!(lost["error"]["code"], "VERSION_CONFLICT", "{lost}");
    Ok(())
}

/// An assistant adds a row to a long table without sending all of it.
pub async fn a_part_of_a_long_text(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let rows = |numbers: std::ops::Range<u32>| -> String {
        numbers
            .map(|n| format!("| {n} | K\u{e4}se \u{5bb6} | {} |  \r\n", n * 7))
            .collect()
    };
    let text = format!("| No | What | Price |\n|---|---|---|\n{}", rows(0..3_000));
    assert!(text.chars().count() > 70_000);
    let create = json!({ "title": "Prices", "text": text, "reason": "test" });
    let saved = env.tool_ok(&jwt, "save_record", create).await?;
    let id: RecordUuid = json_str(&saved, "id")?.parse()?;
    let path = format!("/api/content/records/{id}");
    // The console shows a long text in parts.
    let stored = async || -> Result<String> {
        let stored =
            sqlx::query_scalar("SELECT body::text FROM context.record_texts WHERE record_id = $1");
        Ok(stored
            .bind(id.as_uuid())
            .fetch_one(&env.ephemeral_admin_pool)
            .await?)
    };
    let before = alice.get_json(&path).await?;

    // Nothing of a refused call is saved, also not the title.
    let last = "| 2999 | K\u{e4}se \u{5bb6} | 20993 |  \r\n";
    let with = |field: &str, value: Value| {
        let mut save = replace(id, 1, last, "new");
        save["title"] = json!("Other name");
        save[field] = value;
        save
    };
    let edit = |old: &str, new: &str| {
        let edits = [("| 1 |", "| - |"), (old, new)];
        with(
            "edits",
            edits
                .map(|(old, new)| json!({ "old_text": old, "new_text": new }))
                .into(),
        )
    };
    let many = with(
        "edits",
        json!(vec![json!({ "old_text": last, "new_text": "new" }); 51]),
    );
    let mut by_key = with("external_key", json!("prices"));
    by_key["id"].take();
    by_key["expected_revision"].take();
    let refused = [
        (
            edit("| 3000 |", "new"),
            "`old_text` of edit 2 is not in the current",
        ),
        (edit("K\u{e4}se", "new"), "more than once"),
        (edit("| 1 | K", "new"), "Edits 1 and 2"),
        (edit("", "new"), "`old_text` of edit 2 is empty"),
        (edit(last, "a\0b"), "`new_text` of edit 2"),
        (
            edit(last, "a\u{202e}b"),
            "`new_text` of edit 2 has the character U+202E",
        ),
        (many, "1 to 50 `edits`, not 51"),
        (with("edits", json!([])), "1 to 50 `edits`, not 0"),
        (with("text", json!("All")), "not both"),
        (by_key, "existing `id`"),
        (
            with("expected_revision", Value::Null),
            "`expected_revision` is required",
        ),
        (with("title", json!("n".repeat(1024))), ""),
    ];
    for (save, why) in refused {
        let refused = env
            .tool_err(&jwt, "save_record", save, "INVALID_INPUT")
            .await?;
        assert!(
            json_str(&refused["error"], "message")?.contains(why),
            "{refused}"
        );
    }
    let bob = env.bob_jwt()?;
    let edit = with("expected_revision", json!(1));
    env.tool_err(&bob, "save_record", edit.clone(), "NOT_FOUND")
        .await?;
    share(&alice, id, &env.bob_role, "read").await?;
    env.tool_err(&bob, "save_record", edit, "WRITE_ACCESS_DENIED")
        .await?;
    let newer = with("expected_revision", json!(2));
    env.tool_err(&jwt, "save_record", newer, "VERSION_CONFLICT")
        .await?;
    let same = env
        .tool_ok(&jwt, "save_record", replace(id, 1, last, last))
        .await?;
    assert_eq!(
        (&same["outcome"], &same["version"], &same["revision"]),
        (&json!("unchanged"), &json!(1), &json!(1))
    );
    let after = alice.get_json(&path).await?;
    assert_eq!(
        (&after["title"], &after["version"], &after["revision"]),
        (&before["title"], &before["version"], &before["revision"])
    );
    assert!(stored().await? == text, "a refused call changed the text");

    // Everything else stays as it was, byte for byte.
    let row = "| 3000 | lighthouse | 1 |\n";
    let mut add = replace(id, 1, last, &format!("{last}{row}"));
    add["tags"] = json!(["shop"]);
    let saved = env.tool_ok(&jwt, "save_record", add).await?;
    assert_eq!(
        (&saved["outcome"], &saved["version"], &saved["tags"]),
        (&json!("updated"), &json!(2), &json!(["shop"]))
    );
    assert!(
        stored().await? == format!("{text}{row}"),
        "more than the row changed"
    );
    let found = env
        .search_records(&jwt, json!({ "query": "lighthouse" }))
        .await?;
    assert_eq!(json_arr(&found, "records")?[0]["id"], json!(id));
    // An edit at the old revision must fail even if the piece is there.
    let stale = env
        .tool_err(
            &jwt,
            "save_record",
            replace(id, 1, row, ""),
            "VERSION_CONFLICT",
        )
        .await?;
    assert_eq!(stale["error"]["details"]["expected_revision"], 1);
    assert_eq!(stale["error"]["details"]["current_revision"], 2);
    let remove = replace(id, 2, row, "");
    env.tool_ok(&jwt, "save_record", remove).await?;
    assert!(stored().await? == text, "more than the row went away");

    // Several edits make one version.
    let mut several = replace(id, 3, last, "");
    several["edits"] = json!([
        { "old_text": last, "new_text": "" },
        { "old_text": "| No |", "new_text": "| Number |" },
    ]);
    let saved = env.tool_ok(&jwt, "save_record", several).await?;
    assert_eq!(
        (&saved["version"], &saved["revision"]),
        (&json!(4), &json!(4))
    );
    let expected = text.replacen("| No |", "| Number |", 1).replace(last, "");
    assert!(stored().await? == expected, "not exactly the two edits");

    let edits = ["| 1 |", "| 2 |"].map(|old| replace(id, 4, old, "| - |"));
    only_one_wins(env, &jwt, edits).await?;
    assert_eq!(alice.get_json(&path).await?["revision"], 5);

    // The text of a file is its description, and it needs only the right to write files.
    let file = add_file(env, "lease.pdf", "application/pdf", false).await?;
    let files_only =
        env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read vault:read vault:write")?;
    let describe = json!({
        "id": file, "expected_revision": 1, "text": "Signed by\u{a0}Alice", "reason": "test"
    });
    env.tool_ok(&files_only, "save_record", describe).await?;
    env.tool_ok(
        &files_only,
        "save_record",
        replace(file, 2, "by Alice", "by both"),
    )
    .await?;
    let shown = alice
        .get_json(&format!("/api/content/records/{file}?text_of=description"))
        .await?;
    // Some models get a special space as an ordinary one. It stays as it was.
    assert_eq!(shown["text"], "Signed by\u{a0}both");

    // Below the level Edit it needs an approval, also if it can read the text.
    set_level(&alice, "read").await?;
    let edit = replace(file, 3, "both", "all");
    env.tool_err(&jwt, "save_record", edit.clone(), "APPROVAL_REQUIRED")
        .await?;
    let ask = json!({ "edit_ids": [file], "reason": "test" });
    let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    env.tool_ok(&jwt, "save_record", edit).await?;
    Ok(())
}

/// What an assistant hears about a piece of a sensitive text says something about that text. So it needs an approval to
/// edit, and each answer is logged as a read.
pub async fn a_part_of_a_sensitive_text(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let note = json!({
        "title": "Bank login", "text": "PIN marigold, old PIN snapdragon", "sensitive": true, "reason": "test"
    });
    let saved = env.tool_ok(&jwt, "save_record", note).await?;
    let id: RecordUuid = json_str(&saved, "id")?.parse()?;
    let reads = async || -> Result<usize> {
        let reads = alice
            .get_json(&format!("/api/content/records/{id}/reads"))
            .await?;
        let by_assistants = reads.as_array().context("reads")?.iter();
        Ok(by_assistants
            .filter(|read| read["reader"]["agent"].is_string())
            .count())
    };
    let refuse = async |save: Value, code: &str| -> Result<Value> {
        let refused = env.tool_err(&jwt, "save_record", save, code).await?;
        let said = refused.to_string();
        assert!(
            ["marigold", "snapdragon", "tulip"]
                .iter()
                .all(|word| !said.contains(word)),
            "{refused}"
        );
        Ok(refused)
    };

    // A wrong input is refused before anybody has to allow something.
    for wrong in ["", "\u{ad}", "\u{200b}PIN"] {
        refuse(replace(id, 1, wrong, "tulip"), "INVALID_INPUT").await?;
    }
    // A piece that is there and one that is not get the same answer until the person allows an edit.
    for list in ["read_ids", "edit_ids"] {
        let there = refuse(replace(id, 1, "marigold", "tulip"), "APPROVAL_REQUIRED").await?;
        let missing = refuse(replace(id, 1, "tulip", "marigold"), "APPROVAL_REQUIRED").await?;
        assert_eq!(there, missing);
        assert_eq!(reads().await?, 0);
        let mut ask = json!({ "reason": "renew the card" });
        ask[list] = json!([id]);
        let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
        alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    }

    // Another revision says nothing about the text, so nobody read it.
    refuse(replace(id, 7, "marigold", "tulip"), "VERSION_CONFLICT").await?;
    assert_eq!(reads().await?, 0);
    // The last ones fail after the piece was found.
    let mut long_title = replace(id, 1, "marigold", "tulip");
    long_title["title"] = json!("n".repeat(1024));
    let mut aliases = replace(id, 1, "marigold", "tulip");
    aliases["search_aliases"] = json!(["money"]);
    let mut missing = replace(id, 1, "tulip", "marigold");
    missing["title"] = json!("Other name");
    let refused = [missing, replace(id, 1, "PIN", "tulip"), long_title, aliases];
    for (save, logged) in refused.into_iter().zip(1..) {
        refuse(save, "INVALID_INPUT").await?;
        assert_eq!(reads().await?, logged);
    }
    // This one fails after the text was saved, so the save is taken back too.
    let other = json!({ "title": "Other", "external_key": "bank", "reason": "test" });
    env.tool_ok(&jwt, "save_record", other).await?;
    let mut key = replace(id, 1, "marigold", "tulip");
    key["external_key"] = json!("bank");
    refuse(key, "EXTERNAL_KEY_CONFLICT").await?;
    assert_eq!(reads().await?, 5);
    let path = format!("/api/content/records/{id}");
    let shown = alice.get_json(&path).await?;
    assert_eq!(
        (&shown["text"], &shown["title"], &shown["revision"]),
        (
            &json!("PIN marigold, old PIN snapdragon"),
            &json!("Bank login"),
            &json!(1)
        )
    );

    let saved = env
        .tool_ok(&jwt, "save_record", replace(id, 1, "marigold", "tulip"))
        .await?;
    assert_eq!(saved["earlier_versions_kept"], true, "{saved}");
    assert!(!saved.to_string().contains("tulip"), "{saved}");
    assert_eq!(reads().await?, 6);
    let same = env
        .tool_ok(&jwt, "save_record", replace(id, 2, "tulip", "tulip"))
        .await?;
    assert_eq!(same["outcome"], "unchanged", "{same}");
    assert_eq!(reads().await?, 7);
    let shown = alice.get_json(&path).await?;
    assert_eq!(
        (&shown["text"], &shown["version"]),
        (&json!("PIN tulip, old PIN snapdragon"), &json!(2))
    );

    // Below the level Edit, only the approval lets the assistant lock the record.
    set_level(&alice, "find").await?;
    let edits = ["tulip", "snapdragon"].map(|old| replace(id, 2, old, "gone"));
    only_one_wins(env, &jwt, edits).await?;
    assert_eq!(alice.get_json(&path).await?["version"], 3);
    assert_eq!(reads().await?, 8);

    // Ending the approval takes effect even for another edit by the same assistant.
    let agents = alice.get_json("/api/agents").await?;
    let grant = format!("/api/agents/{}/approvals/{id}", json_str(&agents[0], "id")?);
    alice.delete_json(&grant, None, StatusCode::OK).await?;
    let ended = refuse(replace(id, 3, "PIN", "tulip"), "APPROVAL_REQUIRED").await?;
    assert_eq!(ended["error"]["details"]["level"], "edit");
    assert_eq!(reads().await?, 8);
    assert_eq!(alice.get_json(&path).await?["revision"], 3);
    for word in ["marigold", "snapdragon", "tulip"] {
        assert_eq!(tables_with(env, word).await?, [""; 0], "{word}");
    }
    Ok(())
}

/// File scopes alone suffice. A partial edit opens only the description and seals the result again.
pub async fn a_part_of_a_sensitive_file_description(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let id = add_file(env, "notes.txt", "text/plain", true).await?;
    let path = format!("/api/content/records/{id}");
    let initial = json!({"expected_revision": 1, "text": "Bring marigolds"});
    alice
        .req_status(Method::PATCH, &path, Some(initial), StatusCode::OK)
        .await?;

    let mut config = (*env.config).clone();
    config.auth.external_as.required_scopes = vec![ExternalScope::try_new("vault:read")?];
    let config = Arc::new(config);
    let jwt = env.mint_jwt_with_scopes("rauthy-sub-alice", "vault:read vault:write")?;
    let call =
        async |tool: &str, args: Value| env.tool_on_replica(config.clone(), &jwt, tool, args).await;
    let edit = replace(id, 2, "marigolds", "daffodils");
    let denied = call("save_record", edit.clone()).await?;
    assert_eq!(denied["error"]["code"], "APPROVAL_REQUIRED");
    let ask = json!({"edit_ids": [id], "reason": "Update the list"});
    let asked = call("create_approval_link", ask).await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;

    let saved = call("save_record", edit).await?;
    assert_eq!(saved["revision"], 3);
    assert!(!saved.to_string().contains("daffodils"));
    let read = call("get_record", json!({"id": id, "text_of": "description"})).await?;
    assert_eq!(read["text"], "Bring daffodils");
    let intact: bool = sqlx::query_scalar(
        "SELECT count(*) = 3 AND count(DISTINCT checksum) = 1 AND bool_and(body = '' AND sealed IS NOT NULL)
         FROM context.record_versions WHERE record_id = $1",
    )
    .bind(id.as_uuid())
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert!(intact, "expected three sealed versions of the same file");
    assert_eq!(tables_with(env, "daffodils").await?, [""; 0]);
    Ok(())
}

/// Who may change an ordinary document and an ordinary file, and how each refusal is told.
pub async fn who_may_save(env: &TestServer) -> Result<()> {
    let (alice, bob) = (env.alice_web().await?, env.bob_jwt()?);
    let document = env
        .add_document(env.alice_id, &env.alice_space, "Lease", false)
        .await?;
    let file = add_file(env, "lease.pdf", "application/pdf", false).await?;
    for (id, other_rights, missing) in [
        (
            document,
            "context:read vault:read vault:write",
            "context:write",
        ),
        (file, "context:read context:write vault:read", "vault:write"),
    ] {
        let save = async |jwt: &str, revision: i32, code: &str| {
            env.tool_err(jwt, "save_record", new_title(id, revision), code)
                .await
        };
        save(&bob, 1, "NOT_FOUND").await?;
        share(&alice, id, &env.bob_role, "read").await?;
        save(&bob, 1, "WRITE_ACCESS_DENIED").await?;
        let write = json!({ "member": env.bob_role, "role": "write" });
        alice.set_role([id], write).await?;
        let weak = env.mint_jwt_with_scopes("rauthy-sub-bob", other_rights)?;
        let refused = save(&weak, 1, "INSUFFICIENT_SCOPE").await?;
        let needed = &refused["error"]["details"]["required_scopes"];
        assert!(json_arr(&json!({ "s": needed }), "s")?.contains(&json!(missing)));
        let edit = replace(id, 1, "absent", "new");
        let refused_edit = env
            .tool_err(&weak, "save_record", edit, "INSUFFICIENT_SCOPE")
            .await?;
        assert_eq!(&refused_edit["error"]["details"]["required_scopes"], needed);
        save(&bob, 9, "VERSION_CONFLICT").await?;

        let saved = env.tool_ok(&bob, "save_record", new_title(id, 1)).await?;
        assert_eq!(saved["title"], "New name");
        assert_eq!(
            (&saved["revision"], &saved["outcome"]),
            (&json!(2), &json!("updated"))
        );
        assert_eq!(saved["version"], 2);
        let same = env.tool_ok(&bob, "save_record", new_title(id, 2)).await?;
        assert_eq!(
            (&same["revision"], &same["outcome"]),
            (&json!(2), &json!("unchanged"))
        );
    }

    // A file does not need the right to write documents.
    let files_only =
        env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read vault:read vault:write")?;
    let described = json!({
        "id": file, "expected_revision": 2, "text": "Signed by both", "prefix": "House", "tags": ["Flat"],
        "ends_on": "2028-06-15", "reason": "test"
    });
    let saved = env.tool_ok(&files_only, "save_record", described).await?;
    assert_eq!(
        (&saved["prefix"], &saved["tags"]),
        (&json!("House"), &json!(["flat"]))
    );
    let create = json!({ "title": "New", "reason": "test" });
    env.tool_err(
        &files_only,
        "save_record",
        create.clone(),
        "INSUFFICIENT_SCOPE",
    )
    .await?;
    // A name of a file can be longer than a title, and only a document has a key.
    let long =
        json!({ "id": file, "expected_revision": 3, "title": "n".repeat(1024), "reason": "test" });
    env.tool_ok(&files_only, "save_record", long.clone())
        .await?;
    let alice_jwt = env.alice_jwt()?;
    let mut too_long = long;
    too_long["id"] = json!(document);
    too_long["expected_revision"] = json!(2);
    env.tool_err(&alice_jwt, "save_record", too_long, "INVALID_INPUT")
        .await?;
    let key =
        json!({ "id": file, "expected_revision": 4, "external_key": "lease", "reason": "test" });
    env.tool_err(&alice_jwt, "save_record", key, "INVALID_INPUT")
        .await?;
    let cleared = json!({
        "id": file, "expected_revision": 4, "clear_fields": ["ends_on", "prefix"], "reason": "test"
    });
    let cleared = env.tool_ok(&alice_jwt, "save_record", cleared).await?;
    assert!(cleared.get("ends_on").is_none(), "{cleared}");
    assert_eq!(cleared["prefix"], "");

    // The person lets the assistant only read. It can ask for a record, but not for one that is not there yet.
    set_level(&alice, "read").await?;
    for (id, revision) in [(document, 2), (file, 5)] {
        let mut save = new_title(id, revision);
        save["title"] = json!("Newer name");
        let refused = env
            .tool_err(&alice_jwt, "save_record", save.clone(), "APPROVAL_REQUIRED")
            .await?;
        assert_eq!(
            refused["error"]["details"],
            json!({ "ids": [id], "level": "edit" })
        );
        let ask = json!({ "edit_ids": [id], "reason": "rename it" });
        let asked = env.tool_ok(&alice_jwt, "create_approval_link", ask).await?;
        alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
        env.tool_ok(&alice_jwt, "save_record", save).await?;
    }
    let refused = env
        .tool_err(
            &alice_jwt,
            "save_record",
            create.clone(),
            "WRITE_ACCESS_DENIED",
        )
        .await?;
    assert!(json_str(&refused["error"], "message")?.contains("console"));
    set_level(&alice, "edit").await?;
    env.tool_ok(&alice_jwt, "save_record", create).await?;
    Ok(())
}

/// An assistant stores a password in one step, and makes sensitive what it may change.
pub async fn assistants_mark_as_sensitive(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let secret = json!({
        "title": "Bank login", "text": "PIN 4826", "external_key": "bank", "sensitive": true, "reason": "test"
    });
    let mut refused = secret.clone();
    refused["search_aliases"] = json!(["money"]);
    env.tool_err(&jwt, "save_record", refused, "INVALID_INPUT")
        .await?;
    let saved = env.tool_ok(&jwt, "save_record", secret.clone()).await?;
    assert!(saved.get("earlier_versions_kept").is_none(), "{saved}");
    let id = json_str(&saved, "id")?;
    assert_eq!(saved["sensitive"], true);
    assert_eq!(saved["console_url"], env.url(&format!("/?document={id}")));
    let readable: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM context.record_texts WHERE body LIKE '%4826%')
              + (SELECT count(*) FROM context.record_versions WHERE body LIKE '%4826%')",
    )
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(readable, 0);
    let found = env.tool_ok(&jwt, "get_record", json!({ "id": id })).await?;
    assert_eq!(found["needs_approval"], true, "{found}");
    // The random name of the account can have 4826 in it.
    assert!(!found.to_string().contains("PIN 4826"), "{found}");
    let shown = alice
        .get_json(&format!("/api/content/records/{id}"))
        .await?;
    assert_eq!(shown["text"], "PIN 4826");
    env.tool_err(&jwt, "save_record", secret, "APPROVAL_REQUIRED")
        .await?;
    for (sensitive, action) in [(true, "mark_sensitive"), (false, "mark_ordinary")] {
        let change =
            json!({ "id": id, "expected_revision": 1, "sensitive": sensitive, "reason": "test" });
        let refused = env
            .tool_err(&jwt, "save_record", change, "INVALID_INPUT")
            .await?;
        let message = json_str(&refused["error"], "message")?;
        assert!(message.contains(action), "{message}");
    }
    let upload = json!({
        "filename": "codes.txt", "content_text": "snapdragon", "text": "About the snapdragon",
        "sensitive": true, "reason": "test"
    });
    let codes = env.tool_ok(&jwt, "upload_file", upload).await?;
    assert_eq!(codes["sensitive"], true, "{codes}");
    assert_eq!(tables_with(env, "snapdragon").await?, [""; 0]);

    let shared = json!({
        "title": "Alarm", "text": "PIN 1379", "space": "family", "sensitive": true, "reason": "test"
    });
    let shared = env.tool_ok(&jwt, "save_record", shared).await?;
    assert_eq!(
        (&shared["sensitive"], &shared["space"]),
        (&json!(true), &json!("family"))
    );

    // One that is there already, with an ordinary file.
    let note = json!({
        "title": "Router", "text": "Password marigold", "external_key": "router", "reason": "test"
    });
    let saved = env.tool_ok(&jwt, "save_record", note.clone()).await?;
    let document: RecordUuid = json_str(&saved, "id")?.parse()?;
    let mut keyed = note;
    keyed["sensitive"] = json!(true);
    env.tool_err(&jwt, "save_record", keyed, "INVALID_INPUT")
        .await?;
    let mut update = new_title(document, 1);
    update["sensitive"] = json!(true);
    env.tool_err(&jwt, "save_record", update, "INVALID_INPUT")
        .await?;
    let edit = json!({
        "id": document, "expected_revision": 1, "text": "It is still marigold", "reason": "test"
    });
    env.tool_ok(&jwt, "save_record", edit).await?;
    let upload = json!({
        "filename": "router.txt", "content_text": "admin", "text": "With marigold", "reason": "test"
    });
    let upload = env.tool_ok(&jwt, "upload_file", upload).await?;
    let file: RecordUuid = json_str(&upload, "id")?.parse()?;
    let link = json!({
        "action": "link", "from_id": document, "to_id": file, "relation": "attachment", "reason": "test"
    });
    env.tool_ok(&jwt, "manage_record_links", link).await?;
    share(&alice, document, &env.bob_role, "write").await?;
    let mark =
        |id: RecordUuid| json!({ "action": "mark_sensitive", "ids": [id], "reason": "test" });
    let refused = async |jwt: &str, code: &str| {
        env.tool_err(jwt, "manage_record", mark(document), code)
            .await
    };
    refused(&env.bob_jwt()?, "OWNER_ACCESS_REQUIRED").await?;
    let files_only =
        env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read vault:read vault:write")?;
    refused(&files_only, "INSUFFICIENT_SCOPE").await?;
    set_level(&alice, "read").await?;
    refused(&jwt, "WRITE_ACCESS_DENIED").await?;
    set_level(&alice, "edit").await?;
    let readable = tables_with(env, "marigold").await?;
    assert!(
        ["record_texts", "record_versions"]
            .iter()
            .all(|table| readable.iter().any(|found| found == table)),
        "{readable:?}"
    );
    let marked = env.tool_ok(&jwt, "manage_record", mark(document)).await?;
    assert_eq!(marked["files_left_out"][0]["id"], json!(file), "{marked}");
    // A retry changes nothing.
    let again = env.tool_ok(&jwt, "manage_record", mark(document)).await?;
    let (again, marked) = (&again["records"][0], &marked["records"][0]);
    assert_eq!(again["revision"], marked["revision"]);
    assert_eq!(again["changed"], false);
    let marked = env
        .tool_ok(&files_only, "manage_record", mark(file))
        .await?;
    assert_eq!(marked["records"][0]["changed"], true);
    // PostgreSQL has neither the text nor an earlier version of it any more.
    assert_eq!(tables_with(env, "marigold").await?, [""; 0]);
    let found = env
        .tool_ok(&jwt, "get_record", json!({ "id": document }))
        .await?;
    assert_eq!(found["needs_approval"], true, "{found}");
    assert_eq!(found["files"][0]["sensitive"], true, "{found}");

    // Many in one call, as they are now, and all or none.
    let mut ids = Vec::new();
    for title in ["Alarm code", "Safe code"] {
        let note = json!({ "title": title, "text": "1234", "reason": "test" });
        ids.push(json_str(&env.tool_ok(&jwt, "save_record", note).await?, "id")?.to_owned());
    }
    ids.sort_unstable();
    let mark = |ids: Value| json!({ "action": "mark_sensitive", "ids": ids, "reason": "test" });
    let of_bob = json!({ "title": "Diary", "reason": "test" });
    let of_bob = env.tool_ok(&env.bob_jwt()?, "save_record", of_bob).await?;
    env.tool_err(
        &jwt,
        "manage_record",
        mark(json!([ids[0], of_bob["id"]])),
        "NOT_FOUND",
    )
    .await?;
    let marked = env
        .tool_ok(
            &jwt,
            "manage_record",
            mark(json!([ids[0], document, ids[1]])),
        )
        .await?;
    let changed: Vec<_> = json_arr(&marked, "records")?
        .iter()
        .filter(|record| record["changed"] == true)
        .map(|record| record["id"].clone())
        .collect();
    assert_eq!(json!(changed), json!(ids), "{marked}");
    assert_eq!(json_arr(&marked, "records")?.len(), 3);
    let effects = marked["effects"].to_string();
    let all = ["search aliases are gone", "approvals", "runs the server"];
    assert!(all.iter().all(|said| effects.contains(said)), "{marked}");
    let again = env.tool_ok(&jwt, "manage_record", mark(json!(ids))).await?;
    assert_eq!(again.get("effects"), None, "{again}");
    Ok(())
}

/// An assistant undoes an edit without sending the whole text again.
pub async fn earlier_versions_come_back(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let note = json!({ "title": "Recipe", "text": "Two eggs", "reason": "test" });
    let saved = env.tool_ok(&jwt, "save_record", note).await?;
    let id = &saved["id"];
    let edit = json!({ "id": id, "expected_revision": 1, "text": "Three eggs", "reason": "test" });
    env.tool_ok(&jwt, "save_record", edit).await?;
    let go_back = |revision: i32, version: Option<i32>| {
        json!({
            "action": "restore_version", "id": id, "expected_revision": revision, "version": version,
            "reason": "test"
        })
    };
    for (revision, version, code) in [
        (2, None, "INVALID_INPUT"),
        (1, Some(1), "VERSION_CONFLICT"),
        (2, Some(7), "NOT_FOUND"),
    ] {
        let refused = env
            .tool_err(&jwt, "manage_record", go_back(revision, version), code)
            .await?;
        let message = json_str(&refused["error"], "message")?;
        let says_what_to_do = message.ends_with("Call `get_record` to reload before retrying.");
        assert_eq!(says_what_to_do, code == "VERSION_CONFLICT", "{message}");
    }
    let restored = env
        .tool_ok(&jwt, "manage_record", go_back(2, Some(1)))
        .await?;
    let one = json!({
        "id": id, "kind": "document", "title": "Recipe", "revision": 3, "changed": true
    });
    assert_eq!(restored, json!({ "records": [one] }));
    let shown = env.tool_ok(&jwt, "get_record", json!({ "id": id })).await?;
    assert_eq!(shown["text"], "Two eggs");

    // For a sensitive one it needs an approval to edit, and PostgreSQL still gets no readable text.
    let alice = env.alice_web().await?;
    alice
        .set_sensitive(id.as_str().context("id")?, true)
        .await?;
    let path = format!("/api/content/records/{}", id.as_str().context("id")?);
    let before = alice.get_json(&path).await?;
    let revision = i32::try_from(before["revision"].as_i64().context("revision")?)?;
    for list in ["read_ids", "edit_ids"] {
        env.tool_err(
            &jwt,
            "manage_record",
            go_back(revision, Some(2)),
            "APPROVAL_REQUIRED",
        )
        .await?;
        let mut ask = json!({ "reason": "test" });
        ask[list] = json!([id]);
        let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
        alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    }
    assert_eq!(alice.get_json(&path).await?, before);
    env.tool_err(
        &jwt,
        "manage_record",
        go_back(revision - 1, Some(1)),
        "VERSION_CONFLICT",
    )
    .await?;
    let restored = env
        .tool_ok(&jwt, "manage_record", go_back(revision, Some(2)))
        .await?;
    let one = json!({
        "id": id, "kind": "document", "title": "Recipe", "revision": revision + 1, "changed": true
    });
    assert_eq!(restored, json!({ "records": [one] }));
    let shown = alice.get_json(&path).await?;
    assert_eq!(
        (&shown["text"], &shown["sensitive"]),
        (&json!("Three eggs"), &json!(true))
    );
    assert_eq!(tables_with(env, "Three eggs").await?, [""; 0]);
    Ok(())
}

/// An assistant changes a sensitive record only with an approval to edit. The person needs none in the console.
pub async fn sensitive_records_need_an_approval(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let alice = env.alice_web().await?;
    let keyed = json!({
        "title": "Bank login", "text": "old", "external_key": "bank", "reason": "test"
    });
    let document = env.tool_ok(&jwt, "save_record", keyed.clone()).await?;
    let document: RecordUuid = json_str(&document, "id")?.parse()?;
    alice.set_sensitive(&document.to_string(), true).await?;
    let file = add_file(env, "codes.txt", "text/plain", true).await?;
    let ask = async |list: &str| -> Result<()> {
        let mut ask = json!({ "reason": "renew the card" });
        ask[list] = json!([document, file]);
        let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
        alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
        Ok(())
    };
    let save = |id: RecordUuid, revision: i32| json!({ "id": id, "expected_revision": revision, "text": "new", "reason": "test" });

    // The key does not get around it either, and does not make a second document.
    env.tool_err(&jwt, "save_record", keyed.clone(), "APPROVAL_REQUIRED")
        .await?;
    for (id, revision) in [(document, 2), (file, 1)] {
        env.tool_err(
            &jwt,
            "save_record",
            new_title(id, revision),
            "APPROVAL_REQUIRED",
        )
        .await?;
    }
    ask("read_ids").await?;
    for (id, revision) in [(document, 2), (file, 1)] {
        env.tool_err(&jwt, "save_record", save(id, revision), "APPROVAL_REQUIRED")
            .await?;
    }
    ask("edit_ids").await?;
    for (id, revision) in [(document, 2), (file, 1)] {
        env.tool_err(
            &jwt,
            "save_record",
            save(id, revision + 7),
            "VERSION_CONFLICT",
        )
        .await?;
        let mut aliases = save(id, revision);
        aliases["search_aliases"] = json!(["money"]);
        env.tool_err(&jwt, "save_record", aliases, "INVALID_INPUT")
            .await?;
        let saved = env.tool_ok(&jwt, "save_record", save(id, revision)).await?;
        assert_eq!(
            (&saved["revision"], &saved["changed"]),
            (&json!(revision + 1), &json!(true))
        );
        // The old password stays in the history.
        assert_eq!(saved["earlier_versions_kept"], true, "{saved}");
        assert!(!saved.to_string().contains("new"), "{saved}");
        let shown = alice
            .get_json(&format!("/api/content/records/{id}?text_of=description"))
            .await?;
        assert_eq!(shown["text"], "new");
        assert_eq!(shown["version"], 2);
    }
    let saved = env.tool_ok(&jwt, "save_record", keyed).await?;
    assert_eq!(saved["id"], json!(document));
    // Another assistant of the same person, or the one of another person, asks for itself.
    let other = env.rauthy.sign_client_token(
        &env.url("/mcp"),
        "rauthy-sub-alice",
        FULL_MCP_SCOPES,
        "second-client",
    )?;
    let (bob, bob_jwt) = (env.bob_web().await?, env.bob_jwt()?);
    for (id, revision) in [(document, 4), (file, 2)] {
        env.tool_err(
            &other,
            "save_record",
            save(id, revision),
            "APPROVAL_REQUIRED",
        )
        .await?;
        share(&alice, id, &env.bob_role, "write").await?;
        env.tool_err(
            &bob_jwt,
            "save_record",
            save(id, revision),
            "APPROVAL_REQUIRED",
        )
        .await?;
        let saved = bob
            .req_json(
                Method::PATCH,
                &format!("/api/content/records/{id}"),
                Some(json!({ "expected_revision": revision, "text": "By Bob" })),
                StatusCode::OK,
            )
            .await?;
        assert_eq!(saved["text"], "By Bob");
    }
    // The owner and the approved assistant can still open the text before, and PostgreSQL never got it.
    for id in [document, file] {
        let version = json!({ "id": id, "version": 2, "text_of": "description" });
        let approved = env.tool_ok(&jwt, "get_record", version.clone()).await?;
        assert_eq!(approved["text"], "new", "{approved}");
        let shown = alice
            .get_json(&format!(
                "/api/content/records/{id}?version=2&text_of=description"
            ))
            .await?;
        assert_eq!(shown["text"], "new", "{shown}");
        let withheld = env.tool_ok(&other, "get_record", version).await?;
        assert_eq!(withheld["needs_approval"], true, "{withheld}");
        assert!(withheld.get("text").is_none(), "{withheld}");
    }
    let readable: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM context.record_versions WHERE record_id = ANY($1) AND body <> ''",
    )
    .bind(vec![document.into_uuid(), file.into_uuid()])
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(readable, 0);
    // An approval does not work while the record is archived, so asking again would not help.
    alice
        .post_json(
            "/api/content/records/archive",
            shown([(file, 3)], json!({})),
            StatusCode::OK,
        )
        .await?;
    env.tool_err(&jwt, "save_record", save(file, 4), "RECORD_ARCHIVED")
        .await?;
    Ok(())
}

/// Only the owner of a connected account labels documents with its keys. Such a key belongs to the document, not to a person.
pub async fn import_keys(env: &TestServer) -> Result<()> {
    let (alice_jwt, bob_jwt) = (env.alice_jwt()?, env.bob_jwt()?);
    // The page after the sign-in reads the settings of the connected account, which this one does not have.
    let alice = env.alice_web().await?;
    let connected_account = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO ingest.connected_accounts (id, owner_user_id, name, kind, config, login)
         VALUES ($1, $2, 'Mail', 'imap', '{}', '\\x02' || decode(repeat('00', 48), 'hex'))",
    )
    .bind(connected_account)
    .bind(env.alice_id.as_uuid())
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let thread_key = format!(
        "thread:{}:0123456789abcdef01234567",
        connected_account.simple()
    );
    let bob_note = env
        .tool_ok(
            &bob_jwt,
            "save_record",
            json!({ "title": "Relabel Target", "text": "plain", "reason": "relabel target" }),
        )
        .await?;
    let relabel_err = env
        .tool_err(
            &bob_jwt,
            "save_record",
            json!({
                "id": bob_note["id"],
                "expected_revision": 1,
                "external_key": thread_key,
                "reason": "non-owner must not set an importer key"
            }),
            "INVALID_INPUT",
        )
        .await?;
    assert!(json_str(&relabel_err["error"], "message")?.contains("reserved"));
    let owner_keyed = env
        .tool_ok(
            &alice_jwt,
            "save_record",
            json!({
                "title": "Owner Key",
                "text": "plain",
                "external_key": thread_key,
                "reason": "connected account owner may set an importer key"
            }),
        )
        .await?;
    assert_eq!(owner_keyed["outcome"], "created");
    // The key stays on the document while it is archived, so there is no second one.
    env.tool_ok(
        &alice_jwt,
        "manage_record",
        json!({ "action": "archive", "ids": [owner_keyed["id"]], "reason": "replace" }),
    )
    .await?;
    let mut again = json!({
        "title": "Replacement",
        "external_key": thread_key,
        "reason": "same importer key"
    });
    let refused = env
        .tool_err(
            &alice_jwt,
            "save_record",
            again.clone(),
            "EXTERNAL_KEY_CONFLICT",
        )
        .await?;
    let details = &refused["error"]["details"];
    assert_eq!(details["document_id"], owner_keyed["id"]);
    assert_eq!(details["archived"], true);
    // Another document does not get it either. An assistant that cannot find the archived one learns no more than that.
    let other = json!({ "title": "Other", "text": "plain", "reason": "test" });
    let other = env.tool_ok(&alice_jwt, "save_record", other).await?;
    let by_id = json!({
        "id": other["id"], "expected_revision": 1, "text": "Rolled back", "external_key": thread_key,
        "reason": "test"
    });
    let save_by_id = || {
        env.tool_err(
            &alice_jwt,
            "save_record",
            by_id.clone(),
            "EXTERNAL_KEY_CONFLICT",
        )
    };
    save_by_id().await?;
    // The key fails after the new text is saved, so both are undone.
    let open = json!({ "id": other["id"] });
    let kept = env.tool_ok(&alice_jwt, "get_record", open).await?;
    assert_eq!(kept["text"], "plain", "{kept}");
    set_limits(&alice, "edit", &[json_str(&other, "id")?]).await?;
    let refused = save_by_id().await?;
    assert!(
        !refused.to_string().contains(json_str(&owner_keyed, "id")?),
        "{refused}"
    );
    set_level(&alice, "edit").await?;
    env.tool_ok(
        &alice_jwt,
        "manage_record",
        json!({ "action": "restore", "ids": [owner_keyed["id"]], "reason": "use it again" }),
    )
    .await?;
    // The answer does not tell it whether that document is archived.
    set_limits(&alice, "edit", &[json_str(&other, "id")?]).await?;
    assert_eq!(save_by_id().await?, refused);
    set_level(&alice, "edit").await?;
    again["text"] = json!("upserted");
    let upserted = env.tool_ok(&alice_jwt, "save_record", again).await?;
    assert_eq!(upserted["id"], owner_keyed["id"]);
    assert_eq!(upserted["outcome"], "updated");

    // An approval would help with an ordinary document too.
    let id = json_str(&owner_keyed, "id")?;
    let detach = json!({
        "id": id, "expected_revision": upserted["revision"], "clear_fields": ["external_key"],
        "reason": "test"
    });
    set_level(&alice, "read").await?;
    env.tool_err(&alice_jwt, "save_record", detach, "APPROVAL_REQUIRED")
        .await?;
    set_level(&alice, "edit").await?;

    // The person must allow a save under the key of a sensitive document too.
    alice.set_sensitive(id, true).await?;
    let again = json!({ "title": "Replacement", "external_key": thread_key, "reason": "test" });
    env.tool_err(&alice_jwt, "save_record", again, "APPROVAL_REQUIRED")
        .await?;
    // Also to change the key, or to change something else without the key.
    let revision = &alice
        .get_json(&format!("/api/content/records/{id}"))
        .await?["revision"];
    let mut detach = json!({
        "id": id, "expected_revision": revision, "clear_fields": ["external_key"], "reason": "test"
    });
    env.tool_err(
        &alice_jwt,
        "save_record",
        detach.clone(),
        "APPROVAL_REQUIRED",
    )
    .await?;
    detach["clear_fields"] = json!(["ends_on"]);
    env.tool_err(
        &alice_jwt,
        "save_record",
        detach.clone(),
        "APPROVAL_REQUIRED",
    )
    .await?;
    let same = json!({ "id": id, "expected_revision": revision, "external_key": thread_key, "reason": "test" });
    env.tool_err(&alice_jwt, "save_record", same, "APPROVAL_REQUIRED")
        .await?;
    detach["clear_fields"] = json!(["external_key"]);
    let args = json!({ "edit_ids": [id], "reason": "test" });
    let asked = env
        .tool_ok(&alice_jwt, "create_approval_link", args)
        .await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    set_level(&alice, "read").await?;
    env.tool_ok(&alice_jwt, "save_record", detach).await?;
    let document = alice
        .get_json(&format!("/api/content/records/{id}"))
        .await?;
    assert_eq!(document["external_key"], Value::Null);
    Ok(())
}

/// An edit of this sensitive document. Outside of the selection the document does not exist, and in it the edit needs an
/// approval. A denial holds for a day. At the end the approval is there.
async fn only_with_approval(
    env: &TestServer,
    document: &str,
    other: &str,
    tool: &str,
    edit: &Value,
) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    set_limits(&alice, "edit", &[other]).await?;
    env.tool_err(&jwt, tool, edit.clone(), "NOT_FOUND").await?;
    set_limits(&alice, "edit", &[document]).await?;
    env.tool_err(&jwt, tool, edit.clone(), "APPROVAL_REQUIRED")
        .await?;
    let ask = async || {
        let args = json!({ "edit_ids": [document], "reason": "test" });
        env.tool_ok(&jwt, "create_approval_link", args).await
    };
    alice.answer(&ask().await?, None).await?;
    assert_eq!(ask().await?["records"][0]["status"], "denied");
    env.tool_err(&jwt, tool, edit.clone(), "APPROVAL_REQUIRED")
        .await?;
    let agent = alice.get_json("/api/agents").await?;
    let denials = format!("/api/agents/{}/denials", json_str(&agent[0], "id")?);
    alice.delete_json(&denials, None, StatusCode::OK).await?;
    alice
        .answer(&ask().await?, Some(ApprovalTime::OneDay))
        .await?;
    Ok(())
}

/// Detaching a sensitive file follows the selection, the approvals and the denials of its document.
pub async fn detaching_a_sensitive_file(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let note = |title: &str| json!({ "title": title, "text": "plain", "reason": "test" });
    let document = env.tool_ok(&jwt, "save_record", note("Bank")).await?;
    let document = json_str(&document, "id")?;
    let other = env.tool_ok(&jwt, "save_record", note("Other")).await?;
    let scan = NewFile {
        space: &env.alice_space,
        filename: "scan.txt",
        mime_type: "text/plain",
        sensitive: true,
        attach_to: Some(document.parse()?),
    };
    let scan = env.add_file(env.alice_id, scan, b"scan").await?.to_string();
    alice.set_sensitive(document, true).await?;
    let (tool, detach) = (
        "manage_record_links",
        json!({ "action": "unlink", "from_id": document, "to_id": scan, "relation": "attachment", "reason": "test" }),
    );
    only_with_approval(env, document, json_str(&other, "id")?, tool, &detach).await?;
    // The approval is for the document. It does not tell anything about a file outside of the selection.
    env.tool_err(&jwt, tool, detach.clone(), "NOT_FOUND")
        .await?;
    set_limits(&alice, "edit", &[document, &scan]).await?;
    env.tool_ok(&jwt, tool, detach).await?;
    let document = alice
        .get_json(&format!("/api/content/records/{document}"))
        .await?;
    assert_eq!(document["files"], json!([]));
    Ok(())
}

/// Removing an import key follows the selection, the approvals and the denials of its document.
pub async fn removing_an_import_key(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let note = |title: &str| json!({ "title": title, "text": "plain", "reason": "test" });
    let document = env.tool_ok(&jwt, "save_record", note("Mail")).await?;
    let document = json_str(&document, "id")?;
    let other = env.tool_ok(&jwt, "save_record", note("Other")).await?;
    let key = format!("email:{}:1", Uuid::now_v7().simple());
    sqlx::query("UPDATE context.records SET external_key = $2 WHERE id = $1::uuid")
        .bind(document)
        .bind(&key)
        .execute(&env.ephemeral_admin_pool)
        .await?;
    alice.set_sensitive(document, true).await?;
    let path = format!("/api/content/records/{document}");
    let before = alice.get_json(&path).await?;
    assert_eq!(before["external_key"], json!(key));
    let clear = json!({
        "id": document, "expected_revision": before["revision"], "clear_fields": ["external_key"], "reason": "test"
    });
    only_with_approval(
        env,
        document,
        json_str(&other, "id")?,
        "save_record",
        &clear,
    )
    .await?;
    assert_eq!(alice.get_json(&path).await?["external_key"], json!(key));
    env.tool_ok(&jwt, "save_record", clear).await?;
    assert_eq!(alice.get_json(&path).await?["external_key"], Value::Null);
    Ok(())
}

/// A save under a key waits for a change that takes the key away. Then it must not end in that document.
pub async fn a_key_removed_during_a_save(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let key = format!(
        "thread:{}:0123456789abcdef01234567",
        Uuid::now_v7().simple()
    );
    let id = env
        .add_document(env.alice_id, &env.alice_space, "Lease", false)
        .await?;
    let set_key = "UPDATE context.records SET external_key = $2 WHERE id = $1";
    // The trigger wants a connected account of Alice, which this test does not need.
    let mut tx = env.ephemeral_admin_pool.begin().await?;
    tx.execute("SET LOCAL session_replication_role = replica")
        .await?;
    sqlx::query(set_key)
        .bind(id.as_uuid())
        .bind(&key)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let mut tx = env.ephemeral_admin_pool.begin().await?;
    sqlx::query(set_key)
        .bind(id.as_uuid())
        .bind(None::<&str>)
        .execute(&mut *tx)
        .await?;
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await?;
    let release = async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND $1 = ANY(pg_blocking_pids(pid)))",
        )
        .bind(blocker)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tx.commit().await?;
        anyhow::Ok(())
    };
    let save = json!({ "title": "Import", "text": "Mail", "external_key": key, "reason": "test" });
    let refused = env.tool_err(&jwt, "save_record", save, "EXTERNAL_KEY_CONFLICT");
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(refused, release)
    })
    .await??;
    let title: String = sqlx::query_scalar("SELECT title FROM context.records WHERE id = $1")
        .bind(id.as_uuid())
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(title, "Lease");
    Ok(())
}

/// The console creates a new document. A key can be changed only on a record that was opened.
pub async fn console_creates_documents(env: &TestServer) -> Result<()> {
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    let records = "/api/content/records";
    let note = json!({"title": "  Repairs  ", "text": "Call on Friday", "reason": "Plan ahead"});
    let blocked = env
        .connected_accounts_api(
            Method::POST,
            records,
            Some(&alice.cookie),
            None,
            Some(note.clone()),
        )
        .await?;
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
    let mut wrong = note.clone();
    wrong["space"] = json!(env.bob_role);
    alice
        .post_status(records, wrong, StatusCode::FORBIDDEN)
        .await?;
    for (field, value) in [("title", " "), ("text", "a\0b"), ("reason", "a\0b")] {
        let mut invalid = note.clone();
        invalid[field] = json!(value);
        alice
            .post_status(records, invalid, StatusCode::UNPROCESSABLE_ENTITY)
            .await?;
    }

    let created = alice
        .post_json(records, note.clone(), StatusCode::CREATED)
        .await?;
    let id = json_str(&created, "id")?;
    let path = format!("{records}/{id}");
    assert_eq!(created["revision"], 1);
    let first = alice.get_json(&format!("{path}?version=1")).await?;
    assert_eq!(first["title"], "Repairs");
    assert_eq!(first["space"], env.alice_space);
    assert_eq!(first["change"]["change_reason"], "Plan ahead");
    assert_eq!(first["text"], "Call on Friday");

    let key = json!({"expected_revision": 1, "external_key": "  repairs  "});
    share(&alice, RecordUuid::parse(id)?, &env.bob_role, "read").await?;
    bob.req_status(
        Method::PATCH,
        &path,
        Some(key.clone()),
        StatusCode::FORBIDDEN,
    )
    .await?;
    let patch = |body, status| alice.req_json(Method::PATCH, &path, Some(body), status);
    let mut invalid = key.clone();
    invalid["external_key"] = json!("  ");
    patch(invalid, StatusCode::UNPROCESSABLE_ENTITY).await?;
    let keyed = patch(key.clone(), StatusCode::OK).await?;
    assert_eq!(keyed["external_key"], "repairs");
    let by_key = json!({"space": env.alice_space, "external_key": "repairs"});
    let jwt = env.alice_jwt()?;
    let opened = env.tool_ok(&jwt, "get_record", by_key).await?;
    assert_eq!(opened["id"], id);

    // A new document cannot replace the existing one by key.
    let mut duplicate = note.clone();
    duplicate["external_key"] = json!("repairs");
    duplicate["text"] = json!("Different");
    alice
        .post_status(records, duplicate, StatusCode::BAD_REQUEST)
        .await?;
    assert_eq!(alice.get_json(&path).await?["text"], "Call on Friday");

    let other = alice.post_json(records, note, StatusCode::CREATED).await?;
    let second = format!("{records}/{}", json_str(&other, "id")?);
    assert_ne!(second, path);
    let mut collision = key;
    collision["title"] = json!("Rolled back");
    alice
        .req_status(
            Method::PATCH,
            &second,
            Some(collision),
            StatusCode::CONFLICT,
        )
        .await?;
    assert_eq!(alice.get_json(&second).await?["title"], "Repairs");

    let edit = json!({"expected_revision": keyed["revision"], "text": "Done"});
    let edited = patch(edit, StatusCode::OK).await?;
    assert_eq!(edited["external_key"], "repairs");
    let mut clear = json!({"expected_revision": keyed["revision"], "external_key": null});
    patch(clear.clone(), StatusCode::CONFLICT).await?;
    assert_eq!(alice.get_json(&path).await?["external_key"], "repairs");
    let change = json!({"expected_revision": edited["revision"], "external_key": "house"});
    let changed = patch(change, StatusCode::OK).await?;
    assert_eq!(changed["external_key"], "house");
    clear["expected_revision"] = changed["revision"].clone();
    let cleared = patch(clear, StatusCode::OK).await?;
    assert_eq!(cleared["external_key"], Value::Null);

    let file = add_file(env, "scan.pdf", "application/pdf", false).await?;
    let path = format!("{records}/{file}");
    let key = json!({"expected_revision": 1, "external_key": "scan"});
    alice
        .req_status(Method::PATCH, &path, Some(key), StatusCode::BAD_REQUEST)
        .await?;

    let hidden = json!({
        "title": "Lock", "text": "sunflower-roof-window", "sensitive": true, "space": env.alice_space
    });
    let saved = alice
        .post_json(records, hidden, StatusCode::CREATED)
        .await?;
    let path = format!("{records}/{}", json_str(&saved, "id")?);
    let secret = alice.get_json(&path).await?;
    assert_eq!(secret["sensitive"], true);
    assert_eq!(secret["text"], "sunflower-roof-window");
    assert_eq!(tables_with(env, "sunflower-roof-window").await?, [""; 0]);
    Ok(())
}

/// Changes in the console, and what they answer.
pub async fn console_edits(env: &TestServer) -> Result<()> {
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    let add = async |title: &str| {
        env.add_document(env.alice_id, &env.alice_space, title, false)
            .await
    };
    let (document, archived) = (add("Roadmap").await?, add("Old").await?);
    let file = add_file(env, "scan.png", "image/png", false).await?;
    alice
        .post_json(
            "/api/content/records/archive",
            shown([(archived, 1)], json!({})),
            StatusCode::OK,
        )
        .await?;
    share(&alice, document, &env.bob_role, "read").await?;
    share(&alice, file, &env.bob_role, "read").await?;
    verify_console_edits(
        env,
        &alice,
        &bob,
        document.into_uuid(),
        archived.into_uuid(),
    )
    .await?;

    // A file has the same versions as a document.
    let path = format!("/api/content/records/{file}");
    let edit = json!({
        "expected_revision": 1, "title": "front.png", "text": "Front side", "prefix": "Travel/2026",
        "tags": ["Passport"], "ends_on": "2028-06-15T00:00:00Z"
    });
    let refused = bob
        .req_json(
            Method::PATCH,
            &path,
            Some(edit.clone()),
            StatusCode::FORBIDDEN,
        )
        .await?;
    assert_eq!(refused["code"], "write_access_denied");
    let saved = alice
        .req_json(Method::PATCH, &path, Some(edit), StatusCode::OK)
        .await?;
    assert_eq!(
        (&saved["revision"], &saved["version"]),
        (&json!(2), &json!(2))
    );
    assert_eq!(
        (&saved["title"], &saved["text"]),
        (&json!("front.png"), &json!("Front side"))
    );
    assert_eq!(
        (&saved["prefix"], &saved["tags"]),
        (&json!("Travel/2026"), &json!(["passport"]))
    );
    let cleared = alice
        .req_json(
            Method::PATCH,
            &path,
            Some(json!({ "expected_revision": 2, "ends_on": null, "prefix": "" })),
            StatusCode::OK,
        )
        .await?;
    assert!(cleared["ends_on"].is_null(), "{cleared}");
    assert_eq!(
        (&cleared["prefix"], &cleared["title"]),
        (&json!(""), &json!("front.png"))
    );
    // Other words to find it by make no version and no new revision.
    let words = json!({ "expected_revision": 3, "search_aliases": [" Reisepass ", "id card"] });
    bob.req_status(
        Method::PATCH,
        &path,
        Some(words.clone()),
        StatusCode::FORBIDDEN,
    )
    .await?;
    let found = alice
        .req_json(Method::PATCH, &path, Some(words), StatusCode::OK)
        .await?;
    assert_eq!(
        (
            &found["search_aliases"],
            &found["revision"],
            &found["version"]
        ),
        (
            &json!(["id card", "reisepass"]),
            &cleared["revision"],
            &cleared["version"]
        )
    );
    // Who can read the file finds it by them.
    let list = bob.get_json("/api/content/records?query=reisepass").await?;
    assert_eq!(list["records"][0]["id"], json!(file), "{list}");
    let history = alice.get_json(&format!("{path}/versions")).await?;
    let versions = json_arr(&history, "versions")?;
    let of = |version: &Value| (version["tags"].clone(), version["ends_on"].is_string());
    let kept: Vec<_> = versions.iter().map(of).collect();
    let passport = json!(["passport"]);
    assert_eq!(
        kept,
        [
            (passport.clone(), false),
            (passport, true),
            (json!([]), false)
        ]
    );
    assert_eq!(versions[0]["changed_fields"], json!(["prefix", "ends_on"]));
    assert_eq!(bob.get_json(&path).await?["title"], "front.png");
    Ok(())
}

/// Everybody sees what was current when they got access, and what came later.
pub async fn versions(env: &TestServer) -> Result<()> {
    let pre_share_secret_draft = "PRIVATE_PRE_SHARE_V1_DRAFT_DO_NOT_LEAK";
    let alice_jwt = env.alice_jwt()?;
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    let created = env
        .tool_ok(
            &alice_jwt,
            "save_record",
            json!({
                "title": "Roadmap", "text": format!("Draft: {pre_share_secret_draft}"), "tags": ["draft"],
                "ends_on": "2028-06-15", "reason": "Initial private draft"
            }),
        )
        .await?;
    let ver_document_id: RecordUuid = json_str(&created, "id")?.parse()?;
    let save = async |revision: i32, body: &str| {
        let save = json!({
            "id": ver_document_id, "expected_revision": revision, "text": body, "tags": ["plan"],
            "clear_fields": ["ends_on"], "reason": "test"
        });
        env.tool_ok(&alice_jwt, "save_record", save).await
    };
    save(1, "Version 2 cleaned up for sharing with Bob.").await?;
    share(&alice, ver_document_id, &env.bob_role, "write").await?;
    save(2, "Version 3 post-share revision.").await?;

    let alice_vers_txt = alice
        .get_status(
            &format!("/api/content/records/{ver_document_id}/versions"),
            StatusCode::OK,
        )
        .await?
        .text()
        .await?;
    assert!(!alice_vers_txt.contains("changed_from"));
    let alice_vers: Value = serde_json::from_str(&alice_vers_txt)?;
    assert_eq!(alice_vers["current_version"], 3);
    assert_eq!(alice_vers["hidden_earlier_versions"], false);
    assert_eq!(json_arr(&alice_vers, "versions")?.len(), 3);
    assert!(alice_vers["versions"][0].get("body").is_none());
    assert!(
        alice_vers["versions"][0]["body_chars"]
            .as_i64()
            .context("body_chars")?
            > 0
    );

    // Bob (shared at v2) gets hidden_earlier_versions=true and uniform 404 on v1
    let bob_vers_txt = bob
        .get_status(
            &format!("/api/content/records/{ver_document_id}/versions"),
            StatusCode::OK,
        )
        .await?
        .text()
        .await?;
    assert!(
        !bob_vers_txt.contains(pre_share_secret_draft),
        "pre-share draft text MUST NEVER leak to Bob"
    );
    let bob_vers: Value = serde_json::from_str(&bob_vers_txt)?;
    assert_eq!(bob_vers["current_version"], 3);
    assert_eq!(bob_vers["hidden_earlier_versions"], true);
    assert!(
        !json_arr(&bob_vers, "versions")?
            .iter()
            .any(|v| v["version"] == 1),
        "v1 must be hidden from Bob because Bob got access later"
    );

    let bob_v1_body: Value = bob
        .get_status(
            &format!("/api/content/records/{ver_document_id}?version=1"),
            StatusCode::NOT_FOUND,
        )
        .await?
        .json()
        .await?;
    let bob_missing_ver_body: Value = bob
        .get_status(
            &format!("/api/content/records/{}?version=1", Uuid::now_v7()),
            StatusCode::NOT_FOUND,
        )
        .await?
        .json()
        .await?;
    assert_eq!(
        bob_v1_body, bob_missing_ver_body,
        "hidden pre-share version 404 must be uniform with missing document 404"
    );

    let bob_v3_txt = bob
        .get_status(
            &format!("/api/content/records/{ver_document_id}?version=3"),
            StatusCode::OK,
        )
        .await?
        .text()
        .await?;
    let bob_v3: Value = serde_json::from_str(&bob_v3_txt)?;
    assert_eq!(bob_v3["version"], 3);
    assert_eq!(bob_v3["change"]["change_reason"], "test");
    assert!(json_str(&bob_v3, "text")?.contains("Version 3 post-share revision"));

    // Going back adds a version. Bob can go back only to what he can see.
    let restore =
        |version: i32| format!("/api/content/records/{ver_document_id}/versions/{version}/restore");
    let at = |revision: i32| json!({ "expected_revision": revision });
    bob.post_status(&restore(1), at(3), StatusCode::NOT_FOUND)
        .await?;
    bob.post_status(&restore(3), at(3), StatusCode::NOT_FOUND)
        .await?;
    let stale = bob
        .req_json(Method::POST, &restore(2), Some(at(2)), StatusCode::CONFLICT)
        .await?;
    assert_eq!(stale["code"], "version_conflict");
    let restored = bob.post_json(&restore(2), at(3), StatusCode::OK).await?;
    assert_eq!(
        (&restored["revision"], &restored["changed"]),
        (&json!(4), &json!(true))
    );
    let same = bob.post_json(&restore(2), at(4), StatusCode::OK).await?;
    assert_eq!(
        (&same["revision"], &same["changed"]),
        (&json!(4), &json!(false))
    );
    alice.post_json(&restore(1), at(4), StatusCode::OK).await?;
    let path = format!("/api/content/records/{ver_document_id}");
    let shown = alice.get_json(&path).await?;
    assert_eq!(shown["version"], 5);
    assert!(json_str(&shown, "text")?.contains(pre_share_secret_draft));
    assert_eq!(shown["tags"], json!(["draft"]));
    assert!(json_str(&shown, "ends_on")?.starts_with("2028-06-15"));

    // Numbers can have gaps since the upgrade. That hides nothing from the owner.
    let moved = env
        .add_document(env.alice_id, &env.alice_space, "Moved once", false)
        .await?;
    sqlx::query(
        "UPDATE context.record_versions SET version = 3, created_at = now() WHERE record_id = $1",
    )
    .bind(moved.as_uuid())
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let path = format!("/api/content/records/{moved}/versions");
    assert_eq!(
        alice.get_json(&path).await?["hidden_earlier_versions"],
        false
    );

    // Each opened version of a sensitive record is logged.
    let path = format!("/api/content/records/{ver_document_id}");
    alice
        .set_sensitive(&ver_document_id.to_string(), true)
        .await?;
    bob.get_status(&format!("{path}?version=2"), StatusCode::OK)
        .await?;
    let reads = alice.get_json(&format!("{path}/reads")).await?;
    assert_eq!(reads[0]["person"], env.bob_role, "{reads}");
    Ok(())
}

fn at_revision(shown: &Value) -> Value {
    json!({ "expected_revision": shown["revision"] })
}

/// Going back to a version brings back all that it holds, for people who can see that version.
pub async fn versions_of_a_file(env: &TestServer) -> Result<()> {
    let (alice, bob, kid) = tokio::try_join!(env.alice_web(), env.bob_web(), env.kid_web())?;
    let file = add_file(env, "lease.png", "image/png", false).await?;
    let signed = add_file(env, "signed.pdf", "application/pdf", false).await?;
    share(&alice, file, &env.kid_role, "read").await?;
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    sqlx::query(
        "SELECT context.replace_file($1, 1, v.mime_type, v.checksum, p_title => 'lease.pdf')
         FROM context.record_versions v WHERE v.record_id = $2",
    )
    .bind(file.as_uuid())
    .bind(signed.as_uuid())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    share(&alice, file, &env.bob_role, "write").await?;
    let path = format!("/api/content/records/{file}");
    let content = async |client: &WebClient<'_>, version: i32, status: StatusCode| {
        let path = format!("/api/content/files/{file}?version={version}");
        anyhow::Ok(client.get_status(&path, status).await?.bytes().await?)
    };

    // Bob got access after the replacement, Kid before it.
    let history = bob.get_json(&format!("{path}/versions")).await?;
    assert_eq!(history["hidden_earlier_versions"], true);
    assert_eq!(json_arr(&history, "versions")?.len(), 1);
    content(&bob, 1, StatusCode::NOT_FOUND).await?;
    assert_eq!(content(&kid, 1, StatusCode::OK).await?, "lease.png");
    let restore = format!("{path}/versions/1/restore");
    let at = |revision: i32| json!({ "expected_revision": revision });
    bob.post_status(&restore, at(2), StatusCode::NOT_FOUND)
        .await?;
    kid.post_status(&restore, at(2), StatusCode::FORBIDDEN)
        .await?;

    // Each version has its own tags and dates.
    let jwt = env.alice_jwt()?;
    let tags =
        json!({ "expected_revision": 2, "tags": ["home"], "ends_on": "2030-01-01T00:00:00Z" });
    alice
        .req_status(Method::PATCH, &path, Some(tags), StatusCode::OK)
        .await?;
    let get = json!({ "id": file, "version": 1 });
    let old = env.tool_ok(&jwt, "get_record", get.clone()).await?;
    let first = |shown: &Value| {
        assert_eq!(shown["title"], "lease.png", "{shown}");
        assert_eq!(shown["version"], 1, "{shown}");
        assert_eq!(shown["tags"], json!([]), "{shown}");
        assert!(shown["ends_on"].is_null(), "{shown}");
    };
    first(&old);
    let changed_at = old["updated_at"].clone();
    let sensitive = file.to_string();
    alice.set_sensitive(&sensitive, true).await?;
    let ask = json!({ "read_ids": [file], "reason": "test" });
    let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    let approved = env.tool_ok(&jwt, "get_record", get).await?;
    first(&approved);
    assert_eq!(approved["updated_at"], changed_at, "{approved}");
    alice.set_sensitive(&sensitive, false).await?;

    let revision = &alice.get_json(&path).await?["revision"];
    let edit = json!({ "expected_revision": revision, "title": "flat.pdf", "text": "The flat" });
    alice
        .req_status(Method::PATCH, &path, Some(edit), StatusCode::OK)
        .await?;
    let edited = alice.get_json(&path).await?;
    let edited = json!({ "expected_revision": edited["revision"] });
    alice.post_json(&restore, edited, StatusCode::OK).await?;
    let shown = bob.get_json(&path).await?;
    assert_eq!(
        (&shown["title"], &shown["text"]),
        (&json!("lease.png"), &json!(""))
    );
    assert_eq!((&shown["version"], &shown["tags"]), (&json!(5), &json!([])));
    assert!(shown["ends_on"].is_null(), "{shown}");
    assert_eq!(shown["contents"]["mime_type"], "image/png");
    assert_eq!(content(&bob, 5, StatusCode::OK).await?, "lease.png");

    // Bob can go back to the version before, which has the tags again.
    let restore = format!("{path}/versions/4/restore");
    bob.post_json(&restore, at_revision(&shown), StatusCode::OK)
        .await?;
    let shown = alice.get_json(&path).await?;
    assert_eq!(
        (&shown["title"], &shown["text"], &shown["tags"]),
        (&json!("flat.pdf"), &json!("The flat"), &json!(["home"]))
    );
    assert!(shown["ends_on"].is_string(), "{shown}");
    assert_eq!(content(&kid, 6, StatusCode::OK).await?, "signed.pdf");

    // A version from before the upgrade does not know its tags and dates, so the file keeps its own.
    sqlx::query(
        "UPDATE context.record_versions SET tags = NULL, starts_on = NULL, ends_on = NULL
         WHERE record_id = $1 AND version = 1",
    )
    .bind(file.into_uuid())
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let history = alice.get_json(&format!("{path}/versions")).await?;
    let oldest = json_arr(&history, "versions")?
        .last()
        .context("version 1")?;
    assert!(oldest["tags"].is_null(), "{oldest}");
    let opened = alice.get_json(&format!("{path}?version=1")).await?;
    assert_eq!(
        (&opened["title"], &opened["tags"]),
        (&json!("lease.png"), &json!(["home"]))
    );
    assert_eq!(opened["ends_on"], shown["ends_on"], "{opened}");
    assert_eq!(opened["days_left"], shown["days_left"], "{opened}");
    assert!(opened["days_left"].is_i64(), "{opened}");
    let restore = format!("{path}/versions/1/restore");
    alice
        .post_json(&restore, at_revision(&shown), StatusCode::OK)
        .await?;
    let shown = alice.get_json(&path).await?;
    assert_eq!(
        (&shown["title"], &shown["tags"]),
        (&json!("lease.png"), &json!(["home"]))
    );
    assert!(shown["ends_on"].is_string(), "{shown}");
    Ok(())
}

async fn verify_console_edits(
    env: &TestServer,
    owner: &WebClient<'_>,
    reader: &WebClient<'_>,
    id: Uuid,
    archived: Uuid,
) -> Result<()> {
    let path = format!("/api/content/records/{id}");
    let before = owner.get_json(&path).await?;
    let version = before["version"].as_i64().context("missing version")?;
    let patch = |value| owner.api(Method::PATCH, &path, Some(value));

    // A failed guard must win even when the body would fail JSON extraction.
    for (origin, token) in [
        (env.base_url.as_str(), "invalid"),
        ("https://other.example.com", owner.csrf.as_str()),
    ] {
        let forbidden = env
            .http
            .patch(env.url(&path))
            .header(header::COOKIE, &owner.cookie)
            .header(header::ORIGIN, origin)
            .header("x-csrf-token", token)
            .header(header::CONTENT_TYPE, "application/json")
            .body("{")
            .send()
            .await?;
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        assert_no_store_headers(&forbidden)?;
    }

    for (client, target, status, code) in [
        (owner, Uuid::now_v7(), StatusCode::NOT_FOUND, "not_found"),
        (reader, id, StatusCode::FORBIDDEN, "write_access_denied"),
        (owner, archived, StatusCode::CONFLICT, "record_archived"),
    ] {
        let response = client
            .req_status(
                Method::PATCH,
                &format!("/api/content/records/{target}"),
                Some(json!({"expected_revision":1,"title":"Rejected edit"})),
                status,
            )
            .await?;
        assert_no_store_headers(&response)?;
        let error: Value = response.json().await?;
        assert_eq!(error["code"], code);
        assert_eq!(error["error"]["code"], code);
    }

    for wrong in [
        json!({"expected_revision":version,"title":"  "}),
        json!({"expected_revision":0,"title":"New"}),
    ] {
        let invalid = patch(wrong).await?;
        assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
    let body = "x".repeat(90 * 1024);
    let edit = |title| patch(json!({"expected_revision":version,"title":title,"text":body}));
    let (first, second) = tokio::try_join!(edit("First edit"), edit("Second edit"))?;
    let (success, conflict, title) = if first.status() == StatusCode::OK {
        (first, second, "First edit")
    } else {
        (second, first, "Second edit")
    };
    assert_eq!(success.status(), StatusCode::OK);
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    assert_no_store_headers(&success)?;
    assert_no_store_headers(&conflict)?;
    let saved: Value = success.json().await?;
    assert_eq!(saved["version"], version + 1);
    assert_eq!(saved["title"], title);
    assert_eq!(saved["text"], body);
    assert_eq!(saved["tags"], before["tags"]);
    let stale: Value = conflict.json().await?;
    assert_eq!(stale["code"], "version_conflict");
    assert_eq!(stale["error"]["code"], "version_conflict");
    assert!(json_str(&stale["error"], "message")?.contains("Reload and try again."));
    let details = &stale["error"]["details"];
    assert_eq!(details["expected_revision"], version);
    assert_eq!(details["current_revision"], version + 1);
    assert!(details["updated_by"].is_string());
    assert!(details["updated_at"].is_string());
    Box::pin(verify_successive_edits(env, owner, &path, version + 1)).await
}

/// Force the next writer to commit before the first handler could reload the
/// document in a separate transaction. Session checks use the normal pool.
async fn verify_successive_edits(
    env: &TestServer,
    owner: &WebClient<'_>,
    path: &str,
    version: i64,
) -> Result<()> {
    use myctx_database::db::DbPools;
    use myctx_server::{ServerComponents, build_app};
    use myctx_transfers::{FileStore, FileTransfers};
    use sqlx::postgres::PgPoolOptions;
    use tokio::sync::{Notify, Semaphore};

    let committed = Arc::new(Notify::new());
    let resume = Arc::new(Semaphore::new(0));
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .after_release({
            let committed = committed.clone();
            let resume = resume.clone();
            move |_, _| {
                let committed = committed.clone();
                let resume = resume.clone();
                Box::pin(async move {
                    committed.notify_one();
                    // Keep the sole connection unavailable until the second edit finishes.
                    let _permit = resume.acquire().await;
                    Ok(true)
                })
            }
        })
        .connect_lazy(&env.proxy_url)?;
    let pools = DbPools::from_pools(
        pool.clone(),
        pool,
        std::time::Duration::from_secs(5),
        std::time::Duration::from_secs(30),
    );
    let database = Database::new(
        pools.clone(),
        env.keys.clone(),
        env.config.server.trash_days,
    );
    let app = build_app(ServerComponents {
        config: env.config.clone(),
        database: database.clone(),
        pools: pools.clone(),
        keys: env.keys.clone(),
        oauth: env.oauth.clone(),
        transfers: Arc::new(FileTransfers::new(
            env.transfers.options().clone(),
            database,
            pools,
            env.keys.clone(),
            FileStore::new(env.blobs.clone()),
        )),
        connected_accounts: None,
    })?;
    let first = app.oneshot(
        http::Request::patch(path)
            .header(header::ORIGIN, &env.base_url)
            .header(header::COOKIE, &owner.cookie)
            .header("x-csrf-token", &owner.csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"expected_revision":version,"title":"First committed","text":"A"})
                    .to_string(),
            ))?,
    );
    let second = async {
        committed.notified().await;
        let saved = owner
            .req_json(
                Method::PATCH,
                path,
                Some(json!({"expected_revision":version+1,"title":"Next committed","text":"B"})),
                StatusCode::OK,
            )
            .await;
        resume.add_permits(1);
        saved
    };
    let (first, second) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(first, second)
    })
    .await?;
    let response = first?;
    assert_eq!(response.status(), StatusCode::OK);
    let saved: Value = serde_json::from_slice(&to_bytes(response.into_body(), 1024 * 1024).await?)?;
    let latest = second?;
    assert_eq!(saved["version"], version + 1);
    assert_eq!(saved["title"], "First committed");
    assert_eq!(saved["text"], "A");
    assert_eq!(latest["version"], version + 2);
    assert_eq!(latest["title"], "Next committed");
    assert_eq!(latest["text"], "B");
    Ok(())
}
