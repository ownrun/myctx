//! Assistants read the text of files, page by page.
use anyhow::{Context, Result};
use http::StatusCode;
use myctx_test_support::fixtures::{NewFile, TestServer, json_arr, json_str};
use myctx_types::{ApprovalTime, RecordUuid};
use serde_json::{Value, json};

async fn add(env: &TestServer, name: &str, mime_type: &str, bytes: &[u8]) -> Result<RecordUuid> {
    let file = NewFile {
        space: &env.alice_space,
        filename: name,
        mime_type,
        sensitive: false,
        attach_to: None,
    };
    env.add_file(env.alice_id, file, bytes).await
}

pub async fn text_of_files(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let read = async |id: RecordUuid, offset: usize| {
        let args = json!({ "id": id, "text_offset": offset });
        env.tool_ok(&jwt, "get_file", args).await
    };

    // Positions count characters, not bytes.
    let long: String = "Фонарь 灯籠 lantern\n".repeat(1500);
    let file = add(env, "lanterns.txt", "text/plain", long.as_bytes()).await?;
    let mut found = String::new();
    let mut next = Some(0);
    let mut pages = 0;
    while let Some(offset) = next {
        let page = read(file, offset).await?;
        assert_eq!(page["text_offset"], offset);
        assert_eq!(page["text_total_chars"], long.chars().count());
        found.push_str(json_str(&page, "text")?);
        next = page["next_text_offset"]
            .as_u64()
            .map(usize::try_from)
            .transpose()?;
        pages += 1;
    }
    assert_eq!(found, long);
    assert!(pages > 1);
    let end = read(file, long.chars().count() + 5).await?;
    assert_eq!(end["text"], "");
    assert!(end.get("next_text_offset").is_none(), "{end}");
    let plain = env.tool_ok(&jwt, "get_file", json!({ "id": file })).await?;
    assert!(plain.get("text").is_none(), "{plain}");
    let console = env.url(&format!("/?file={file}"));
    assert_eq!(plain["console_url"], console);

    // An earlier version keeps its own text.
    let newer = json!({
        "replace_file_id": file, "expected_revision": 1, "filename": "lanterns.txt",
        "content_text": "One lantern", "reason": "test"
    });
    env.tool_ok(&jwt, "upload_file", newer).await?;
    assert_eq!(read(file, 0).await?["text"], "One lantern");
    let old = json!({ "id": file, "version": 1, "text_offset": 0 });
    let old = env.tool_ok(&jwt, "get_file", old).await?;
    assert_eq!(old["text_total_chars"], long.chars().count());

    let scan = add(env, "scan.pdf", "application/pdf", b"%PDF-1.4").await?;
    let binary = add(env, "binary.txt", "text/plain", b"a\0b").await?;
    let large = add(env, "large.txt", "text/plain", &vec![b'a'; 3 << 20]).await?;
    for (file, reason) in [(scan, "no_text"), (binary, "no_text"), (large, "too_large")] {
        let read = read(file, 0).await?;
        assert_eq!(read["text_skipped_reason"], reason, "{read}");
        assert_eq!(read["next_step"].is_string(), reason == "no_text", "{read}");
        assert!(read.get("text").is_none(), "{read}");
    }
    // The assistant can save what the scan says, of any length. Lists show only the start of it.
    let says = "Lease of the flat.\n".repeat(40);
    let describe = json!({ "id": scan, "expected_revision": 1, "body": says, "reason": "test" });
    env.tool_ok(&jwt, "save_record", describe).await?;
    let found = env
        .tool_ok(&jwt, "search_records", json!({ "query": "lease flat" }))
        .await?;
    let hit = &found["records"][0];
    assert_eq!(hit["id"], json!(scan), "{found}");
    let shown = json_str(hit, "snippet")?;
    assert!(
        shown.contains("**Lease**") && shown.len() < says.len(),
        "{hit}"
    );
    let whole = env.tool_ok(&jwt, "get_file", json!({ "id": scan })).await?;
    assert_eq!(whole["description"], says);
    let upload = json!({
        "filename": "ticket.pdf", "content_base64": "JVBERi0xLjQ=", "description": says, "reason": "test"
    });
    env.tool_ok(&jwt, "upload_file", upload).await?;
    // What Paperless read from a scan.
    for (page, text) in [(2, "Second page"), (1, "First page")] {
        sqlx::query(
            "INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
             SELECT id, record_id, 2, $2, $3 FROM context.record_versions
             WHERE record_id = $1 AND replaced_at IS NULL",
        )
        .bind(scan.as_uuid())
        .bind(page)
        .bind(text)
        .execute(&env.ephemeral_admin_pool)
        .await?;
    }
    assert_eq!(read(scan, 0).await?["text"], "First page\n\nSecond page");

    // A sensitive file gives nothing until the person approves, and one read is recorded.
    alice.set_sensitive(&file.to_string(), true).await?;
    let withheld = read(file, 0).await?;
    assert_eq!(withheld["needs_approval"], true);
    assert!(!withheld.to_string().contains("One lantern"), "{withheld}");
    assert!(withheld.get("text_total_chars").is_none(), "{withheld}");
    let ask = json!({ "read_ids": [file], "reason": "test" });
    let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    assert_eq!(read(file, 0).await?["text"], "One lantern");
    let reads = format!("/api/content/records/{file}/reads");
    let reads = alice.get_json(&reads).await?;
    assert_eq!(reads.as_array().map(Vec::len), Some(1), "{reads}");

    // An assistant that may only find files reads no text, and neither does Bob.
    env.tool_err(
        &env.bob_jwt()?,
        "get_file",
        json!({ "id": scan, "text_offset": 0 }),
        "NOT_FOUND",
    )
    .await?;
    let agents = alice.get_json("/api/agents").await?;
    let agent = format!("/api/agents/{}", json_str(&agents[0], "id")?);
    let limits = json!({
        "revision": 0, "selected": false, "level": "find", "records": [], "circles": []
    });
    alice.put_status(&agent, limits, StatusCode::OK).await?;
    let withheld = read(scan, 0).await?;
    assert_eq!(withheld["needs_approval"], true);
    assert!(!withheld.to_string().contains("First page"), "{withheld}");
    let withheld = env
        .tool_ok(&jwt, "get_record", json!({ "id": scan }))
        .await?;
    assert!(withheld.get("contents").is_none(), "{withheld}");
    let ask = json!({ "read_ids": [scan], "reason": "test" });
    let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    assert_eq!(read(scan, 0).await?["text"], "First page\n\nSecond page");
    Ok(())
}

/// What a file is, its versions, and the filters for loose and archived files.
pub async fn details_of_files(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let document = env
        .add_document(env.alice_id, &env.alice_space, "Badger folder", false)
        .await?;
    let loose = add(env, "badger-loose.txt", "text/plain", b"loose").await?;
    let archived = add(env, "badger-old.txt", "text/plain", b"old").await?;
    let attached = json!({
        "document_id": document, "filename": "badger-attached.txt", "content_text": "attached", "reason": "test"
    });
    let attached = env.tool_ok(&jwt, "upload_file", attached).await?;
    let archive = json!({ "ids": [archived], "action": "archive", "reason": "test" });
    env.tool_ok(&jwt, "manage_record", archive).await?;
    let names = async |filter: Value| -> Result<Vec<String>> {
        let found = env.tool_ok(&jwt, "search_records", filter).await?;
        json_arr(&found, "records")?
            .iter()
            .map(|file| Ok(json_str(file, "title")?.to_owned()))
            .collect()
    };
    for (filter, name) in [
        (json!({ "attached": false }), "badger-loose.txt"),
        (json!({ "attached": true }), "badger-attached.txt"),
        (json!({ "archived": "only" }), "badger-old.txt"),
        (
            json!({ "query": "badger", "archived": "only" }),
            "badger-old.txt",
        ),
        (
            json!({ "query": "badger", "attached": false }),
            "badger-loose.txt",
        ),
    ] {
        assert_eq!(names(filter.clone()).await?, [name], "{filter}");
    }
    let both = json!({ "attached": false, "document_id": document });
    env.tool_err(&jwt, "search_records", both, "INVALID_INPUT")
        .await?;
    // Files that are on a document are not among the recent records.
    let start = env.tool_ok(&jwt, "orient", json!({})).await?;
    let recent: Vec<_> = json_arr(&start, "recent_records")?
        .iter()
        .map(|record| (&record["title"], &record["kind"]))
        .collect();
    assert_eq!(
        recent,
        [
            (&json!("badger-loose.txt"), &json!("file")),
            (&json!("Badger folder"), &json!("document"))
        ]
    );

    let newer = json!({
        "replace_file_id": loose, "expected_revision": 1, "filename": "badger.md",
        "content_text": "# Badger", "reason": "test"
    });
    env.tool_ok(&jwt, "upload_file", newer).await?;
    let get = json!({ "id": loose, "include_versions": true });
    let shown = env.tool_ok(&jwt, "get_record", get).await?;
    assert_eq!(shown["contents"]["size_bytes"], 8, "{shown}");
    assert!(shown["contents"].get("description").is_none(), "{shown}");
    assert_eq!(shown["versions_has_more"], false);
    assert_eq!(shown["hidden_earlier_versions"], false);
    let sizes: Vec<_> = json_arr(&shown, "versions")?
        .iter()
        .map(|version| (&version["title"], &version["size_bytes"]))
        .collect();
    assert_eq!(
        sizes,
        [
            (&json!("badger-loose.txt"), &json!(8)),
            (&json!("badger-loose.txt"), &json!(5))
        ]
    );
    // A new name is a new version with the same contents.
    let rename = json!({ "id": loose, "expected_revision": shown["revision"], "title": "sett.md", "reason": "test" });
    env.tool_ok(&jwt, "save_record", rename).await?;
    let get = json!({ "id": loose, "include_versions": true });
    let shown = env.tool_ok(&jwt, "get_record", get).await?;
    assert_eq!(shown["versions"][0]["title"], "sett.md", "{shown}");
    assert_eq!(shown["versions"][1]["title"], "badger-loose.txt");
    assert_eq!(shown["versions"][0]["size_bytes"], 8);
    assert_eq!(json_arr(&shown, "versions")?.len(), 3);
    let old = json!({ "id": loose, "version": 1 });
    let old = env.tool_ok(&jwt, "get_record", old).await?;
    assert_eq!(old["contents"]["size_bytes"], 5, "{old}");
    let shown = env
        .tool_ok(&jwt, "get_record", json!({ "id": document }))
        .await?;
    assert!(shown.get("contents").is_none(), "{shown}");
    assert_eq!(shown["files"][0]["id"], attached["id"]);
    Ok(())
}

/// What is over stays in the list of what ends soon, except travel.
pub async fn overdue_travel(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let trip = json!({
        "title": "Lisbon", "body": "Flight", "tags": ["travel"], "ends_on": "2020-01-01", "reason": "test"
    });
    env.tool_ok(&jwt, "save_record", trip).await?;
    let policy = json!({
        "title": "Flight insurance", "body": "Flight", "ends_on": "2020-01-01", "reason": "test"
    });
    env.tool_ok(&jwt, "save_record", policy).await?;
    // The last day counts as a whole.
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    sqlx::query("SELECT context.add_record('document', $1, 'Passport', p_ends => now() + interval '30 days 12 hours')")
        .bind(&env.alice_space)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    for (args, expected) in [
        (
            json!({ "expiring_within_days": 30 }),
            vec!["Flight insurance", "Passport"],
        ),
        (
            json!({ "expiring_within_days": 30, "query": "flight" }),
            vec!["Flight insurance"],
        ),
    ] {
        let found = env.tool_ok(&jwt, "search_records", args).await?;
        let titles: Vec<_> = json_arr(&found, "records")?
            .iter()
            .map(|hit| &hit["title"])
            .collect();
        assert_eq!(titles, expected);
    }
    let start = env.tool_ok(&jwt, "orient", json!({})).await?;
    let known = start["known_users"].as_array().context("known_users")?;
    assert!(
        known.iter().any(|user| user["member"] == env.bob_role),
        "{start}"
    );
    Ok(())
}
