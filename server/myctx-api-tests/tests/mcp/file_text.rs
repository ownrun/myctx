//! Assistants read the text of files, page by page.
use anyhow::{Context, Result};
use http::{StatusCode, header};
use myctx_test_support::fixtures::{
    NewFile, StoredBlob, TestServer, header_str, json_arr, json_str,
};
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
        env.tool_ok(&jwt, "get_record", args).await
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
    // It takes the start without a question, and makes a link for programs only if somebody asks for it.
    let plain = env
        .tool_ok(&jwt, "get_record", json!({ "id": file }))
        .await?;
    assert_eq!(plain["text_of"], "contents");
    assert_eq!(plain["next_text_offset"], 12_000);
    ["download_url", "raw_download_header"]
        .into_iter()
        .for_each(|key| assert!(plain.get(key).is_none(), "{key} in {plain}"));
    let links: i64 = sqlx::query_scalar("SELECT count(*) FROM mcp.file_links")
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(links, 0);
    // A page that stops exactly at the end is the last one.
    let last = json!({
        "id": file, "text_offset": long.chars().count() - 200, "max_text_chars": 200
    });
    let last = env.tool_ok(&jwt, "get_record", last).await?;
    assert_eq!(json_str(&last, "text")?.chars().count(), 200);
    assert!(last.get("next_text_offset").is_none(), "{last}");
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
    let old = env.tool_ok(&jwt, "get_record", old).await?;
    assert_eq!(old["text_total_chars"], long.chars().count());

    let scan = add(env, "scan.pdf", "application/pdf", b"%PDF-1.4").await?;
    let binary = add(env, "binary.txt", "text/plain", b"a\0b").await?;
    let large = add(env, "large.txt", "text/plain", &vec![b'a'; 3 << 20]).await?;
    for (file, reason) in [(scan, "no_text"), (binary, "no_text"), (large, "too_large")] {
        let read = read(file, 0).await?;
        assert_eq!(read["text_skipped_reason"], reason, "{read}");
        assert_eq!(read["next_step"].is_string(), reason == "no_text", "{read}");
        assert_eq!(read["text_of"], "description", "{read}");
        // The description does not come in place of the contents that somebody asked for.
        let contents = json!({ "id": file, "text_of": "contents" });
        let contents = env.tool_ok(&jwt, "get_record", contents).await?;
        assert_eq!(contents["text_skipped_reason"], reason, "{contents}");
        assert!(contents.get("text").is_none(), "{contents}");
        assert_eq!(contents["contents"]["description"], "", "{contents}");
    }
    // The rest of the record still opens if the store lost the contents.
    let lost = add(env, "lost.txt", "text/plain", b"Lost note").await?;
    let picture = add(env, "lost.png", "image/png", b"Lost picture").await?;
    for bytes in [&b"Lost note"[..], b"Lost picture"] {
        let stored = env.blobs.put(Box::pin(bytes), 100).await?;
        assert!(env.blobs.delete(&stored.blob_ref).await?);
    }
    let shown = read(lost, 0).await?;
    assert_eq!(shown["title"], "lost.txt", "{shown}");
    assert_eq!(shown["text_skipped_reason"], "unreadable", "{shown}");
    assert_eq!(shown["text_of"], "description", "{shown}");
    assert!(shown.get("next_step").is_none(), "{shown}");
    let shown = json!({ "id": picture, "file_as": "image" });
    let (_, shown, raw) = env.call_tool(&jwt, "get_record", shown).await?;
    assert_eq!(json_arr(&raw, "content")?.len(), 1, "{raw}");
    assert_eq!(shown["title"], "lost.png", "{shown}");
    assert_eq!(shown["image_skipped_reason"], "unreadable", "{shown}");
    let text = format!("/api/content/records/{lost}?text_of=contents");
    let text = alice.get(&text).await?;
    assert_eq!(text.status(), StatusCode::SERVICE_UNAVAILABLE);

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
    let whole = read(scan, 0).await?;
    assert_eq!(whole["text"], says);
    assert_eq!(whole["text_of"], "description");
    assert!(whole.get("next_step").is_none(), "{whole}");
    // `file_as` cannot open what is only in another system.
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    let elsewhere: uuid::Uuid = sqlx::query_scalar(
        "SELECT context.add_record('file', $1, 'archive.pdf', p_mime => 'application/pdf', p_uri => 'paperless:doc/7')",
    )
    .bind(&env.alice_space)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    let elsewhere = json!({ "id": elsewhere });
    let elsewhere = env.tool_ok(&jwt, "get_record", elsewhere).await?;
    assert_eq!(elsewhere["text_skipped_reason"], "no_text", "{elsewhere}");
    assert!(elsewhere.get("next_step").is_none(), "{elsewhere}");
    // It would save over the description if it did that for the version without one.
    let first = json!({ "id": scan, "version": 1 });
    let first = env.tool_ok(&jwt, "get_record", first).await?;
    assert_eq!(first["text"], "");
    assert_eq!(first["text_skipped_reason"], "no_text");
    assert!(first.get("next_step").is_none(), "{first}");
    let contents = json!({ "id": scan, "text_of": "contents" });
    let contents = env.tool_ok(&jwt, "get_record", contents).await?;
    assert_eq!(contents["text_skipped_reason"], "no_text", "{contents}");
    assert!(contents.get("text").is_none(), "{contents}");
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
    let both = read(scan, 0).await?;
    assert_eq!(both["text"], "First page\n\nSecond page");
    assert_eq!(both["text_of"], "contents");
    assert_eq!(both["contents"]["description_truncated"], true, "{both}");
    let described = json!({ "id": scan, "text_of": "description", "text_offset": 9 });
    let described = env.tool_ok(&jwt, "get_record", described).await?;
    assert_eq!(described["text"], says[9..]);
    assert_eq!(described["text_of"], "description");
    assert_eq!(described["text_total_chars"], says.chars().count());
    assert!(described.get("text_skipped_reason").is_none());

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
        "get_record",
        json!({ "id": scan }),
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
    assert!(withheld.get("contents").is_none(), "{withheld}");
    let ask = json!({ "read_ids": [scan], "reason": "test" });
    let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    assert_eq!(read(scan, 0).await?["text"], "First page\n\nSecond page");
    Ok(())
}

/// A file from before files had an ID of their own has the ID of its first version. That version opens with its own name,
/// type and texts, also with a link and with an approval.
pub async fn first_version_of_an_old_file(env: &TestServer) -> Result<()> {
    old_file(env, "Old plan", false).await?;
    old_file(env, "Old plan in the database", true).await
}

async fn old_file(env: &TestServer, text: &'static str, in_database: bool) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let id = RecordUuid::now_v7();
    let stored = env.blobs.put(Box::pin(text.as_bytes()), 100).await?;
    let blob = StoredBlob::from(&stored);
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    if in_database {
        myctx_schema_tests::store_blob(&env.ephemeral_admin_pool, text).await?;
    } else {
        sqlx::query("SELECT context.add_blob($1, $2, $3)")
            .bind(blob.checksum)
            .bind(i64::try_from(blob.size_bytes)?)
            .bind(blob.uri)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query(
        "SELECT context.add_record('file', $1, 'old.txt', 'Old note', p_mime => 'text/plain',
                                   p_checksum => $2, p_id => $3, p_version => $3)",
    )
    .bind(&env.alice_space)
    .bind(blob.checksum)
    .bind(id.as_uuid())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    // The link has the version that the assistant named, also while it is the current one.
    let page = format!("/f/{id}?version=1");
    let named = json!({ "id": id, "version": 1, "file_as": "download" });
    let named = env.tool_ok(&jwt, "get_record", named).await?;
    assert_eq!(named["download_url"], env.url(&page));
    let newer = json!({
        "replace_file_id": id, "expected_revision": 1, "filename": "plan.json",
        "content_text": "{\"plan\": \"new\"}", "reason": "test"
    });
    let newer = env.tool_ok(&jwt, "upload_file", newer).await?;
    let rename = json!({
        "id": id, "expected_revision": newer["revision"], "title": "plan.json", "body": "New note",
        "reason": "test"
    });
    env.tool_ok(&jwt, "save_record", rename).await?;

    for sensitive in [false, true] {
        if sensitive {
            alice.set_sensitive(&id.to_string(), true).await?;
            let ask = json!({ "read_ids": [id], "reason": "test" });
            let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
            alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
        }
        let old = json!({ "id": id, "version": 1, "file_as": "download" });
        let old = env.tool_ok(&jwt, "get_record", old).await?;
        assert_eq!(old["title"], "old.txt", "{old}");
        assert_eq!(old["version"], 1);
        assert_eq!(old["text"], text, "{old}");
        assert_eq!(old["contents"]["mime_type"], "text/plain");
        assert_eq!(old["contents"]["size_bytes"], text.len());
        assert_eq!(old["contents"]["description"], "Old note");
        assert_eq!(old["download_url"], env.url(&page));
        let program = env.download_version(&jwt, id.into_uuid(), Some(1)).await?;
        assert_eq!(program.text().await?, text);
        let old = json!({ "id": id, "version": 1, "text_of": "description" });
        let old = env.tool_ok(&jwt, "get_record", old).await?;
        assert_eq!(old["text"], "Old note", "{old}");
        let old = format!("/api/content/records/{id}?version=1&text_of=contents");
        assert_eq!(alice.get_json(&old).await?["text"], text);
        let opened = alice.get_status(&page, StatusCode::FOUND).await?;
        let opened = header_str(&opened, &header::LOCATION)?.to_string();
        let opened = alice.get_status(&opened, StatusCode::OK).await?;
        assert_eq!(opened.text().await?, text);
    }
    let signed_out = env.get(&page).await?;
    assert_eq!(
        header_str(&signed_out, &header::LOCATION)?,
        format!("/login?return_to={page}")
    );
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
    assert_eq!(shown["text"], "# Badger", "{shown}");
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
    // A document has only one text, so `text_of` changes nothing.
    let shown = json!({ "id": document, "text_of": "contents" });
    let shown = env.tool_ok(&jwt, "get_record", shown).await?;
    assert_eq!(shown["text"], "Badger folder", "{shown}");
    assert!(shown.get("contents").is_none(), "{shown}");
    assert!(shown.get("text_of").is_none(), "{shown}");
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
