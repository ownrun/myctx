//! A file is a record of its own: where it goes, who may replace it, and what an approval opens.

use anyhow::{Context, Result};
use http::{Method, StatusCode, header};
use myctx_database::records::files::place::UploadPlace;
use myctx_database::{Caller, ErrorCode};
use myctx_test_database::enroll_embeddings;
use myctx_test_server::fixtures::{
    FULL_MCP_SCOPES, NewFile, TestServer, WebClient, build_multipart_body, count_disk_blobs,
    json_str, protect, shown,
};
use myctx_transfers::text::Extractor;
use myctx_transfers::{
    AllowedTypes, IncomingFile, TransferError, UploadName, UploadState, UploadToken,
};
use myctx_types::{
    ApprovalTime, EffectiveScopes, RecordPrefix, RecordText, RecordUuid, SpaceName, VersionUuid,
};
use reqwest::Response;
use serde_json::{Value, json};

use crate::shared::remove_unused_contents;

/// Upload in the console. `place` is the query.
async fn upload(web: &WebClient<'_>, place: &str, name: &str, text: &str) -> Result<Response> {
    upload_with(web, place, &[], name, text).await
}

async fn upload_with(
    web: &WebClient<'_>,
    place: &str,
    fields: &[(&str, &str)],
    name: &str,
    text: &str,
) -> Result<Response> {
    Ok(web
        .env
        .http
        .post(web.env.url(&format!("/api/content/files?{place}")))
        .header(header::COOKIE, &web.cookie)
        .header(header::ORIGIN, &web.env.base_url)
        .header("x-csrf-token", &web.csrf)
        .header(header::CONTENT_TYPE, "multipart/form-data; boundary=file")
        .body(build_multipart_body(
            "file",
            fields,
            Some(("file", name, "text/plain", text.as_bytes())),
        ))
        .send()
        .await?)
}

async fn created(response: Response) -> Result<Value> {
    let status = response.status();
    let body: Value = response.json().await?;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    Ok(body)
}

/// Send the bytes to an upload link, as a program does.
async fn put(env: &TestServer, link: &Value, name: &str, text: &str) -> Result<Response> {
    Ok(env
        .http
        .put(json_str(link, "raw_upload_url")?)
        .header("x-filename", name)
        .body(text.to_owned())
        .send()
        .await?)
}

/// The text of a file or of one of its versions, or the status if it does not open.
async fn text_of(web: &WebClient<'_>, path: &str) -> Result<Result<String, StatusCode>> {
    let response = web.get(&format!("/api/content/files/{path}")).await?;
    Ok(match response.status() {
        StatusCode::OK => Ok(response.text().await?),
        status => Err(status),
    })
}

async fn sensitive_file(env: &TestServer, name: &str, text: &str) -> Result<RecordUuid> {
    let file = NewFile {
        space: &env.alice_space,
        filename: name,
        mime_type: "text/plain",
        sensitive: true,
        attach_to: None,
    };
    env.add_file(env.alice_id, file, text.as_bytes()).await
}

async fn allow(web: &WebClient<'_>, jwt: &str, level: &str, file: RecordUuid) -> Result<()> {
    let ask = json!({ level: [file], "reason": "fill in a form" });
    let asked = web.env.tool_ok(jwt, "create_approval_link", ask).await?;
    web.answer(&asked, Some(ApprovalTime::TenMinutes)).await?;
    Ok(())
}

async fn end_approvals(web: &WebClient<'_>) -> Result<()> {
    let agents = web.get_json("/api/agents").await?;
    let agent = json_str(agents.get(0).context("no assistant")?, "id")?;
    web.delete_json(
        &format!("/api/agents/{agent}/approvals"),
        None,
        StatusCode::OK,
    )
    .await?;
    Ok(())
}

/// A file goes where the caller says, and to their own space otherwise. Attaching it shares nothing.
pub async fn new_files_have_a_place(env: &TestServer) -> Result<()> {
    let (jwt, bob_jwt) = (env.alice_jwt()?, env.bob_jwt()?);
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    let add = async |jwt: &str, place: Value| {
        let mut args = json!({"filename": "a.txt", "content_text": "a text", "reason": "test"});
        args.as_object_mut()
            .context("arguments")?
            .extend(place.as_object().context("place")?.clone());
        env.tool_ok(jwt, "upload_file", args).await
    };
    let alone = add(&jwt, json!({"prefix": "House/Lease"})).await?;
    assert_eq!(alone["space"], json!(env.alice_space));
    assert_eq!(alone["prefix"], "House/Lease");
    assert!(alone.get("document_id").is_none());
    let shared = add(&jwt, json!({"space": "family"})).await?;
    assert_eq!(shared["space"], "family");
    env.tool_ok(&bob_jwt, "get_record", json!({"id": shared["id"]}))
        .await?;

    // Without a space it stays private, also on a document that others see, and the answer says who misses it.
    let document = env
        .tool_ok(
            &jwt,
            "save_record",
            json!({"space": "family", "prefix": "Trips", "title": "Trip", "reason": "test"}),
        )
        .await?;
    let id = json_str(&document, "id")?;
    let ticket = add(&jwt, json!({"document_id": id})).await?;
    assert_eq!(ticket["space"], json!(env.alice_space));
    assert_eq!(ticket["prefix"], "");
    assert_eq!(ticket["document_id"], json!(id));
    assert!(ticket["cannot_see"].to_string().contains("family"));
    // A link knows nothing about sharing, so the assistant hears it when it makes the link.
    let family = json!({"members": [], "circles": ["family"]});
    let place = json!({"document_id": id, "reason": "test"});
    let link = env.tool_ok(&jwt, "create_upload_link", place).await?;
    assert_eq!(link["cannot_see"], family);
    let sent = created(put(env, &link, "d.txt", "d").await?).await?;
    assert!(sent["cannot_see"].is_null(), "{sent}");
    let place = json!({"document_id": id, "space": "family", "reason": "test"});
    let link = env.tool_ok(&jwt, "create_upload_link", place).await?;
    assert!(link.get("cannot_see").is_none(), "{link}");
    // Whoever opens the link learns where the file goes and who can open it there.
    let page = env.http.get(json_str(&link, "upload_url")?).send().await?;
    let page = page.text().await?;
    assert!(page.contains("Space: <strong>family</strong>"), "{page}");
    assert!(
        page.contains(&env.alice_role) && page.contains(&env.bob_role),
        "{page}"
    );
    assert!(!page.contains("Trip") && !page.contains("It is sensitive"));
    env.tool_err(
        &bob_jwt,
        "get_record",
        json!({"id": ticket["id"]}),
        "NOT_FOUND",
    )
    .await?;
    let seen = env
        .tool_ok(&bob_jwt, "get_record", json!({"id": id}))
        .await?;
    assert!(!seen.to_string().contains(json_str(&ticket, "id")?));
    let page = bob.get_json(&format!("/api/content/records/{id}")).await?;
    assert!(!page.to_string().contains(json_str(&ticket, "id")?));
    // In the space of the document it also gets its prefix.
    let beside = add(&jwt, json!({"document_id": id, "space": "family"})).await?;
    assert_eq!(beside["prefix"], "Trips");
    let web = created(upload(&alice, &format!("attach_to={id}"), "b.txt", "b").await?).await?;
    assert_eq!(web["space"], json!(env.alice_space));
    assert_eq!(web["cannot_see"], family);

    // In the console an empty prefix is a choice.
    let place = format!("attach_to={id}&space=family&prefix=");
    let web = created(upload(&alice, &place, "c.txt", "c").await?).await?;
    assert_eq!(web["space"], "family");
    assert_eq!(web["prefix"], "");
    assert!(web["cannot_see"].is_null(), "{web}");

    // A space that the caller cannot add to is refused before any bytes are stored.
    let before = count_disk_blobs(&env.blob_dir);
    let theirs = json!({"space": env.bob_role, "reason": "test"});
    env.tool_err(
        &jwt,
        "create_upload_link",
        theirs.clone(),
        "SPACE_ACCESS_DENIED",
    )
    .await?;
    let mut args = theirs;
    args["filename"] = json!("c.txt");
    args["content_text"] = json!("not stored");
    env.tool_err(&jwt, "upload_file", args, "SPACE_ACCESS_DENIED")
        .await?;
    let place = format!("space={}", env.bob_role);
    let refused = upload(&alice, &place, "c.txt", "not stored").await?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(count_disk_blobs(&env.blob_dir), before);

    // Nobody asks an assistant, so a file on a sensitive document is sensitive too. A person decides.
    let passport = env
        .add_document(env.alice_id, &env.alice_space, "Passport", true)
        .await?;
    let ask = json!({"edit_ids": [passport], "reason": "attach a scan"});
    let link = json!({"document_id": passport, "reason": "test"});
    env.tool_err(
        &jwt,
        "create_upload_link",
        link.clone(),
        "APPROVAL_REQUIRED",
    )
    .await?;
    let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
    alice.answer(&asked, Some(ApprovalTime::TenMinutes)).await?;
    let scan = add(&jwt, json!({"document_id": passport})).await?;
    assert_eq!(scan["sensitive"], true);
    let link = env.tool_ok(&jwt, "create_upload_link", link).await?;
    let scan = created(put(env, &link, "scan.txt", "a scan").await?).await?;
    let path = format!("/api/content/records/{}", json_str(&scan, "file_id")?);
    assert_eq!(alice.get_json(&path).await?["sensitive"], true);
    let link = json!({"sensitive": true, "reason": "test"});
    let link = env.tool_ok(&jwt, "create_upload_link", link).await?;
    let codes = created(put(env, &link, "codes.txt", "codes").await?).await?;
    let path = format!("/api/content/records/{}", json_str(&codes, "file_id")?);
    assert_eq!(alice.get_json(&path).await?["sensitive"], true);
    let place = format!("attach_to={passport}");
    let photo = created(upload(&alice, &place, "photo.txt", "a photo").await?).await?;
    let path = format!("/api/content/records/{}", json_str(&photo, "file_id")?);
    assert_eq!(alice.get_json(&path).await?["sensitive"], false);
    Ok(())
}

/// A new file has the same details as a new document, however it is uploaded. A new version keeps them.
pub async fn new_files_have_details(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let alice = env.alice_web().await?;
    let details = json!({
        "title": "Lease", "tags": ["Home", "rent", "home"], "starts_on": "2026-02-01",
        "ends_on": "2027-01-31", "search_aliases": ["Flat"]
    });
    let with = |more: Value| -> Result<Value> {
        let mut args = details.clone();
        args.as_object_mut()
            .context("arguments")?
            .extend(more.as_object().context("arguments")?.clone());
        Ok(args)
    };
    let text = "Two years\nwith Lee";
    let args = json!({
        "filename": "a.txt", "content_text": "a", "text": text, "reason": "test"
    });
    let direct = env.tool_ok(&jwt, "upload_file", with(args)?).await?;
    let args = json!({"text": text, "reason": "test"});
    let link = env.tool_ok(&jwt, "create_upload_link", with(args)?).await?;
    let linked = created(put(env, &link, "b.txt", "b").await?).await?;
    let mut given = with(json!({}))?;
    given["starts_on"] = json!("2026-02-01T00:00:00Z");
    given["ends_on"] = json!("2027-01-31T00:00:00Z");
    let given = given.to_string();
    let fields = [("description", text), ("details", given.as_str())];
    let console = created(upload_with(&alice, "", &fields, "c.txt", "c").await?).await?;
    let files = [&direct["id"], &linked["file_id"], &console["file_id"]];
    for id in files {
        let id = id.as_str().context("id")?;
        let shown = alice
            .get_json(&format!("/api/content/records/{id}?text_of=description"))
            .await?;
        assert_eq!(
            (&shown["title"], &shown["text"], &shown["tags"]),
            (&json!("Lease"), &json!(text), &json!(["home", "rent"]))
        );
        assert_eq!(shown["starts_on"], "2026-02-01T00:00:00Z", "{shown}");
        assert_eq!(shown["ends_on"], "2027-01-31T00:00:00Z", "{shown}");
        assert_eq!(shown["version"], 1, "{shown}");
    }
    let found = env.search_records(&jwt, json!({"query": "flat"})).await?;
    assert_eq!(
        found["records"].as_array().map(Vec::len),
        Some(3),
        "{found}"
    );

    // Everybody who finds a sensitive record could read its aliases. And a new version has no details of its own.
    let id = json_str(&console, "file_id")?;
    let before = count_disk_blobs(&env.blob_dir);
    for args in [
        json!({"sensitive": true, "search_aliases": ["Flat"]}),
        json!({"replace_file_id": id, "expected_revision": 1, "title": "Another"}),
        json!({"replace_file_id": id, "expected_revision": 1, "tags": ["x"]}),
        json!({"replace_file_id": id, "expected_revision": 1, "text": "Another"}),
        json!({"replace_file_id": id, "expected_revision": 1, "sensitive": false}),
        json!({"replace_file_id": id, "expected_revision": 0}),
        json!({"tags": ["bad\ntag"]}),
    ] {
        let mut args = args;
        args["reason"] = json!("test");
        env.tool_err(&jwt, "create_upload_link", args.clone(), "INVALID_INPUT")
            .await?;
        args["filename"] = json!("d.txt");
        args["content_text"] = json!("d");
        env.tool_err(&jwt, "upload_file", args, "INVALID_INPUT")
            .await?;
    }
    assert_eq!(count_disk_blobs(&env.blob_dir), before);
    let place = format!("replace_file_id={id}&expected_revision=1");
    for (place, details) in [
        (place.as_str(), r#"{"tags": ["x"]}"#),
        ("sensitive=true", r#"{"search_aliases": ["flat"]}"#),
        ("", r#"{"colour": "red"}"#),
        // It needs the revision that the person saw, and stays as sensitive as it is.
        (&format!("replace_file_id={id}"), "{}"),
        ("expected_revision=1", "{}"),
        (&format!("replace_file_id={id}&expected_revision=0"), "{}"),
        (&format!("{place}&sensitive=true"), "{}"),
    ] {
        let fields = [("details", details)];
        let refused = upload_with(&alice, place, &fields, "d.txt", "d").await?;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{place}");
    }

    // The same contents again change nothing.
    let same = created(upload(&alice, &place, "d.txt", "c").await?).await?;
    assert_eq!(same["version_id"], console["version_id"]);
    assert_eq!(
        (&same["version"], &same["revision"]),
        (&json!(1), &json!(1))
    );
    let other = created(upload(&alice, &place, "d.txt", "d").await?).await?;
    assert_eq!(other["version"], 2);
    let shown = alice
        .get_json(&format!("/api/content/records/{id}?text_of=description"))
        .await?;
    assert_eq!(
        (&shown["title"], &shown["text"], &shown["tags"]),
        (&json!("Lease"), &json!(text), &json!(["home", "rent"]))
    );
    Ok(())
}

/// A new version keeps the description of the file. Another one is refused before anything is saved, not dropped.
pub async fn a_new_version_takes_no_description(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let text = [("description", "Signed in May")];
    let first = created(upload_with(&alice, "", &text, "lease.txt", "unsigned").await?).await?;
    let id = json_str(&first, "file_id")?;
    // A blank text is none.
    let place =
        json!({"replace_file_id": id, "expected_revision": 1, "text": " ", "reason": "test"});
    let link = env.tool_ok(&jwt, "create_upload_link", place).await?;
    const PDF: &[u8] = b"%PDF-1.7 signed";
    let before = count_disk_blobs(&env.blob_dir);
    let refused = async |response: Response| {
        let (status, said) = (response.status(), response.text().await?);
        assert_eq!(status, StatusCode::BAD_REQUEST, "{said}");
        assert!(said.contains("keeps the description of the file"), "{said}");
        anyhow::Ok(())
    };
    // The field comes after the file, so the contents are stored already.
    let form = |description: &str| {
        let file = Some(("file", "signed.pdf", "application/pdf", PDF));
        let mut body = build_multipart_body("file", &[], file);
        body.truncate(body.len() - "--file--\r\n".len());
        body.extend(build_multipart_body(
            "file",
            &[("description", description)],
            None,
        ));
        body
    };
    let send = async |request: reqwest::RequestBuilder, description: &str| {
        let kind = "multipart/form-data; boundary=file";
        let request = request
            .header(header::ORIGIN, &env.base_url)
            .header(header::CONTENT_TYPE, kind);
        request.body(form(description)).send().await
    };
    let console = || {
        let url = format!("/api/content/files?replace_file_id={id}&expected_revision=1");
        let request = env.http.post(env.url(&url));
        request
            .header(header::COOKIE, &alice.cookie)
            .header("x-csrf-token", &alice.csrf)
    };
    let page = json_str(&link, "upload_url")?;
    refused(send(console(), "Another").await?).await?;
    refused(send(env.http.post(page), "Another").await?).await?;
    // This store names the contents by their hash, so only the clean-up knows that nobody else has them.
    remove_unused_contents(env).await?;
    assert_eq!(count_disk_blobs(&env.blob_dir), before);
    // A raw upload is refused before its first byte.
    let raw = env.http.put(json_str(&link, "raw_upload_url")?);
    let raw = raw
        .header("x-filename", "signed.pdf")
        .header("x-description", "Another");
    refused(raw.body(PDF).send().await?).await?;
    assert_eq!(count_disk_blobs(&env.blob_dir), before);

    // The link still works. The page sends an empty description.
    let saved = send(env.http.post(page), " ").await?;
    assert_eq!(saved.status(), StatusCode::OK);
    let shown = alice
        .get_json(&format!("/api/content/records/{id}?text_of=description"))
        .await?;
    assert_eq!(
        (&shown["version"], &shown["text"]),
        (&json!(2), &json!("Signed in May"))
    );

    // For an assistant a blank one is none either. It hears of another one before it asks the person for the file.
    let direct = |file: &str, revision: i32, text: &str| {
        json!({
            "replace_file_id": file, "expected_revision": revision, "filename": "signed.txt",
            "content_text": "by an assistant", "text": text, "reason": "test"
        })
    };
    env.tool_ok(&jwt, "upload_file", direct(id, 2, " ")).await?;
    let locked = sensitive_file(env, "scan.txt", "a blurred scan").await?;
    let locked = locked.to_string();
    let described = direct(&locked, 1, "Another");
    env.tool_err(&jwt, "upload_file", described, "INVALID_INPUT")
        .await?;
    let described = json!({
        "replace_file_id": locked, "expected_revision": 1, "text": "Another", "reason": "test"
    });
    env.tool_err(&jwt, "create_upload_link", described, "INVALID_INPUT")
        .await?;
    Ok(())
}

/// An assistant made an upload link for an ordinary document, and then the person marked the document as sensitive. The
/// file would be ordinary, so its readable description must not get into the database.
pub async fn a_document_becomes_sensitive(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let document = env
        .add_document(env.alice_id, &env.alice_space, "Passport", false)
        .await?;
    let place =
        json!({"document_id": document, "text": "The number is on page 2", "reason": "test"});
    let link = async || env.tool_ok(&jwt, "create_upload_link", place.clone()).await;
    let old = link().await?;
    alice.set_sensitive(&document.to_string(), true).await?;
    allow(&alice, &jwt, "edit_ids", document).await?;
    let before = count_disk_blobs(&env.blob_dir);
    let refused = put(env, &old, "scan.txt", "A1").await?;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    let refused = refused.text().await?;
    assert!(refused.contains("became sensitive"), "{refused}");
    assert_eq!(count_disk_blobs(&env.blob_dir), before);

    let new = created(put(env, &link().await?, "scan.txt", "A1").await?).await?;
    let id = json_str(&new, "file_id")?;
    let shown = alice
        .get_json(&format!("/api/content/records/{id}?text_of=description"))
        .await?;
    assert_eq!(
        (&shown["sensitive"], &shown["text"]),
        (&json!(true), &json!("The number is on page 2"))
    );
    let files: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT r.title, nullif(t.body, '') FROM context.records r JOIN context.record_texts t ON t.record_id = r.id
         WHERE r.kind = 'file'",
    )
    .fetch_all(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(files, [("scan.txt".to_owned(), None)]);
    Ok(())
}

/// People replace a file with write access, and see the versions since they got access.
pub async fn versions_of_a_file(env: &TestServer) -> Result<()> {
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    let kid = env.kid_web().await?;
    let first = created(upload(&alice, "prefix=House", "lease.txt", "unsigned").await?).await?;
    let id = json_str(&first, "file_id")?;
    let replace = |revision: i64| format!("replace_file_id={id}&expected_revision={revision}");
    let second = created(upload(&alice, &replace(1), "signed.md", "signed").await?).await?;
    assert_eq!(second["file_id"], first["file_id"]);
    assert_eq!(second["version"], 2);
    // It keeps its name and place.
    assert_eq!(second["filename"], "lease.txt");
    assert_eq!(second["prefix"], "House");

    // Nobody else sees it yet, and a reader cannot change it.
    let refused = upload(&bob, &replace(2), "lease.txt", "x").await?;
    assert_eq!(refused.status(), StatusCode::NOT_FOUND);
    alice
        .share([&id], json!({"member": env.bob_role, "role": "read"}))
        .await?;
    let refused = upload(&bob, &replace(2), "lease.txt", "x").await?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    alice
        .set_role([&id], json!({"member": env.bob_role, "role": "write"}))
        .await?;
    // Two people replace the same version. The second one learns it.
    let third = created(upload(&bob, &replace(2), "lease.txt", "by Bob").await?).await?;
    assert_eq!(third["version"], 3);
    let late = upload(&alice, &replace(2), "lease.txt", "late").await?;
    assert_eq!(late.status(), StatusCode::CONFLICT);

    for (web, path, expected) in [
        (&alice, id.to_owned(), Ok("by Bob")),
        (&alice, format!("{id}?version=1"), Ok("unsigned")),
        (&bob, format!("{id}?version=2"), Ok("signed")),
        // It was replaced before Bob got access.
        (&bob, format!("{id}?version=1"), Err(StatusCode::NOT_FOUND)),
        (
            &bob,
            json_str(&first, "version_id")?.to_owned(),
            Err(StatusCode::NOT_FOUND),
        ),
        (&kid, id.to_owned(), Err(StatusCode::NOT_FOUND)),
    ] {
        let found = text_of(web, &path).await?;
        assert_eq!(found, expected.map(str::to_owned), "{path}");
    }

    // The contents come back as a new version, but only for somebody who may see them.
    let restore = |version: i32| format!("/api/content/records/{id}/versions/{version}/restore");
    let again = json!({"expected_revision": third["revision"]});
    bob.post_status(&restore(1), again.clone(), StatusCode::NOT_FOUND)
        .await?;
    alice
        .post_status(&restore(1), again, StatusCode::OK)
        .await?;
    assert_eq!(text_of(&bob, id).await?, Ok("unsigned".to_owned()));
    let page = alice
        .get_json(&format!("/api/content/records/{id}"))
        .await?;
    assert_eq!(page["version"], 4);

    // An archived file cannot be replaced.
    let archive = shown([(id, page["revision"].clone())], json!({}));
    alice
        .post_status("/api/content/records/archive", archive, StatusCode::OK)
        .await?;
    let revision = page["revision"].as_i64().context("revision")?;
    let refused = upload(&alice, &replace(revision), "lease.txt", "x").await?;
    assert!(refused.status().is_client_error(), "{}", refused.status());

    // Its owner finds it among the archived files, and nobody else learns of it.
    for (web, filter, listed) in [
        (&alice, "", false),
        (&alice, "archived=only", true),
        (&alice, "archived=include&query=lease", true),
        (&alice, "archived=only&sensitive=1", false),
        (&alice, "archived=only&sensitive=0", true),
        (&kid, "archived=only", false),
    ] {
        let files = web
            .get_json(&format!("/api/content/records?{filter}"))
            .await?;
        assert_eq!(files.to_string().contains(id), listed, "{filter}");
    }
    Ok(())
}

/// An assistant replaces a sensitive file with an approval, which is checked when the link is made and again when
/// the upload ends. The new text is read for search.
pub async fn approved_replacements(env: &TestServer) -> Result<()> {
    enroll_embeddings(&env.ephemeral_admin_pool, env.alice_id.as_uuid()).await?;
    let jwt = env.alice_jwt()?;
    let alice = env.alice_web().await?;
    let file = sensitive_file(env, "scan.txt", "a blurred scan").await?;
    let link = |revision: i64| json!({"replace_file_id": file, "expected_revision": revision, "reason": "a sharp scan"});
    let direct = |revision: i32, text: &str| {
        json!({
            "replace_file_id": file, "expected_revision": revision, "filename": "new.txt",
            "content_text": text, "reason": "a sharp scan"
        })
    };
    let before = count_disk_blobs(&env.blob_dir);
    for level in ["", "read_ids"] {
        // Being allowed to read is not enough.
        if !level.is_empty() {
            allow(&alice, &jwt, level, file).await?;
        }
        env.tool_err(&jwt, "create_upload_link", link(1), "APPROVAL_REQUIRED")
            .await?;
        env.tool_err(&jwt, "upload_file", direct(1, "x"), "APPROVAL_REQUIRED")
            .await?;
    }
    allow(&alice, &jwt, "edit_ids", file).await?;
    let replaced = env
        .tool_ok(&jwt, "upload_file", direct(1, "a sharp scan"))
        .await?;
    assert_eq!(replaced["id"], json!(file));
    assert_eq!(replaced["filename"], "scan.txt");
    assert_eq!(replaced["sensitive"], true);

    // The approval ends after the link was made. It opens again with a new approval.
    let minted = env.tool_ok(&jwt, "create_upload_link", link(2)).await?;
    end_approvals(&alice).await?;
    let page = env
        .http
        .get(json_str(&minted, "upload_url")?)
        .send()
        .await?;
    assert_eq!(page.status(), StatusCode::FORBIDDEN);
    let refused = put(env, &minted, "scan.txt", "not stored").await?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(refused.text().await?.contains("APPROVAL_REQUIRED"));
    assert_eq!(count_disk_blobs(&env.blob_dir), before + 1);
    allow(&alice, &jwt, "edit_ids", file).await?;
    let page = env
        .http
        .get(json_str(&minted, "upload_url")?)
        .send()
        .await?;
    let page = page.text().await?;
    assert!(page.contains("new version of an existing file"));
    assert!(page.contains("It is sensitive"));
    assert!(page.contains(&format!(
        "Who can open it now: <strong>{}</strong>",
        env.alice_role
    )));
    // Neither the name nor a field that would be ignored.
    assert!(!page.contains("scan.txt"));
    assert!(page.contains(r#"<label for="desc-input" hidden>"#));
    let sharper = created(put(env, &minted, "scan.txt", "a sharper scan").await?).await?;
    assert_eq!(sharper["file_id"], json!(file));
    assert_eq!(
        text_of(&alice, &format!("{file}?version=3")).await?,
        Ok("a sharper scan".to_owned())
    );

    // A link names the version that it replaces.
    let revision = sharper["revision"].as_i64().context("revision")?;
    env.tool_err(&jwt, "create_upload_link", link(2), "VERSION_CONFLICT")
        .await?;
    let stale = env
        .tool_ok(&jwt, "create_upload_link", link(revision))
        .await?;
    let place = format!("replace_file_id={file}&expected_revision={revision}");
    created(upload(&alice, &place, "scan.txt", "by a person").await?).await?;
    let refused = put(env, &stale, "scan.txt", "x").await?;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    let missing = env
        .tool_err(&env.bob_jwt()?, "create_upload_link", link(1), "NOT_FOUND")
        .await?;
    assert!(!missing.to_string().contains("scan"));

    // The worker never reads the text of a sensitive file. It acts for the person, not the assistant.
    let store = env.file_store();
    for (sensitive, pages) in [(true, None), (false, Some("by a person"))] {
        if !sensitive {
            alice.set_sensitive(&file.to_string(), false).await?;
        }
        while (Extractor { embeddings: true })
            .index_next(&env.pools, &store)
            .await?
        {}
        let text: Option<String> = sqlx::query_scalar(
            "SELECT string_agg(body, '|') FROM context.record_pages WHERE record_id = $1",
        )
        .bind(file.into_uuid())
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
        assert_eq!(text.as_deref(), pages);
    }
    Ok(())
}

/// An app that nobody can identify has an approval for one token only. Its link carries it.
pub async fn unidentified_apps(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let token = || {
        env.rauthy
            .sign_client_token(&env.url("/mcp"), "rauthy-sub-alice", FULL_MCP_SCOPES, "")
    };
    let (jwt, other) = (token()?, token()?);
    let file = sensitive_file(env, "scan.txt", "a blurred scan").await?;
    allow(&alice, &jwt, "edit_ids", file).await?;
    let link = json!({"replace_file_id": file, "expected_revision": 1, "reason": "a sharp scan"});
    env.tool_err(
        &other,
        "create_upload_link",
        link.clone(),
        "APPROVAL_REQUIRED",
    )
    .await?;
    let link = env.tool_ok(&jwt, "create_upload_link", link).await?;
    created(put(env, &link, "scan.txt", "a sharp scan").await?).await?;
    let opened = env.download_raw(&jwt, file.into_uuid()).await?;
    assert_eq!(opened.text().await?, "a sharp scan");
    Ok(())
}

/// A download link gives no right of its own, so it stops when the approval ends or the file is closed.
pub async fn download_links_stop(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let alice = env.alice_web().await?;
    let link = async |file: &Value| {
        let args = json!({"id": file, "file_as": "download"});
        let found = env.tool_ok(&jwt, "get_record", args).await?;
        let token = json_str(&found, "raw_download_header")?;
        anyhow::Ok(token.replace("Authorization: ", ""))
    };
    let open = async |token: &str, range: Option<&str>| {
        let mut request = env
            .http
            .get(env.url("/f/raw"))
            .header(header::AUTHORIZATION, token);
        if let Some(range) = range {
            request = request.header(header::RANGE, range);
        }
        anyhow::Ok(request.send().await?)
    };
    let closed = async |token: &str, why: &str| {
        assert_eq!(
            open(token, None).await?.status(),
            StatusCode::NOT_FOUND,
            "{why}"
        );
        anyhow::Ok(())
    };

    // Contents in a store, and contents that an old version kept in the database.
    let passport = sensitive_file(env, "passport.txt", "number 1").await?;
    let old = myctx_test_database::store_blob(&env.ephemeral_admin_pool, "number 2").await?;
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    let visa = RecordUuid::now_v7();
    let (_, sealed) = protect(&env.keys, visa, "", true)?;
    sqlx::query(
        "SELECT context.add_record('file', context.acting_user(), 'visa.txt', p_sensitive => true,
                                   p_mime => 'text/plain', p_checksum => $1, p_id => $2, p_sealed => $3)",
    )
    .bind(old)
    .bind(visa.as_uuid())
    .bind(sealed)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    for (file, text) in [(passport, "number 1"), (visa, "number 2")] {
        allow(&alice, &jwt, "read_ids", file).await?;
        let token = link(&json!(file)).await?;
        let whole = open(&token, None).await?;
        assert_eq!(whole.status(), StatusCode::OK);
        assert_eq!(whole.text().await?, text);
        for range in ["bytes=0-3", "bytes=4-7"] {
            let part = open(&token, Some(range)).await?;
            assert_eq!(part.status(), StatusCode::PARTIAL_CONTENT);
        }
        // Many requests for one version are one entry for the owner.
        let reads = alice
            .get_json(&format!("/api/content/records/{file}/reads"))
            .await?;
        assert_eq!(reads.as_array().context("reads")?.len(), 1, "{reads}");
        end_approvals(&alice).await?;
        closed(&token, "the approval ended").await?;
    }

    // An ordinary file. The link names the version, so a program never mixes two of them.
    let note = created(upload(&alice, "", "note.txt", "one").await?).await?;
    let id = json_str(&note, "file_id")?;
    let token = link(&note["file_id"]).await?;
    created(
        upload(
            &alice,
            &format!("replace_file_id={id}&expected_revision=1"),
            "note.txt",
            "two",
        )
        .await?,
    )
    .await?;
    assert_eq!(open(&token, None).await?.text().await?, "one");
    let token = link(&note["file_id"]).await?;
    alice.set_sensitive(id, true).await?;
    closed(&token, "it became sensitive").await?;
    alice.set_sensitive(id, false).await?;
    assert_eq!(open(&token, None).await?.text().await?, "two");
    let path = format!("/api/content/records/{id}");
    let change = async |action: &str| {
        let now = alice.get_json(&path).await?;
        let body = shown([(id, now["revision"].clone())], json!({}));
        alice
            .change(
                Method::POST,
                &format!("/api/content/records/{action}"),
                body,
            )
            .await
    };
    change("archive").await?;
    assert_eq!(open(&token, None).await?.text().await?, "two");
    change("delete").await?;
    closed(&token, "it is in the trash").await
}

/// Somebody without access hears the same as about something that does not exist. If the server is busy, it says so.
pub async fn why_something_does_not_open(env: &TestServer) -> Result<()> {
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    let (alice_jwt, bob_jwt) = (env.alice_jwt()?, env.bob_jwt()?);
    let note = created(upload(&alice, "", "note.txt", "one").await?).await?;
    let id = json_str(&note, "file_id")?;
    let link = async |jwt: &str| {
        let args = json!({"id": id, "file_as": "download"});
        let found = env.tool_ok(jwt, "get_record", args).await?;
        let token = json_str(&found, "raw_download_header")?;
        anyhow::Ok(token.replace("Authorization: ", ""))
    };
    let answer = async |response: Response| {
        let status = response.status();
        anyhow::Ok((status, response.text().await?))
    };
    let pages = async |web: &WebClient<'_>, id: &str| {
        let (versions, relations, contents, page) = (
            format!("/api/content/records/{id}/versions"),
            format!("/api/content/records/{id}/relations"),
            format!("/api/content/files/{id}"),
            format!("/f/{id}"),
        );
        let (versions, relations, contents, page) = tokio::try_join!(
            web.get(&versions),
            web.get(&relations),
            web.get(&contents),
            web.get(&page)
        )?;
        anyhow::Ok([
            answer(versions).await?,
            answer(relations).await?,
            answer(contents).await?,
            answer(page).await?,
        ])
    };
    let raw = async |token: &str| {
        let request = env.http.get(env.url("/f/raw"));
        answer(request.header(header::AUTHORIZATION, token).send().await?).await
    };

    alice
        .share([id], json!({"member": env.bob_role, "role": "read"}))
        .await?;
    let token = link(&bob_jwt).await?;
    assert_eq!(raw(&token).await?, (StatusCode::OK, "one".to_owned()));
    let opened = pages(&bob, id).await?.map(|(status, _)| status);
    let ok = StatusCode::OK;
    assert_eq!(opened, [ok, ok, ok, StatusCode::FOUND]);
    alice.unshare([id], json!({"member": env.bob_role})).await?;
    let refused = pages(&bob, id).await?;
    assert!(
        refused
            .iter()
            .all(|(status, _)| *status == StatusCode::NOT_FOUND),
        "{refused:?}"
    );
    let unknown = RecordUuid::now_v7().to_string();
    assert_eq!(refused, pages(&bob, &unknown).await?);
    let (status, body) = raw(&token).await?;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(body.contains("File not found."), "{body}");

    let token = link(&alice_jwt).await?;
    let mut lock = env.ephemeral_admin_pool.begin().await?;
    sqlx::query("LOCK TABLE context.records IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await?;
    let (busy, program) = tokio::try_join!(pages(&alice, id), raw(&token))?;
    lock.rollback().await?;
    busy.iter().chain([&program]).for_each(|(status, body)| {
        assert_eq!(*status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.contains("changing this right now"), "{body}");
    });
    Ok(())
}

/// People attach and replace with write access. An assistant also needs the right level and scopes.
pub async fn who_may_upload(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let (alice, bob) = tokio::try_join!(env.alice_web(), env.bob_web())?;
    let document = env
        .add_document(env.alice_id, &env.alice_space, "Trip", false)
        .await?;
    let place = format!("attach_to={document}");
    let refused = upload(&bob, &place, "a.txt", "x").await?;
    assert_eq!(refused.status(), StatusCode::NOT_FOUND);
    let reader = json!({"member": env.bob_role, "role": "read"});
    alice.share([document], reader).await?;
    let refused = upload(&bob, &place, "a.txt", "x").await?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    alice
        .set_role([document], json!({"member": env.bob_role, "role": "write"}))
        .await?;
    // The file is Bob's. The owner of the document does not see it until Bob shares it.
    let ticket = created(upload(&bob, &place, "a.txt", "ticket").await?).await?;
    assert_eq!(ticket["space"], json!(env.bob_role));
    let ticket = json_str(&ticket, "file_id")?;
    assert_eq!(text_of(&alice, ticket).await?, Err(StatusCode::NOT_FOUND));

    let file = created(upload(&alice, "", "note.txt", "one").await?).await?["file_id"].clone();
    let alone = json!({"reason": "test"});
    let attached = json!({"document_id": document, "reason": "test"});
    let replacing = json!({"replace_file_id": file, "expected_revision": 1, "reason": "test"});
    env.tool_ok(&jwt, "orient", json!({})).await?;
    let agents = alice.get_json("/api/agents").await?;
    let agent = json_str(agents.get(0).context("no assistant")?, "id")?;
    let set = async |revision: i32, level: &str| {
        let limits = json!({
            "revision": revision, "selected": false, "level": level,
            "records": [], "circles": []
        });
        alice
            .put_status(&format!("/api/agents/{agent}"), limits, StatusCode::OK)
            .await
    };
    let minted = env
        .tool_ok(&jwt, "create_upload_link", attached.clone())
        .await?;
    // A file can be asked for, but a new one is nothing yet, also on a document that could be asked for.
    for (revision, (level, answers)) in [
        (
            "read",
            [
                Err("WRITE_ACCESS_DENIED"),
                Err("WRITE_ACCESS_DENIED"),
                Err("APPROVAL_REQUIRED"),
            ],
        ),
        ("edit", [Ok(()), Ok(()), Ok(())]),
    ]
    .into_iter()
    .enumerate()
    {
        set(revision.try_into()?, level).await?;
        for (place, answer) in [&alone, &attached, &replacing].into_iter().zip(answers) {
            match answer {
                Ok(()) => {
                    env.tool_ok(&jwt, "create_upload_link", place.clone())
                        .await?
                }
                Err(code) => {
                    env.tool_err(&jwt, "create_upload_link", place.clone(), code)
                        .await?
                }
            };
        }
        // A link that was made before stops too.
        if answers[1].is_err() {
            let refused = put(env, &minted, "b.txt", "x").await?;
            assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        }
    }
    created(put(env, &minted, "b.txt", "x").await?).await?;

    for (scopes, answers) in [
        (
            "context:read context:write vault:read",
            [Err(()), Err(()), Err(())],
        ),
        (
            "context:read vault:read vault:write",
            [Ok(()), Err(()), Ok(())],
        ),
    ] {
        let jwt = env.mint_jwt_with_scopes("rauthy-sub-alice", scopes)?;
        for (place, answer) in [&alone, &attached, &replacing].into_iter().zip(answers) {
            if answer.is_ok() {
                env.tool_ok(&jwt, "create_upload_link", place.clone())
                    .await?;
            } else {
                env.tool_err(
                    &jwt,
                    "create_upload_link",
                    place.clone(),
                    "INSUFFICIENT_SCOPE",
                )
                .await?;
            }
        }
    }
    Ok(())
}

/// The checks before an upload can be out of date when its bytes are stored. Then adding the file is refused, nothing
/// of it stays in the database, the clean-up removes the bytes, and the link is not used up.
#[expect(clippy::disallowed_methods, reason = "callers of the test")]
pub async fn refused_after_storing(env: &TestServer) -> Result<()> {
    let alice = Caller::new(env.alice_id, EffectiveScopes::console_full(), "console");
    let bob = Caller::new(env.bob_id, EffectiveScopes::console_full(), "console");
    let web = env.alice_web().await?;
    let document = env
        .add_document(env.alice_id, &env.alice_space, "Trip", false)
        .await?;
    let file = created(upload(&web, "", "note.txt", "one").await?).await?;
    let old: VersionUuid = json_str(&file, "version_id")?.parse()?;
    let replacing =
        json!({"replace_file_id": file["file_id"], "expected_revision": 1, "reason": "test"});
    let link = env
        .tool_ok(&env.alice_jwt()?, "create_upload_link", replacing)
        .await?;
    let token = json_str(&link, "upload_url")?
        .rsplit('/')
        .next()
        .context("token")?;
    let token = UploadToken::new(token.into());
    let link = env.transfers.reserve_upload(&token).await?;
    // The link passes preflight, then a console upload wins while the link still holds a slot.
    let incoming = link.begin_upload().await?;
    let place = format!(
        "replace_file_id={}&expected_revision=1",
        json_str(&file, "file_id")?
    );
    let file = created(upload(&web, &place, "note.txt", "two").await?).await?;
    let current: VersionUuid = json_str(&file, "version_id")?.parse()?;

    let new = |space: Option<&str>, attach_to| {
        anyhow::Ok(UploadPlace::New {
            space: space.map(SpaceName::try_new).transpose()?,
            prefix: RecordPrefix::default(),
            sensitive: false,
            attach_to,
            details: Default::default(),
        })
    };
    let receive = async |incoming: IncomingFile<'_>, text: &'static str| {
        let bytes = futures_util::stream::iter([Ok(text.into())]);
        incoming
            .receive(
                UploadName::Path("late.txt"),
                Some("text/plain"),
                AllowedTypes::Any,
                bytes,
            )
            .await
    };
    let saved = async || -> Result<(i64, i64, i64)> {
        Ok(sqlx::query_as(
            "SELECT (SELECT count(*) FROM context.blobs), (SELECT count(*) FROM context.records),
                    (SELECT count(*) FROM context.record_versions)",
        )
        .fetch_one(&env.ephemeral_admin_pool)
        .await?)
    };
    let (in_database, in_store) = (saved().await?, count_disk_blobs(&env.blob_dir));

    // Publishing uses up the link and adds the file in one transaction. Adding it is what fails here.
    let refused = link
        .run(async {
            let file = receive(incoming, "by a link").await?;
            link.publish(file, None, "Upload").await
        })
        .await;
    assert!(matches!(
        refused,
        Err(TransferError::Database(err)) if err.code() == ErrorCode::VersionConflict
    ));
    assert_eq!(saved().await?, in_database);
    let state = env
        .transfers
        .links()
        .get_upload(&token)
        .await?
        .context("the link is gone")?
        .state;
    assert_eq!(state, UploadState::Idle { failed_attempts: 0 });
    assert_eq!(count_disk_blobs(&env.blob_dir), in_store + 1);

    let refusals = [
        (
            &bob,
            new(Some(&env.alice_space), None)?,
            ErrorCode::SpaceAccessDenied,
            "in her space",
        ),
        (
            &bob,
            new(None, Some(document))?,
            ErrorCode::NotFound,
            "on her document",
        ),
        (
            &bob,
            UploadPlace::Replace { version: current },
            ErrorCode::NotFound,
            "her file",
        ),
        (
            &alice,
            UploadPlace::Replace { version: old },
            ErrorCode::VersionConflict,
            "old version",
        ),
    ];
    let after_refusals = in_store + 1 + refusals.len();
    for (caller, place, code, text) in refusals {
        let incoming = env.transfers.begin_upload(caller, &place).await?;
        let file = receive(incoming, text).await?;
        let refused = env
            .transfers
            .publish(caller, place, RecordText::default(), file)
            .await;
        assert_eq!(refused.err().map(|err| err.code()), Some(code), "{text}");
        assert_eq!(saved().await?, in_database, "{text}");
    }
    // Whoever publishes a new version with a description hears it too, so nothing drops it without a word.
    let place = UploadPlace::Replace { version: current };
    let incoming = env.transfers.begin_upload(&alice, &place).await?;
    let file = receive(incoming, "described").await?;
    let description = RecordText::try_entered("Another")?;
    let refused = env
        .transfers
        .publish(&alice, place, description, file)
        .await;
    let refused = refused.err().context("a description was dropped")?;
    assert!(
        refused.to_string().contains("keeps the description"),
        "{refused}"
    );
    assert_eq!(saved().await?, in_database);
    assert_eq!(count_disk_blobs(&env.blob_dir), after_refusals + 1);
    remove_unused_contents(env).await?;
    assert_eq!(count_disk_blobs(&env.blob_dir), in_store);
    Ok(())
}
