use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use http::{Method, StatusCode, header};
use myctx_console_api::endpoints;
use myctx_schema_tests::begin_role_tx;
use myctx_test_server::fixtures::{
    TestServer, build_multipart_body, count_disk_blobs, header_str, json_arr, json_str, shown,
};
use myctx_test_server::mocks::TINY_PNG;
use myctx_types::{ApprovalTime, RecordLevel, UserId};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

/// The tool list and the summary at the start of a session.
pub async fn tools_and_orient(env: &TestServer, alice_jwt: &str) -> Result<()> {
    // Losing the deployment key must not reject a valid bearer. An app that can only be told
    // apart by its token cannot ask then.
    env.mcp_call(alice_jwt, "tools/list", json!({})).await?;
    sqlx::query("DELETE FROM mcp.approval_binding_key")
        .execute(&env.ephemeral_admin_pool)
        .await?;
    env.tool_ok(alice_jwt, "orient", json!({})).await?;
    let unidentified = || {
        env.rauthy.sign_client_token(
            &env.url("/mcp"),
            "rauthy-sub-alice",
            "context:read vault:read",
            "",
        )
    };
    let ask = json!({ "read_ids": [Uuid::now_v7()], "reason": "test" });
    let (failed, ..) = env
        .call_tool(&unidentified()?, "create_approval_link", ask.clone())
        .await?;
    assert!(failed);
    sqlx::query("INSERT INTO mcp.approval_binding_key(key_bytes) VALUES (uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()))")
        .execute(&env.ephemeral_admin_pool).await?;
    env.tool_ok(&unidentified()?, "create_approval_link", ask)
        .await?;
    let init_rpc = env
        .mcp_call(
            alice_jwt,
            "initialize",
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "e2e-test", "version": "1.0" }
            }),
        )
        .await?;
    assert!(
        init_rpc["result"]["instructions"]
            .as_str()
            .context("missing instructions in initialize response")?
            .contains("orient")
    );

    let list_rpc = env.mcp_call(alice_jwt, "tools/list", json!({})).await?;
    let tools = json_arr(&list_rpc["result"], "tools")?;
    assert_eq!(
        tools.len(),
        18,
        "expected all unified MCP tools with connected accounts enabled"
    );
    let tools_json_bytes = serde_json::to_string(&list_rpc["result"]["tools"])?.len();
    assert!(
        tools_json_bytes < 18_500,
        "tools/list payload must stay < 18,500 bytes (actual: {tools_json_bytes})"
    );
    assert_eq!(missing_in_the_list(tools)?, Vec::<String>::new());
    let tool_names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    [
        "create_approval_link",
        "manage_assistant",
        "upload_file",
        "manage_record",
        "manage_circle",
        "manage_record_access",
        "manage_record_links",
        "search_account_items",
        "get_account_item",
        "import_account_items",
        "manage_connected_account",
        "search_passwords",
        "get_password",
    ]
    .into_iter()
    .for_each(|expected| {
        assert!(
            tool_names.contains(&expected),
            "missing MCP tool {expected}"
        );
    });

    // 3.1 orient
    let orient_out = env.tool_ok(alice_jwt, "orient", json!({})).await?;
    assert_eq!(orient_out["username"], env.alice_role);
    assert_eq!(orient_out["level"], "edit");
    assert_eq!(orient_out["selected_only"], false);
    let mut pages = json!({
        "trash": env.url("/?tab=trash"),
        "connected_accounts": env.url("/?tab=connected-accounts"),
        "requests": env.url("/?tab=agents"),
        "assistants": env.url("/?tab=agents"),
        "actions": env.url("/?tab=actions"),
        "account": env.url("/?tab=auth"),
    });
    assert_eq!(orient_out["console_pages"], pages);
    // This server has no connected accounts.
    let without = env
        .tool_on_replica(env.config.clone(), alice_jwt, "orient", json!({}))
        .await?;
    pages
        .as_object_mut()
        .and_then(|pages| pages.remove("connected_accounts"));
    assert_eq!(without["console_pages"], pages);
    assert_eq!(orient_out["use_connected_accounts"], false);
    assert_eq!(orient_out["use_passwords"], false);
    assert!(without.get("use_connected_accounts").is_none(), "{without}");
    assert!(without.get("use_passwords").is_none(), "{without}");
    assert!(orient_out.get("search_languages").is_none());
    Ok(())
}

/// Routes of the console and actions of the tools without a row in docs/actions.md.
fn missing_in_the_list(tools: &[Value]) -> Result<Vec<String>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let list = fs::read_to_string(root.join("docs/actions.md"))?;
    let code = sources(&root.join("server/myctx-web-server/src"))?;
    let routes: BTreeSet<&str> = code
        .iter()
        .flat_map(|text| text.split(".route(").skip(1))
        .filter_map(|route| route.split('"').nth(1))
        .filter(|route| route.starts_with("/api/"))
        .chain(endpoints::ALL.iter().map(|address| address.path))
        .collect();
    // This one is not in `ALL`, so it shows that the search in the code finds routes.
    assert!(routes.contains("/api/logout"), "{routes:?}");
    let calls = tools.iter().flat_map(|tool| {
        let name = tool["name"].as_str().unwrap_or_default();
        let actions = &tool["inputSchema"]["properties"]["action"]["enum"];
        match actions.as_array() {
            Some(actions) => actions
                .iter()
                .filter_map(Value::as_str)
                .map(|action| format!("`{name}: {action}`"))
                .collect(),
            None => vec![format!("`{name}`")],
        }
    });
    Ok(routes
        .iter()
        .map(|route| format!("{route}`"))
        .chain(calls)
        .filter(|cell| !list.contains(cell))
        .collect())
}

/// The Rust code below a folder, without its tests.
fn sources(folder: &Path) -> Result<Vec<String>> {
    let nested = fs::read_dir(folder)?
        .map(|entry| {
            let path = entry?.path();
            if path.is_dir() {
                return sources(&path);
            }
            let test = path.ends_with("tests.rs");
            Ok(if test {
                Vec::new()
            } else {
                vec![fs::read_to_string(&path)?]
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(nested.into_iter().flatten().collect())
}

/// Create, idempotent upsert, update, VERSION_CONFLICT, search and an earlier version.
pub async fn saving_a_document(env: &TestServer, alice_jwt: &str, bob_jwt: &str) -> Result<()> {
    let created = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "space": env.alice_space,
                "title": "\tAlice US Passport <Secret & \"Meta\">  \n",
                "text": "US biometric passport (загранпаспорт). Last 4: 4821.",
                "tags": ["Alice", "Passport", "passport"],
                "search_aliases": [" Travel document ", "travel document", "удостоверение"],
                "ends_on": "2028-06-15",
                "external_key": "passport:alice-us",
                "reason": "initial create"
            }),
        )
        .await?;
    assert_eq!(created["title"], "Alice US Passport <Secret & \"Meta\">");
    assert_eq!(created["outcome"], "created");
    assert_eq!(created["version"], 1);
    let document_id = json_str(&created, "id")?.to_string();

    let noop = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "space": env.alice_space,
                "title": "Alice US Passport <Secret & \"Meta\">",
                "text": "US biometric passport (загранпаспорт). Last 4: 4821.",
                "tags": ["PASSPORT", "alice"],
                "ends_on": "2028-06-15",
                "external_key": "passport:alice-us",
                "reason": "idempotent re-sync"
            }),
        )
        .await?;
    assert_eq!(noop["outcome"], "unchanged");
    assert_eq!(noop["changed"], false);
    assert_eq!(noop["version"], 1);

    // An identical upsert that omits the optional field keeps existing aliases.
    let query = json!({"query": "удостоверение"});
    let found = env
        .tool_ok(alice_jwt, "search_records", query.clone())
        .await?;
    assert_eq!(found["records"][0]["id"], document_id);
    assert_eq!(found["records"][0]["tags"], json!(["alice", "passport"]));
    let hidden = env
        .tool_ok(bob_jwt, "search_records", query.clone())
        .await?;
    assert_eq!(hidden["records"], json!([]));

    let upserted = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "space": env.alice_space,
                "title": "Alice US Passport <Secret & \"Meta\">",
                "text": "US biometric passport (загранпаспорт). Last 4: 4821. Renewed in NY.",
                "tags": ["alice", "passport"],
                "ends_on": "2028-06-15",
                "external_key": "passport:alice-us",
                "reason": "added issue city"
            }),
        )
        .await?;
    assert_eq!(upserted["outcome"], "updated");
    assert_eq!(upserted["version"], 2);

    // An upsert keeps the fields it leaves out.
    let partial = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "space": env.alice_space,
                "title": "Alice US Passport <Secret & \"Meta\">",
                "external_key": "passport:alice-us",
                "reason": "title only"
            }),
        )
        .await?;
    assert_eq!(partial["outcome"], "unchanged");
    assert_eq!(partial["version"], 2);
    assert_eq!(partial["tags"], json!(["alice", "passport"]));
    assert_eq!(partial["ends_on"], upserted["ends_on"]);

    // The aliases stay when the body changes. Other ones make no version.
    let kept = env
        .tool_ok(alice_jwt, "search_records", query.clone())
        .await?;
    assert_eq!(kept["records"].as_array().map(Vec::len), Some(1));
    for (terms, changed) in [
        (json!(["Travel document", "удостоверение"]), false),
        (json!([]), true),
    ] {
        let refreshed = env.tool_ok(alice_jwt, "save_record", json!({
            "id": document_id, "expected_revision": 2, "search_aliases": terms, "reason": "refresh search terms"
        })).await?;
        assert_eq!(refreshed["version"], 2);
        assert_eq!(refreshed["changed"], changed);
        assert_eq!(refreshed["updated_at"], upserted["updated_at"]);
    }
    let cleared = env
        .tool_ok(alice_jwt, "search_records", query.clone())
        .await?;
    assert_eq!(cleared["records"], json!([]));

    let conflict = env
        .tool_err(
            alice_jwt,
            "save_record",
            json!({
                "id": document_id,
                "expected_revision": 1,
                "text": "stale write",
                "reason": "should conflict"
            }),
            "VERSION_CONFLICT",
        )
        .await?;
    assert_eq!(conflict["error"]["details"]["current_revision"], 2);

    env.tool_err(
        alice_jwt,
        "save_record",
        json!({
            "id": document_id,
            "expected_revision": 2,
            "title": "two\nlines",
            "reason": "reject an invalid title before updating"
        }),
        "INVALID_INPUT",
    )
    .await?;

    let updated = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "id": document_id,
                "expected_revision": 2,
                "title": "  Alice US Passport <Secret & \"Meta\">\t",
                "text": "US biometric passport (загранпаспорт). Last 4: 4821. Issued in New York.",
                "search_aliases": ["удостоверение"],
                "reason": "clarified city"
            }),
        )
        .await?;
    assert_eq!(updated["title"], "Alice US Passport <Secret & \"Meta\">");
    assert_eq!(updated["outcome"], "updated");
    assert_eq!(updated["version"], 3);

    let refreshed = env.tool_ok(alice_jwt, "search_records", query).await?;
    assert_eq!(refreshed["records"][0]["id"], document_id);

    // 3.3 search_records (Russian FTS + expiring_within_days)
    let search_ru = env
        .tool_ok(
            alice_jwt,
            "search_records",
            json!({ "query": "загранпаспорт 4821" }),
        )
        .await?;
    assert_eq!(search_ru["records"][0]["id"], document_id);

    let search_exp = env
        .tool_ok(
            alice_jwt,
            "search_records",
            json!({ "expiring_within_days": 3650 }),
        )
        .await?;
    assert_eq!(search_exp["records"][0]["id"], document_id);
    assert!(search_exp["records"][0]["days_left"].is_i64());

    // 3.3b Historical get_record(version: 1)
    let hist_document = env
        .tool_ok(
            alice_jwt,
            "get_record",
            json!({ "id": document_id, "version": 1 }),
        )
        .await?;
    assert_eq!(hist_document["version"], 1);
    assert_eq!(hist_document["latest_version"], 3);
    assert_eq!(hist_document["is_historical"], true);
    assert_eq!(
        hist_document["text"],
        "US biometric passport (загранпаспорт). Last 4: 4821."
    );
    assert_eq!(hist_document["change_reason"], "initial create");

    // Cross-user RLS: bob gets NOT_FOUND on alice's private document
    env.tool_err(
        bob_jwt,
        "get_record",
        json!({ "id": document_id }),
        "NOT_FOUND",
    )
    .await?;
    Ok(())
}

/// Moving a sensitive document to a circle asks first, and stays with the person.
pub async fn moving_a_sensitive_document(
    env: &TestServer,
    alice_jwt: &str,
    bob_jwt: &str,
    kid_jwt: &str,
) -> Result<()> {
    let alice = env.alice_web().await?;
    let document_id = env
        .add_document(env.alice_id, &env.alice_space, "Passport", true)
        .await?
        .to_string();
    let asked = env
        .tool_ok(
            alice_jwt,
            "create_approval_link",
            json!({ "edit_ids": [document_id], "reason": "move it" }),
        )
        .await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    // An approval to edit is not one to share. The person allows the move, or makes it in the console and confirms it.
    env.tool_err(
        alice_jwt,
        "manage_record_access",
        json!({
            "action": "move",
            "ids": [document_id],
            "space": "family",
            "reason": "share passport with family"
        }),
        "PERSON_REQUIRED",
    )
    .await?;
    let path = format!("/api/content/records/{document_id}");
    assert_eq!(alice.get_json(&path).await?["space"], env.alice_space);

    let space = "/api/content/records/space";
    alice
        .expect_err(
            Method::PUT,
            space,
            Some(shown([(&document_id, 1)], json!({ "space": "family" }))),
            StatusCode::CONFLICT,
            "person_required",
        )
        .await?;
    let moved = alice
        .change(
            Method::PUT,
            space,
            shown([(&document_id, 1)], json!({ "space": "family" })),
        )
        .await?;
    assert_eq!(
        moved["records"],
        json!([{
            "id": document_id, "kind": "document", "title": "Passport", "revision": 2, "changed": true
        }])
    );

    // Bob and Kid can open it. Their assistants need an approval.
    let bob = env.bob_web().await?;
    assert_eq!(bob.get_json(&path).await?["space"], "family");
    let withheld = env
        .tool_ok(bob_jwt, "get_record", json!({ "id": document_id }))
        .await?;
    assert_eq!(withheld["needs_approval"], true);
    assert!(withheld.get("text").is_none(), "{withheld}");
    env.tool_err(
        kid_jwt,
        "create_upload_link",
        json!({ "reason": "test", "document_id": document_id }),
        "INSUFFICIENT_SCOPE",
    )
    .await?;
    Ok(())
}

// Server-Owned blob_dir Upload, Unfurler-Safe Download
pub async fn file_transfers(
    env: &TestServer,
    alice_jwt: &str,
    bob_jwt: &str,
) -> Result<(String, Uuid)> {
    let priv_document = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "space": env.alice_space,
                "title": "Private Scan <Alice & \"Bob\">",
                "text": "Private scan container",
                "tags": ["private"],
                "reason": "upload test document"
            }),
        )
        .await?;
    let priv_document_id = json_str(&priv_document, "id")?.to_string();
    let priv_document_uuid = Uuid::parse_str(&priv_document_id)?;

    let upload_link = env
        .tool_ok(
            alice_jwt,
            "create_upload_link",
            json!({
                "document_id": priv_document_id,
                "text": "Bio page scan",
                "reason": "attach passport scan"
            }),
        )
        .await?;
    let upload_url = json_str(&upload_link, "upload_url")?.to_string();
    assert_eq!(
        json_str(&upload_link, "raw_upload_url")?,
        format!("{upload_url}/raw")
    );

    // GET /u/<tok>: unfurler-safe + nonce CSP
    let u_get = env.http.get(&upload_url).send().await?;
    assert_eq!(u_get.status(), StatusCode::OK);
    assert!(header_str(&u_get, &header::CONTENT_SECURITY_POLICY)?.contains("script-src 'nonce-"));
    let u_html = u_get.text().await?;
    assert!(u_html.contains("Attach File"));
    // `no-referrer` makes browsers submit the form with `Origin: null`, which is refused.
    assert!(u_html.contains(r#"<meta name="referrer" content="strict-origin">"#));
    assert!(
        !u_html.contains("Private Scan"),
        "GET /u/<tok> must not leak private document titles to unauthenticated unfurlers"
    );

    // POST /u/<tok> with disallowed HTML -> 415 AND token NOT burned!
    let boundary = "----lc-e2e-boundary";
    let before = count_disk_blobs(&env.blob_dir);
    let bad_mp = build_multipart_body(
        boundary,
        &[("description", "Evil HTML")],
        Some((
            "file",
            "evil.html",
            "text/html",
            b"<html><script>alert(1)</script></html>",
        )),
    );
    assert_eq!(
        env.post_multipart(&upload_url, boundary, bad_mp)
            .await?
            .status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );

    assert_eq!(count_disk_blobs(&env.blob_dir), before);

    let pdf_bytes = b"%PDF-1.4\n%e2e-blob-content-payload-0123456789\n%%EOF\n";
    let pdf_form = |bytes: &[u8]| {
        build_multipart_body(
            boundary,
            &[("description", "Clean PDF scan")],
            Some(("file", "passport.pdf", "application/pdf", bytes)),
        )
    };
    assert_eq!(
        env.post_multipart(&upload_url, boundary, pdf_form(pdf_bytes))
            .await?
            .status(),
        StatusCode::OK
    );
    assert_eq!(count_disk_blobs(&env.blob_dir), before + 1);

    // Different bytes expose orphan writes that content deduplication could hide.
    for bytes in [pdf_bytes.as_slice(), b"%PDF-1.4\n%replay\n%%EOF\n"] {
        let status = env
            .post_multipart(&upload_url, boundary, pdf_form(bytes))
            .await?
            .status();
        assert!(
            matches!(
                status,
                StatusCode::CONFLICT | StatusCode::NOT_FOUND | StatusCode::GONE
            ),
            "replaying consumed upload token must fail, got {status}"
        );
        assert_eq!(count_disk_blobs(&env.blob_dir), before + 1);
    }

    let priv_got = env
        .tool_ok(alice_jwt, "get_record", json!({ "id": priv_document_id }))
        .await?;
    let files_arr = json_arr(&priv_got, "files")?;
    assert_eq!(files_arr.len(), 1);
    let uploaded_file_id = json_str(&files_arr[0], "id")?.to_string();
    assert_eq!(files_arr[0]["storage"], "blob");
    assert_eq!(files_arr[0]["size_bytes"], pdf_bytes.len() as u64);
    assert!(files_arr[0].get("external_uri").is_none());

    // file_as: download -> a page link that needs a sign-in, and a header for programs
    let gf_out = env
        .tool_ok(
            alice_jwt,
            "get_record",
            json!({ "id": uploaded_file_id, "file_as": "download" }),
        )
        .await?;
    let dl_url = json_str(&gf_out, "download_url")?.to_string();

    // The page link holds no token. It opens only for a signed-in person with access.
    assert_eq!(dl_url, env.url(&format!("/f/{uploaded_file_id}")));
    let page = format!("/f/{uploaded_file_id}");
    let content = format!("/api/content/files/{uploaded_file_id}?inline=1");
    let signed_out = env.get(&page).await?;
    assert_eq!(signed_out.status(), StatusCode::FOUND);
    assert_eq!(
        header_str(&signed_out, &header::LOCATION)?,
        format!("/login?return_to={page}")
    );
    // A failed sign-in must show its error, not start another sign-in.
    let failed = env.get(&format!("{page}?err=sign_in_canceled")).await?;
    assert_eq!(
        header_str(&failed, &header::LOCATION)?,
        "/?err=sign_in_canceled"
    );
    // Arbitrary unknown ?err= text is not reflected into a console flash redirect.
    let forged = env
        .get(&format!("{page}?err=Your+account+is+locked"))
        .await?;
    assert_eq!(forged.status(), StatusCode::FOUND);
    assert_eq!(
        header_str(&forged, &header::LOCATION)?,
        format!("/login?return_to={page}")
    );
    let alice = env.alice_web().await?;
    let opened = alice.get_status(&page, StatusCode::FOUND).await?;
    assert_eq!(header_str(&opened, &header::LOCATION)?, content);
    let file = alice.get_status(&content, StatusCode::OK).await?;
    assert_eq!(file.bytes().await?.as_ref(), pdf_bytes);
    let bob = env.bob_web().await?;
    for path in [page.as_str(), "/f/not-a-file"] {
        let refused = bob.get_status(path, StatusCode::NOT_FOUND).await?;
        assert!(!refused.text().await?.contains("passport.pdf"));
    }

    // Programs read the file in chunks, with a token in a header instead of the URL.
    let program_url = json_str(&gf_out, "raw_download_url")?.to_string();
    assert_eq!(program_url, env.url("/f/raw"));
    let program_auth = json_str(&gf_out, "raw_download_header")?
        .strip_prefix("Authorization: ")
        .context("header name")?
        .to_string();
    let program = |method: Method| {
        env.http
            .request(method, &program_url)
            .header(header::AUTHORIZATION, &program_auth)
    };
    let last = pdf_bytes.len() - 1;
    for (start, end) in [(0, 19), (20, 39), (40, last)] {
        let chunk = program(Method::GET)
            .header(header::RANGE, format!("bytes={start}-{}", start + 19))
            .send()
            .await?;
        assert_eq!(chunk.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            header_str(&chunk, &header::CONTENT_RANGE)?,
            format!("bytes {start}-{end}/{}", pdf_bytes.len())
        );
        assert_eq!(chunk.bytes().await?.as_ref(), &pdf_bytes[start..=end]);
    }
    let whole = program(Method::GET).send().await?;
    assert_eq!(whole.status(), StatusCode::OK);
    assert!(header_str(&whole, &header::CONTENT_DISPOSITION)?.starts_with("attachment"));
    assert_eq!(whole.bytes().await?.as_ref(), pdf_bytes);
    let head = program(Method::HEAD).send().await?;
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(
        header_str(&head, &header::CONTENT_LENGTH)?,
        pdf_bytes.len().to_string()
    );
    for (request, status) in [
        (env.http.get(&program_url), StatusCode::FORBIDDEN),
        (
            env.http
                .get(&program_url)
                .header(header::COOKIE, &alice.cookie),
            StatusCode::FORBIDDEN,
        ),
        (
            program(Method::GET).header(header::ORIGIN, "https://evil.example"),
            StatusCode::FORBIDDEN,
        ),
        (
            env.http.get(&program_url).bearer_auth("wrong"),
            StatusCode::NOT_FOUND,
        ),
        // Neither link opens with the other one's secret.
        (
            env.http
                .get(&dl_url)
                .header(header::AUTHORIZATION, &program_auth),
            StatusCode::FOUND,
        ),
        (
            env.http.get(&program_url).bearer_auth(&uploaded_file_id),
            StatusCode::NOT_FOUND,
        ),
    ] {
        assert_eq!(request.send().await?.status(), status);
    }

    // A link created before a lower level must obey it on the next read.
    let directory = alice.get_json("/api/agents").await?;
    let app = directory
        .as_array()
        .context("agent list")?
        .iter()
        .find(|a| a["client"] == "claude-myctx")
        .context("agent registration")?;
    let path = format!("/api/agents/{}", json_str(app, "id")?);
    let revision = app["revision"].as_i64().context("access revision")?;
    let limits = |revision: i64, level: RecordLevel| {
        json!({
            "revision":revision,"selected":false,"level":level,"records":[],"circles":[]
        })
    };
    alice
        .put_status(&path, limits(revision, RecordLevel::Find), StatusCode::OK)
        .await?;
    assert_eq!(
        program(Method::GET).send().await?.status(),
        StatusCode::NOT_FOUND
    );
    let withheld = env
        .tool_ok(
            alice_jwt,
            "get_record",
            json!({"id":uploaded_file_id,"file_as":"download"}),
        )
        .await?;
    assert_eq!(withheld["title"], "passport.pdf");
    assert_eq!(withheld["needs_approval"], true);
    assert!(withheld.get("raw_download_header").is_none(), "{withheld}");
    alice
        .put_status(
            &path,
            limits(revision + 1, RecordLevel::Edit),
            StatusCode::OK,
        )
        .await?;

    // Cross-user RLS on files
    env.tool_err(
        bob_jwt,
        "get_record",
        json!({ "id": uploaded_file_id }),
        "NOT_FOUND",
    )
    .await?;

    // Upload a second distinct PDF and soft-archive it via manage_record(archive)
    let ul2 = env
        .tool_ok(
            alice_jwt,
            "create_upload_link",
            json!({ "reason": "test", "document_id": priv_document_id }),
        )
        .await?;
    let pdf2_bytes = b"%PDF-1.4\n%archived-scan-must-survive-gc\n%%EOF\n";
    let mp2 = build_multipart_body(
        boundary,
        &[("description", "Old scan")],
        Some(("file", "old.pdf", "application/pdf", pdf2_bytes)),
    );
    assert_eq!(
        env.post_multipart(json_str(&ul2, "upload_url")?, boundary, mp2)
            .await?
            .status(),
        StatusCode::OK
    );

    let priv_got2 = env
        .tool_ok(alice_jwt, "get_record", json!({ "id": priv_document_id }))
        .await?;
    let archived_file = json_arr(&priv_got2, "files")?
        .iter()
        .find(|f| f["filename"] == "old.pdf")
        .context("missing old.pdf in priv_got2 files")?;
    let archived_file_id = json_str(archived_file, "id")?.to_string();

    let arch_f = env
        .tool_ok(
            alice_jwt,
            "manage_record",
            json!({ "action": "archive", "ids": [archived_file_id], "reason": "superseded scan" }),
        )
        .await?;
    assert_eq!(arch_f["records"][0]["changed"], true);

    assert_eq!(count_disk_blobs(&env.blob_dir), before + 2);
    Ok((priv_document_id, priv_document_uuid))
}

// Legacy Inline inline data (No Accept-Ranges) + XSS Guard + Inline Image
pub async fn inline_files_and_archive(
    env: &TestServer,
    alice_jwt: &str,
    priv_document_id: &str,
    priv_document_uuid: Uuid,
) -> Result<()> {
    let inline_pdf_bytes = b"%PDF-1.4\n%legacy-inline-bytea-pdf\n%%EOF\n";
    let inline_html_bytes = b"<html><body><script>alert(1)</script></body></html>";
    let inline_svg_bytes =
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";

    let (inline_pdf_id, inline_html_id, inline_svg_id, inline_png_id) = seed_flow5_inline_files(
        &env.ephemeral_admin_pool,
        env.alice_id,
        priv_document_uuid,
        inline_pdf_bytes,
        inline_html_bytes,
        inline_svg_bytes,
    )
    .await?;

    // Contents in the database behave like contents in a store, ranges and HEAD included.
    let ipdf_resp = env.download_raw(alice_jwt, inline_pdf_id).await?;
    assert_eq!(ipdf_resp.status(), StatusCode::OK);
    assert_eq!(header_str(&ipdf_resp, &header::ACCEPT_RANGES)?, "bytes");
    assert!(header_str(&ipdf_resp, &header::CONTENT_DISPOSITION)?.starts_with("attachment"));
    assert_eq!(ipdf_resp.bytes().await?.as_ref(), inline_pdf_bytes);
    let alice = env.alice_web().await?;
    let part = env
        .http
        .get(env.url(&format!("/api/content/files/{inline_pdf_id}")))
        .header(header::COOKIE, &alice.cookie)
        .header(header::RANGE, "bytes=9-14")
        .send()
        .await?;
    assert_eq!(part.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        header_str(&part, &header::CONTENT_RANGE)?,
        format!("bytes 9-14/{}", inline_pdf_bytes.len())
    );
    assert_eq!(part.bytes().await?.as_ref(), &inline_pdf_bytes[9..=14]);

    // Inline HTML & SVG -> FORCED attachment + sandbox CSP!
    for (fid, label) in [
        (inline_html_id, "text/html"),
        (inline_svg_id, "image/svg+xml"),
    ] {
        let resp = env.download_raw(alice_jwt, fid).await?;
        assert_eq!(resp.status(), StatusCode::OK, "{label} download status");
        assert!(
            header_str(&resp, &header::CONTENT_DISPOSITION)?.starts_with("attachment"),
            "{label} MUST force Content-Disposition: attachment"
        );
        assert!(
            header_str(&resp, &header::CONTENT_SECURITY_POLICY)?.contains("sandbox"),
            "{label} MUST include sandbox CSP"
        );
        assert_eq!(
            header_str(&resp, &header::X_CONTENT_TYPE_OPTIONS)?,
            "nosniff"
        );
    }

    // file_as: image on a tiny PNG returns 2 blocks (text + image)
    let (is_err, png_meta, png_raw_result) = env
        .call_tool(
            alice_jwt,
            "get_record",
            json!({ "id": inline_png_id, "file_as": "image" }),
        )
        .await?;
    assert!(!is_err);
    [
        "image_skipped_reason",
        "download_url",
        "raw_download_header",
    ]
    .into_iter()
    .for_each(|key| assert!(png_meta.get(key).is_none(), "{key} in {png_meta}"));
    let blocks = json_arr(&png_raw_result, "content")?;
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[1]["type"], "image");
    assert_eq!(blocks[1]["mimeType"], "image/png");

    // The switch and the limit for these images, on servers with other settings.
    for (allowed, limit, skipped) in [
        (true, TINY_PNG.len(), Value::Null),
        (
            true,
            TINY_PNG.len() - 1,
            json!("exceeds_inline_image_limit"),
        ),
        (false, TINY_PNG.len(), json!("disabled_by_config")),
    ] {
        let mut config = (*env.config).clone();
        config.files.allow_inline_images = allowed;
        config.files.max_inline_image_bytes = limit;
        let file = env
            .tool_on_replica(
                Arc::new(config),
                alice_jwt,
                "get_record",
                json!({ "id": inline_png_id, "file_as": "image" }),
            )
            .await?;
        assert_eq!(file["image_skipped_reason"], skipped, "{file}");
    }

    // Soft-archive the private document + idempotent replay
    let arch_document = env
        .tool_ok(
            alice_jwt,
            "manage_record",
            json!({ "action": "archive", "ids": [priv_document_id], "reason": "done testing" }),
        )
        .await?;
    assert_eq!(arch_document["records"][0]["changed"], true);

    let arch_again = env
        .tool_ok(
            alice_jwt,
            "manage_record",
            json!({ "action": "archive", "ids": [priv_document_id], "reason": "idempotent archive" }),
        )
        .await?;
    assert_eq!(arch_again["records"][0]["changed"], false);

    Ok(())
}

async fn seed_flow5_inline_files(
    pool: &PgPool,
    alice_id: UserId,
    priv_document_uuid: Uuid,
    inline_pdf_bytes: &[u8],
    inline_html_bytes: &[u8],
    inline_svg_bytes: &[u8],
) -> Result<(Uuid, Uuid, Uuid, Uuid)> {
    let mut tx = begin_role_tx(pool, "myctx_user", alice_id).await?;
    let mut ids = Vec::with_capacity(4);
    for (filename, desc, mime, data) in [
        (
            "legacy.pdf",
            "Inline PDF",
            "application/pdf",
            inline_pdf_bytes,
        ),
        ("xss.html", "Inline HTML", "text/html", inline_html_bytes),
        ("xss.svg", "Inline SVG", "image/svg+xml", inline_svg_bytes),
        ("tiny.png", "Tiny PNG", "image/png", TINY_PNG),
    ] {
        let checksum = myctx_schema_tests::store_blob(pool, data).await?;
        let id: Uuid = sqlx::query_scalar(
            "SELECT context.add_record('file', context.acting_user(), $2, $3, p_mime => $4,
                                       p_checksum => $5, p_attach_to => $1)",
        )
        .bind(priv_document_uuid)
        .bind(filename)
        .bind(desc)
        .bind(mime)
        .bind(checksum)
        .fetch_one(&mut *tx)
        .await?;
        ids.push(id);
    }
    tx.commit().await?;
    Ok((ids[0], ids[1], ids[2], ids[3]))
}
