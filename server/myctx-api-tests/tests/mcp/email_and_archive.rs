use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use http::StatusCode;
use myctx_sources::store::list_sources_to_sync;
use myctx_test_support::fixtures::{TestServer, json_arr, json_str};
use reqwest::Method;
use serde_json::{Value, json};
use uuid::Uuid;

fn manual_imap_payload(name: &str, default_tags: &[&str]) -> Value {
    json!({
        "name": name,
        "host": "imap.gmail.com",
        "port": 993,
        "tls_mode": "implicit",
        "username": "alice@gmail.com",
        "password": "super-secret-app-pw",
        "folders": ["INBOX"],
        "default_tags": default_tags,
        "sender_rules_text": "",
        "only_matching_rules": false,
        "save_attachments": true,
        "max_initial_messages": 25,
        "poll_interval_secs": 300,
        "enabled": true
    })
}

/// On-Demand Email MCP, Paperless-ngx MCP, and Console HTTP Selective Email & Feed API
pub async fn on_demand_email(
    env: &TestServer,
    alice_jwt: &str,
    bob_jwt: &str,
    dossier_id: &str,
    exhibit_id: &str,
) -> Result<()> {
    let alice_web = env.alice_web().await?;

    // Create source omitting `sync_mode` -> defaults to `"manual"`
    let manual_created = alice_web
        .post_json(
            "/api/sources",
            manual_imap_payload("Alice On-Demand Gmail", &["email", "immigration"]),
            StatusCode::CREATED,
        )
        .await?;
    assert_eq!(manual_created["source"]["sync_mode"], "manual");
    let manual_source_id = json_str(&manual_created["source"], "id")?.to_string();

    // Confirm background scheduler skips `manual` sources completely
    let targets = list_sources_to_sync(&env.pools).await?;
    assert!(
        targets
            .iter()
            .any(|t| t.source_id.to_string() == manual_source_id)
    );
    assert!(
        targets.iter().all(|t| !t.due),
        "sync_mode = 'manual' sources must never be due, got {targets:?}"
    );

    let ls_before = env.tool_ok(alice_jwt, "orient", json!({})).await?;
    let manual_src_summary = json_arr(&ls_before, "sources")?
        .iter()
        .find(|s| s["id"] == manual_source_id)
        .context("manual source must appear in orient.sources")?;
    assert_eq!(manual_src_summary["sync_mode"], "manual");
    assert_eq!(manual_src_summary["imported_count"], 0);

    let documents_before_search: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM context.records")
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;

    // 13.1 `search_sources` returns matching header with `import_status: "new"` and ZERO DB writes
    let searched = env
        .tool_ok(
            alice_jwt,
            "search_sources",
            json!({ "source_id": manual_source_id, "query": "I-485" }),
        )
        .await?;
    assert_eq!(searched["folder"], "INBOX");
    assert_eq!(searched["uidvalidity"], 9001);
    assert_eq!(searched["total_matches"], 1);
    assert_eq!(searched["returned"], 1);
    let hit0 = &searched["documents"][0];
    assert_eq!(hit0["source_id"], manual_source_id);
    assert_eq!(hit0["kind"], "imap");
    assert_eq!(hit0["folder"], "INBOX");
    assert_eq!(hit0["uidvalidity"], 9001);
    assert_eq!(hit0["uid"], 202);
    assert_eq!(hit0["subject"], "I-485 Receipt Notice");
    assert_eq!(hit0["has_attachments"], true);
    assert_eq!(hit0["import_status"], "new");
    assert!(hit0.get("existing_document_id").is_none());
    let imap_ext_key = json_str(hit0, "external_key")?.to_string();
    assert_eq!(searched["sources"][0]["source_id"], manual_source_id);
    assert_eq!(searched["sources"][0]["hit_count"], 1);
    assert_eq!(searched["sources"][0]["new_count"], 1);

    // 13.1b `manage_source(dismiss / undismiss)` on IMAP email + cross-user NOT_FOUND
    env.tool_err(
        bob_jwt,
        "manage_source",
        json!({
            "action": "dismiss",
            "source_id": manual_source_id,
            "external_key": imap_ext_key
        }),
        "NOT_FOUND",
    )
    .await?;

    let dis_res = env
        .tool_ok(
            alice_jwt,
            "manage_source",
            json!({
                "action": "dismiss",
                "source_id": manual_source_id,
                "external_key": imap_ext_key
            }),
        )
        .await?;
    assert_eq!(dis_res["action"], "dismiss");
    assert_eq!(dis_res["import_status"], "dismissed");

    let undis_res = env
        .tool_ok(
            alice_jwt,
            "manage_source",
            json!({
                "action": "undismiss",
                "source_id": manual_source_id,
                "external_key": imap_ext_key
            }),
        )
        .await?;
    assert_eq!(undis_res["action"], "undismiss");
    assert_eq!(undis_res["import_status"], "new");

    // 13.2 `get_source_document` reads full body + attachment summary with ZERO DB writes
    let got_email = env
        .tool_ok(
            alice_jwt,
            "get_source_document",
            json!({
                "source_id": manual_source_id,
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9001
            }),
        )
        .await?;
    assert_eq!(got_email["kind"], "imap");
    assert_eq!(got_email["uid"], 202);
    assert_eq!(got_email["uidvalidity"], 9001);
    assert_eq!(got_email["subject"], "I-485 Receipt Notice");
    assert_eq!(got_email["import_status"], "new");
    assert!(got_email.get("existing_document_id").is_none());
    assert!(json_str(&got_email, "body")?.contains("Form I-485 receipt notice"));
    let email_atts = json_arr(&got_email, "attachments")?;
    assert_eq!(email_atts.len(), 1);
    assert_eq!(email_atts[0]["filename"], "receipt-i485.pdf");
    assert_eq!(email_atts[0]["mime_type"], "application/pdf");
    assert_eq!(email_atts[0]["importable"], true);

    let documents_after_preview: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM context.records")
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(
        documents_after_preview, documents_before_search,
        "search_sources and get_source_document must be strictly read-only"
    );

    // 13.3 `import_source_document` imports email + PDF attachment + links `evidence_for` -> `dossier_id`
    let imp1 = env
        .tool_ok(
            alice_jwt,
            "import_source_document",
            json!({
                "source_id": manual_source_id,
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9001,
                "tags": ["uscis"],
                "link_to_id": dossier_id,
                "link_relation": "evidence_for",
                "link_note": "USCIS I-485 receipt",
                "reason": "import USCIS receipt notice for I-485 dossier"
            }),
        )
        .await?;
    assert_eq!(imp1["kind"], "imap");
    assert_eq!(imp1["outcome"], "created");
    assert_eq!(imp1["space"], env.alice_space);
    assert_eq!(imp1["attachments_saved"], 1);
    assert_eq!(imp1["link_added"], true);
    let imported_email_document_id = json_str(&imp1, "document_id")?.to_string();

    let imp_got = env
        .tool_ok(
            alice_jwt,
            "get_document",
            json!({ "id": imported_email_document_id }),
        )
        .await?;
    assert_eq!(json_arr(&imp_got, "files")?.len(), 1);
    assert_eq!(imp_got["files"][0]["filename"], "receipt-i485.pdf");
    let imp_out_links = json_arr(&imp_got["links"], "outgoing")?;
    assert_eq!(imp_out_links.len(), 1);
    assert_eq!(imp_out_links[0]["document_id"], dossier_id);
    assert_eq!(imp_out_links[0]["relation"], "evidence_for");
    assert_eq!(imp_out_links[0]["note"], "USCIS I-485 receipt");

    let ls_after = env.tool_ok(alice_jwt, "orient", json!({})).await?;
    let src_after = json_arr(&ls_after, "sources")?
        .iter()
        .find(|s| s["id"] == manual_source_id)
        .context("manual source missing from ls_after")?;
    assert_eq!(src_after["imported_count"], 1);

    // 13.3b `import_source_document(thread_messages: [...])`
    let imp_thread = env
        .tool_ok(
            alice_jwt,
            "import_source_document",
            json!({
                "source_id": manual_source_id,
                "thread_messages": [
                    { "folder": "INBOX", "uid": 202, "uidvalidity": 9001 },
                    { "folder": "INBOX", "uid": 203, "uidvalidity": 9001 }
                ],
                "tags": ["thread-test"],
                "reason": "import I-485 email thread"
            }),
        )
        .await?;
    assert_eq!(imp_thread["kind"], "imap");
    assert_eq!(imp_thread["outcome"], "created");
    assert_eq!(imp_thread["messages_imported"], 2);
    assert!(
        imp_thread["external_key"]
            .as_str()
            .unwrap_or_default()
            .starts_with("thread:")
    );

    // A reply imports the thread again. The attachment that became secret must not come back
    // as an ordinary file, which any assistant could open.
    let thread_id = json_str(&imp_thread, "document_id")?;
    let thread_url = format!("/api/content/records/{thread_id}");
    let detail = alice_web.get_json(&thread_url).await?;
    let receipt = json_str(&json_arr(&detail, "files")?[0], "id")?.to_string();
    let protection = format!("/api/content/files/{receipt}/protection");
    alice_web
        .put_status(&protection, json!({"is_secret":true}), StatusCode::OK)
        .await?;
    let reply = env
        .tool_ok(
            alice_jwt,
            "import_source_document",
            json!({
                "source_id": manual_source_id,
                "thread_messages": [
                    { "folder": "INBOX", "uid": 202, "uidvalidity": 9001 },
                    { "folder": "INBOX", "uid": 203, "uidvalidity": 9001 },
                    { "folder": "INBOX", "uid": 204, "uidvalidity": 9001 }
                ],
                "reason": "import the reply"
            }),
        )
        .await?;
    assert_eq!(reply["document_id"], thread_id);
    assert_eq!(reply["attachments_saved"], 0);
    let detail = alice_web.get_json(&thread_url).await?;
    assert!(json_str(&detail, "body")?.contains("REPLY-204"));
    let files = json_arr(&detail, "files")?;
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["id"], receipt);
    assert_eq!(files[0]["is_secret"], true);
    alice_web
        .put_status(&protection, json!({"is_secret":false}), StatusCode::OK)
        .await?;

    // 13.3c Importer-format keys belong to the source owner. The key is unused in both spaces,
    // so the relabel cannot fail on the unique index and the upsert cannot overwrite the thread.
    let fresh_thread_key = format!(
        "thread:{}:0123456789abcdef01234567",
        Uuid::parse_str(&manual_source_id)?.simple()
    );
    let bob_note = env
        .tool_ok(
            bob_jwt,
            "save_document",
            json!({ "title": "Flow 13 Relabel Target", "body": "plain", "reason": "relabel target" }),
        )
        .await?;
    let relabel_err = env
        .tool_err(
            bob_jwt,
            "save_document",
            json!({
                "id": bob_note["id"],
                "expected_revision": 1,
                "external_key": fresh_thread_key,
                "reason": "non-owner must not set an importer key"
            }),
            "INVALID_INPUT",
        )
        .await?;
    assert!(json_str(&relabel_err["error"], "message")?.contains("reserved"));
    let owner_keyed = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "title": "Flow 13 Owner Key",
                "body": "plain",
                "external_key": fresh_thread_key,
                "reason": "source owner may set an importer key"
            }),
        )
        .await?;
    assert_eq!(owner_keyed["outcome"], "created");
    // Import keys stay on the document, so an archived one cannot come back beside its replacement.
    let archived = env
        .tool_ok(
            alice_jwt,
            "manage_document",
            json!({ "action": "archive", "id": owner_keyed["id"], "expected_revision": 1, "reason": "replace" }),
        )
        .await?;
    let mut again = json!({
        "title": "Flow 13 Replacement",
        "external_key": fresh_thread_key,
        "reason": "same importer key"
    });
    let replacement = env
        .tool_ok(alice_jwt, "save_document", again.clone())
        .await?;
    assert_eq!(replacement["outcome"], "created");
    env.tool_err(
        alice_jwt,
        "manage_document",
        json!({
            "action": "restore",
            "id": owner_keyed["id"],
            "expected_revision": archived["version"],
            "reason": "importer key is taken"
        }),
        "EXTERNAL_KEY_CONFLICT",
    )
    .await?;
    again["body"] = json!("upserted");
    let upserted = env.tool_ok(alice_jwt, "save_document", again).await?;
    assert_eq!(upserted["id"], replacement["id"]);
    assert_eq!(upserted["outcome"], "updated");

    // 13.4 Idempotent re-import
    let searched2 = env
        .tool_ok(
            alice_jwt,
            "search_sources",
            json!({ "source_id": manual_source_id, "query": "I-485" }),
        )
        .await?;
    assert_eq!(searched2["documents"][0]["import_status"], "imported");
    assert_eq!(
        searched2["documents"][0]["existing_document_id"],
        imported_email_document_id
    );
    assert_eq!(searched2["documents"][0]["existing_space"], env.alice_space);

    let imp2 = env
        .tool_ok(
            alice_jwt,
            "import_source_document",
            json!({
                "source_id": manual_source_id,
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9001,
                "link_to_id": exhibit_id,
                "link_relation": "related_to",
                "link_note": "Secondary reference",
                "reason": "idempotent re-import adding second link"
            }),
        )
        .await?;
    assert_eq!(imp2["outcome"], "existing");
    assert_eq!(imp2["document_id"], imported_email_document_id);
    assert_eq!(imp2["attachments_saved"], 0);
    assert_eq!(imp2["link_added"], true);

    let imp_got2 = env
        .tool_ok(
            alice_jwt,
            "get_document",
            json!({ "id": imported_email_document_id }),
        )
        .await?;
    assert_eq!(
        imp_got2["version"], 1,
        "re-import must not overwrite existing document"
    );
    assert_eq!(json_arr(&imp_got2, "files")?.len(), 1);
    assert_eq!(json_arr(&imp_got2["links"], "outgoing")?.len(), 2);

    // 13.5 Archived skip
    env.tool_ok(
        alice_jwt,
        "manage_document",
        json!({
            "action": "archive",
            "id": imported_email_document_id,
            "expected_revision": 1,
            "reason": "archive imported email"
        }),
    )
    .await?;

    let searched_arch = env
        .tool_ok(
            alice_jwt,
            "search_sources",
            json!({ "source_id": manual_source_id, "query": "I-485" }),
        )
        .await?;
    assert_eq!(searched_arch["documents"][0]["import_status"], "archived");

    let imp_arch = env
        .tool_ok(
            alice_jwt,
            "import_source_document",
            json!({
                "source_id": manual_source_id,
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9001,
                "reason": "archived email must not zombie re-import"
            }),
        )
        .await?;
    assert_eq!(imp_arch["outcome"], "archived_skip");
    assert_eq!(imp_arch["document_id"], imported_email_document_id);
    assert_eq!(imp_arch["attachments_saved"], 0);

    // 13.6 UIDVALIDITY mismatch returns clean conflict error
    let bad_uv_get = env
        .tool_err(
            alice_jwt,
            "get_source_document",
            json!({
                "source_id": manual_source_id,
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9999
            }),
            "EXTERNAL_KEY_CONFLICT",
        )
        .await?;
    assert!(json_str(&bad_uv_get["error"], "message")?.contains("UIDVALIDITY"));

    env.tool_err(
        alice_jwt,
        "import_source_document",
        json!({
            "source_id": manual_source_id,
            "folder": "INBOX",
            "uid": 202,
            "uidvalidity": 9999,
            "reason": "mismatched uidvalidity must fail"
        }),
        "EXTERNAL_KEY_CONFLICT",
    )
    .await?;

    // 13.7 Cross-user isolation: Bob gets NOT_FOUND on Alice's source across all 3 tools
    env.tool_err(
        bob_jwt,
        "search_sources",
        json!({ "source_id": manual_source_id, "query": "I-485" }),
        "NOT_FOUND",
    )
    .await?;
    env.tool_err(
        bob_jwt,
        "get_source_document",
        json!({
            "source_id": manual_source_id,
            "folder": "INBOX",
            "uid": 202,
            "uidvalidity": 9001
        }),
        "NOT_FOUND",
    )
    .await?;
    env.tool_err(
        bob_jwt,
        "import_source_document",
        json!({
            "source_id": manual_source_id,
            "folder": "INBOX",
            "uid": 202,
            "uidvalidity": 9001,
            "reason": "cross-user import must fail"
        }),
        "NOT_FOUND",
    )
    .await?;

    // 13.7b Paperless-ngx MCP E2E
    let pl_setup_link = env
        .tool_ok(
            alice_jwt,
            "manage_source",
            json!({
                "action": "setup_link",
                "kind": "paperless",
                "name": "Home Paperless",
                "host_or_url": "https://paperless.example.com"
            }),
        )
        .await?;
    assert_eq!(pl_setup_link["action"], "setup_link");
    assert!(
        pl_setup_link["instructions"]
            .as_str()
            .unwrap_or_default()
            .contains("API token")
    );

    let pl_created = alice_web
        .post_json(
            "/api/sources",
            json!({
                "kind": "paperless",
                "name": "Home Paperless",
                "base_url": "https://paperless.example.com",
                "api_token": "pl-test-token-secret",
                "default_tags": ["paperless"],
                "save_pdf": false,
                "sync_mode": "manual",
                "enabled": true
            }),
            StatusCode::CREATED,
        )
        .await?;
    let pl_source_id = json_str(&pl_created["source"], "id")?.to_string();

    env.tool_err(
        alice_jwt,
        "search_sources",
        json!({ "kind": "paperless", "folder": "INBOX" }),
        "INVALID_INPUT",
    )
    .await?;

    let pl_searched = env
        .tool_ok(
            alice_jwt,
            "search_sources",
            json!({ "kind": "paperless", "query": "Lease" }),
        )
        .await?;
    assert_eq!(pl_searched["returned"], 1);
    let pl_hit = &pl_searched["documents"][0];
    assert_eq!(pl_hit["kind"], "paperless");
    assert_eq!(pl_hit["paperless_document_id"], 418);
    assert_eq!(pl_hit["title"], "2026 Lease Agreement");
    assert_eq!(pl_hit["correspondent"], "Oakwood Realty");
    assert_eq!(pl_hit["import_status"], "new");
    let pl_ext_key = json_str(pl_hit, "external_key")?.to_string();

    assert_eq!(
        env.tool_ok(
            alice_jwt,
            "manage_source",
            json!({
                "action": "dismiss",
                "source_id": pl_source_id,
                "external_key": pl_ext_key
            }),
        )
        .await?["import_status"],
        "dismissed"
    );
    assert_eq!(
        env.tool_ok(
            alice_jwt,
            "manage_source",
            json!({
                "action": "undismiss",
                "source_id": pl_source_id,
                "external_key": pl_ext_key
            }),
        )
        .await?["import_status"],
        "new"
    );

    env.tool_err(
        alice_jwt,
        "manage_source",
        json!({ "action": "update", "source_id": pl_source_id, "sync_mode": "auto" }),
        "INVALID_INPUT",
    )
    .await?;

    let pl_renamed = env
        .tool_ok(
            alice_jwt,
            "manage_source",
            json!({
                "action": "update",
                "source_id": pl_source_id,
                "name": "Home Paperless Vault"
            }),
        )
        .await?;
    assert_eq!(pl_renamed["name"], "Home Paperless Vault");

    let pl_preview = env
        .tool_ok(
            alice_jwt,
            "get_source_document",
            json!({ "source_id": pl_source_id, "paperless_document_id": 418 }),
        )
        .await?;
    assert_eq!(pl_preview["kind"], "paperless");
    assert_eq!(pl_preview["paperless_document_id"], 418);
    assert_eq!(pl_preview["title"], "2026 Lease Agreement");
    assert!(
        pl_preview["body"]
            .as_str()
            .unwrap_or_default()
            .contains("123 Main St")
    );

    let pl_imp = env
        .tool_ok(
            alice_jwt,
            "import_source_document",
            json!({
                "source_id": pl_source_id,
                "paperless_document_id": 418,
                "tags": ["lease"],
                "save_attachments": true,
                "link_to_id": dossier_id,
                "link_relation": "evidence_for",
                "link_note": "Lease PDF from Paperless",
                "reason": "import 2026 lease from Paperless"
            }),
        )
        .await?;
    assert_eq!(pl_imp["kind"], "paperless");
    assert_eq!(pl_imp["outcome"], "created");
    assert_eq!(pl_imp["pdf_saved"], true);
    assert_eq!(pl_imp["external_uri"], "paperless:doc/418");
    assert_eq!(pl_imp["link_added"], true);

    // Without a copy of the PDF, the record keeps only a link. The text from Paperless has no
    // contents to belong to, and must not stop the import.
    let links_only = alice_web
        .post_json(
            "/api/sources",
            json!({
                "kind": "paperless",
                "name": "Paperless links",
                "base_url": "https://paperless.example.com",
                "api_token": "pl-test-token-secret",
                "default_tags": ["paperless"],
                "save_pdf": false,
                "sync_mode": "manual",
                "enabled": true
            }),
            StatusCode::CREATED,
        )
        .await?;
    let links_only_id = json_str(&links_only["source"], "id")?;
    let reference = env
        .tool_ok(
            alice_jwt,
            "import_source_document",
            json!({
                "source_id": links_only_id,
                "paperless_document_id": 418,
                "reason": "keep a link to the lease"
            }),
        )
        .await?;
    assert_eq!(reference["outcome"], "created");
    assert_eq!(reference["pdf_saved"], false);
    assert_eq!(reference["attachments_saved"], 1);
    env.tool_ok(
        alice_jwt,
        "manage_source",
        json!({ "action": "update", "source_id": links_only_id, "enabled": false }),
    )
    .await?;

    let pl_paused = env
        .tool_ok(
            alice_jwt,
            "manage_source",
            json!({ "action": "update", "source_id": pl_source_id, "enabled": false }),
        )
        .await?;
    assert_eq!(pl_paused["enabled"], false);

    // 13.8 Console HTTP Selective Email API + Feed + Triage
    let bob_web = env.bob_web().await?;

    let console_src_json = alice_web
        .post_json(
            "/api/sources",
            manual_imap_payload("Alice Console Selective Gmail", &["email"]),
            StatusCode::CREATED,
        )
        .await?;
    let console_source_id = json_str(&console_src_json["source"], "id")?.to_string();

    let search_path = format!("/api/sources/{console_source_id}/emails/search");
    let preview_path = format!("/api/sources/{console_source_id}/emails/preview");
    let import_path = format!("/api/sources/{console_source_id}/emails/import");
    let dismiss_path = format!("/api/sources/{console_source_id}/emails/dismiss");
    let undismiss_path = format!("/api/sources/{console_source_id}/emails/undismiss");
    let feed_path = "/api/sources/feed".to_string();

    // A well-formed email key cannot be used with a Paperless connector.
    let wrong_key = format!(
        "email:{}:0123456789abcdef01234567",
        pl_source_id.replace('-', "")
    );
    for action in ["dismiss", "undismiss"] {
        alice_web
            .post_status(
                &format!("/api/sources/{pl_source_id}/emails/{action}"),
                json!({ "external_key": wrong_key }),
                StatusCode::BAD_REQUEST,
            )
            .await?;
        env.tool_err(
            alice_jwt,
            "manage_source",
            json!({ "action": action, "source_id": pl_source_id, "external_key": wrong_key }),
            "INVALID_INPUT",
        )
        .await?;
    }
    let recorded: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM ingest.email_triage WHERE source_id = $1::uuid AND external_key = $2)
             OR EXISTS (SELECT 1 FROM ingest.audit_log WHERE source_id = $1::uuid AND details->>'external_key' = $2)",
    ).bind(&pl_source_id).bind(&wrong_key).fetch_one(&env.ephemeral_admin_pool).await?;
    assert!(!recorded);

    // Auth & CSRF enforcement across all routes
    for (path, body) in [
        (&feed_path, json!({ "limit": 30 })),
        (&search_path, json!({ "query": "I-485" })),
        (
            &preview_path,
            json!({ "folder": "INBOX", "uid": 202, "uidvalidity": 9001 }),
        ),
        (
            &import_path,
            json!({ "folder": "INBOX", "uid": 202, "uidvalidity": 9001 }),
        ),
        (
            &dismiss_path,
            json!({ "external_key": "email:00000000000000000000000000000000:0123456789abcdef01234567" }),
        ),
        (
            &undismiss_path,
            json!({ "external_key": "email:00000000000000000000000000000000:0123456789abcdef01234567" }),
        ),
    ] {
        assert_eq!(
            env.sources_api(Method::POST, path, None, None, Some(body.clone()))
                .await?
                .status(),
            StatusCode::UNAUTHORIZED,
            "unauthenticated POST {path} must return 401"
        );
        assert_eq!(
            env.sources_api(
                Method::POST,
                path,
                Some(&alice_web.cookie),
                None,
                Some(body),
            )
            .await?
            .status(),
            StatusCode::FORBIDDEN,
            "missing CSRF on POST {path} must return 403"
        );
    }

    assert_eq!(
        alice_web
            .post_bad_origin(&search_path, json!({ "query": "I-485" }))
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // Invalid payloads -> 400
    for (path, bad_body) in [
        (
            "/api/sources/not-a-uuid/emails/search".to_string(),
            json!({}),
        ),
        (search_path.clone(), json!({ "query": "x".repeat(201) })),
        (search_path.clone(), json!({ "since": "not-a-date" })),
        (
            search_path.clone(),
            json!({ "since": "2026-12-10", "before": "2026-12-01" }),
        ),
        (
            preview_path.clone(),
            json!({ "folder": "INBOX", "uid": 0, "uidvalidity": 9001 }),
        ),
        (
            preview_path.clone(),
            json!({ "folder": "INBOX", "uid": 202, "uidvalidity": 0 }),
        ),
        (
            import_path.clone(),
            json!({ "folder": "   ", "uid": 202, "uidvalidity": 9001 }),
        ),
        (
            import_path.clone(),
            json!({
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9001,
                "link_relation": "evidence_for"
            }),
        ),
    ] {
        alice_web
            .post_status(&path, bad_body, StatusCode::BAD_REQUEST)
            .await?;
    }

    // Cross-user isolation: Bob gets uniform 404 on all routes
    for (path, body) in [
        (&feed_path, json!({ "source_id": console_source_id })),
        (&search_path, json!({ "query": "I-485" })),
        (
            &preview_path,
            json!({ "folder": "INBOX", "uid": 202, "uidvalidity": 9001 }),
        ),
        (
            &import_path,
            json!({ "folder": "INBOX", "uid": 202, "uidvalidity": 9001 }),
        ),
        (
            &dismiss_path,
            json!({ "external_key": "raw-should-still-be-404-for-bob" }),
        ),
        (
            &undismiss_path,
            json!({ "external_key": "raw-should-still-be-404-for-bob" }),
        ),
    ] {
        bob_web
            .post_status(path, body, StatusCode::NOT_FOUND)
            .await?;
    }

    // Alice search + preview via Console HTTP -> 200 and ZERO DB writes
    let documents_before_http_preview: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM context.records")
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;

    let http_search = alice_web
        .post_json(
            &search_path,
            json!({ "query": "I-485", "limit": 20 }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(http_search["source_id"], console_source_id);
    assert_eq!(http_search["folder"], "INBOX");
    assert_eq!(http_search["uidvalidity"], 9001);
    assert_eq!(http_search["total_matches"], 1);
    assert_eq!(http_search["messages"][0]["uid"], 202);
    assert_eq!(http_search["messages"][0]["import_status"], "new");

    let http_preview = alice_web
        .post_json(
            &preview_path,
            json!({
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9001,
                "max_body_chars": 20000
            }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(http_preview["uid"], 202);
    assert_eq!(http_preview["uidvalidity"], 9001);
    assert_eq!(http_preview["import_status"], "new");
    assert!(json_str(&http_preview, "body")?.contains("Form I-485 receipt notice"));
    assert_eq!(
        http_preview["attachments"][0]["filename"],
        "receipt-i485.pdf"
    );

    let documents_after_http_preview: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM context.records")
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(
        documents_after_http_preview, documents_before_http_preview,
        "Console HTTP search + preview must perform ZERO context.records writes"
    );

    // Unified Live Email Feed + TTL Cache + Persistent Hash-Only Dismiss/Undismiss Triage
    let feed_first = alice_web
        .post_json(
            &feed_path,
            json!({ "source_id": console_source_id, "limit": 30 }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(feed_first["cached"], false);
    assert_eq!(json_arr(&feed_first, "sources")?.len(), 1);
    assert_eq!(feed_first["sources"][0]["ok"], true);
    assert_eq!(feed_first["sources"][0]["hit_count"], 1);
    assert_eq!(feed_first["sources"][0]["new_count"], 1);
    assert_eq!(feed_first["counts"]["new"], 1);
    assert_eq!(feed_first["counts"]["dismissed"], 0);
    assert_eq!(feed_first["counts"]["total"], 1);
    assert_eq!(feed_first["messages"][0]["import_status"], "new");
    let feed_ext_key = json_str(&feed_first["messages"][0], "external_key")?.to_string();

    // Cross-mailbox MCP `search_sources` with `source_id` omitted
    let unified_all = env
        .tool_ok(alice_jwt, "search_sources", json!({ "query": "I-485" }))
        .await?;
    assert!(unified_all.get("source_id").is_none());
    assert_eq!(unified_all["returned"], 2);
    let unified_sources = json_arr(&unified_all, "sources")?;
    assert_eq!(unified_sources.len(), 2);
    let unified_manual_src = unified_sources
        .iter()
        .find(|s| s["source_id"] == manual_source_id)
        .context("manual_source_id must appear in unified sources")?;
    assert_eq!(unified_manual_src["ok"], true);
    assert_eq!(unified_manual_src["hit_count"], 1);
    assert_eq!(unified_manual_src["new_count"], 0);
    let unified_console_src = unified_sources
        .iter()
        .find(|s| s["source_id"] == console_source_id)
        .context("console_source_id must appear in unified sources")?;
    assert_eq!(unified_console_src["ok"], true);
    assert_eq!(unified_console_src["hit_count"], 1);
    assert_eq!(unified_console_src["new_count"], 1);
    json_arr(&unified_all, "documents")?.iter().for_each(|hit| {
        assert!(hit["source_id"].is_string());
        assert!(hit["source_name"].is_string());
        assert_eq!(hit["folder"], "INBOX");
        assert_eq!(hit["uidvalidity"], 9001);
    });

    let unified_new = env
        .tool_ok(
            alice_jwt,
            "search_sources",
            json!({ "query": "I-485", "status": "new" }),
        )
        .await?;
    assert_eq!(unified_new["returned"], 1);
    let new_hit = &unified_new["documents"][0];
    assert_eq!(new_hit["source_id"], console_source_id);
    assert_eq!(new_hit["import_status"], "new");
    assert_eq!(new_hit["folder"], "INBOX");
    assert_eq!(new_hit["uidvalidity"], 9001);
    assert_eq!(json_arr(&unified_new, "sources")?.len(), 2);

    let bad_status = env
        .mcp_call(
            alice_jwt,
            "tools/call",
            json!({
                "name": "search_sources",
                "arguments": { "status": "unknown_status" }
            }),
        )
        .await?;
    assert_eq!(bad_status["result"]["isError"], true);
    assert!(
        bad_status["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .contains("unknown_status"),
        "expected schema deserialization error for unknown_status, got: {bad_status}"
    );

    // Second identical feed call hits raw-header TTL cache
    let feed_cached = alice_web
        .post_json(
            &feed_path,
            json!({ "source_id": console_source_id, "limit": 30 }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(feed_cached["cached"], true);
    assert_eq!(feed_cached["messages"][0]["import_status"], "new");

    // Invalid / cross-source external_key on /dismiss -> 400
    for bad_key in [
        "Subject: I-485 Receipt Notice",
        "email:00000000000000000000000000000000:0123456789abcdef01234567",
    ] {
        alice_web
            .post_status(
                &dismiss_path,
                json!({ "external_key": bad_key }),
                StatusCode::BAD_REQUEST,
            )
            .await?;
    }

    let dismiss_json = alice_web
        .post_json(
            &dismiss_path,
            json!({ "external_key": feed_ext_key }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(dismiss_json["source_id"], console_source_id);
    assert_eq!(dismiss_json["external_key"], feed_ext_key);
    assert_eq!(dismiss_json["import_status"], "dismissed");

    let dismiss_audit_details: Value = sqlx::query_scalar(
        "SELECT details
         FROM ingest.audit_log
         WHERE source_id = $1::uuid AND action = 'email.dismissed'
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(&console_source_id)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(
        dismiss_audit_details,
        json!({ "external_key": feed_ext_key })
    );

    // Cache hit re-annotates fresh DB status -> `dismissed`
    let feed_after_dismiss = alice_web
        .post_json(
            &feed_path,
            json!({ "source_id": console_source_id, "limit": 30 }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(feed_after_dismiss["cached"], true);
    assert_eq!(feed_after_dismiss["counts"]["dismissed"], 1);
    assert_eq!(feed_after_dismiss["counts"]["new"], 0);
    assert_eq!(feed_after_dismiss["sources"][0]["new_count"], 0);
    assert_eq!(
        feed_after_dismiss["messages"][0]["import_status"],
        "dismissed"
    );

    assert_eq!(
        alice_web
            .post_json(&search_path, json!({ "query": "I-485" }), StatusCode::OK)
            .await?["messages"][0]["import_status"],
        "dismissed"
    );
    assert_eq!(
        alice_web
            .post_json(
                &preview_path,
                json!({ "folder": "INBOX", "uid": 202, "uidvalidity": 9001 }),
                StatusCode::OK,
            )
            .await?["import_status"],
        "dismissed"
    );

    assert_eq!(
        alice_web
            .post_json(
                &undismiss_path,
                json!({ "external_key": feed_ext_key }),
                StatusCode::OK,
            )
            .await?["import_status"],
        "new"
    );

    let undismiss_audit_details: Value = sqlx::query_scalar(
        "SELECT details
         FROM ingest.audit_log
         WHERE source_id = $1::uuid AND action = 'email.undismissed'
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(&console_source_id)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(
        undismiss_audit_details,
        json!({ "external_key": feed_ext_key })
    );

    // Re-dismiss before importing so we prove import auto-clears `ingest.email_triage`
    alice_web
        .post_status(
            &dismiss_path,
            json!({ "external_key": feed_ext_key }),
            StatusCode::OK,
        )
        .await?;

    let feed_refreshed = alice_web
        .post_json(
            &feed_path,
            json!({ "source_id": console_source_id, "limit": 30, "refresh": true }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(feed_refreshed["cached"], false);
    assert_eq!(feed_refreshed["messages"][0]["import_status"], "dismissed");

    // UIDVALIDITY mismatch -> 409 Conflict on preview & import
    alice_web
        .post_status(
            &preview_path,
            json!({ "folder": "INBOX", "uid": 202, "uidvalidity": 9999 }),
            StatusCode::CONFLICT,
        )
        .await?;
    alice_web
        .post_status(
            &import_path,
            json!({ "folder": "INBOX", "uid": 202, "uidvalidity": 9999 }),
            StatusCode::CONFLICT,
        )
        .await?;

    // Selective import via Console HTTP -> 200 created + PDF + link + UI audit row
    let http_import = alice_web
        .post_json(
            &import_path,
            json!({
                "folder": "INBOX",
                "uid": 202,
                "uidvalidity": 9001,
                "tags": ["console-import"],
                "save_attachments": true,
                "link_to_id": dossier_id,
                "link_relation": "evidence_for",
                "link_note": "Imported from web console"
            }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(http_import["outcome"], "created");
    assert_eq!(http_import["space"], env.alice_space);
    assert_eq!(http_import["attachments_saved"], 1);
    assert_eq!(http_import["link_added"], true);
    let console_imported_id = json_str(&http_import, "document_id")?.to_string();

    let (audit_actor, audit_jti, audit_kid): (String, Option<String>, Option<String>) =
        sqlx::query_as(
            "SELECT actor, session_jti, auth_key_id
             FROM ingest.audit_log
             WHERE source_id = $1::uuid AND action = 'import_email'
             ORDER BY id DESC
             LIMIT 1",
        )
        .bind(&console_source_id)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(audit_actor, "sources-ui");
    assert!(audit_jti.as_deref().is_some_and(|s| !s.is_empty()));
    assert!(audit_kid.is_none());

    let count_triage = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*)::bigint
             FROM ingest.email_triage
             WHERE source_id = $1::uuid AND external_key = $2",
        )
        .bind(&console_source_id)
        .bind(&feed_ext_key)
        .fetch_one(&env.ephemeral_admin_pool)
        .await
    };
    assert_eq!(
        count_triage().await?,
        0,
        "import_source_email must auto-delete matching ingest.email_triage row on Created"
    );

    // Precedence check: `Imported > Dismissed`
    let dismiss_imported = alice_web
        .post_json(
            &dismiss_path,
            json!({ "external_key": feed_ext_key }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(
        dismiss_imported["import_status"], "imported",
        "Imported must take precedence over Dismissed"
    );

    let feed_imported_prec = alice_web
        .post_json(
            &feed_path,
            json!({ "source_id": console_source_id, "limit": 30 }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(feed_imported_prec["counts"]["imported"], 1);
    assert_eq!(feed_imported_prec["counts"]["dismissed"], 0);
    assert_eq!(
        feed_imported_prec["messages"][0]["import_status"],
        "imported"
    );

    let http_reimport = alice_web
        .post_json(
            &import_path,
            json!({ "folder": "INBOX", "uid": 202, "uidvalidity": 9001 }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(http_reimport["outcome"], "existing");
    assert_eq!(http_reimport["document_id"], console_imported_id);
    assert_eq!(http_reimport["attachments_saved"], 0);
    assert_eq!(http_reimport["link_added"], false);

    assert_eq!(
        count_triage().await?,
        0,
        "import_source_email must auto-delete matching ingest.email_triage row on Existing"
    );

    // 13.9 Thread merge only when every reader of the record can read the destination
    let thread_id = json_str(&imp_thread, "document_id")?.to_string();
    let thread_msgs = |uids: &[u32]| -> Value {
        uids.iter()
            .map(|uid| json!({ "folder": "INBOX", "uid": uid, "uidvalidity": 9001 }))
            .collect()
    };
    let thread_body = |jwt: &str| {
        let jwt = jwt.to_string();
        let id = thread_id.clone();
        async move {
            let got = env
                .tool_ok(&jwt, "get_document", json!({ "id": id }))
                .await?;
            Ok::<_, anyhow::Error>((json_str(&got, "body")?.to_string(), got["version"].clone()))
        }
    };

    let merged = env
        .tool_ok(
            alice_jwt,
            "import_source_document",
            json!({
                "source_id": manual_source_id,
                "thread_messages": thread_msgs(&[202, 203, 204]),
                "reason": "merge a reply into a private thread"
            }),
        )
        .await?;
    assert_eq!(merged["outcome"], "existing");
    assert_eq!(merged["document_id"], thread_id);
    let before = thread_body(alice_jwt).await?;
    assert!(before.0.contains("REPLY-204"));

    // The update rebuilds the record, so a request without the saved messages must not run.
    let partial = env
        .tool_err(
            alice_jwt,
            "import_source_document",
            json!({
                "source_id": manual_source_id,
                "thread_messages": thread_msgs(&[204, 205]),
                "reason": "only the newest replies are in the feed"
            }),
            "EXTERNAL_KEY_CONFLICT",
        )
        .await?;
    assert!(json_str(&partial["error"], "message")?.contains("one at a time"));
    assert_eq!(thread_body(alice_jwt).await?, before);

    // An import that waits for someone's edit must not overwrite it.
    let mut edit = env.ephemeral_admin_pool.begin().await?;
    sqlx::query("UPDATE context.records SET body = body || ' EDITED' WHERE id = $1::uuid")
        .bind(&thread_id)
        .execute(&mut *edit)
        .await?;
    let commit_once_blocked = async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM pg_stat_activity
             WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0)",
        )
        .fetch_one(&env.ephemeral_admin_pool)
        .await?
        {}
        edit.commit().await
    };
    let (committed, raced) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(
            commit_once_blocked,
            env.tool_err(
                alice_jwt,
                "import_source_document",
                json!({
                    "source_id": manual_source_id,
                    "thread_messages": thread_msgs(&[202, 203, 204, 205]),
                    "reason": "add a reply while the record is edited"
                }),
                "EXTERNAL_KEY_CONFLICT",
            )
        )
    })
    .await?;
    committed?;
    raced?;
    assert!(thread_body(alice_jwt).await?.0.ends_with(" EDITED"));

    env.tool_ok(
        alice_jwt,
        "manage_document_access",
        json!({
            "id": thread_id,
            "action": "add_member",
            "member": env.bob_role,
            "role": "read",
            "reason": "share the thread with bob"
        }),
    )
    .await?;
    let (_, version_before) = thread_body(alice_jwt).await?;
    let refused = env
        .tool_err(
            alice_jwt,
            "import_source_document",
            json!({
                "source_id": manual_source_id,
                "thread_messages": thread_msgs(&[202, 203, 204, 205]),
                "reason": "bob could read a reply meant for the personal space"
            }),
            "EXTERNAL_KEY_CONFLICT",
        )
        .await?;
    assert!(json_str(&refused["error"], "message")?.contains("Confirm with the user"));
    let (bob_body, version_after) = thread_body(bob_jwt).await?;
    assert!(!bob_body.contains("PRIVATE-REPLY-205"));
    assert_eq!(version_after, version_before);

    env.tool_ok(
        alice_jwt,
        "manage_document_access",
        json!({
            "id": thread_id,
            "action": "remove_member",
            "member": env.bob_role,
            "reason": "share the thread through the family circle only"
        }),
    )
    .await?;
    let (_, version_unshared) = thread_body(alice_jwt).await?;
    env.tool_ok(
        alice_jwt,
        "manage_document",
        json!({
            "action": "move_space",
            "id": thread_id,
            "expected_revision": version_unshared,
            "target_space": "family",
            "reason": "keep the thread in the family circle"
        }),
    )
    .await?;
    // The family circle link is a reader outside the personal space, so the default destination is refused.
    env.tool_err(
        alice_jwt,
        "import_source_document",
        json!({
            "source_id": manual_source_id,
            "thread_messages": thread_msgs(&[202, 203, 204, 205]),
            "reason": "family could read a reply meant for the personal space"
        }),
        "EXTERNAL_KEY_CONFLICT",
    )
    .await?;
    let merged_family = env
        .tool_ok(
            alice_jwt,
            "import_source_document",
            json!({
                "source_id": manual_source_id,
                "thread_messages": thread_msgs(&[202, 203, 204, 205]),
                "space": "family",
                "reason": "merge a reply into the family thread"
            }),
        )
        .await?;
    assert_eq!(merged_family["outcome"], "existing");
    let (bob_body, version_family) = thread_body(bob_jwt).await?;
    assert!(bob_body.contains("PRIVATE-REPLY-205"));

    // Restore the thread to Alice's space for later flows.
    env.tool_ok(
        alice_jwt,
        "manage_document",
        json!({
            "action": "move_space",
            "id": thread_id,
            "expected_revision": version_family,
            "target_space": env.alice_space,
            "reason": "restore the thread for later flows"
        }),
    )
    .await?;

    Ok(())
}

/// Web Content Archive/Restore/Bulk-Archive + MCP Bulk Archive & Restore
pub async fn archive_restore(
    env: &TestServer,
    alice_jwt: &str,
    bob_jwt: &str,
    kid_jwt: &str,
) -> Result<()> {
    let alice = env.alice_web().await?;
    let bob = env.bob_web().await?;

    let web_document = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "title": "Flow 14 Web Archive Target",
                "body": "Owned by Alice, shared with Bob for archive/restore testing.",
                "tags": ["flow14"],
                "external_key": "f14-web-key",
                "reason": "create web archive test document"
            }),
        )
        .await?;
    let web_document_id = json_str(&web_document, "id")?.to_string();

    env.tool_ok(
        alice_jwt,
        "manage_document_access",
        json!({
            "id": web_document_id,
            "action": "add_member",
            "member": env.bob_role,
            "role": "read",
            "reason": "share web_document read-only with bob"
        }),
    )
    .await?;

    // 14.1 Web Content API CSRF & Origin guards -> 403
    let arch_path = format!("/api/content/records/{web_document_id}/archive");
    let restore_path = format!("/api/content/records/{web_document_id}/restore");
    for (path, csrf, body) in [
        (
            arch_path.as_str(),
            Some("forged-csrf-token"),
            json!({ "expected_revision": 1 }),
        ),
        (arch_path.as_str(), None, json!({ "expected_revision": 1 })),
        (
            restore_path.as_str(),
            Some("forged-csrf-token"),
            json!({ "expected_revision": 1 }),
        ),
        (
            "/api/content/records/bulk-archive",
            Some("forged-csrf-token"),
            json!({ "ids": [web_document_id] }),
        ),
    ] {
        assert_eq!(
            env.sources_api(Method::POST, path, Some(&alice.cookie), csrf, Some(body))
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        alice
            .post_bad_origin(&arch_path, json!({ "expected_revision": 1 }))
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // 14.2 Web Content API archive & restore
    bob.post_status(
        &arch_path,
        json!({ "expected_revision": 1 }),
        StatusCode::FORBIDDEN,
    )
    .await?;

    env.tool_ok(
        alice_jwt,
        "manage_document_access",
        json!({
            "id": web_document_id,
            "action": "set_member_role",
            "member": env.bob_role,
            "role": "write",
            "reason": "test write non-owner archive block"
        }),
    )
    .await?;
    bob.post_status(
        &arch_path,
        json!({ "expected_revision": 1 }),
        StatusCode::FORBIDDEN,
    )
    .await?;

    alice
        .post_status(
            &arch_path,
            json!({ "expected_revision": 99 }),
            StatusCode::CONFLICT,
        )
        .await?;

    let arch_json = alice
        .post_json(
            &arch_path,
            json!({ "expected_revision": 1, "reason": "web archive test" }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(arch_json["id"], web_document_id);
    assert_eq!(arch_json["changed"], true);
    assert!(arch_json["archived_at"].is_string());
    let web_archived_ver = arch_json["version"]
        .as_i64()
        .context("missing version on arch_json")?;

    assert_eq!(
        alice
            .post_json(&arch_path, json!({ "expected_revision": 1 }), StatusCode::OK)
            .await?["changed"],
        false
    );

    bob.post_status(
        &restore_path,
        json!({ "expected_revision": web_archived_ver }),
        StatusCode::FORBIDDEN,
    )
    .await?;
    env.tool_ok(
        alice_jwt,
        "manage_document_access",
        json!({
            "id": web_document_id,
            "action": "set_member_role",
            "member": env.bob_role,
            "role": "read",
            "reason": "test read non-owner restore block"
        }),
    )
    .await?;
    bob.post_status(
        &restore_path,
        json!({ "expected_revision": web_archived_ver }),
        StatusCode::FORBIDDEN,
    )
    .await?;

    alice
        .post_status(
            &restore_path,
            json!({ "expected_revision": 99 }),
            StatusCode::CONFLICT,
        )
        .await?;

    let dup_web = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "title": "Active Duplicate Key Document",
                "body": "Takes f14-web-key over while web_document is archived.",
                "tags": ["flow14"],
                "external_key": "f14-web-key",
                "reason": "a newer document takes the key"
            }),
        )
        .await?;
    let dup_web_id = json_str(&dup_web, "id")?.to_string();

    let res_json = alice
        .post_json(
            &restore_path,
            json!({ "expected_revision": web_archived_ver, "reason": "web restore test" }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(res_json["id"], web_document_id);
    assert_eq!(res_json["changed"], true);
    assert!(res_json["archived_at"].is_null());
    // The key stays with the newer document.
    let keyed = env
        .tool_ok(
            alice_jwt,
            "get_document",
            json!({ "space": env.alice_space, "external_key": "f14-web-key" }),
        )
        .await?;
    assert_eq!(keyed["id"], dup_web_id);
    env.tool_ok(
        alice_jwt,
        "manage_document",
        json!({ "action": "archive", "id": dup_web_id, "expected_revision": 1, "reason": "seed bulk archive" }),
    )
    .await?;

    assert_eq!(
        alice
            .post_json(
                &restore_path,
                json!({ "expected_revision": web_archived_ver }),
                StatusCode::OK,
            )
            .await?["changed"],
        false
    );

    // 14.3 Web Content API `POST /api/content/records/bulk-archive` (zero existence oracle)
    let bulk_a_id = json_str(
        &env.tool_ok(
            alice_jwt,
            "save_document",
            json!({ "title": "Web Bulk A", "body": "a", "tags": ["flow14"], "reason": "bulk a" }),
        )
        .await?,
        "id",
    )?
    .to_string();
    let bulk_b_id = json_str(
        &env.tool_ok(
            alice_jwt,
            "save_document",
            json!({ "title": "Web Bulk B", "body": "b", "tags": ["flow14"], "reason": "bulk b" }),
        )
        .await?,
        "id",
    )?
    .to_string();
    let bob_priv_id = json_str(
        &env.tool_ok(
            bob_jwt,
            "save_document",
            json!({ "title": "Bob Private Bulk", "body": "priv", "tags": ["flow14"], "reason": "bob priv" }),
        )
        .await?,
        "id",
    )?
    .to_string();
    let bob_shared_ro_id = json_str(
        &env.tool_ok(
            bob_jwt,
            "save_document",
            json!({ "title": "Bob Shared Read Bulk", "body": "ro", "tags": ["flow14"], "reason": "bob shared ro" }),
        )
        .await?,
        "id",
    )?
    .to_string();

    env.tool_ok(
        bob_jwt,
        "manage_document_access",
        json!({
            "id": bob_shared_ro_id,
            "action": "add_member",
            "member": env.alice_role,
            "role": "read",
            "reason": "share read-only with alice"
        }),
    )
    .await?;
    let nonexistent_id = Uuid::now_v7().to_string();

    let wb = alice
        .post_json(
            "/api/content/records/bulk-archive",
            json!({
                "ids": [
                    bulk_a_id,
                    bulk_b_id,
                    bulk_a_id,
                    dup_web_id,
                    bob_shared_ro_id,
                    bob_priv_id,
                    nonexistent_id
                ],
                "reason": "web bulk archive"
            }),
            StatusCode::OK,
        )
        .await?;
    let wb_archived: Vec<&str> = json_arr(&wb, "archived_ids")?
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    let wb_already: Vec<&str> = json_arr(&wb, "already_archived_ids")?
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    let wb_skipped: Vec<&str> = json_arr(&wb, "skipped_ids")?
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(wb_archived.len(), 2);
    assert!(wb_archived.contains(&bulk_a_id.as_str()));
    assert!(wb_archived.contains(&bulk_b_id.as_str()));
    assert_eq!(wb_already, vec![dup_web_id.as_str()]);
    assert_eq!(wb_skipped.len(), 3);
    assert!(wb_skipped.contains(&bob_shared_ro_id.as_str()));
    assert!(wb_skipped.contains(&bob_priv_id.as_str()));
    assert!(wb_skipped.contains(&nonexistent_id.as_str()));

    // 14.4 MCP `manage_document(archive, ids: [...])` bulk mode
    let mb1_id = json_str(
        &env.tool_ok(
            alice_jwt,
            "save_document",
            json!({ "title": "MCP Bulk 1", "body": "1", "tags": ["flow14"], "reason": "mb1" }),
        )
        .await?,
        "id",
    )?
    .to_string();
    let mb2_id = json_str(
        &env.tool_ok(
            alice_jwt,
            "save_document",
            json!({ "title": "MCP Bulk 2", "body": "2", "tags": ["flow14"], "reason": "mb2" }),
        )
        .await?,
        "id",
    )?
    .to_string();

    let mcp_bulk = env
        .tool_ok(
            alice_jwt,
            "manage_document",
            json!({
                "action": "archive",
                "ids": [mb1_id, mb2_id, bulk_a_id, bob_shared_ro_id, bob_priv_id],
                "reason": "mcp bulk archive"
            }),
        )
        .await?;
    assert_eq!(mcp_bulk["outcome"], "bulk_archived");
    assert_eq!(json_arr(&mcp_bulk, "archived_ids")?.len(), 2);
    assert_eq!(mcp_bulk["already_archived_ids"], json!([bulk_a_id]));
    assert_eq!(json_arr(&mcp_bulk, "skipped_ids")?.len(), 2);

    // 14.5 MCP `manage_document(restore)` (document mode) + 14.6 (file mode)
    let mcp_res_id = json_str(
        &env.tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "title": "MCP Restore Document",
                "body": "Document for MCP restore_document tests.",
                "tags": ["flow14"],
                "external_key": "f14-mcp-key",
                "reason": "create mcp restore target"
            }),
        )
        .await?,
        "id",
    )?
    .to_string();

    env.tool_ok(
        alice_jwt,
        "manage_document_access",
        json!({
            "id": mcp_res_id,
            "action": "add_member",
            "member": env.bob_role,
            "role": "write",
            "reason": "share write with bob"
        }),
    )
    .await?;
    env.tool_ok(
        alice_jwt,
        "manage_document_access",
        json!({
            "id": mcp_res_id,
            "action": "add_member",
            "member": env.kid_role,
            "role": "write",
            "reason": "share write with non-vault kid"
        }),
    )
    .await?;

    let f14_pdf = b"%PDF-1.4\n%flow14-file-restore-unique-payload\n%%EOF\n";
    let f14_file_id = json_str(
        &env.tool_ok(
            alice_jwt,
            "upload_file",
            json!({
                "document_id": mcp_res_id,
                "filename": "f14-scan.pdf",
                "content_base64": B64_STD.encode(f14_pdf),
                "reason": "attach pdf for restore_document(file_id)"
            }),
        )
        .await?,
        "id",
    )?
    .to_string();

    let mcp_arch_res = env
        .tool_ok(
            alice_jwt,
            "manage_document",
            json!({
                "action": "archive",
                "id": mcp_res_id,
                "expected_revision": 1,
                "reason": "archive for restore test"
            }),
        )
        .await?;
    let mcp_arch_ver = mcp_arch_res["version"]
        .as_i64()
        .context("missing version on mcp_arch_res")?;

    env.tool_err(
        bob_jwt,
        "manage_document",
        json!({
            "action": "restore",
            "id": mcp_res_id,
            "expected_revision": mcp_arch_ver,
            "reason": "non-owner cannot restore"
        }),
        "OWNER_ACCESS_REQUIRED",
    )
    .await?;

    env.tool_ok(
        alice_jwt,
        "manage_document_access",
        json!({
            "id": mcp_res_id,
            "action": "set_member_role",
            "member": env.bob_role,
            "role": "read",
            "reason": "demote bob to read"
        }),
    )
    .await?;
    env.tool_err(
        bob_jwt,
        "manage_document",
        json!({
            "action": "restore",
            "id": mcp_res_id,
            "expected_revision": mcp_arch_ver,
            "reason": "readonly non-owner cannot restore"
        }),
        "OWNER_ACCESS_REQUIRED",
    )
    .await?;

    env.tool_err(
        alice_jwt,
        "manage_document",
        json!({
            "action": "restore",
            "id": mcp_res_id,
            "expected_revision": 99,
            "reason": "stale version"
        }),
        "VERSION_CONFLICT",
    )
    .await?;

    // 14.6 MCP `manage_document(restore)` (file mode)
    env.tool_ok(
        alice_jwt,
        "manage_document",
        json!({ "action": "archive", "file_id": f14_file_id, "reason": "archive file before restore checks" }),
    )
    .await?;
    env.tool_err(
        alice_jwt,
        "manage_document",
        json!({
            "action": "restore",
            "file_id": f14_file_id,
            "reason": "cannot restore file on archived parent document"
        }),
        "DOCUMENT_ARCHIVED",
    )
    .await?;

    let restored_document = env
        .tool_ok(
            alice_jwt,
            "manage_document",
            json!({
                "action": "restore",
                "id": mcp_res_id,
                "expected_revision": mcp_arch_ver,
                "reason": "restore mcp_res_document"
            }),
        )
        .await?;
    assert_eq!(restored_document["target"], "document");
    assert_eq!(restored_document["archived"], false);
    assert_eq!(restored_document["changed"], true);

    let restored_document_idem = env
        .tool_ok(
            alice_jwt,
            "manage_document",
            json!({
                "action": "restore",
                "id": mcp_res_id,
                "expected_revision": mcp_arch_ver,
                "reason": "idempotent restore"
            }),
        )
        .await?;
    assert_eq!(restored_document_idem["archived"], false);
    assert_eq!(restored_document_idem["changed"], false);

    env.tool_err(
        bob_jwt,
        "manage_document",
        json!({
            "action": "restore",
            "file_id": f14_file_id,
            "reason": "readonly cannot restore file"
        }),
        "WRITE_ACCESS_DENIED",
    )
    .await?;
    env.tool_err(
        kid_jwt,
        "manage_document",
        json!({
            "action": "restore",
            "file_id": f14_file_id,
            "reason": "non-vault scope cannot restore file"
        }),
        "INSUFFICIENT_SCOPE",
    )
    .await?;

    // A document can have two files with the same contents, in any store.
    env.tool_ok(
        alice_jwt,
        "upload_file",
        json!({
            "document_id": mcp_res_id,
            "filename": "f14-scan-copy.pdf",
            "content_base64": B64_STD.encode(f14_pdf),
            "reason": "attach the same contents under another name"
        }),
    )
    .await?;

    let file_restored = env
        .tool_ok(
            alice_jwt,
            "manage_document",
            json!({
                "action": "restore",
                "file_id": f14_file_id,
                "reason": "restore archived file"
            }),
        )
        .await?;
    assert_eq!(file_restored["target"], "file");
    assert_eq!(file_restored["archived"], false);
    assert_eq!(file_restored["changed"], true);

    let file_restored_idem = env
        .tool_ok(
            alice_jwt,
            "manage_document",
            json!({
                "action": "restore",
                "file_id": f14_file_id,
                "reason": "idempotent file restore"
            }),
        )
        .await?;
    assert_eq!(file_restored_idem["archived"], false);
    assert_eq!(file_restored_idem["changed"], false);

    Ok(())
}
