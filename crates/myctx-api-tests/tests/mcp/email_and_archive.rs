use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use http::StatusCode;
use myctx_test_server::fixtures::{TestServer, json_arr, json_str, shown};
use reqwest::Method;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::imports::{lease, mail, mail_payload, mails, old_mail, paperless_payload};
use crate::saving::set_level;

fn manual_imap_payload(name: &str, default_tags: &[&str]) -> Value {
    let mut payload = mail_payload(name, "super-secret-app-pw", "manual");
    let settings = &mut payload["system"]["imap"]["settings"];
    settings["default_tags"] = json!(default_tags);
    settings["max_initial_messages"] = json!(25);
    payload
}

/// Only links to the documents, without a copy of the PDF.
fn paperless_links(env: &TestServer, name: &str) -> Value {
    let mut payload = paperless_payload(env, name);
    payload["system"]["paperless"]["settings"]["save_pdf"] = json!(false);
    payload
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

    let manual_created = alice_web
        .post_json(
            "/api/connected-accounts",
            manual_imap_payload("Alice On-Demand Gmail", &["email", "immigration"]),
            StatusCode::CREATED,
        )
        .await?;
    assert_eq!(
        manual_created["connected_account"]["settings"]["imap"]["sync_mode"],
        "manual"
    );
    let manual_connected_account_id =
        json_str(&manual_created["connected_account"], "id")?.to_string();

    // Confirm background scheduler skips `manual` connected accounts completely
    let due: Option<Uuid> =
        sqlx::query_scalar("SELECT connected_account_id FROM ingest.claim_sync(60)")
            .fetch_optional(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(
        due, None,
        "nobody asked for a sync of {manual_connected_account_id}"
    );

    let ls_before = env.tool_ok(alice_jwt, "orient", json!({})).await?;
    let manual_src_summary = json_arr(&ls_before, "connected_accounts")?
        .iter()
        .find(|s| s["id"] == manual_connected_account_id)
        .context("manual connected account must appear in orient.connected_accounts")?;
    assert_eq!(manual_src_summary["sync_mode"], "manual");
    assert_eq!(manual_src_summary["imported_count"], 0);

    let documents_before_search: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM context.records")
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;

    // 13.1 `search` returns matching header with `import_status: "new"` and ZERO DB writes
    let searched = env
        .tool_ok(
            alice_jwt,
            "search",
            json!({ "account_id": manual_connected_account_id, "query": "I-485" }),
        )
        .await?;
    assert_eq!(json_arr(&searched, "groups")?.len(), 1);
    let group = &searched["groups"][0];
    let hit0 = &group["hits"][0];
    assert_eq!(json_arr(group, "hits")?.len(), 1);
    assert!(group.get("next_cursor").is_none(), "{searched}");
    assert_eq!(group["account_id"], manual_connected_account_id);
    assert_eq!(
        (&group["in"], &group["state"]),
        (&json!("mail"), &json!("ok"))
    );
    assert_eq!(hit0["subject"], "I-485 Receipt Notice");
    assert_eq!(hit0["has_attachments"], true);
    assert_eq!(hit0["import_status"], "new");
    assert!(hit0.get("existing_document_id").is_none());
    // Where the mail is and its import key are nothing for an assistant.
    ["folder", "uid", "uidvalidity", "external_key"]
        .into_iter()
        .for_each(|inside| assert!(hit0.get(inside).is_none(), "{hit0}"));
    let listed = json_str(hit0, "item")?.to_string();
    assert_eq!(group["folder"], "INBOX");

    // 13.1b `manage_connected_account(dismiss / undismiss)` on IMAP email + cross-user NOT_FOUND
    env.tool_err(
        bob_jwt,
        "manage_connected_account",
        json!({
            "action": "dismiss", "items": [listed]
        }),
        "NOT_FOUND",
    )
    .await?;

    for action in ["sync", "test", "setup_link"] {
        let refused = env.tool_err(
            alice_jwt, "manage_connected_account",
            json!({ "action": action, "account_id": manual_connected_account_id, "reason": "Test" }),
            "INVALID_INPUT",
        ).await?;
        assert_eq!(
            refused["error"]["message"],
            "`reason` is only valid for `dismiss` or `undismiss`."
        );
    }
    // set_level changes the first assistant. It must be the one that made the calls below.
    let agents = alice_web.get_json("/api/agents").await?;
    let [agent] = agents.as_array().context("assistants")?.as_slice() else {
        anyhow::bail!("expected one assistant");
    };
    let assistant = json_str(agent, "id")?;
    for level in ["find", "read"] {
        set_level(&alice_web, level).await?;
        for action in ["dismiss", "undismiss"] {
            let refused = env
                .tool_err(
                    alice_jwt,
                    "manage_connected_account",
                    json!({ "action": action, "items": [listed] }),
                    "WRITE_ACCESS_DENIED",
                )
                .await?;
            assert_eq!(
                refused["error"]["message"],
                "To skip items or show them again you need the level `edit`. Ask the person if they want to allow it."
            );
        }
    }
    set_level(&alice_web, "edit").await?;
    let dis_res = env
        .tool_ok(
            alice_jwt,
            "manage_connected_account",
            json!({
                "action": "dismiss", "items": [listed], "reason": "Filed already"
            }),
        )
        .await?;
    assert_eq!(dis_res["action"], "dismiss");
    assert_eq!(dis_res["import_statuses"], json!(["dismissed"]));

    // Repeating the same call changes nothing and adds no second entry for the person.
    env.tool_ok(
        alice_jwt,
        "manage_connected_account",
        json!({ "action": "dismiss", "items": [listed] }),
    )
    .await?;
    let undis_res = env
        .tool_ok(
            alice_jwt,
            "manage_connected_account",
            json!({
                "action": "undismiss", "items": [listed]
            }),
        )
        .await?;
    assert_eq!(undis_res["action"], "undismiss");
    assert_eq!(undis_res["import_statuses"], json!(["new"]));

    let history = alice_web.get_json("/api/actions").await?;
    let changes: Vec<_> = json_arr(&history, "actions")?
        .iter()
        .filter(|entry| entry["to"] == "Alice On-Demand Gmail")
        .collect();
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0]["action"], "undismiss");
    assert_eq!(changes[1]["action"], "dismiss");
    assert_eq!(changes[1]["reason"], "Filed already");
    assert!(changes[0]["reason"].is_null());
    changes.iter().for_each(|entry| {
        assert_eq!(entry["assistant"]["id"], assistant);
        assert_eq!(entry["allowed"], false);
        assert_eq!(entry["item_count"], 1);
        assert_eq!(entry["feed_account"], manual_connected_account_id);
        assert_eq!(entry["records"], json!([]));
        assert!(!entry.to_string().contains(&listed));
    });

    // 13.2 `get_connected_item` reads full body + attachment summary with ZERO DB writes
    let got_email = env
        .tool_ok(alice_jwt, "get_connected_item", json!({ "item": listed }))
        .await?;
    assert_eq!(got_email["kind"], "imap");
    assert_eq!(got_email["folder"], "INBOX");
    assert_eq!(got_email["subject"], "I-485 Receipt Notice");
    assert_eq!(got_email["import_status"], "new");
    assert!(got_email.get("existing_document_id").is_none());
    assert!(json_str(&got_email, "text")?.contains("Form I-485 receipt notice"));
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
        "search and get_connected_item must be strictly read-only"
    );

    // 13.3 `import_connected_items` imports email + PDF attachment + links `evidence_for` -> `dossier_id`
    let imp1 = env
        .tool_ok(
            alice_jwt,
            "import_connected_items",
            json!({
                "items": [listed],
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
    assert_eq!(json_arr(&imp1, "file_ids")?.len(), 1);
    assert_eq!(imp1["link_added"], true);
    let imported_email_document_id = json_str(&imp1, "id")?.to_string();

    let imp_got = env
        .tool_ok(
            alice_jwt,
            "get_record",
            json!({ "id": imported_email_document_id }),
        )
        .await?;
    assert_eq!(json_arr(&imp_got, "files")?.len(), 1);
    assert_eq!(imp_got["files"][0]["filename"], "receipt-i485.pdf");
    let imp_out_links = json_arr(&imp_got["links"], "outgoing")?;
    assert_eq!(imp_out_links.len(), 1);
    assert_eq!(imp_out_links[0]["id"], dossier_id);
    assert_eq!(imp_out_links[0]["relation"], "evidence_for");
    assert_eq!(imp_out_links[0]["note"], "USCIS I-485 receipt");

    let ls_after = env.tool_ok(alice_jwt, "orient", json!({})).await?;
    let src_after = json_arr(&ls_after, "connected_accounts")?
        .iter()
        .find(|s| s["id"] == manual_connected_account_id)
        .context("manual connected account missing from ls_after")?;
    assert_eq!(src_after["imported_count"], 1);

    // 13.3b `import_connected_items` of a thread
    let imp_thread = env
        .tool_ok(
            alice_jwt,
            "import_connected_items",
            json!({
                "items": mails(&manual_connected_account_id, &[202, 203]),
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

    // Finding the same conversation still works with Read, even though clearing feed marks needs Edit.
    set_level(&alice_web, "read").await?;
    let existing = env
        .tool_ok(
            alice_jwt,
            "import_connected_items",
            json!({
                "items": mails(&manual_connected_account_id, &[202, 203]),
                "reason": "find the saved conversation"
            }),
        )
        .await?;
    assert_eq!(existing["outcome"], "existing");
    assert_eq!(existing["id"], imp_thread["id"]);
    set_level(&alice_web, "edit").await?;

    // A reply imports the thread again. The attachment that became sensitive must not come back
    // as an ordinary file, which any assistant could open.
    let thread_id = json_str(&imp_thread, "id")?;
    let thread_url = format!("/api/content/records/{thread_id}");
    let detail = alice_web.get_json(&thread_url).await?;
    let receipt = json_str(&json_arr(&detail, "files")?[0], "id")?.to_string();
    alice_web.set_sensitive(&receipt, true).await?;
    let reply = env
        .tool_ok(
            alice_jwt,
            "import_connected_items",
            json!({
                "items": mails(&manual_connected_account_id, &[202, 203, 204]),
                "reason": "import the reply"
            }),
        )
        .await?;
    assert_eq!(reply["id"], thread_id);
    assert_eq!(json_arr(&reply, "file_ids")?.len(), 0);
    let detail = alice_web.get_json(&thread_url).await?;
    assert!(json_str(&detail, "text")?.contains("REPLY-204"));
    let files = json_arr(&detail, "files")?;
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["id"], receipt);
    assert_eq!(files[0]["sensitive"], true);
    alice_web.set_sensitive(&receipt, false).await?;

    // 13.4 Idempotent re-import
    let searched2 = env
        .tool_ok(
            alice_jwt,
            "search",
            json!({ "account_id": manual_connected_account_id, "query": "I-485" }),
        )
        .await?;
    let again = &searched2["groups"][0]["hits"][0];
    assert_eq!(again["import_status"], "imported");
    assert_eq!(again["existing_document_id"], imported_email_document_id);
    assert_eq!(again["existing_space"], env.alice_space);

    let imp2 = env
        .tool_ok(
            alice_jwt,
            "import_connected_items",
            json!({
                "items": [listed],
                "link_to_id": exhibit_id,
                "link_relation": "related_to",
                "link_note": "Secondary reference",
                "reason": "idempotent re-import adding second link"
            }),
        )
        .await?;
    assert_eq!(imp2["outcome"], "existing");
    assert_eq!(imp2["id"], imported_email_document_id);
    assert_eq!(json_arr(&imp2, "file_ids")?.len(), 0);
    assert_eq!(imp2["link_added"], true);

    let imp_got2 = env
        .tool_ok(
            alice_jwt,
            "get_record",
            json!({ "id": imported_email_document_id }),
        )
        .await?;
    assert_eq!(
        imp_got2["version"], 1,
        "re-import must not overwrite existing document"
    );
    assert_eq!(json_arr(&imp_got2, "files")?.len(), 1);
    assert_eq!(json_arr(&imp_got2["links"], "outgoing")?.len(), 2);

    // The console shows who sent it and when, whatever a person does with the text, also while it is sensitive.
    let url = format!("/api/content/records/{imported_email_document_id}");
    let shown = alice_web.get_json(&url).await?;
    let sent =
        json!({ "from": "USCIS <no-reply@uscis.dhs.gov>", "sent_at": "2026-12-12T10:15:00Z" });
    assert_eq!(shown["mail"], sent);
    let edit =
        json!({ "expected_revision": shown["revision"], "text": "A note", "reason": "shorter" });
    let edited = alice_web
        .req_json(Method::PATCH, &url, Some(edit), StatusCode::OK)
        .await?;
    assert_eq!(edited["mail"], sent);
    for sensitive in [true, false] {
        alice_web
            .set_sensitive(&imported_email_document_id, sensitive)
            .await?;
        assert_eq!(alice_web.get_json(&url).await?["mail"], sent);
    }
    assert_eq!(alice_web.get_json(&thread_url).await?["mail"], Value::Null);
    // An earlier version says it too. The file that came with the mail does not.
    let first = alice_web.get_json(&format!("{url}?version=1")).await?;
    assert_eq!((&first["version"], &first["mail"]), (&json!(1), &sent));
    let file = json_str(&imp_got2["files"][0], "id")?;
    let file = alice_web
        .get_json(&format!("/api/content/records/{file}"))
        .await?;
    assert_eq!(
        (&file["kind"], &file["mail"]),
        (&json!("file"), &Value::Null)
    );

    // 13.5 Archived skip
    env.tool_ok(
        alice_jwt,
        "manage_record",
        json!({
            "action": "archive",
            "ids": [imported_email_document_id],
            "reason": "archive imported email"
        }),
    )
    .await?;

    let searched_arch = env
        .tool_ok(
            alice_jwt,
            "search",
            json!({ "account_id": manual_connected_account_id, "query": "I-485" }),
        )
        .await?;
    assert_eq!(
        searched_arch["groups"][0]["hits"][0]["import_status"],
        "archived"
    );

    let imp_arch = env
        .tool_ok(
            alice_jwt,
            "import_connected_items",
            json!({
                "items": [listed],
                "reason": "archived email must not zombie re-import"
            }),
        )
        .await?;
    assert_eq!(imp_arch["outcome"], "archived_skip");
    assert_eq!(imp_arch["id"], imported_email_document_id);
    assert_eq!(json_arr(&imp_arch, "file_ids")?.len(), 0);

    // 13.6 UIDVALIDITY mismatch returns clean conflict error
    let bad_uv_get = env
        .tool_err(
            alice_jwt,
            "get_connected_item",
            json!({ "item": old_mail(&manual_connected_account_id, 202) }),
            "CONFLICT",
        )
        .await?;
    assert!(json_str(&bad_uv_get["error"], "message")?.contains("UIDVALIDITY"));

    env.tool_err(
        alice_jwt,
        "import_connected_items",
        json!({
            "items": [old_mail(&manual_connected_account_id, 202)],
            "reason": "mismatched uidvalidity must fail"
        }),
        "CONFLICT",
    )
    .await?;

    // 13.7 Cross-user isolation: Bob gets NOT_FOUND on Alice's connected account across all 3 tools
    env.tool_err(
        bob_jwt,
        "search",
        json!({ "account_id": manual_connected_account_id, "query": "I-485" }),
        "NOT_FOUND",
    )
    .await?;
    env.tool_err(
        bob_jwt,
        "get_connected_item",
        json!({ "item": listed }),
        "NOT_FOUND",
    )
    .await?;
    env.tool_err(
        bob_jwt,
        "import_connected_items",
        json!({
            "items": [listed],
            "reason": "cross-user import must fail"
        }),
        "NOT_FOUND",
    )
    .await?;

    // 13.7b Paperless-ngx MCP E2E
    let pl_setup_link = env
        .tool_ok(
            alice_jwt,
            "manage_connected_account",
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
            "/api/connected-accounts",
            paperless_links(env, "Home Paperless"),
            StatusCode::CREATED,
        )
        .await?;
    let pl_connected_account_id = json_str(&pl_created["connected_account"], "id")?.to_string();

    env.tool_err(
        alice_jwt,
        "search",
        json!({ "in": ["connected_files"], "folder": "INBOX" }),
        "INVALID_INPUT",
    )
    .await?;
    // Paperless has no folders and senders. It says so and gives all that it finds.
    let filtered = env
        .tool_ok(
            alice_jwt,
            "search",
            json!({ "in": ["mail", "connected_files"], "folder": "inbox", "from": "uscis" }),
        )
        .await?;
    let asked = json_arr(&filtered, "groups")?;
    assert_eq!(asked.len(), 2, "{filtered}");
    let of = |place: &str| {
        asked
            .iter()
            .find(|group| group["in"] == place)
            .context("group")
    };
    let (mailbox, scans) = (of("mail")?, of("connected_files")?);
    assert_eq!(mailbox["folder"], "INBOX");
    assert!(mailbox.get("ignored").is_none(), "{mailbox}");
    assert_eq!(scans["ignored"], json!(["from", "folder"]));
    assert_eq!(json_arr(scans, "hits")?.len(), 1);
    let nobody = env
        .tool_ok(
            alice_jwt,
            "search",
            json!({ "in": ["mail"], "folder": "School", "from": "nobody@example.com" }),
        )
        .await?;
    let nothing = &nobody["groups"][0];
    assert_eq!(
        (&nothing["state"], &nothing["folder"], &nothing["hits"]),
        (&json!("ok"), &json!("School"), &json!([]))
    );
    let from = |chars| json!({ "in": ["mail"], "from": "x".repeat(chars) });
    env.tool_ok(alice_jwt, "search", from(500)).await?;
    let refused = env
        .tool_err(alice_jwt, "search", from(501), "INVALID_INPUT")
        .await?;
    let message = json_str(&refused["error"], "message")?;
    assert!(message.starts_with("`from`: "), "{message}");

    let pl_searched = env
        .tool_ok(
            alice_jwt,
            "search",
            json!({ "in": ["connected_files"], "query": "Lease" }),
        )
        .await?;
    let pl_group = &pl_searched["groups"][0];
    assert_eq!(json_arr(pl_group, "hits")?.len(), 1);
    let pl_hit = &pl_group["hits"][0];
    assert_eq!(pl_hit["title"], "2026 Lease Agreement");
    assert_eq!(pl_hit["correspondent"], "Oakwood Realty");
    assert_eq!(pl_hit["import_status"], "new");
    let scan = json_str(pl_hit, "item")?.to_string();
    let sync = json!({ "action": "sync", "account_id": pl_group["account_id"] });
    let refused = env
        .tool_err(alice_jwt, "manage_connected_account", sync, "INVALID_INPUT")
        .await?;
    let why = json_str(&refused["error"], "message")?;
    assert!(why.contains("never syncs"), "{why}");

    assert_eq!(
        env.tool_ok(
            alice_jwt,
            "manage_connected_account",
            json!({
                "action": "dismiss", "items": [scan]
            }),
        )
        .await?["import_statuses"],
        json!(["dismissed"])
    );
    assert_eq!(
        env.tool_ok(
            alice_jwt,
            "manage_connected_account",
            json!({
                "action": "undismiss", "items": [scan]
            }),
        )
        .await?["import_statuses"],
        json!(["new"])
    );

    let pl_preview = env
        .tool_ok(alice_jwt, "get_connected_item", json!({ "item": scan }))
        .await?;
    assert_eq!(pl_preview["kind"], "paperless");
    assert_eq!(pl_preview["title"], "2026 Lease Agreement");
    assert!(
        pl_preview["text"]
            .as_str()
            .unwrap_or_default()
            .contains("123 Main St")
    );

    // Attaching a file needs the right for files. Nobody can attach a document, so there no right is missing.
    let no_files =
        env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read context:write vault:read")?;
    for (target, code) in [
        (&imp1["file_ids"][0], "INSUFFICIENT_SCOPE"),
        (&json!(dossier_id), "INVALID_INPUT"),
    ] {
        let attach = json!({
            "items": [scan], "link_to_id": target, "link_relation": "attachment", "reason": "test"
        });
        env.tool_err(&no_files, "import_connected_items", attach, code)
            .await?;
    }

    let pl_imp = env
        .tool_ok(
            alice_jwt,
            "import_connected_items",
            json!({
                "items": [scan],
                "tags": ["lease"],
                "save_files": true,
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
            "/api/connected-accounts",
            paperless_links(env, "Paperless links"),
            StatusCode::CREATED,
        )
        .await?;
    let links_only_id = json_str(&links_only["connected_account"], "id")?;
    let reference = env
        .tool_ok(
            alice_jwt,
            "import_connected_items",
            json!({
                "items": [lease(links_only_id)],
                "reason": "keep a link to the lease"
            }),
        )
        .await?;
    assert_eq!(reference["outcome"], "created");
    assert_eq!(reference["pdf_saved"], false);
    assert_eq!(json_arr(&reference, "file_ids")?.len(), 1);
    for paused in [links_only_id, &pl_connected_account_id] {
        let toggle = format!("/api/connected-accounts/{paused}/toggle");
        let toggled = alice_web
            .post_json(&toggle, json!({}), StatusCode::OK)
            .await?;
        assert_eq!(toggled["enabled"], false);
    }
    // A search says it, also if the assistant did not name the account.
    let scans = json!({ "in": ["connected_files"] });
    let scans = env.tool_ok(alice_jwt, "search", scans).await?;
    assert_eq!(json_arr(&scans, "groups")?.len(), 2, "{scans}");
    json_arr(&scans, "groups")?
        .iter()
        .try_for_each(|group| -> Result<()> {
            assert_eq!(group["state"], "failed", "{scans}");
            assert!(json_str(group, "error")?.contains("paused"), "{scans}");
            Ok(())
        })?;

    // 13.8 Console HTTP Selective Email API + Feed + Triage
    let bob_web = env.bob_web().await?;

    let console_src_json = alice_web
        .post_json(
            "/api/connected-accounts",
            manual_imap_payload("Alice Console Selective Gmail", &["email"]),
            StatusCode::CREATED,
        )
        .await?;
    let console_connected_account_id =
        json_str(&console_src_json["connected_account"], "id")?.to_string();

    let search_path = "/api/connected-accounts/items/search";
    let preview_path = "/api/connected-accounts/items/preview";
    let import_path = "/api/connected-accounts/items/import";
    let dismiss_path = "/api/connected-accounts/items/dismiss";
    let undismiss_path = "/api/connected-accounts/items/undismiss";
    let receipt = mail(&console_connected_account_id, 202);

    // A place in a mailbox is nothing in Paperless, and one request is about one connected account.
    for (items, action) in [
        (
            [mail(&pl_connected_account_id, 202), scan.clone()],
            "dismiss",
        ),
        (
            [mail(&pl_connected_account_id, 202), scan.clone()],
            "undismiss",
        ),
        ([receipt.clone(), scan.clone()], "dismiss"),
        ([receipt.clone(), "WyJhIl0".to_owned()], "dismiss"),
    ] {
        alice_web
            .post_status(
                &format!("/api/connected-accounts/items/{action}"),
                json!({ "items": items }),
                StatusCode::BAD_REQUEST,
            )
            .await?;
        env.tool_err(
            alice_jwt,
            "manage_connected_account",
            json!({ "action": action, "items": items }),
            "INVALID_INPUT",
        )
        .await?;
    }
    // Each of these has to be opened, because the item does not have its import key.
    let many: Vec<_> = (1..=11)
        .map(|uid| mail(&console_connected_account_id, uid))
        .collect();
    alice_web
        .post_status(
            "/api/connected-accounts/items/dismiss",
            json!({ "items": many }),
            StatusCode::BAD_REQUEST,
        )
        .await?;
    // Some filters are only for mail.
    for wrong in [
        json!({ "kind": "paperless", "from": "lee" }),
        json!({ "account_id": pl_connected_account_id, "since": "2026-12-01" }),
    ] {
        alice_web
            .post_status(search_path, wrong, StatusCode::BAD_REQUEST)
            .await?;
    }
    // One wrong item, and nothing happens to the others.
    let recorded: i64 = sqlx::query_scalar("SELECT count(*) FROM ingest.email_triage")
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(recorded, 0);

    // Auth & CSRF enforcement across all routes
    for (path, body) in [
        (search_path, json!({ "query": "I-485" })),
        (preview_path, json!({ "item": receipt })),
        (import_path, json!({ "items": [receipt] })),
        (dismiss_path, json!({ "items": [receipt] })),
        (undismiss_path, json!({ "items": [receipt] })),
    ] {
        assert_eq!(
            env.connected_accounts_api(Method::POST, path, None, None, Some(body.clone()))
                .await?
                .status(),
            StatusCode::UNAUTHORIZED,
            "unauthenticated POST {path} must return 401"
        );
        assert_eq!(
            env.connected_accounts_api(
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
            .post_bad_origin(search_path, json!({ "query": "I-485" }))
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // Invalid payloads -> 400
    for (path, bad_body) in [
        (search_path, json!({ "connected_account_id": "not-a-uuid" })),
        (search_path, json!({ "query": "x".repeat(501) })),
        (search_path, json!({ "cursor": "not a cursor" })),
        (preview_path, json!({ "item": "" })),
        (preview_path, json!({ "item": "WyJhIl0" })),
        (
            preview_path,
            json!({ "item": mail(&console_connected_account_id, 0) }),
        ),
        (import_path, json!({ "items": [] })),
        (
            import_path,
            json!({ "items": [receipt], "link_relation": "evidence_for" }),
        ),
        (dismiss_path, json!({ "items": [] })),
    ] {
        alice_web
            .post_status(path, bad_body, StatusCode::BAD_REQUEST)
            .await?;
    }

    // Cross-user isolation: Bob gets uniform 404 on all routes
    for (path, body) in [
        (
            search_path,
            json!({ "connected_account_id": console_connected_account_id }),
        ),
        (preview_path, json!({ "item": receipt })),
        (import_path, json!({ "items": [receipt] })),
        (dismiss_path, json!({ "items": [receipt] })),
        (undismiss_path, json!({ "items": [receipt] })),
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
            search_path,
            json!({ "connected_account_id": console_connected_account_id, "query": "I-485", "limit": 20 }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(json_arr(&http_search, "messages")?.len(), 1);
    assert_eq!(http_search["connected_accounts"][0]["folder"], "INBOX");
    assert_eq!(http_search["messages"][0]["import_status"], "new");
    let listed = json_str(&http_search["messages"][0], "item")?;

    let http_preview = alice_web
        .post_json(
            preview_path,
            json!({ "item": listed, "max_body_chars": 20000 }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(http_preview["kind"], "imap");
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
            search_path,
            json!({ "connected_account_id": console_connected_account_id, "limit": 30 }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(feed_first["cached"], false);
    assert_eq!(json_arr(&feed_first, "connected_accounts")?.len(), 1);
    assert_eq!(feed_first["connected_accounts"][0]["ok"], true);
    assert_eq!(feed_first["connected_accounts"][0]["hit_count"], 1);
    assert_eq!(feed_first["connected_accounts"][0]["new_count"], 1);
    assert_eq!(feed_first["counts"]["new"], 1);
    assert_eq!(feed_first["counts"]["dismissed"], 0);
    assert_eq!(feed_first["counts"]["total"], 1);
    assert_eq!(feed_first["messages"][0]["import_status"], "new");
    let feed_ext_key = json_str(&feed_first["messages"][0], "external_key")?.to_string();

    // Cross-mailbox MCP `search` without `account_id`
    let unified_all = env
        .tool_ok(
            alice_jwt,
            "search",
            json!({ "in": ["mail"], "query": "I-485" }),
        )
        .await?;
    let unified_connected_accounts = json_arr(&unified_all, "groups")?;
    assert_eq!(unified_connected_accounts.len(), 2);
    let unified_manual_src = unified_connected_accounts
        .iter()
        .find(|s| s["account_id"] == manual_connected_account_id)
        .context("manual_connected_account_id must appear in unified connected accounts")?;
    assert_eq!(unified_manual_src["state"], "ok");
    assert_eq!(json_arr(unified_manual_src, "hits")?.len(), 1);
    assert_ne!(unified_manual_src["hits"][0]["import_status"], "new");
    let unified_console_src = unified_connected_accounts
        .iter()
        .find(|s| s["account_id"] == console_connected_account_id)
        .context("console_connected_account_id must appear in unified connected accounts")?;
    assert_eq!(unified_console_src["state"], "ok");
    assert_eq!(json_arr(unified_console_src, "hits")?.len(), 1);
    assert_eq!(unified_console_src["hits"][0]["import_status"], "new");
    assert!(unified_console_src["account_name"].is_string());

    let unified_new = env
        .tool_ok(
            alice_jwt,
            "search",
            json!({ "in": ["mail"], "query": "I-485", "status": "new" }),
        )
        .await?;
    let new_groups = json_arr(&unified_new, "groups")?;
    assert_eq!(new_groups.len(), 2);
    let with_hits: Vec<_> = new_groups
        .iter()
        .filter(|group| group["hits"][0].is_object())
        .map(|group| &group["account_id"])
        .collect();
    assert_eq!(with_hits, [&json!(console_connected_account_id)]);

    let bad_status = env
        .mcp_call(
            alice_jwt,
            "tools/call",
            json!({
                "name": "search",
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
            search_path,
            json!({ "connected_account_id": console_connected_account_id, "limit": 30 }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(feed_cached["cached"], true);
    assert_eq!(feed_cached["messages"][0]["import_status"], "new");

    let dismiss_json = alice_web
        .post_json(dismiss_path, json!({ "items": [receipt] }), StatusCode::OK)
        .await?;
    assert_eq!(dismiss_json, json!({ "import_statuses": ["dismissed"] }));

    let dismiss_audit_details: Value = sqlx::query_scalar(
        "SELECT details
         FROM ingest.audit_log
         WHERE connected_account_id = $1::uuid AND action = 'email.dismissed'
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(&console_connected_account_id)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(
        dismiss_audit_details,
        json!({ "external_key": feed_ext_key, "changed": true })
    );

    // Cache hit re-annotates fresh DB status -> `dismissed`
    let feed_after_dismiss = alice_web
        .post_json(
            search_path,
            json!({ "connected_account_id": console_connected_account_id, "limit": 30 }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(feed_after_dismiss["cached"], true);
    assert_eq!(feed_after_dismiss["counts"]["dismissed"], 1);
    assert_eq!(feed_after_dismiss["counts"]["new"], 0);
    assert_eq!(feed_after_dismiss["connected_accounts"][0]["new_count"], 0);
    assert_eq!(
        feed_after_dismiss["messages"][0]["import_status"],
        "dismissed"
    );

    assert_eq!(
        alice_web
            .post_json(
                search_path,
                json!({ "connected_account_id": console_connected_account_id, "query": "I-485" }),
                StatusCode::OK,
            )
            .await?["messages"][0]["import_status"],
        "dismissed"
    );
    assert_eq!(
        alice_web
            .post_json(preview_path, json!({ "item": receipt }), StatusCode::OK,)
            .await?["import_status"],
        "dismissed"
    );

    assert_eq!(
        alice_web
            .post_json(
                undismiss_path,
                json!({ "items": [receipt] }),
                StatusCode::OK,
            )
            .await?["import_statuses"],
        json!(["new"])
    );

    let undismiss_audit_details: Value = sqlx::query_scalar(
        "SELECT details
         FROM ingest.audit_log
         WHERE connected_account_id = $1::uuid AND action = 'email.undismissed'
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(&console_connected_account_id)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(
        undismiss_audit_details,
        json!({ "external_key": feed_ext_key, "changed": true })
    );

    // Re-dismiss before importing so we prove import auto-clears `ingest.email_triage`
    alice_web
        .post_status(dismiss_path, json!({ "items": [receipt] }), StatusCode::OK)
        .await?;

    let feed_refreshed = alice_web
        .post_json(
            search_path,
            json!({ "connected_account_id": console_connected_account_id, "limit": 30, "refresh": true }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(feed_refreshed["cached"], false);
    assert_eq!(feed_refreshed["messages"][0]["import_status"], "dismissed");

    // UIDVALIDITY mismatch -> 409 Conflict on preview & import
    alice_web
        .post_status(
            preview_path,
            json!({ "item": old_mail(&console_connected_account_id, 202) }),
            StatusCode::CONFLICT,
        )
        .await?;
    alice_web
        .post_status(
            import_path,
            json!({ "items": [old_mail(&console_connected_account_id, 202)] }),
            StatusCode::CONFLICT,
        )
        .await?;

    // Selective import via Console HTTP -> 200 created + PDF + link + UI audit row
    let http_import = alice_web
        .post_json(
            import_path,
            json!({
                "items": [receipt],
                "tags": ["console-import"],
                "save_files": true,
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
             WHERE connected_account_id = $1::uuid AND action = 'import_email'
             ORDER BY id DESC
             LIMIT 1",
        )
        .bind(&console_connected_account_id)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(audit_actor, "sources-ui");
    assert!(audit_jti.as_deref().is_some_and(|s| !s.is_empty()));
    assert!(audit_kid.is_none());

    let count_triage = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*)::bigint
             FROM ingest.email_triage
             WHERE connected_account_id = $1::uuid AND external_key = $2",
        )
        .bind(&console_connected_account_id)
        .bind(&feed_ext_key)
        .fetch_one(&env.ephemeral_admin_pool)
        .await
    };
    assert_eq!(
        count_triage().await?,
        0,
        "import_connected_account_email must auto-delete matching ingest.email_triage row on Created"
    );

    // Precedence check: `Imported > Dismissed`
    let dismiss_imported = alice_web
        .post_json(dismiss_path, json!({ "items": [receipt] }), StatusCode::OK)
        .await?;
    assert_eq!(
        dismiss_imported["import_statuses"],
        json!(["imported"]),
        "Imported must take precedence over Dismissed"
    );

    let feed_imported_prec = alice_web
        .post_json(
            search_path,
            json!({ "connected_account_id": console_connected_account_id, "limit": 30 }),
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
        .post_json(import_path, json!({ "items": [receipt] }), StatusCode::OK)
        .await?;
    assert_eq!(http_reimport["outcome"], "existing");
    assert_eq!(http_reimport["document_id"], console_imported_id);
    assert_eq!(http_reimport["attachments_saved"], 0);
    assert_eq!(http_reimport["link_added"], false);

    assert_eq!(
        count_triage().await?,
        0,
        "import_connected_account_email must auto-delete matching ingest.email_triage row on Existing"
    );

    // 13.9 Thread merge only when every reader of the record can read the destination
    let thread_id = json_str(&imp_thread, "id")?.to_string();
    let thread_body = |jwt: &str| {
        let jwt = jwt.to_string();
        let id = thread_id.clone();
        async move {
            let got = env.tool_ok(&jwt, "get_record", json!({ "id": id })).await?;
            Ok::<_, anyhow::Error>((json_str(&got, "text")?.to_string(), got["revision"].clone()))
        }
    };

    let merged = env
        .tool_ok(
            alice_jwt,
            "import_connected_items",
            json!({
                "items": mails(&manual_connected_account_id, &[202, 203, 204]),
                "reason": "merge a reply into a private thread"
            }),
        )
        .await?;
    assert_eq!(merged["outcome"], "existing");
    assert_eq!(merged["id"], thread_id);
    let before = thread_body(alice_jwt).await?;
    assert!(before.0.contains("REPLY-204"));

    // The update rebuilds the record, so a request without the saved messages must not run.
    let partial = env
        .tool_err(
            alice_jwt,
            "import_connected_items",
            json!({
                "items": mails(&manual_connected_account_id, &[204, 205]),
                "reason": "only the newest replies are in the feed"
            }),
            "CONFLICT",
        )
        .await?;
    assert!(json_str(&partial["error"], "message")?.contains("each new message alone"));
    assert_eq!(thread_body(alice_jwt).await?, before);

    // An import that waits for someone's edit must not overwrite it.
    let mut edit = env.begin_user_tx(env.alice_id).await?;
    sqlx::query(
        "SELECT context.save_record(id, revision, starts_on, ends_on, p_body => body || ' EDITED')
         FROM context.active_documents WHERE id = $1::uuid",
    )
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
        edit.commit().await?;
        anyhow::Ok(())
    };
    let (committed, raced) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(
            commit_once_blocked,
            env.tool_err(
                alice_jwt,
                "import_connected_items",
                json!({
                    "items": mails(&manual_connected_account_id, &[202, 203, 204, 205]),
                    "reason": "add a reply while the record is edited"
                }),
                "VERSION_CONFLICT",
            )
        )
    })
    .await?;
    committed?;
    raced?;
    assert!(thread_body(alice_jwt).await?.0.ends_with(" EDITED"));

    // What a person writes into the text does not matter. The replies that are saved must stay.
    let (before, _) = thread_body(alice_jwt).await?;
    let set_body = |body: String| {
        let id = thread_id.clone();
        async move {
            let mut edit = env.begin_user_tx(env.alice_id).await?;
            sqlx::query(
                "SELECT context.save_record(id, revision, starts_on, ends_on, p_body => $2)
                 FROM context.active_documents WHERE id = $1::uuid",
            )
            .bind(id)
            .bind(body)
            .execute(&mut *edit)
            .await?;
            edit.commit().await?;
            anyhow::Ok(())
        }
    };
    set_body("A note".to_owned()).await?;
    let partial = env
        .tool_err(
            alice_jwt,
            "import_connected_items",
            json!({
                "items": mails(&manual_connected_account_id, &[202, 205]),
                "reason": "the older replies must stay"
            }),
            "CONFLICT",
        )
        .await?;
    assert!(json_str(&partial["error"], "message")?.contains("leaves out messages"));

    // An older version could lose the list of the messages. Then a new reply must not be dropped silently.
    let mut upgraded = env.ephemeral_admin_pool.begin().await?;
    let forget = "DELETE FROM context.record_imports WHERE record_id = $1::uuid AND external_key LIKE 'email:%'
                  RETURNING external_key::text";
    let known: Vec<String> = sqlx::query_scalar(forget)
        .bind(&thread_id)
        .fetch_all(&mut *upgraded)
        .await?;
    upgraded.commit().await?;
    assert_eq!(known.len(), 3);
    let unknown = env
        .tool_err(
            alice_jwt,
            "import_connected_items",
            json!({
                "items": mails(&manual_connected_account_id, &[202, 203, 204, 205]),
                "reason": "add a reply to a conversation of an older version"
            }),
            "CONFLICT",
        )
        .await?;
    assert!(json_str(&unknown["error"], "message")?.contains("Message-Keys"));
    assert_eq!(thread_body(alice_jwt).await?.0, "A note");
    let remember = "INSERT INTO context.record_imports (record_id, external_key) SELECT $1::uuid, unnest($2::text[])";
    sqlx::query(remember)
        .bind(&thread_id)
        .bind(&known)
        .execute(&env.ephemeral_admin_pool)
        .await?;
    set_body(before).await?;

    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "ids": [thread_id],
            "action": "share",
            "member": env.bob_role,
            "role": "read",
            "reason": "share the thread with bob"
        }),
    )
    .await?;
    let (_, revision_before) = thread_body(alice_jwt).await?;
    let refused = env
        .tool_err(
            alice_jwt,
            "import_connected_items",
            json!({
                "items": mails(&manual_connected_account_id, &[202, 203, 204, 205]),
                "reason": "bob could read a reply meant for the personal space"
            }),
            "CONFLICT",
        )
        .await?;
    assert!(json_str(&refused["error"], "message")?.contains("Confirm with the user"));
    let (bob_body, revision_after) = thread_body(bob_jwt).await?;
    assert!(!bob_body.contains("PRIVATE-REPLY-205"));
    assert_eq!(revision_after, revision_before);

    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "ids": [thread_id],
            "action": "unshare",
            "member": env.bob_role,
            "reason": "share the thread through the family circle only"
        }),
    )
    .await?;
    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "action": "move",
            "ids": [thread_id],
            "space": "family",
            "reason": "keep the thread in the family circle"
        }),
    )
    .await?;
    // The family circle link is a reader outside the personal space, so the default destination is refused.
    env.tool_err(
        alice_jwt,
        "import_connected_items",
        json!({
            "items": mails(&manual_connected_account_id, &[202, 203, 204, 205]),
            "reason": "family could read a reply meant for the personal space"
        }),
        "CONFLICT",
    )
    .await?;
    let merged_family = env
        .tool_ok(
            alice_jwt,
            "import_connected_items",
            json!({
                "items": mails(&manual_connected_account_id, &[202, 203, 204, 205]),
                "space": "family",
                "reason": "merge a reply into the family thread"
            }),
        )
        .await?;
    assert_eq!(merged_family["outcome"], "existing");
    let (bob_body, _) = thread_body(bob_jwt).await?;
    assert!(bob_body.contains("PRIVATE-REPLY-205"));

    // Restore the thread to Alice's space for later flows.
    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "action": "move",
            "ids": [thread_id],
            "space": env.alice_space,
            "reason": "restore the thread for later flows"
        }),
    )
    .await?;

    Ok(())
}

/// Archive and restore in the console and over MCP, one record and several.
pub async fn archive_restore(env: &TestServer, alice_jwt: &str, bob_jwt: &str) -> Result<()> {
    let alice = env.alice_web().await?;
    let bob = env.bob_web().await?;

    let web_document = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "title": "Flow 14 Web Archive Target",
                "text": "Owned by Alice, shared with Bob for archive/restore testing.",
                "tags": ["flow14"],
                "external_key": "f14-web-key",
                "reason": "create web archive test document"
            }),
        )
        .await?;
    let web_document_id = json_str(&web_document, "id")?.to_string();

    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "ids": [web_document_id],
            "action": "share",
            "member": env.bob_role,
            "role": "read",
            "reason": "share web_document read-only with bob"
        }),
    )
    .await?;

    // 14.1 Web Content API CSRF & Origin guards -> 403
    let arch_path = "/api/content/records/archive";
    let restore_path = "/api/content/records/restore";
    let at = |revision: i64| shown([(&web_document_id, revision)], json!({}));
    for (path, csrf, body) in [
        (arch_path, Some("forged-csrf-token"), at(1)),
        (arch_path, None, at(1)),
        (restore_path, Some("forged-csrf-token"), at(1)),
    ] {
        assert_eq!(
            env.connected_accounts_api(Method::POST, path, Some(&alice.cookie), csrf, Some(body))
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        alice.post_bad_origin(arch_path, at(1)).await?.status(),
        StatusCode::FORBIDDEN
    );

    // 14.2 Web Content API archive & restore
    bob.post_status(arch_path, at(1), StatusCode::FORBIDDEN)
        .await?;

    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "ids": [web_document_id],
            "action": "set_role",
            "member": env.bob_role,
            "role": "write",
            "reason": "test write non-owner archive block"
        }),
    )
    .await?;
    bob.post_status(arch_path, at(1), StatusCode::FORBIDDEN)
        .await?;

    alice
        .post_status(arch_path, at(99), StatusCode::CONFLICT)
        .await?;

    let arch_json = alice
        .post_json(
            arch_path,
            shown(
                [(&web_document_id, 1)],
                json!({ "reason": "web archive test" }),
            ),
            StatusCode::OK,
        )
        .await?;
    let archived = &arch_json["records"][0];
    assert_eq!(archived["id"], web_document_id);
    assert_eq!(archived["changed"], true);
    let web_archived_revision = archived["revision"]
        .as_i64()
        .context("missing revision on arch_json")?;

    assert_eq!(
        alice.post_json(arch_path, at(1), StatusCode::OK).await?["records"][0]["changed"],
        false
    );

    bob.post_status(
        restore_path,
        at(web_archived_revision),
        StatusCode::FORBIDDEN,
    )
    .await?;
    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "ids": [web_document_id],
            "action": "set_role",
            "member": env.bob_role,
            "role": "read",
            "reason": "test read non-owner restore block"
        }),
    )
    .await?;
    bob.post_status(
        restore_path,
        at(web_archived_revision),
        StatusCode::FORBIDDEN,
    )
    .await?;

    alice
        .post_status(restore_path, at(99), StatusCode::CONFLICT)
        .await?;

    // Its key stays taken, so nobody starts a second document without a word.
    let again = |key: &str| json!({ "title": "Again", "external_key": key, "reason": "same key" });
    let refused = env
        .tool_err(
            alice_jwt,
            "save_record",
            again("f14-web-key"),
            "EXTERNAL_KEY_CONFLICT",
        )
        .await?;
    let details = &refused["error"]["details"];
    assert_eq!(details["document_id"], web_document_id);
    assert_eq!(details["archived"], true);
    let by_key = json!({ "space": env.alice_space, "external_key": "f14-web-key" });
    let keyed = env.tool_ok(alice_jwt, "get_record", by_key.clone()).await?;
    assert!(keyed["archived_at"].is_string(), "{keyed}");

    // The same after a document was moved.
    let moved = env
        .tool_ok(alice_jwt, "save_record", again("f14-moved"))
        .await?;
    let to_family = json!({
        "action": "move", "ids": [moved["id"]], "space": "family", "reason": "test"
    });
    env.tool_ok(alice_jwt, "manage_record_access", to_family)
        .await?;
    let refused = env
        .tool_err(
            alice_jwt,
            "save_record",
            again("f14-moved"),
            "EXTERNAL_KEY_CONFLICT",
        )
        .await?;
    let details = &refused["error"]["details"];
    assert_eq!(details["document_id"], moved["id"]);
    assert_eq!(details["space"], "family");

    let res_json = alice
        .post_json(
            restore_path,
            shown(
                [(&web_document_id, web_archived_revision)],
                json!({ "reason": "web restore test" }),
            ),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(res_json["records"][0]["id"], web_document_id);
    assert_eq!(res_json["records"][0]["changed"], true);
    let keyed = env.tool_ok(alice_jwt, "get_record", by_key).await?;
    assert_eq!(keyed["id"], web_document_id);
    assert!(keyed.get("archived_at").is_none(), "{keyed}");
    let archived_id = json_str(
        &env.tool_ok(
            alice_jwt,
            "save_record",
            json!({ "title": "Already archived", "tags": ["flow14"], "reason": "seed bulk archive" }),
        )
        .await?,
        "id",
    )?
    .to_string();
    env.tool_ok(
        alice_jwt,
        "manage_record",
        json!({ "action": "archive", "ids": [archived_id], "reason": "seed bulk archive" }),
    )
    .await?;

    assert_eq!(
        alice
            .post_json(restore_path, at(web_archived_revision), StatusCode::OK,)
            .await?["records"][0]["changed"],
        false
    );

    // 14.3 Several records without revisions, as the list of documents sends them: all or none
    let bulk_a_id = json_str(
        &env.tool_ok(
            alice_jwt,
            "save_record",
            json!({ "title": "Web Bulk A", "text": "a", "tags": ["flow14"], "reason": "bulk a" }),
        )
        .await?,
        "id",
    )?
    .to_string();
    let bulk_b_id = json_str(
        &env.tool_ok(
            alice_jwt,
            "save_record",
            json!({ "title": "Web Bulk B", "text": "b", "tags": ["flow14"], "reason": "bulk b" }),
        )
        .await?,
        "id",
    )?
    .to_string();
    let bob_priv_id = json_str(
        &env.tool_ok(
            bob_jwt,
            "save_record",
            json!({ "title": "Bob Private Bulk", "text": "priv", "tags": ["flow14"], "reason": "bob priv" }),
        )
        .await?,
        "id",
    )?
    .to_string();
    let bob_shared_ro_id = json_str(
        &env.tool_ok(
            bob_jwt,
            "save_record",
            json!({ "title": "Bob Shared Read Bulk", "text": "ro", "tags": ["flow14"], "reason": "bob shared ro" }),
        )
        .await?,
        "id",
    )?
    .to_string();

    env.tool_ok(
        bob_jwt,
        "manage_record_access",
        json!({
            "ids": [bob_shared_ro_id],
            "action": "share",
            "member": env.alice_role,
            "role": "read",
            "reason": "share read-only with alice"
        }),
    )
    .await?;
    let nonexistent_id = Uuid::now_v7().to_string();

    let archive_ids = |ids: &[&str]| json!({ "ids": ids, "reason": "web bulk archive" });
    for (other, status) in [
        (&bob_shared_ro_id, StatusCode::FORBIDDEN),
        (&bob_priv_id, StatusCode::NOT_FOUND),
        (&nonexistent_id, StatusCode::NOT_FOUND),
    ] {
        alice
            .post_status(arch_path, archive_ids(&[&bulk_a_id, other]), status)
            .await?;
    }
    let ids = [&*bulk_a_id, &bulk_b_id, &bulk_a_id, &archived_id];
    let wb = alice
        .post_json(arch_path, archive_ids(&ids), StatusCode::OK)
        .await?;
    // The answer is in the order of the IDs.
    let changes = |answer: &Value| -> Result<Vec<(String, bool)>> {
        json_arr(answer, "records")?
            .iter()
            .map(|record| {
                let changed = record["changed"].as_bool().context("changed")?;
                Ok((json_str(record, "id")?.to_owned(), changed))
            })
            .collect()
    };
    let mut expected = [
        (bulk_a_id.clone(), true),
        (bulk_b_id.clone(), true),
        (archived_id.clone(), false),
    ];
    expected.sort_unstable();
    assert_eq!(changes(&wb)?, expected);

    // 14.4 MCP `manage_record(archive, ids: [...])` bulk mode
    let mb1_id = json_str(
        &env.tool_ok(
            alice_jwt,
            "save_record",
            json!({ "title": "MCP Bulk 1", "text": "1", "tags": ["flow14"], "reason": "mb1" }),
        )
        .await?,
        "id",
    )?
    .to_string();
    let mb2_id = json_str(
        &env.tool_ok(
            alice_jwt,
            "save_record",
            json!({ "title": "MCP Bulk 2", "text": "2", "tags": ["flow14"], "reason": "mb2" }),
        )
        .await?,
        "id",
    )?
    .to_string();

    let archive =
        |ids: &[&str]| json!({ "action": "archive", "ids": ids, "reason": "mcp bulk archive" });
    for (other, code) in [
        (&bob_shared_ro_id, "OWNER_ACCESS_REQUIRED"),
        (&bob_priv_id, "NOT_FOUND"),
    ] {
        env.tool_err(alice_jwt, "manage_record", archive(&[&mb1_id, other]), code)
            .await?;
    }
    let mcp_bulk = env
        .tool_ok(
            alice_jwt,
            "manage_record",
            archive(&[&mb1_id, &mb2_id, &bulk_a_id]),
        )
        .await?;
    let mut expected = [
        (mb1_id.clone(), true),
        (mb2_id.clone(), true),
        (bulk_a_id.clone(), false),
    ];
    expected.sort_unstable();
    assert_eq!(changes(&mcp_bulk)?, expected);

    // 14.5 MCP `manage_record(restore)` (document mode) + 14.6 (file mode)
    let mcp_res_id = json_str(
        &env.tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "title": "MCP Restore Document",
                "text": "Document for MCP restore_document tests.",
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
        "manage_record_access",
        json!({
            "ids": [mcp_res_id],
            "action": "share",
            "member": env.bob_role,
            "role": "write",
            "reason": "share write with bob"
        }),
    )
    .await?;
    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "ids": [mcp_res_id],
            "action": "share",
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
                "reason": "attach pdf for the restore of a file"
            }),
        )
        .await?,
        "id",
    )?
    .to_string();

    let mcp_arch_res = env
        .tool_ok(
            alice_jwt,
            "manage_record",
            json!({
                "action": "archive",
                "ids": [mcp_res_id],
                "reason": "archive for restore test"
            }),
        )
        .await?;
    assert_eq!(mcp_arch_res["records"][0]["changed"], true);

    env.tool_err(
        bob_jwt,
        "manage_record",
        json!({
            "action": "restore",
            "ids": [mcp_res_id],
            "reason": "non-owner cannot restore"
        }),
        "OWNER_ACCESS_REQUIRED",
    )
    .await?;

    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "ids": [mcp_res_id],
            "action": "set_role",
            "member": env.bob_role,
            "role": "read",
            "reason": "demote bob to read"
        }),
    )
    .await?;
    env.tool_err(
        bob_jwt,
        "manage_record",
        json!({
            "action": "restore",
            "ids": [mcp_res_id],
            "reason": "readonly non-owner cannot restore"
        }),
        "OWNER_ACCESS_REQUIRED",
    )
    .await?;

    // 14.6 MCP `manage_record(restore)` (file mode)
    env.tool_ok(
        alice_jwt,
        "manage_record",
        json!({
            "action": "archive",
            "ids": [f14_file_id],
            "reason": "archive file before restore checks"
        }),
    )
    .await?;

    let restored_document = env
        .tool_ok(
            alice_jwt,
            "manage_record",
            json!({
                "action": "restore",
                "ids": [mcp_res_id],
                "reason": "restore mcp_res_document"
            }),
        )
        .await?;
    assert_eq!(restored_document["records"][0]["changed"], true);

    let restored_document_idem = env
        .tool_ok(
            alice_jwt,
            "manage_record",
            json!({
                "action": "restore",
                "ids": [mcp_res_id],
                "reason": "idempotent restore"
            }),
        )
        .await?;
    assert_eq!(restored_document_idem["records"][0]["changed"], false);

    // The file stays archived. Its document was shared with Bob, the file was not.
    let restore_file = json!({
        "action": "restore",
        "ids": [f14_file_id],
        "reason": "restore archived file"
    });
    env.tool_err(bob_jwt, "manage_record", restore_file.clone(), "NOT_FOUND")
        .await?;
    let no_vault = env.mint_jwt_with_scopes(
        "rauthy-sub-alice",
        "context:read context:write sharing:write",
    )?;
    let refused = env
        .tool_err(
            &no_vault,
            "manage_record",
            restore_file.clone(),
            "INSUFFICIENT_SCOPE",
        )
        .await?;
    assert_eq!(
        refused["error"]["details"]["required_scopes"],
        json!(["vault:write"])
    );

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
        .tool_ok(alice_jwt, "manage_record", restore_file.clone())
        .await?;
    assert_eq!(file_restored["records"][0]["changed"], true);

    let file_restored_idem = env
        .tool_ok(alice_jwt, "manage_record", restore_file)
        .await?;
    assert_eq!(file_restored_idem["records"][0]["changed"], false);

    Ok(())
}
