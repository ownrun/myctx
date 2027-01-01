//! The routes that the console reads documents and files from.

use std::sync::Arc;

use anyhow::{Context, Result};
use axum::body::{Body, to_bytes};
use http::{StatusCode, header};
use myctx_blobs::LocalPlaintextBlobStore;
use myctx_database::Database;
use myctx_server::{ServerComponents, build_app};
use myctx_test_server::fixtures::{
    NewFile, TestServer, WebClient, assert_no_store_headers, header_str, json_arr, json_str,
    json_uuid,
};
use myctx_transfers::{FileStore, FileTransfers};
use myctx_types::RecordUuid;
use serde_json::{Value, json};
use sqlx::PgConnection;
use tower::ServiceExt as _;
use uuid::Uuid;

const NOTES: &str = "Bring the dossier and the **important** checklist.\n\n| Item | Place |\n|---|---|\n| Keys | Drawer |";

struct PreviewFixtures {
    fam_document_id: RecordUuid,
    archived_document_id: Uuid,
    email_document_id: Uuid,
    inline_file_id: RecordUuid,
    paperless_file_id: RecordUuid,
    inline_pdf_bytes: &'static [u8],
    long_body: String,
}

/// What the console shows of documents and files, and what it hides from others.
pub async fn console_previews(env: &TestServer) -> Result<()> {
    let alice_jwt = &env.alice_jwt()?;
    // The page after the sign-in reads the settings of the connected account, which the one in the fixtures does not have.
    let (alice, bob) = &tokio::try_join!(env.alice_web(), env.bob_web())?;
    let fx = seed_preview_fixtures(env, alice_jwt).await?;
    let alice_private_email_id = &fx.email_document_id.to_string();
    // 1. Unauthenticated requests to all content endpoints must return 401 + no-store
    let random_file_id = Uuid::now_v7();
    for path in [
        "/api/content/overview",
        "/api/content/records?kind=file",
        "/api/content/records?kind=document",
        &format!("/api/content/records/{alice_private_email_id}"),
        &format!("/api/content/records/{alice_private_email_id}/versions"),
        &format!("/api/content/records/{alice_private_email_id}?version=1"),
        &format!("/api/content/records/{alice_private_email_id}/relations"),
        &format!("/api/content/files/{random_file_id}"),
    ] {
        let resp = env.get(path).await?;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "expected 401 for {path}"
        );
        assert_no_store_headers(&resp)?;
    }

    let kid = env.web_client(env.web_cookie(env.kid_id, "rauthy-sub-kid").await?, "");

    // 2. Overview + 3. Documents browse/search/expiring/pagination + 4. Document detail
    let (alice_blob_file_id, blob_size) = verify_preview_overview_documents_and_detail(
        env,
        alice,
        bob,
        &kid,
        &fx,
        alice_private_email_id,
    )
    .await?;

    // 5. Files download, Range, legacy BYTEA, ?inline=1 magic-byte defense, /text preview
    verify_preview_files_and_inline(env, alice, bob, &kid, &fx, &alice_blob_file_id, blob_size)
        .await?;

    // 5c. Facets, 5d. Versions, 5e. Relations + sorting
    let (ver_document_id, shared_tag_document_id) = verify_preview_facets_versions_and_relations(
        env,
        alice,
        bob,
        alice_jwt,
        &fx,
        alice_private_email_id,
    )
    .await?;

    verify_preview_sorting(
        alice,
        fx.fam_document_id.into_uuid(),
        ver_document_id,
        shared_tag_document_id,
    )
    .await?;

    // 6. Verify root Console `/` + `/api/content/*` + `/api/auth` work when `[connectors] enabled = false`
    verify_preview_disabled_connected_accounts_and_triage_check(env, &alice.cookie).await?;
    Ok(())
}

/// Attach a file whose contents are in the database, or in another system.
async fn attach(
    tx: &mut PgConnection,
    document: RecordUuid,
    name: &str,
    mime: &str,
    checksum: Option<String>,
    uri: Option<&str>,
) -> Result<RecordUuid> {
    let id: Uuid = sqlx::query_scalar(
        "SELECT context.add_record('file', 'family', $2, p_mime => $3, p_checksum => $4, p_uri => $5, p_attach_to => $1)",
    )
    .bind(document.as_uuid())
    .bind(name)
    .bind(mime)
    .bind(checksum)
    .bind(uri)
    .fetch_one(tx)
    .await?;
    Ok(RecordUuid::from_non_nil(id)?)
}

async fn seed_preview_fixtures(env: &TestServer, alice_jwt: &str) -> Result<PreviewFixtures> {
    let long_body_lead =
        "Family passport renewal dossier with **important** checklist and bilingual заметка.\n\n";
    let long_body_filler = "Section line for paginated markdown preview testing. ".repeat(60);
    let long_body = format!("{long_body_lead}{long_body_filler}END_MARKER_PAGINATION");
    let expiry_date = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(20 * 24))
        .strftime("%Y-%m-%d")
        .to_string();

    let fam_saved = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "space": "family",
                "title": "Content Preview Expiring Dossier",
                "text": long_body,
                "tags": ["preview-test", "passport-renewal"],
                "ends_on": expiry_date,
                "external_key": "content-preview-family-dossier",
                "reason": "Seed content preview E2E fixture"
            }),
        )
        .await?;
    let fam_document_id = RecordUuid::from_non_nil(json_uuid(&fam_saved, "id")?)?;

    env.alice_web()
        .await?
        .set_sensitive(&fam_document_id.to_string(), true)
        .await?;

    // Search shows no text of a sensitive document, so this one shows how matches look.
    env.tool_ok(
        alice_jwt,
        "save_record",
        json!({
            "space": "family",
            "title": "Dossier notes",
            "text": NOTES,
            "reason": "Seed ordinary search hit"
        }),
    )
    .await?;

    let inline_pdf_bytes: &'static [u8] = b"%PDF-1.4\n%Legacy inline preview bytes\n%%EOF\n";
    let inline =
        myctx_test_database::store_blob(&env.ephemeral_admin_pool, inline_pdf_bytes).await?;
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    let mut attached = Vec::with_capacity(2);
    for (name, checksum, uri) in [
        ("family-dossier.pdf", Some(inline), None),
        ("dossier-archive.pdf", None, Some("paperless:doc/999")),
    ] {
        attached.push(
            attach(
                &mut tx,
                fam_document_id,
                name,
                "application/pdf",
                checksum,
                uri,
            )
            .await?,
        );
    }
    tx.commit().await?;
    let (inline_file_id, paperless_file_id) = (attached[0], attached[1]);

    // An imported email of Alice with one attachment.
    let connected_account = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO ingest.connected_accounts (id, owner_user_id, name, kind, config, login)
         VALUES ($1, $2, 'Mail', 'imap', '{}', '\\x02' || decode(repeat('00', 48), 'hex'))",
    )
    .bind(connected_account)
    .bind(env.alice_id.as_uuid())
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    let email_document_id: Uuid = sqlx::query_scalar(
        "SELECT context.add_record('document', $1, 'Field Trip Permission Slip', p_body => 'Please sign.', p_key => $2)",
    )
    .bind(&env.alice_space)
    .bind(format!("email:{}:0123456789abcdef01234567", connected_account.simple()))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    let permission = NewFile {
        space: &env.alice_space,
        filename: "permission.pdf",
        mime_type: "application/pdf",
        sensitive: false,
        attach_to: Some(email_document_id),
    };
    env.add_file(
        env.alice_id,
        permission,
        b"%PDF-1.4\n%Permission slip\n%%EOF\n",
    )
    .await?;

    let arch_saved = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "space": env.alice_space,
                "title": "Archived Preview Fixture",
                "text": "Hidden unless archived filter is enabled.",
                "tags": ["preview-archived"],
                "reason": "Seed archived fixture"
            }),
        )
        .await?;
    let archived_document_id = json_uuid(&arch_saved, "id")?;
    env.tool_ok(
        alice_jwt,
        "manage_record",
        json!({
            "action": "archive",
            "ids": [archived_document_id.to_string()],
            "reason": "Archive for preview test"
        }),
    )
    .await?;

    Ok(PreviewFixtures {
        fam_document_id,
        archived_document_id,
        email_document_id,
        inline_file_id,
        paperless_file_id,
        inline_pdf_bytes,
        long_body,
    })
}

async fn verify_preview_overview_documents_and_detail(
    env: &TestServer,
    alice: &WebClient<'_>,
    bob: &WebClient<'_>,
    kid: &WebClient<'_>,
    fx: &PreviewFixtures,
    alice_private_email_id: &str,
) -> Result<(String, u64)> {
    // 2. GET /api/content/overview
    let alice_ov_resp = alice
        .get_status("/api/content/overview", StatusCode::OK)
        .await?;
    assert_eq!(
        header_str(&alice_ov_resp, &header::CACHE_CONTROL)?,
        "no-store"
    );
    let alice_ov: Value = alice_ov_resp.json().await?;
    let alice_spaces: Vec<&str> = json_arr(&alice_ov, "allowed_spaces")?
        .iter()
        .map(|v| v.as_str().context("non-string in alice_ov allowed_spaces"))
        .collect::<Result<_>>()?;
    assert!(alice_spaces.contains(&"family"));
    assert!(alice_spaces.contains(&env.alice_space.as_str()));
    assert!(!alice_spaces.contains(&env.bob_role.as_str()));
    assert!(
        alice_ov["total_documents"]
            .as_i64()
            .context("total_documents")?
            >= 2
    );
    assert_eq!(alice_ov["has_sensitive"], true);
    assert!(alice_ov["email_count"].as_i64().context("email_count")? >= 1);
    assert!(
        alice_ov["archived_count"]
            .as_i64()
            .context("archived_count")?
            >= 1
    );
    assert!(
        alice_ov["expiring_soon_count"]
            .as_i64()
            .context("expiring_soon_count")?
            >= 1
    );
    let fam_circle = json_arr(&alice_ov, "circles")?
        .iter()
        .find(|c| c["circle"] == "family")
        .context("expected family circle in overview.circles")?;
    assert!(
        fam_circle["member_count"]
            .as_i64()
            .context("member_count")?
            >= 2
    );
    assert!(
        fam_circle["document_count"]
            .as_i64()
            .context("document_count")?
            >= 1
    );
    let alice_tags = json_arr(&alice_ov, "tags")?;
    assert!(alice_tags.iter().any(|t| t["tag"] == "passport-renewal"));
    assert!(
        !alice_tags.iter().any(|t| t["tag"] == "(untagged)"),
        "overview tags must omit synthetic '(untagged)' bucket"
    );

    let alice_ov_private = alice
        .get_json(&format!("/api/content/overview?space={}", env.alice_space))
        .await?;
    assert_eq!(
        json_arr(&alice_ov_private, "spaces")?.len(),
        alice_spaces.len()
    );
    assert!(
        !json_arr(&alice_ov_private, "tags")?
            .iter()
            .any(|t| t["tag"] == "passport-renewal"),
        "family-only tag must not appear when overview is filtered to alice's private space"
    );

    let kid_ov = kid.get_json("/api/content/overview").await?;
    let kid_spaces: Vec<&str> = json_arr(&kid_ov, "allowed_spaces")?
        .iter()
        .map(|v| v.as_str().context("non-string in kid_ov allowed_spaces"))
        .collect::<Result<_>>()?;
    assert!(kid_spaces.contains(&"family"));
    assert!(kid_spaces.contains(&env.kid_role.as_str()));
    assert!(!kid_spaces.contains(&env.alice_space.as_str()));
    assert!(!kid_spaces.contains(&env.bob_role.as_str()));
    assert!(
        kid_ov["total_documents"]
            .as_i64()
            .context("kid total_documents")?
            >= 1
    );

    // 3. GET /api/content/records
    let alice_browse_text = alice
        .get_status(
            "/api/content/records?kind=document&query=&space=&tags=preview-test&expiring_within_days=&archived=exclude&limit=30&cursor=",
            StatusCode::OK,
        )
        .await?
        .text()
        .await?;
    assert!(
        !alice_browse_text.contains("bilingual"),
        "documents list MUST NEVER show the text of a sensitive document"
    );
    let alice_browse: Value = serde_json::from_str(&alice_browse_text)?;
    assert!(alice_browse["next_cursor"].is_null());
    let browse_documents = json_arr(&alice_browse, "records")?;
    assert_eq!(browse_documents.len(), 1);
    assert_eq!(browse_documents[0]["id"], fx.fam_document_id.to_string());
    assert_eq!(browse_documents[0]["sensitive"], true);
    assert_eq!(browse_documents[0]["file_count"], 2);
    assert!(
        browse_documents[0]["days_left"]
            .as_i64()
            .context("days_left")?
            <= 21
    );
    assert!(browse_documents[0]["snippet_segments"].is_null());

    // Search mode returns snippet_segments with highlight: true and no markers
    let search_body = alice
        .get_json("/api/content/records?kind=document&query=dossier+checklist&space=family")
        .await?;
    let dossier_hit = json_arr(&search_body, "records")?
        .iter()
        .find(|i| i["id"] == fx.fam_document_id.to_string())
        .context("expected family dossier in search results")?;
    assert!(dossier_hit["score"].as_f64().is_some());
    assert!(dossier_hit["match_type"].as_str().is_some());
    // The person finds a sensitive document by its text, and sees the text after opening it.
    assert_eq!(dossier_hit["snippet"], "");
    assert!(dossier_hit["snippet_segments"].is_null());
    let dossier_hit = json_arr(&search_body, "records")?
        .iter()
        .find(|i| i["title"] == "Dossier notes")
        .context("expected the ordinary document in search results")?;
    assert!(
        !json_str(dossier_hit, "snippet")?.contains(['*', '\u{2}', '\u{3}']),
        "plain snippet must not contain markers"
    );
    let segments = json_arr(dossier_hit, "snippet_segments")?;
    assert!(
        segments.iter().any(|s| s["highlight"] == true),
        "expected at least one highlighted snippet segment, got {segments:?}"
    );

    // Without a search the console gets the Markdown with its lines.
    let list = alice
        .get_json("/api/content/records?kind=document&space=family")
        .await?;
    let notes = json_arr(&list, "records")?
        .iter()
        .find(|i| i["title"] == "Dossier notes")
        .context("expected the ordinary document in the list")?;
    assert_eq!(notes["snippet"], NOTES);
    assert!(notes["snippet_segments"].is_null());
    // Only the title has this word, so nothing in the text is marked.
    let by_title = alice
        .get_json("/api/content/records?kind=document&query=notes&space=family")
        .await?;
    let notes = json_arr(&by_title, "records")?
        .iter()
        .find(|i| i["title"] == "Dossier notes")
        .context("expected the ordinary document by its title")?;
    assert_eq!(notes["snippet"], NOTES);
    assert!(notes["snippet_segments"].is_null());

    // Oversized search query (>500 chars) -> 400
    let long_q = "x".repeat(501);
    alice
        .get_status(
            &format!("/api/content/records?kind=document&query={long_q}"),
            StatusCode::BAD_REQUEST,
        )
        .await?;

    // Expiring mode
    let exp_resp = alice
        .get_json("/api/content/records?kind=document&expiring_within_days=45&tags=preview-test")
        .await?;
    let exp_documents = json_arr(&exp_resp, "records")?;
    assert_eq!(exp_documents.len(), 1);
    assert_eq!(exp_documents[0]["id"], fx.fam_document_id.to_string());
    assert_eq!(exp_documents[0]["sensitive"], true);

    // Pagination
    let page1 = alice
        .get_json("/api/content/records?kind=document&limit=1")
        .await?;
    assert_eq!(json_arr(&page1, "records")?.len(), 1);
    let cursor = json_str(&page1, "next_cursor")?;
    let page2 = alice
        .get_json(&format!(
            "/api/content/records?kind=document&limit=1&cursor={cursor}"
        ))
        .await?;
    assert_eq!(json_arr(&page2, "records")?.len(), 1);
    assert_ne!(page1["records"][0]["id"], page2["records"][0]["id"]);

    // RLS isolation: Bob never sees Alice's private space or synced email
    let bob_alice_space = bob
        .get_json(&format!(
            "/api/content/records?kind=document&space={}",
            env.alice_space
        ))
        .await?;
    assert_eq!(json_arr(&bob_alice_space, "records")?.len(), 0);
    let bob_search_private = bob
        .get_json("/api/content/records?kind=document&query=Field+Trip+Permission")
        .await?;
    assert_eq!(json_arr(&bob_search_private, "records")?.len(), 0);

    // Flat-peer `kid` lists family documents in Console (with the number of files)
    let kid_documents = kid
        .get_json("/api/content/records?kind=document&tags=preview-test")
        .await?;
    assert_eq!(json_arr(&kid_documents, "records")?.len(), 1);
    assert_eq!(kid_documents["records"][0]["file_count"], 2);
    assert_eq!(kid_documents["records"][0]["sensitive"], true);

    // 4. GET /api/content/records/{id}
    alice
        .get_status("/api/content/records/not-a-uuid", StatusCode::BAD_REQUEST)
        .await?;

    let chunk1_text = alice
        .get_status(
            &format!(
                "/api/content/records/{}?text_offset=0&max_text_chars=1000",
                fx.fam_document_id
            ),
            StatusCode::OK,
        )
        .await?
        .text()
        .await?;
    let chunk1: Value = serde_json::from_str(&chunk1_text)?;
    assert_eq!(chunk1["id"], fx.fam_document_id.to_string());
    assert_eq!(chunk1["sensitive"], true);
    assert!(chunk1["text_of"].is_null() && chunk1["change"].is_null());
    assert_eq!(chunk1["text_truncated"], true);
    assert_eq!(chunk1["next_text_offset"], 1000);
    assert_eq!(json_str(&chunk1, "text")?.chars().count(), 1000);

    let files = json_arr(&chunk1, "files")?;
    assert_eq!(files.len(), 2);
    let inline_f = files
        .iter()
        .find(|f| f["id"] == fx.inline_file_id.to_string())
        .context("expected inline file in document detail")?;
    assert_eq!(inline_f["downloadable"], true);
    assert_eq!(inline_f["preview_kind"], "pdf");
    assert!(inline_f["external_uri"].is_null());
    assert_eq!(inline_f["size_bytes"], fx.inline_pdf_bytes.len() as u64);

    let paperless_f = files
        .iter()
        .find(|f| f["id"] == fx.paperless_file_id.to_string())
        .context("expected paperless ref in document detail")?;
    assert_eq!(paperless_f["downloadable"], false);
    assert!(paperless_f["preview_kind"].is_null());
    assert_eq!(paperless_f["external_uri"], "paperless:doc/999");

    let chunk2 = alice
        .get_json(&format!(
            "/api/content/records/{}?text_offset=1000&max_text_chars=10000",
            fx.fam_document_id
        ))
        .await?;
    assert_eq!(chunk2["text_truncated"], false);
    assert!(chunk2["next_text_offset"].is_null());
    assert_eq!(
        format!(
            "{}{}",
            json_str(&chunk1, "text")?,
            json_str(&chunk2, "text")?
        ),
        fx.long_body
    );

    let alice_email_detail = alice
        .get_json(&format!("/api/content/records/{alice_private_email_id}"))
        .await?;
    let blob_files = json_arr(&alice_email_detail, "files")?;
    assert_eq!(blob_files.len(), 1);
    assert_eq!(blob_files[0]["filename"], "permission.pdf");
    assert_eq!(blob_files[0]["downloadable"], true);
    assert!(
        blob_files[0]["external_uri"].is_null(),
        "blob:sha256/* URI must be hidden from JSON external_uri"
    );
    let blob_size = blob_files[0]["size_bytes"]
        .as_u64()
        .context("blob size_bytes must be resolved via BlobStore::stat")?;
    assert!(blob_size > 0);
    let alice_blob_file_id = json_str(&blob_files[0], "id")?.to_string();

    let kid_detail = kid
        .get_json(&format!("/api/content/records/{}", fx.fam_document_id))
        .await?;
    assert_eq!(kid_detail["sensitive"], true);
    assert_eq!(json_arr(&kid_detail, "files")?.len(), 2);
    // The page of a file offers to detach it only from a document that the person can change.
    let file = format!("/api/content/records/{}", fx.inline_file_id);
    for (viewer, role) in [(kid, "write"), (alice, "owner")] {
        let detail = viewer.get_json(&file).await?;
        assert_eq!(detail["attached_to"][0]["my_access"], role);
    }

    // List through the same RLS boundary as document detail. Both PDFs have the
    // same updated_at, so paginating by timestamp alone would skip a row.
    let shared_files = "/api/content/records?space=family&file_type=pdf&limit=1";
    for list in [
        shared_files.to_owned(),
        format!("{shared_files}&query=DOSSIER"),
    ] {
        let first = kid.get_json(&list).await?;
        let cursor = json_str(&first, "next_cursor")?;
        let second = kid.get_json(&format!("{list}&cursor={cursor}")).await?;
        assert!(second["next_cursor"].is_null(), "{list}");
        let ids = [&first, &second]
            .into_iter()
            .map(|page| {
                let entries = json_arr(page, "records")?;
                assert_eq!(entries.len(), 1, "{list}");
                assert_eq!(
                    entries[0]["attached_to"][0]["id"],
                    fx.fam_document_id.to_string()
                );
                Ok(RecordUuid::from_non_nil(json_uuid(&entries[0], "id")?)?)
            })
            .collect::<Result<Vec<_>>>()?;
        assert!(ids.contains(&fx.inline_file_id) && ids.contains(&fx.paperless_file_id));
    }
    let private = "/api/content/records?kind=file&query=PERMISSION.pdf";
    let visible = alice.get_json(private).await?;
    let entry = json_arr(&visible, "records")?
        .iter()
        .find(|f| f["id"] == alice_blob_file_id)
        .context("missing private attachment")?;
    assert_eq!(entry["file"]["downloadable"], true);
    assert!(entry["file"]["external_uri"].is_null());
    for viewer in [kid, bob] {
        let page = viewer.get_json(private).await?;
        assert!(
            json_arr(&page, "records")?
                .iter()
                .all(|f| f["id"] != alice_blob_file_id)
        );
    }
    for invalid in ["cursor=bad", "file_type=unknown", "limit=many"] {
        alice
            .get_status(
                &format!("/api/content/records?kind=file&{invalid}"),
                StatusCode::BAD_REQUEST,
            )
            .await?;
    }

    // Uniform 404 across nonexistent UUID, Bob reading Alice's private document
    let nonexistent_body: Value = alice
        .get_status(
            &format!("/api/content/records/{}", Uuid::now_v7()),
            StatusCode::NOT_FOUND,
        )
        .await?
        .json()
        .await?;
    let bob_private_body: Value = bob
        .get_status(
            &format!("/api/content/records/{alice_private_email_id}"),
            StatusCode::NOT_FOUND,
        )
        .await?
        .json()
        .await?;
    assert_eq!(bob_private_body, nonexistent_body);
    let archived = format!("/api/content/records/{}", fx.archived_document_id);
    assert!(alice.get_json(&archived).await?["archived_at"].is_string());

    Ok((alice_blob_file_id, blob_size))
}

fn assert_file_security_headers(resp: &reqwest::Response) -> Result<()> {
    assert_eq!(
        header_str(resp, &header::X_CONTENT_TYPE_OPTIONS)?,
        "nosniff"
    );
    assert_eq!(header_str(resp, &header::REFERRER_POLICY)?, "no-referrer");
    assert_eq!(
        resp.headers()["cross-origin-resource-policy"],
        "same-origin"
    );
    Ok(())
}

async fn verify_preview_files_and_inline(
    env: &TestServer,
    alice: &WebClient<'_>,
    bob: &WebClient<'_>,
    kid: &WebClient<'_>,
    fx: &PreviewFixtures,
    alice_blob_file_id: &str,
    blob_size: u64,
) -> Result<()> {
    let sandbox_csp = "default-src 'none'; sandbox; frame-ancestors 'none'";

    // 5. GET /api/content/files/{id} - blob download
    let blob_dl = alice
        .get_status(
            &format!("/api/content/files/{alice_blob_file_id}"),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(
        header_str(&blob_dl, &header::CONTENT_TYPE)?,
        "application/pdf"
    );
    assert!(
        header_str(&blob_dl, &header::CONTENT_DISPOSITION)?.starts_with("attachment; "),
        "content file download must force Content-Disposition: attachment"
    );
    assert_eq!(
        header_str(&blob_dl, &header::CONTENT_SECURITY_POLICY)?,
        sandbox_csp
    );
    assert_eq!(
        header_str(&blob_dl, &header::CACHE_CONTROL)?,
        "private, no-cache"
    );
    assert_eq!(header_str(&blob_dl, &header::VARY)?, "Cookie");
    let blob_etag = header_str(&blob_dl, &header::ETAG)?.to_string();
    assert!(
        blob_etag.starts_with("\"sha256:") && blob_etag.ends_with("-dl\""),
        "unexpected blob ETag: {blob_etag}"
    );
    assert_eq!(header_str(&blob_dl, &header::X_FRAME_OPTIONS)?, "DENY");
    assert_file_security_headers(&blob_dl)?;
    assert_eq!(header_str(&blob_dl, &header::ACCEPT_RANGES)?, "bytes");
    let blob_bytes = blob_dl.bytes().await?;
    assert_eq!(blob_bytes.len() as u64, blob_size);
    assert!(blob_bytes.starts_with(b"%PDF-"));

    let file_url = env.url(&format!("/api/content/files/{alice_blob_file_id}"));
    // HEAD skips byte sniffing, even when the caller asks for an inline PDF.
    let head = env
        .http
        .head(format!("{file_url}?inline=1"))
        .header(header::COOKIE, &alice.cookie)
        .send()
        .await?;
    assert_eq!(head.status(), StatusCode::OK);
    assert_file_security_headers(&head)?;
    assert_eq!(
        header_str(&head, &header::CONTENT_SECURITY_POLICY)?,
        sandbox_csp
    );
    assert_eq!(header_str(&head, &header::X_FRAME_OPTIONS)?, "DENY");
    assert_eq!(
        header_str(&head, &header::CONTENT_LENGTH)?,
        blob_size.to_string()
    );

    let cached = env
        .http
        .get(&file_url)
        .header(header::COOKIE, &alice.cookie)
        .header(header::IF_NONE_MATCH, &blob_etag)
        .send()
        .await?;
    assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);
    assert_file_security_headers(&cached)?;
    assert_eq!(header_str(&cached, &header::ETAG)?, blob_etag);
    assert_eq!(header_str(&cached, &header::VARY)?, "Cookie");
    assert_eq!(
        header_str(&cached, &header::CACHE_CONTROL)?,
        "private, no-cache"
    );

    let invalid_range = env
        .http
        .get(&file_url)
        .header(header::COOKIE, &alice.cookie)
        .header(header::RANGE, format!("bytes={blob_size}-"))
        .send()
        .await?;
    assert_eq!(invalid_range.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_file_security_headers(&invalid_range)?;
    assert_eq!(
        header_str(&invalid_range, &header::CONTENT_RANGE)?,
        format!("bytes */{blob_size}")
    );
    assert_eq!(
        header_str(&invalid_range, &header::CACHE_CONTROL)?,
        "private, no-store"
    );

    // Byte range download on blob file
    let range_dl = env
        .http
        .get(&file_url)
        .header(header::COOKIE, &alice.cookie)
        .header(header::RANGE, "bytes=0-4")
        .send()
        .await?;
    assert_eq!(range_dl.status(), StatusCode::PARTIAL_CONTENT);
    assert_file_security_headers(&range_dl)?;
    assert_eq!(
        header_str(&range_dl, &header::CONTENT_RANGE)?,
        format!("bytes 0-4/{blob_size}")
    );
    assert_eq!(range_dl.bytes().await?.as_ref(), b"%PDF-");

    // Contents that an older version kept in the database
    let inline_dl = alice
        .get_status(
            &format!("/api/content/files/{}", fx.inline_file_id),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(
        header_str(&inline_dl, &header::CONTENT_TYPE)?,
        "application/pdf"
    );
    assert!(header_str(&inline_dl, &header::CONTENT_DISPOSITION)?.starts_with("attachment; "));
    assert_eq!(
        header_str(&inline_dl, &header::CONTENT_SECURITY_POLICY)?,
        sandbox_csp
    );
    assert_eq!(header_str(&inline_dl, &header::ACCEPT_RANGES)?, "bytes");
    assert_eq!(inline_dl.bytes().await?.as_ref(), fx.inline_pdf_bytes);

    // Uniform 404: external Paperless ref, and Bob or the kid on a file of Alice
    let ext_dl_body: Value = alice
        .get_status(
            &format!("/api/content/files/{}", fx.paperless_file_id),
            StatusCode::NOT_FOUND,
        )
        .await?
        .json()
        .await?;
    assert_eq!(
        bob.get_status(
            &format!("/api/content/files/{alice_blob_file_id}"),
            StatusCode::NOT_FOUND,
        )
        .await?
        .json::<Value>()
        .await?,
        ext_dl_body
    );
    assert_eq!(
        kid.get_status(
            &format!("/api/content/files/{alice_blob_file_id}"),
            StatusCode::NOT_FOUND,
        )
        .await?
        .json::<Value>()
        .await?,
        ext_dl_body
    );

    // 5b. Inline attachment previews (?inline=1 magic-byte defense-in-depth + /text preview)
    for pdf_id in [
        alice_blob_file_id.to_string(),
        fx.inline_file_id.to_string(),
    ] {
        let pdf_inline = alice
            .get_status(
                &format!("/api/content/files/{pdf_id}?inline=1"),
                StatusCode::OK,
            )
            .await?;
        assert_eq!(
            header_str(&pdf_inline, &header::CONTENT_TYPE)?,
            "application/pdf"
        );
        assert!(
            header_str(&pdf_inline, &header::CONTENT_DISPOSITION)?.starts_with("inline; "),
            "verified PDF ?inline=1 must serve inline"
        );
        assert_eq!(
            header_str(&pdf_inline, &header::CONTENT_SECURITY_POLICY)?,
            "default-src 'none'; script-src 'none'; object-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
        );
        assert_eq!(
            header_str(&pdf_inline, &header::X_FRAME_OPTIONS)?,
            "SAMEORIGIN"
        );
        assert_file_security_headers(&pdf_inline)?;
    }

    // Seed spoofed HTML-as-PDF, valid PNG, oversized text (>64 KiB), and binary-NUL text file
    let png_bytes: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01";
    let big_text_bytes: Vec<u8> = b"Line of preview text.\n".repeat(3_200);
    let mut seeded = Vec::with_capacity(4);
    {
        let mut tx = env.begin_user_tx(env.alice_id).await?;
        for (fname, mime, data) in [
            (
                "spoof.pdf",
                "application/pdf",
                b"<!DOCTYPE html><html><script>alert(1)</script></html>".as_slice(),
            ),
            ("photo.png", "image/png", png_bytes),
            ("notes.txt", "text/plain", big_text_bytes.as_slice()),
            ("binary.txt", "text/plain", b"hello\x00world".as_slice()),
        ] {
            let checksum = myctx_test_database::store_blob(&env.ephemeral_admin_pool, data).await?;
            seeded.push(
                attach(
                    &mut tx,
                    fx.fam_document_id,
                    fname,
                    mime,
                    Some(checksum),
                    None,
                )
                .await?,
            );
        }
        tx.commit().await?;
    }
    let (spoof_html_pdf_id, valid_png_id, big_text_id, nul_text_id) =
        (seeded[0], seeded[1], seeded[2], seeded[3]);

    // HTML disguised as application/pdf with ?inline=1 MUST fail closed
    let spoof_resp = alice
        .get_status(
            &format!("/api/content/files/{spoof_html_pdf_id}?inline=1"),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(
        header_str(&spoof_resp, &header::CONTENT_TYPE)?,
        "application/octet-stream"
    );
    assert!(
        header_str(&spoof_resp, &header::CONTENT_DISPOSITION)?.starts_with("attachment; "),
        "spoofed HTML-as-PDF MUST fail closed to attachment"
    );
    assert_eq!(
        header_str(&spoof_resp, &header::CONTENT_SECURITY_POLICY)?,
        sandbox_csp
    );
    assert_eq!(header_str(&spoof_resp, &header::X_FRAME_OPTIONS)?, "DENY");
    assert_file_security_headers(&spoof_resp)?;

    // Valid PNG ?inline=1 -> inline + image/png + sandbox CSP + DENY
    let png_resp = alice
        .get_status(
            &format!("/api/content/files/{valid_png_id}?inline=1"),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(header_str(&png_resp, &header::CONTENT_TYPE)?, "image/png");
    assert!(header_str(&png_resp, &header::CONTENT_DISPOSITION)?.starts_with("inline; "));
    assert_eq!(
        header_str(&png_resp, &header::CONTENT_SECURITY_POLICY)?,
        sandbox_csp
    );
    assert_eq!(header_str(&png_resp, &header::X_FRAME_OPTIONS)?, "DENY");

    // The text of a file: in pages, only the start of a large one, 415 for one without a text, 404 for kid
    let contents = |id: String| format!("/api/content/records/{id}?text_of=contents");
    let big_txt = alice.get_json(&contents(big_text_id.to_string())).await?;
    assert_eq!(big_txt["title"], "notes.txt");
    assert_eq!(big_txt["contents"]["mime_type"], "text/plain");
    assert_eq!(big_txt["text_of"], "contents");
    assert_eq!(big_txt["text_truncated"], true);
    assert_eq!(big_txt["next_text_offset"], 50_000);
    assert_eq!(json_str(&big_txt, "text")?.len(), 50_000);
    let huge = NewFile {
        space: &env.alice_space,
        filename: "huge.txt",
        mime_type: "text/plain",
        sensitive: false,
        attach_to: None,
    };
    let huge = env
        .add_file(env.alice_id, huge, &vec![b'a'; 3 << 20])
        .await?;
    let end = format!("{}&text_offset=50000", contents(huge.to_string()));
    let end = alice.get_json(&end).await?;
    assert_eq!(json_str(&end, "text")?.len(), 65_536 - 50_000);
    assert_eq!(end["text_truncated"], true);
    assert!(end["next_text_offset"].is_null());

    for id in [nul_text_id.to_string(), fx.inline_file_id.to_string()] {
        let refused = alice
            .get_status(&contents(id), StatusCode::UNSUPPORTED_MEDIA_TYPE)
            .await?;
        let refused = refused.text().await?;
        assert!(
            refused.contains("This file has no text to show."),
            "{refused}"
        );
    }
    kid.get_status(
        &contents(alice_blob_file_id.to_string()),
        StatusCode::NOT_FOUND,
    )
    .await?;
    // Without asking for one of them, the description comes if there is nothing else.
    let scan = format!("/api/content/records/{}", fx.inline_file_id);
    assert_eq!(alice.get_json(&scan).await?["text_of"], "description");

    Ok(())
}

async fn verify_preview_facets_versions_and_relations(
    env: &TestServer,
    alice: &WebClient<'_>,
    bob: &WebClient<'_>,
    alice_jwt: &str,
    fx: &PreviewFixtures,
    alice_private_email_id: &str,
) -> Result<(Uuid, Uuid)> {
    // 5c. Hierarchy: multi-tag facets, related_tags, origin=email|note, connected_account_prefix
    let facet_resp = alice
        .get_json("/api/content/records?kind=document&tags=preview-test")
        .await?;
    let related_tags = json_arr(&facet_resp, "related_tags")?;
    assert!(
        related_tags
            .iter()
            .any(|t| t["tag"] == "passport-renewal" && t["record_count"] == 1),
        "expected co-occurring passport-renewal tag in related_tags: {related_tags:?}"
    );
    assert!(
        !related_tags.iter().any(|t| t["tag"] == "preview-test"),
        "selected tag must be excluded from related_tags"
    );

    let origin_email = alice
        .get_json("/api/content/records?kind=document&origin=email")
        .await?;
    let email_documents = json_arr(&origin_email, "records")?;
    assert!(!email_documents.is_empty());
    assert!(
        email_documents.iter().all(|i| {
            i["external_key"]
                .as_str()
                .is_some_and(|k| k.starts_with("email:"))
        }),
        "origin=email must return only email:* documents"
    );

    alice
        .get_status(
            "/api/content/records?kind=document&origin=invalid",
            StatusCode::BAD_REQUEST,
        )
        .await?;
    alice
        .get_status(
            "/api/content/records?kind=document&connected_account_prefix=not-hex",
            StatusCode::BAD_REQUEST,
        )
        .await?;

    // A document with several versions. Who sees which one is tested in saving.rs.
    let pre_share_secret_draft = "PRIVATE_PRE_SHARE_V1_DRAFT_DO_NOT_LEAK";
    let ver_saved = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "space": env.alice_space,
                "title": "Shared Roadmap Draft",
                "text": format!("Version 1 private draft: {pre_share_secret_draft}"),
                "tags": ["roadmap", "rel-test"],
                "external_key": "shared-roadmap-key",
                "reason": "Initial private draft"
            }),
        )
        .await?;
    let ver_document_id = json_uuid(&ver_saved, "id")?;

    env.tool_ok(
        alice_jwt,
        "save_record",
        json!({
            "id": ver_document_id.to_string(),
            "expected_revision": 1,
            "title": "Shared Roadmap v2",
            "text": "Version 2 cleaned up for sharing with Bob.",
            "tags": ["roadmap", "rel-test"],
            "reason": "Cleaned for sharing"
        }),
    )
    .await?;

    {
        let mut tx = env.begin_user_tx(env.alice_id).await?;
        sqlx::query(
            "INSERT INTO context.record_members (record_id, user_id, role)
             VALUES ($1, $2, 'read')",
        )
        .bind(ver_document_id)
        .bind(env.bob_id.as_uuid())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO context.record_circles (record_id, circle, access)
             VALUES ($1, 'family', 'read')",
        )
        .bind(ver_document_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    // Circle-aware space filter
    let fam_circle_documents = bob
        .get_json("/api/content/records?kind=document&space=family&tags=roadmap%0Arel-test")
        .await?;
    assert!(
        json_arr(&fam_circle_documents, "records")?
            .iter()
            .any(|i| i["id"] == ver_document_id.to_string()),
        "circle-linked document must appear under ?space=family for circle members"
    );

    // Edit to v3 (referencing fam_document_id in body)
    env.tool_ok(
        alice_jwt,
        "save_record",
        json!({
            "id": ver_document_id.to_string(),
            "expected_revision": 2,
            "title": "Shared Roadmap v3",
            "text": format!("Version 3 post-share revision. See related dossier {}.", fx.fam_document_id),
            "tags": ["roadmap", "rel-test"],
            "reason": "Post-share update"
        }),
    )
    .await?;

    // 5e. Relations (/relations)
    let pred_saved = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "space": "family",
                "title": "Old Roadmap Predecessor",
                "text": "Superseded roadmap doc.",
                "tags": ["roadmap"],
                "external_key": "shared-roadmap-key",
                "reason": "Seed predecessor"
            }),
        )
        .await?;
    let pred_document_id = json_uuid(&pred_saved, "id")?;
    env.tool_ok(
        alice_jwt,
        "manage_record",
        json!({
            "action": "archive",
            "ids": [pred_document_id.to_string()],
            "reason": "Archive predecessor"
        }),
    )
    .await?;

    let incoming_saved = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "space": "family",
                "title": "Meeting Notes Mentioning Roadmap",
                "text": format!("Follow up on roadmap {ver_document_id} next Tuesday."),
                "tags": ["notes"],
                "reason": "Seed incoming reference"
            }),
        )
        .await?;
    let incoming_document_id = json_uuid(&incoming_saved, "id")?;

    let shared_tag_saved = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "space": "family",
                "title": "Related Roadmap Checklist",
                "text": "Independent checklist sharing tags.",
                "tags": ["roadmap", "rel-test"],
                "reason": "Seed shared tag document"
            }),
        )
        .await?;
    let shared_tag_document_id = json_uuid(&shared_tag_saved, "id")?;

    for (from_id, to_id, relation, note) in [
        (
            ver_document_id.to_string(),
            pred_document_id.to_string(),
            "supersedes",
            Some("Replaced v1 roadmap"),
        ),
        (
            ver_document_id.to_string(),
            fx.fam_document_id.to_string(),
            "part_of",
            Some("Family passport roadmap track"),
        ),
        (
            incoming_document_id.to_string(),
            ver_document_id.to_string(),
            "evidence_for",
            Some("Meeting notes exhibit"),
        ),
        (
            shared_tag_document_id.to_string(),
            ver_document_id.to_string(),
            "related_to",
            None,
        ),
        (
            fx.fam_document_id.to_string(),
            alice_private_email_id.to_string(),
            "evidence_for",
            Some("PRIVATE-ONLY-ALICE-LINK-NOTE"),
        ),
        (
            alice_private_email_id.to_string(),
            fx.fam_document_id.to_string(),
            "part_of",
            Some("PRIVATE-INCOMING-ALICE-NOTE"),
        ),
    ] {
        // Alice does it herself, because an assistant needs an approval to change a sensitive document.
        let link = json!({ "to_id": to_id, "relation": relation, "note": note });
        alice
            .post_json(
                &format!("/api/content/records/{from_id}/links"),
                link,
                StatusCode::OK,
            )
            .await?;
    }

    let kid = json!({ "member": env.kid_role, "role": "write" });
    alice.share([ver_document_id], kid).await?;
    let rel_txt = bob
        .get_status(
            &format!("/api/content/records/{ver_document_id}/relations"),
            StatusCode::OK,
        )
        .await?
        .text()
        .await?;
    let rel: Value = serde_json::from_str(&rel_txt)?;
    assert_eq!(rel["record_id"], ver_document_id.to_string());
    let members = json_arr(&rel["access"], "members")?;
    assert!(members.iter().all(|m| m["added_at"].is_string()));
    let members: Vec<_> = members.iter().map(|m| (&m["member"], &m["role"])).collect();
    assert_eq!(
        members,
        [
            (&json!(env.alice_role), &json!("owner")),
            (&json!(env.kid_role), &json!("write")),
            (&json!(env.bob_role), &json!("read"))
        ]
    );
    assert!(
        json_arr(&rel["access"], "circles")?
            .iter()
            .any(|c| c["circle"] == "family" && c["access"] == "read" && c["added_at"].is_string())
    );

    let links = json_arr(&rel, "links")?;
    assert_eq!(
        links.len(),
        4,
        "expected 2 outgoing + 2 incoming explicit links on ver_document_id: {links:?}"
    );
    let supersedes_link = links
        .iter()
        .find(|l| {
            l["direction"] == "outgoing"
                && l["relation"] == "supersedes"
                && l["document"]["id"] == pred_document_id.to_string()
        })
        .context("expected outgoing supersedes link to archived pred_document_id")?;
    assert_eq!(supersedes_link["note"], "Replaced v1 roadmap");
    assert_eq!(supersedes_link["created_by"], env.alice_role);
    assert!(
        supersedes_link["created_at"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert_eq!(supersedes_link["document"]["space"], "family");
    assert_eq!(
        supersedes_link["document"]["title"],
        "Old Roadmap Predecessor"
    );
    // Alice's key relates the two documents for her. Bob does not see it.
    assert!(!rel_txt.contains("shared-roadmap-key"), "{rel_txt}");
    let alice_rel = alice
        .get_json(&format!("/api/content/records/{ver_document_id}/relations"))
        .await?;
    let predecessor = json_arr(&alice_rel, "related")?
        .iter()
        .find(|r| r["id"] == pred_document_id.to_string())
        .context("expected the document under the same key")?;
    assert_eq!(predecessor["relation_kind"], "predecessor");
    assert_eq!(predecessor["external_key"], "shared-roadmap-key");
    assert!(
        supersedes_link["document"]["revision"]
            .as_i64()
            .context("supersedes revision")?
            >= 1
    );
    assert!(
        supersedes_link["document"]["updated_at"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        supersedes_link["document"]["archived_at"].is_string(),
        "archived target must expose non-null archived_at"
    );

    let part_of_link = links
        .iter()
        .find(|l| {
            l["direction"] == "outgoing"
                && l["relation"] == "part_of"
                && l["document"]["id"] == fx.fam_document_id.to_string()
        })
        .context("expected outgoing part_of link to fam_document_id")?;
    assert_eq!(part_of_link["note"], "Family passport roadmap track");
    assert_eq!(part_of_link["created_by"], env.alice_role);
    assert_eq!(part_of_link["document"]["space"], "family");
    assert!(part_of_link["document"]["archived_at"].is_null());

    let evidence_link = links
        .iter()
        .find(|l| {
            l["direction"] == "incoming"
                && l["relation"] == "evidence_for"
                && l["document"]["id"] == incoming_document_id.to_string()
        })
        .context("expected incoming evidence_for link from incoming_document_id")?;
    assert_eq!(evidence_link["note"], "Meeting notes exhibit");
    assert_eq!(evidence_link["created_by"], env.alice_role);
    assert_eq!(
        evidence_link["document"]["title"],
        "Meeting Notes Mentioning Roadmap"
    );
    assert!(evidence_link["document"]["archived_at"].is_null());

    let empty_note_link = links
        .iter()
        .find(|l| {
            l["direction"] == "incoming"
                && l["relation"] == "related_to"
                && l["document"]["id"] == shared_tag_document_id.to_string()
        })
        .context("expected incoming related_to link from shared_tag_document_id")?;
    assert_eq!(
        empty_note_link["note"], "",
        "omitted note must serialize as empty string matching NOT NULL DEFAULT ''"
    );

    // Two-sided privacy-safe RLS on `context.record_links`
    let alice_fam_rel = alice
        .get_json(&format!(
            "/api/content/records/{}/relations",
            fx.fam_document_id
        ))
        .await?;
    let alice_fam_links = json_arr(&alice_fam_rel, "links")?;
    assert!(
        alice_fam_links.iter().any(|l| {
            l["direction"] == "outgoing"
                && l["relation"] == "evidence_for"
                && l["note"] == "PRIVATE-ONLY-ALICE-LINK-NOTE"
                && l["document"]["id"] == alice_private_email_id
                && l["document"]["space"] == env.alice_space
        }),
        "Alice must see outgoing link from family document to her private document: {alice_fam_links:?}"
    );
    assert!(
        alice_fam_links.iter().any(|l| {
            l["direction"] == "incoming"
                && l["relation"] == "part_of"
                && l["note"] == "PRIVATE-INCOMING-ALICE-NOTE"
                && l["document"]["id"] == alice_private_email_id
                && l["document"]["space"] == env.alice_space
        }),
        "Alice must see incoming link from her private document to family document: {alice_fam_links:?}"
    );

    let bob_fam_rel_txt = bob
        .get_status(
            &format!("/api/content/records/{}/relations", fx.fam_document_id),
            StatusCode::OK,
        )
        .await?
        .text()
        .await?;
    assert!(
        !bob_fam_rel_txt.contains(alice_private_email_id),
        "Bob MUST NOT see Alice's private document ID in /relations"
    );
    assert!(
        !bob_fam_rel_txt.contains("PRIVATE-ONLY-ALICE-LINK-NOTE")
            && !bob_fam_rel_txt.contains("PRIVATE-INCOMING-ALICE-NOTE"),
        "Bob MUST NOT see link notes pointing to/from Alice's private document"
    );
    let bob_fam_rel: Value = serde_json::from_str(&bob_fam_rel_txt)?;
    let bob_fam_links = json_arr(&bob_fam_rel, "links")?;
    assert_eq!(
        bob_fam_links.len(),
        1,
        "Bob should only see the shared incoming part_of link on fam_document_id: {bob_fam_links:?}"
    );
    assert_eq!(bob_fam_links[0]["direction"], "incoming");
    assert_eq!(bob_fam_links[0]["relation"], "part_of");
    assert_eq!(
        bob_fam_links[0]["document"]["id"],
        ver_document_id.to_string()
    );

    let related = json_arr(&rel, "related")?;
    assert!(
        !related.iter().any(|r| r["relation_kind"] == "predecessor"),
        "Alice's key must not relate documents for Bob: {related:?}"
    );
    assert!(
        related.iter().any(|r| {
            r["id"] == fx.fam_document_id.to_string()
                && r["relation_kind"] == "reference"
                && r["direction"] == "outgoing"
        }),
        "expected outgoing UUID reference in related: {related:?}"
    );
    assert!(
        related.iter().any(|r| {
            r["id"] == incoming_document_id.to_string()
                && r["relation_kind"] == "reference"
                && r["direction"] == "incoming"
        }),
        "expected incoming UUID reference in related: {related:?}"
    );
    let shared_hit = related
        .iter()
        .find(|r| {
            r["id"] == shared_tag_document_id.to_string() && r["relation_kind"] == "shared_tags"
        })
        .context("expected shared_tags relation")?;
    let overlap: Vec<&str> = json_arr(shared_hit, "shared_tags")?
        .iter()
        .map(|v| v.as_str().context("non-string in shared_tags"))
        .collect::<Result<_>>()?;
    assert_eq!(overlap, vec!["rel-test", "roadmap"]);

    let bob_ov_after = bob.get_json("/api/content/overview").await?;
    assert!(
        json_arr(&bob_ov_after, "spaces")?
            .iter()
            .any(|s| s["space"] == env.alice_space),
        "overview.spaces must include extra space from directly shared active document"
    );

    Ok((ver_document_id, shared_tag_document_id))
}

async fn verify_preview_sorting(
    alice: &WebClient<'_>,
    fam_document_id: Uuid,
    ver_document_id: Uuid,
    shared_tag_document_id: Uuid,
) -> Result<()> {
    let sort_title = alice
        .get_json("/api/content/records?kind=document&sort=title")
        .await?;
    let title_documents = json_arr(&sort_title, "records")?;
    assert!(title_documents.len() >= 3);
    let titles_lower: Vec<String> = title_documents
        .iter()
        .map(|i| Ok(json_str(i, "title")?.to_lowercase()))
        .collect::<Result<_>>()?;
    let mut expected_titles = titles_lower.clone();
    expected_titles.sort();
    assert_eq!(
        titles_lower, expected_titles,
        "?sort=title must order documents by lower(title) ASC"
    );

    let sort_version = alice
        .get_json("/api/content/records?kind=document&sort=version")
        .await?;
    let version_documents = json_arr(&sort_version, "records")?;
    assert!(version_documents.len() >= 3);
    assert!(version_documents[0]["revision"].as_i64().context("v0")? >= 3);
    version_documents.windows(2).try_for_each(|pair| {
        assert!(
            pair[0]["revision"].as_i64().context("pair[0]")?
                >= pair[1]["revision"].as_i64().context("pair[1]")?,
            "?sort=version must return revisions in non-increasing order"
        );
        anyhow::Ok(())
    })?;

    let sort_version_scoped = alice
        .get_json("/api/content/records?kind=document&tags=rel-test&sort=version")
        .await?;
    let scoped_ver_documents = json_arr(&sort_version_scoped, "records")?;
    assert_eq!(scoped_ver_documents.len(), 2);
    assert_eq!(scoped_ver_documents[0]["id"], ver_document_id.to_string());
    assert_eq!(scoped_ver_documents[0]["revision"], 3);
    assert_eq!(
        scoped_ver_documents[1]["id"],
        shared_tag_document_id.to_string()
    );
    assert_eq!(scoped_ver_documents[1]["revision"], 1);

    let sort_expiring = alice
        .get_json("/api/content/records?kind=document&sort=expiring")
        .await?;
    let expiring_documents = json_arr(&sort_expiring, "records")?;
    assert!(expiring_documents.len() >= 3);
    assert!(
        expiring_documents
            .iter()
            .take_while(|i| !i["ends_on"].is_null())
            .any(|i| i["id"] == fam_document_id.to_string()),
        "?sort=expiring must place fam_document_id among non-null ends_on documents before NULLs"
    );
    let mut prev_ends: Option<&str> = None;
    let mut seen_null_ends = false;
    expiring_documents.iter().for_each(|document| {
        if let Some(ends) = document["ends_on"].as_str() {
            assert!(
                !seen_null_ends,
                "?sort=expiring must order ends_on NULLS LAST"
            );
            if let Some(prev) = prev_ends {
                assert!(
                    prev <= ends,
                    "?sort=expiring must order non-null ends_on ascending ({prev} <= {ends})"
                );
            }
            prev_ends = Some(ends);
        } else {
            seen_null_ends = true;
        }
    });
    assert!(
        seen_null_ends,
        "expected at least one NULL ends_on document to exercise NULLS LAST"
    );

    let sort_created = alice
        .get_json("/api/content/records?kind=document&sort=created")
        .await?;
    assert!(!json_arr(&sort_created, "records")?.is_empty());

    // Without words nothing is more relevant, so the last changed come first.
    let ids = async |sort: &str| -> Result<Vec<Value>> {
        let page = alice
            .get_json(&format!("/api/content/records?kind=document&{sort}"))
            .await?;
        let rows = json_arr(&page, "records")?.iter();
        Ok(rows.map(|row| row["id"].clone()).collect())
    };
    assert_eq!(ids("sort=relevance").await?, ids("").await?);
    assert_eq!(ids("sort=updated").await?, ids("").await?);

    let sort_search_title = alice
        .get_json("/api/content/records?kind=document&query=roadmap&sort=title")
        .await?;
    let search_titles: Vec<String> = json_arr(&sort_search_title, "records")?
        .iter()
        .map(|i| Ok(json_str(i, "title")?.to_lowercase()))
        .collect::<Result<_>>()?;
    let mut expected_search_titles = search_titles.clone();
    expected_search_titles.sort();
    assert_eq!(search_titles, expected_search_titles);

    alice
        .get_status(
            "/api/content/records?kind=document&sort=drop_table",
            StatusCode::BAD_REQUEST,
        )
        .await?;

    Ok(())
}

async fn verify_preview_disabled_connected_accounts_and_triage_check(
    env: &TestServer,
    alice_cookie: &str,
) -> Result<()> {
    let blobs = Arc::new(LocalPlaintextBlobStore::open(env.blob_dir.clone())?);
    let transfers = Arc::new(FileTransfers::new(
        env.transfers.options().clone(),
        Database::new(
            env.pools.clone(),
            env.keys.clone(),
            env.config.server.trash_days,
        ),
        env.pools.clone(),
        env.keys.clone(),
        FileStore::new(blobs),
    ));
    // Session verification uses the normal OAuth pool. A lazy console pool lets
    // us detect any additional profile lookup without relying on request timing.
    let console_pool = sqlx::postgres::PgPoolOptions::new().connect_lazy(&env.proxy_url)?;
    let pools = myctx_database::db::DbPools::from_pools(
        console_pool.clone(),
        console_pool.clone(),
        env.config.server.db_statement_timeout.into_inner(),
        env.config.server.db_file_statement_timeout.into_inner(),
    );
    let disabled_app = build_app(ServerComponents {
        config: env.config.clone(),
        database: Database::new(
            pools.clone(),
            env.keys.clone(),
            env.config.server.trash_days,
        ),
        pools,
        keys: env.keys.clone(),
        oauth: env.oauth.clone(),
        transfers,
        connected_accounts: None,
    })?;

    let oneshot_get = |uri: String, with_cookie: bool| {
        let app = disabled_app.clone();
        let cookie = alice_cookie.to_string();
        async move {
            let mut b = axum::http::Request::builder().uri(uri);
            if with_cookie {
                b = b.header(header::COOKIE, cookie);
            }
            let req = b.body(Body::empty())?;
            Ok::<_, anyhow::Error>(app.oneshot(req).await?)
        }
    };

    assert_eq!(
        oneshot_get("/".to_string(), false).await?.status(),
        StatusCode::OK
    );

    let me_resp = oneshot_get("/api/me".to_string(), true).await?;
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me_json: Value = serde_json::from_slice(&to_bytes(me_resp.into_body(), 16384).await?)?;
    assert_eq!(me_json["authenticated"], true);
    assert_eq!(
        console_pool.size(),
        0,
        "session already supplies the profile"
    );
    assert_eq!(me_json["connectors_enabled"], false);
    assert!(me_json["defaults"].is_null());
    assert_eq!(json_arr(&me_json, "connected_accounts")?.len(), 0);

    let auth_resp = oneshot_get("/api/auth".to_string(), true).await?;
    assert_eq!(auth_resp.status(), StatusCode::OK);
    // This response includes recent auth events, including approval audit metadata.
    let auth_json: Value =
        serde_json::from_slice(&to_bytes(auth_resp.into_body(), 128 * 1024).await?)?;
    assert_eq!(auth_json["external_as_issuer"], env.rauthy.issuer_url());
    assert!(!json_arr(&auth_json, "sessions")?.is_empty());
    assert!(!json_arr(&auth_json, "identities")?.is_empty());

    let ov_resp = oneshot_get("/api/content/overview".to_string(), true).await?;
    assert_eq!(ov_resp.status(), StatusCode::OK);
    assert!(
        console_pool.size() > 0,
        "overview must exercise the console pool"
    );
    let ov_json: Value = serde_json::from_slice(&to_bytes(ov_resp.into_body(), 16384).await?)?;
    assert!(
        ov_json["total_documents"]
            .as_i64()
            .context("ov total_documents")?
            >= 2
    );

    let disabled_post_paths = [
        "/api/connected-accounts",
        "/api/connected-accounts/items/search",
        "/api/connected-accounts/items/preview",
        "/api/connected-accounts/items/import",
        "/api/connected-accounts/items/dismiss",
        "/api/connected-accounts/items/undismiss",
    ];
    for uri in disabled_post_paths {
        let resp = disabled_app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::POST)
                    .uri(uri)
                    .header(header::COOKIE, alice_cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))?,
            )
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "disabled connected accounts must return 404 for {uri}"
        );
    }

    // Verify Paperless triage CHECK constraint (MIGRATION_11)
    let pl_connected_account_id = Uuid::now_v7();
    let other_connected_account_id = Uuid::now_v7();
    let valid_pl_key = format!("paperless:{}:418", pl_connected_account_id.simple());
    let cross_pl_key = format!("paperless:{}:418", other_connected_account_id.simple());
    let bad_pl_key = format!("paperless:{}:notanumber", pl_connected_account_id.simple());
    sqlx::query(
        "INSERT INTO ingest.connected_accounts (id, owner_user_id, name, kind, config, login)
         VALUES ($1, $2, 'E2E Paperless Triage Check', 'paperless', '{\"base_url\":\"https://paperless.example.com\"}'::jsonb,
                 '\\x02' || decode(repeat('00', 48), 'hex'))",
    )
    .bind(pl_connected_account_id)
    .bind(env.alice_id.as_uuid())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO ingest.email_triage (owner_user_id, connected_account_id, external_key)
         VALUES ($1, $2, $3)",
    )
    .bind(env.alice_id.as_uuid())
    .bind(pl_connected_account_id)
    .bind(&valid_pl_key)
    .execute(&env.ephemeral_admin_pool)
    .await?;

    for (key, label) in [
        (&cross_pl_key, "cross-connected-account paperless key"),
        (&bad_pl_key, "malformed paperless key"),
    ] {
        assert!(
            sqlx::query(
                "INSERT INTO ingest.email_triage (owner_user_id, connected_account_id, external_key)
                 VALUES ($1, $2, $3)",
            )
            .bind(env.alice_id.as_uuid())
            .bind(pl_connected_account_id)
            .bind(key)
            .execute(&env.ephemeral_admin_pool)
            .await
            .is_err(),
            "{label} must be rejected by chk_ingest_triage_external_key"
        );
    }
    sqlx::query("DELETE FROM ingest.connected_accounts WHERE id = $1")
        .bind(pl_connected_account_id)
        .execute(&env.ephemeral_admin_pool)
        .await?;

    Ok(())
}
