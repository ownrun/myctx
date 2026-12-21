use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use http::{StatusCode, header};
use myctx::sources::{
    EndpointBinding, ImapCredentials, ImapTlsMode, PaperlessCredentials, PaperlessEndpointBinding,
    SourceCipher,
};
use myctx::{UsersUpdateArgs, update_user};
use myctx_test_support::fixtures::{
    TestServer, extract_set_cookie_pair, header_str, json_arr, json_str, json_uuid,
};
use serde_json::json;
use uuid::Uuid;

pub async fn user_rename(env: &TestServer) -> Result<()> {
    let ctx_pool = myctx::connect(&env.context_url).await?;
    let alice = env.alice_web().await?;
    let alice_jwt = env.alice_jwt()?;

    // 1. Seed a personal document for Alice
    let created = env
        .tool_ok(
            &alice_jwt,
            "save_document",
            json!({
                "space": env.alice_space,
                "title": "Alice Pre-Rename Note",
                "body": "Must survive username rename cleanly.",
                "tags": ["rename-e2e"],
                "reason": "Seed document before rename"
            }),
        )
        .await?;
    let document_id = json_str(&created, "id")?.to_string();

    // 2. Create 1 UUID-AAD source via Console API + 2 legacy-username-AAD sources (IMAP + Paperless)
    let new_src_json = alice
        .post_json(
            "/api/sources",
            json!({
                "name": "UUID AAD Mail",
                "host": "imap.gmail.com",
                "port": 993,
                "tls_mode": "implicit",
                "username": "alice@gmail.com",
                "password": "app-password-uuid-1234",
                "folders": ["INBOX"],
                "default_tags": ["email"],
                "sender_rules_text": "",
                "only_matching_rules": false,
                "save_attachments": true,
                "max_initial_messages": 50,
                "poll_interval_secs": 300,
                "enabled": true,
                "sync_mode": "auto"
            }),
            StatusCode::CREATED,
        )
        .await?;
    let uuid_source_id = json_uuid(&new_src_json["source"], "id")?;

    let cipher = SourceCipher::new(
        &*env
            .config
            .secrets
            .parse_sources_key()?
            .context("missing sources key")?,
    )?;

    let legacy_source_id = Uuid::now_v7();
    let legacy_enc = cipher.encrypt_for_endpoint(
        &EndpointBinding {
            owner_role: &env.alice_role,
            source_id: legacy_source_id,
            host: "imap.legacy.example.com",
            port: 993,
            tls_mode: ImapTlsMode::Implicit,
        },
        &ImapCredentials {
            username: "alice-legacy@example.com".to_string(),
            password: "app-password-legacy-5678".to_string(),
        },
    )?;
    sqlx::query(
        "INSERT INTO ingest.sources
           (id, owner_user_id, aad_owner, name, kind, config, credentials_enc, credentials_nonce, key_version)
         VALUES ($1, $2, $3, 'Legacy AAD Mail', 'imap', $4, $5, $6, 2)",
    )
    .bind(legacy_source_id)
    .bind(env.alice_id.as_uuid())
    .bind(&env.alice_role)
    .bind(json!({
        "host": "imap.legacy.example.com",
        "port": 993,
        "tls_mode": "implicit",
        "folders": ["INBOX"],
        "default_tags": ["email"],
        "sender_rules": [],
        "only_matching_rules": false,
        "save_attachments": true,
        "max_initial_messages": 50,
        "poll_interval_secs": 300,
        "sync_mode": "manual"
    }))
    .bind(legacy_enc.ciphertext.as_slice())
    .bind(legacy_enc.nonce.as_slice())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    let legacy_pl_id = Uuid::now_v7();
    let legacy_pl_enc = cipher.encrypt_paperless_for_endpoint(
        &PaperlessEndpointBinding {
            owner_role: &env.alice_role,
            source_id: legacy_pl_id,
            base_url: "https://paperless.legacy.example.com",
        },
        &PaperlessCredentials {
            api_token: "legacy-paperless-secret-token-xyz".to_string(),
        },
    )?;
    sqlx::query(
        "INSERT INTO ingest.sources
           (id, owner_user_id, aad_owner, name, kind, config, credentials_enc, credentials_nonce, key_version)
         VALUES ($1, $2, $3, 'Legacy Paperless', 'paperless', $4, $5, $6, 2)",
    )
    .bind(legacy_pl_id)
    .bind(env.alice_id.as_uuid())
    .bind(&env.alice_role)
    .bind(json!({
        "base_url": "https://paperless.legacy.example.com",
        "default_tags": ["paperless"],
        "include_tags": [],
        "save_pdf": true,
        "sync_mode": "manual"
    }))
    .bind(legacy_pl_enc.ciphertext.as_slice())
    .bind(legacy_pl_enc.nonce.as_slice())
    .execute(&env.ephemeral_admin_pool)
    .await?;

    // 3. Mint pre-rename download & upload capability links
    let pre_rename_file_bytes = b"%PDF-1.4\n%Pre-rename capability bytes\n%%EOF\n";
    let uploaded_pre = env
        .tool_ok(
            &alice_jwt,
            "upload_file",
            json!({
                "document_id": document_id,
                "filename": "pre-rename.pdf",
                "mime_type": "application/pdf",
                "content_base64": B64_STD.encode(pre_rename_file_bytes),
                "description": "Uploaded before rename",
                "reason": "Seed pre-rename file"
            }),
        )
        .await?;
    let pre_file_id = json_str(&uploaded_pre, "id")?.to_string();
    let got_pre_file = env
        .tool_ok(&alice_jwt, "get_file", json!({ "file_id": pre_file_id }))
        .await?;
    let pre_download_url = json_str(&got_pre_file, "download_url")?.to_string();

    let pre_upload_link = env
        .tool_ok(
            &alice_jwt,
            "create_upload_link",
            json!({
                "document_id": document_id,
                "description": "Uploaded via pre-rename link",
                "reason": "Mint upload cap before rename"
            }),
        )
        .await?;
    let pre_raw_upload_url = json_str(&pre_upload_link, "raw_upload_url")?.to_string();

    // 4. Rename Alice via CLI `update_user`
    let alice_renamed = format!("{}_new", env.alice_role);
    update_user(
        &ctx_pool,
        &UsersUpdateArgs {
            user: env.alice_id.to_string(),
            rename: Some(alice_renamed.clone()),
            display_name: None,
        },
    )
    .await?;

    // 5. Pre-rename BFF Web Session remains valid and decrypts ALL 3 sources!
    let alice_me_after = alice.get_json("/api/me").await?;
    assert_eq!(alice_me_after["authenticated"], true);
    assert_eq!(alice_me_after["user_id"], env.alice_id.to_string());
    assert_eq!(alice_me_after["user"], alice_renamed);
    assert_eq!(alice_me_after["target_space"], alice_renamed);
    let sources = json_arr(&alice_me_after, "sources")?;
    assert_eq!(sources.len(), 3);
    assert_eq!(
        sources
            .iter()
            .find(|s| s["id"] == uuid_source_id.to_string())
            .context("missing UUID AAD source after rename")?["username"],
        "alice@gmail.com"
    );
    assert_eq!(
        sources
            .iter()
            .find(|s| s["id"] == legacy_source_id.to_string())
            .context("missing legacy AAD source after rename")?["username"],
        "alice-legacy@example.com"
    );
    assert!(
        sources
            .iter()
            .any(|s| s["id"] == legacy_pl_id.to_string() && s["kind"] == "paperless"),
        "legacy Paperless source must remain visible after rename"
    );

    // 5b. Pre-rename file capability URLs work after rename!
    let dl_post = env
        .http
        .post(&pre_download_url)
        .header(header::ORIGIN, &env.base_url)
        .send()
        .await?;
    assert_eq!(dl_post.status(), StatusCode::SEE_OTHER);
    let raw_dl_loc = header_str(&dl_post, &header::LOCATION)?.to_string();
    let dl_cookie = extract_set_cookie_pair(&dl_post, "lc_dl")?;
    let dl_after = env
        .http
        .get(env.url(&raw_dl_loc))
        .header(header::COOKIE, &dl_cookie)
        .send()
        .await?;
    assert_eq!(dl_after.status(), StatusCode::OK);
    assert_eq!(dl_after.bytes().await?.as_ref(), pre_rename_file_bytes);

    let up_after = env
        .http
        .put(&pre_raw_upload_url)
        .header(header::CONTENT_TYPE, "application/pdf")
        .header("x-filename", "after-rename.pdf")
        .body(b"%PDF-1.4\n%Uploaded after rename\n%%EOF\n".as_slice())
        .send()
        .await?;
    assert_eq!(up_after.status(), StatusCode::CREATED);

    // 6. Existing pre-rename external-AS MCP JWT remains valid immediately with renamed space & circles!
    let orient_after = env.tool_ok(&alice_jwt, "orient", json!({})).await?;
    assert_eq!(orient_after["db_user"], alice_renamed);
    let allowed_spaces: Vec<&str> = json_arr(&orient_after, "allowed_spaces")?
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(allowed_spaces.contains(&alice_renamed.as_str()));
    assert!(!allowed_spaces.contains(&env.alice_role.as_str()));
    assert!(allowed_spaces.contains(&"family"));

    ctx_pool.close().await;
    Ok(())
}
