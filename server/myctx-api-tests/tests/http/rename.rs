use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use http::{StatusCode, header};
use myctx_admin::database::connect;
use myctx_admin::users::{UsersUpdateArgs, update_user};
use myctx_test_server::fixtures::{TestServer, json_arr, json_str, json_uuid};
use serde_json::json;

pub async fn user_rename(env: &TestServer) -> Result<()> {
    let ctx_pool = connect(&env.context_url).await?;
    let alice = env.alice_web().await?;
    let alice_jwt = env.alice_jwt()?;

    // 1. Seed a personal document for Alice
    let created = env
        .tool_ok(
            &alice_jwt,
            "save_record",
            json!({
                "space": env.alice_space,
                "title": "Alice Pre-Rename Note",
                "text": "Must survive username rename cleanly.",
                "tags": ["rename-e2e"],
                "reason": "Seed document before rename"
            }),
        )
        .await?;
    let document_id = json_str(&created, "id")?.to_string();

    // 2. Create a connected account with a login
    let new_src_json = alice
        .post_json(
            "/api/connected-accounts",
            json!({
                "name": "UUID AAD Mail",
                "enabled": true,
                "system": { "imap": {
                    "settings": {
                        "host": "imap.gmail.com", "port": 993, "tls_mode": "implicit", "folders": ["INBOX"],
                        "default_tags": ["email"], "sender_rules": [], "only_matching_rules": false,
                        "save_attachments": true, "max_initial_messages": 50, "poll_interval_secs": 300,
                        "sync_mode": "auto"
                    },
                    "login": { "username": "alice@gmail.com", "password": "app-password-uuid-1234" }
                } }
            }),
            StatusCode::CREATED,
        )
        .await?;
    let uuid_connected_account_id = json_uuid(&new_src_json["connected_account"], "id")?;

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
                "text": "Uploaded before rename",
                "reason": "Seed pre-rename file"
            }),
        )
        .await?;
    let pre_file_id = json_str(&uploaded_pre, "id")?.to_string();
    let got_pre_file = env
        .tool_ok(
            &alice_jwt,
            "get_record",
            json!({ "id": pre_file_id, "file_as": "download" }),
        )
        .await?;
    let pre_download_auth = json_str(&got_pre_file, "raw_download_header")?
        .strip_prefix("Authorization: ")
        .context("download header")?
        .to_string();

    let pre_upload_link = env
        .tool_ok(
            &alice_jwt,
            "create_upload_link",
            json!({
                "document_id": document_id,
                "text": "Uploaded via pre-rename link",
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

    // 5. Pre-rename BFF Web Session remains valid and opens the login of the connected account!
    let alice_me_after = alice.get_json("/api/me").await?;
    assert_eq!(alice_me_after["authenticated"], true);
    assert_eq!(alice_me_after["user_id"], env.alice_id.to_string());
    assert_eq!(alice_me_after["user"], alice_renamed);
    assert_eq!(alice_me_after["target_space"], alice_renamed);
    let connected_accounts = json_arr(&alice_me_after, "connected_accounts")?;
    assert_eq!(connected_accounts.len(), 1);
    assert_eq!(
        connected_accounts
            .iter()
            .find(|s| s["id"] == uuid_connected_account_id.to_string())
            .context("missing UUID AAD connected account after rename")?["username"],
        "alice@gmail.com"
    );
    // 5b. Pre-rename file capability URLs work after rename!
    let dl_after = env
        .http
        .get(env.url("/f/raw"))
        .header(header::AUTHORIZATION, &pre_download_auth)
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
    assert_eq!(orient_after["username"], alice_renamed);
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
