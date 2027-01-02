//! A separate file account for each test. Only the fixture sees what left myctx.
use std::sync::Arc;

use anyhow::{Context as _, Result};
use axum::extract::{Multipart, Query};
use axum::routing::{get, post};
use axum::{Json, Router};
use http::StatusCode;
use myctx_test_server::fixtures::{NewFile, TestServer, WebClient, json_arr, json_str};
use myctx_types::ApprovalTime;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::imports::paperless_payload;
use crate::saving::{set_level, set_limits};

const SAVE: &str = "save_connected_file";

async fn account(env: &TestServer, alice: &WebClient<'_>, app: Router) -> Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut settings = paperless_payload(env, "Receipts");
    let url = format!("http://{}", listener.local_addr()?);
    settings["system"]["paperless"]["settings"]["base_url"] = json!(url);
    tokio::spawn(async move { axum::serve(listener, app).await });
    let created = alice
        .post_json("/api/connected-accounts", settings, StatusCode::CREATED)
        .await?;
    Ok(json_str(&created["connected_account"], "id")?.to_owned())
}

pub async fn upload(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let uploads = Arc::new(Mutex::new(Vec::new()));
    let sent = uploads.clone();
    let task = Uuid::now_v7();
    let app = Router::new()
        .route(
            "/api/documents/post_document/",
            post(async move |mut form: Multipart| {
                let Some(part) = form.next_field().await? else {
                    return Ok::<_, axum::extract::multipart::MultipartError>(Json(Value::Null));
                };
                let name = part.file_name().unwrap_or_default().to_owned();
                let bytes = part.bytes().await?;
                sent.lock().await.push((name, bytes.to_vec()));
                Ok(Json(json!(task)))
            }),
        )
        .route(
            "/api/tasks/",
            get(async move |Query(query): Query<Value>| {
                let status = if query["task_id"] == task.to_string() {
                    "SUCCESS"
                } else {
                    "FAILURE"
                };
                Json(json!([{"task_id":task, "status":status, "related_document":419}]))
            }),
        );
    let scans = account(env, &alice, app).await?;
    let document = env
        .add_document(env.alice_id, &env.alice_space, "Trip notes", true)
        .await?;
    let file = NewFile {
        space: &env.alice_space,
        filename: "receipt.pdf",
        mime_type: "application/pdf",
        sensitive: false,
        attach_to: Some(document.as_uuid()),
    };
    let bytes = b"%PDF-1.7\nreceipt";
    let file = env.add_file(env.alice_id, file, bytes).await?;
    let save = |id| json!({"account_id":scans, "id":id, "reason":"Keep a copy"});
    let notes_only = env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read context:write")?;
    env.tool_err(&notes_only, SAVE, save(file), "INSUFFICIENT_SCOPE")
        .await?;
    sqlx::query("UPDATE ingest.connected_accounts SET account_changes_explained_at = NULL")
        .execute(&env.ephemeral_admin_pool)
        .await?;
    let page = format!("/api/connected-accounts/{scans}");
    alice
        .post_json(&format!("{page}/explained"), json!({}), StatusCode::OK)
        .await?;
    env.tool_err(&jwt, SAVE, save(file), "ACCOUNT_NOT_ALLOWED")
        .await?;
    alice
        .post_json(
            &format!("{page}/changes-explained"),
            json!({}),
            StatusCode::OK,
        )
        .await?;
    assert!(uploads.lock().await.is_empty());
    env.tool_err(&jwt, SAVE, save(document), "APPROVAL_REQUIRED")
        .await?;
    let ask = json!({"read_ids":[document], "reason":"Read the notes"});
    let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
    alice.answer(&asked, Some(ApprovalTime::OneDay)).await?;
    let result = env.tool_ok(&jwt, SAVE, save(document)).await?;
    assert_eq!(result, json!({"result":"done"}));
    assert_eq!(
        *uploads.lock().await,
        vec![("Trip notes.txt".to_owned(), b"Trip notes".to_vec())]
    );
    let result = env.tool_ok(&jwt, SAVE, save(file)).await?;
    assert_eq!(result, json!({"result":"done"}));
    assert_eq!(
        uploads.lock().await[1],
        ("receipt.pdf".into(), bytes.to_vec())
    );

    let actions = alice.get_json("/api/actions").await?;
    let changes: Vec<_> = json_arr(&actions, "actions")?
        .iter()
        .filter(|row| row["action"] == SAVE)
        .collect();
    assert_eq!(changes.len(), 2);
    let latest = changes.first().context("missing upload")?;
    assert_eq!(latest["reason"], "Keep a copy");
    assert_eq!(latest["to"], "Receipts");
    assert!(!latest.to_string().contains("receipt.pdf"));

    let access = format!("/api/connected-accounts/{scans}/access");
    for setting in ["ask", "deny"] {
        alice
            .put_json(&access, json!({"access":setting}), StatusCode::OK)
            .await?;
        env.tool_err(&jwt, SAVE, save(file), "ACCOUNT_NOT_ALLOWED")
            .await?;
    }
    alice
        .put_json(&access, json!({"access":"allow"}), StatusCode::OK)
        .await?;
    env.tool_err(&env.bob_jwt()?, SAVE, save(file), "NOT_FOUND")
        .await?;
    let read = env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read vault:read")?;
    env.tool_err(&read, SAVE, save(file), "INSUFFICIENT_SCOPE")
        .await?;
    set_level(&alice, "read").await?;
    env.tool_err(&jwt, SAVE, save(file), "WRITE_ACCESS_DENIED")
        .await?;
    set_limits(&alice, "edit", &[&file.to_string()]).await?;
    env.tool_err(&jwt, SAVE, save(file), "WRITE_ACCESS_DENIED")
        .await?;
    assert_eq!(uploads.lock().await.len(), 2);
    Ok(())
}
