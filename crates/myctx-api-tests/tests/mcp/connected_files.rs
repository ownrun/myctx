//! A separate file account for each test. Only the fixture sees what left myctx.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result};
use axum::extract::{Multipart, Path, Query};
use axum::routing::{get, post};
use axum::{Json, Router};
use http::StatusCode;
use myctx_test_server::fixtures::{NewFile, TestServer, WebClient, json_arr, json_str};
use myctx_types::ApprovalTime;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify};
use uuid::Uuid;

use crate::imports::{delete, item, lease, paperless_payload, record};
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

const MANAGE: &str = "manage_connected_file";

pub async fn trash(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let moved = Arc::new(Mutex::new(Vec::new()));
    let observed = moved.clone();
    let edited = Arc::new(AtomicBool::new(false));
    let changed = edited.clone();
    let started = Arc::new(Notify::new());
    let finish = Arc::new(Notify::new());
    let (ready, wait) = (started.clone(), finish.clone());
    let app = Router::new()
        .route(
            "/api/trash/",
            get(async || Json(json!({"count":0,"results":[]}))),
        )
        .route(
            "/api/documents/{id}/",
            get(async move |Path(id): Path<u64>| {
                let title = if id == 419 && changed.load(Ordering::SeqCst) {
                    "A different receipt".to_owned()
                } else {
                    format!("Receipt {id}")
                };
                Json(json!({
                    "id":id, "added":"2026-01-01T10:00:00Z", "modified":"2026-01-02T10:00:00Z",
                    "title":title, "original_file_name":"receipt.pdf",
                    "deleted_at":null, "content":"never show the contents"
                }))
            })
            .delete(async move |Path(id): Path<u64>| {
                observed.lock().await.push(id);
                match id {
                    418 => {
                        ready.notify_one();
                        wait.notified().await;
                        StatusCode::NO_CONTENT
                    }
                    420 => StatusCode::BAD_GATEWAY,
                    _ => StatusCode::FORBIDDEN,
                }
            }),
        );
    let scans = account(env, &alice, app).await?;
    let items = [418, 419, 420, 421].map(|id| item(&scans, &json!({"doc_id":id})));
    let ask = |items: &[String]| json!({"action":"delete", "items":items, "reason":"Duplicates"});
    let duplicate = [items[0].clone(), items[0].clone()];
    env.tool_err(&jwt, MANAGE, ask(&duplicate), "INVALID_INPUT")
        .await?;
    let asked = env
        .tool_err(&jwt, MANAGE, ask(&items), "PERSON_REQUIRED")
        .await?;
    let id = json_str(&asked["error"]["details"], "request_id")?;
    let path = format!("/api/questions/{id}");
    let answer = format!("{path}/file-trash");
    let poll = json!({"request_id":id});
    env.tool_err(&jwt, MANAGE, poll.clone(), "PERSON_REQUIRED")
        .await?;
    env.tool_err(&env.bob_jwt()?, MANAGE, poll.clone(), "NOT_FOUND")
        .await?;
    env.tool_err(
        &jwt,
        MANAGE,
        json!({"request_id":id, "action":"delete"}),
        "INVALID_INPUT",
    )
    .await?;
    let review = alice.get_json(&path).await?;
    assert!(!review.to_string().contains("never show"));
    let list = &review["file_delete"];
    assert_eq!(list["connected_account"], "Receipts");
    assert_eq!(json_arr(list, "files")?.len(), 4);
    assert_eq!(list["files"][0]["title"], "Receipt 418");
    let seen = json_str(list, "seen")?;
    let selected = json!({"seen":seen, "selected":[0,2,3]});
    let bob = env.bob_web().await?;
    bob.get_status(&path, StatusCode::NOT_FOUND).await?;
    for (who, body) in [
        (&bob, selected.clone()),
        (&alice, json!({"seen":"0".repeat(64), "selected":[0]})),
        (&alice, json!({"seen":seen, "selected":[]})),
        (&alice, json!({"seen":seen, "selected":[0,0]})),
        (&alice, json!({"seen":seen, "selected":[4]})),
    ] {
        let response = who.api(http::Method::POST, &answer, Some(body)).await?;
        assert!(response.status().is_client_error());
    }
    edited.store(true, Ordering::SeqCst);
    let stale = json!({"seen":seen, "selected":[0,1]});
    alice
        .post_json(&answer, stale, StatusCode::CONFLICT)
        .await?;
    assert!(moved.lock().await.is_empty());
    env.tool_err(&jwt, MANAGE, poll.clone(), "PERSON_REQUIRED")
        .await?;
    let check = async {
        tokio::time::timeout(Duration::from_secs(10), started.notified()).await?;
        let result = env
            .tool_err(&jwt, MANAGE, poll.clone(), "UNAVAILABLE")
            .await;
        finish.notify_one();
        result
    };
    tokio::try_join!(
        alice.post_json(&answer, selected.clone(), StatusCode::OK),
        check
    )?;
    let replay = alice
        .api(http::Method::POST, &answer, Some(selected))
        .await?;
    assert!(replay.status().is_client_error());
    let expected = ["done", "kept", "unknown", "failed"]
        .into_iter()
        .zip(&items)
        .map(|(result, item)| json!({"item":item, "result":result}))
        .collect::<Vec<_>>();
    for _ in 0..2 {
        let done = env.tool_ok(&jwt, MANAGE, poll.clone()).await?;
        assert_eq!(done["results"], json!(expected));
    }
    let asked = env
        .tool_err(&jwt, MANAGE, ask(&items[1..2]), "PERSON_REQUIRED")
        .await?;
    let id = json_str(&asked["error"]["details"], "request_id")?;
    alice.answer_change(&asked, false).await?;
    env.tool_err(&jwt, MANAGE, json!({"request_id":id}), "REQUEST_DENIED")
        .await?;
    assert_eq!(*moved.lock().await, vec![418, 420, 421]);
    let log = alice.get_json("/api/actions").await?;
    let mut entries = json_arr(&log, "actions")?
        .iter()
        .filter(|entry| entry["action"] == "delete_connected_file");
    let entry = entries.next().context("missing trash entry")?;
    assert!(entries.next().is_none());
    assert_eq!(entry["allowed"], true);
    assert_eq!(entry["to"], "Receipts");
    assert_eq!(entry["reason"], "Duplicates");
    assert_eq!(json_arr(entry, "file_changes")?.len(), 3);
    assert!(!entry.to_string().contains("receipt.pdf"));
    assert!(!entry.to_string().contains("Receipt 418"));
    Ok(())
}

pub async fn no_trash(env: &TestServer) -> Result<()> {
    let alice = env.alice_web().await?;
    let scans = account(env, &alice, Router::new()).await?;
    let file = item(&scans, &json!({"doc_id":418}));
    let ask = json!({"action":"delete", "items":[file], "reason":"Duplicate"});
    let reply = env
        .tool_err(&env.alice_jwt()?, MANAGE, ask, "CONNECTED_ACCOUNT_FAILED")
        .await?;
    let details = &reply["error"]["details"];
    assert!(details["request_id"].is_null());
    assert!(
        details["links"][0]
            .as_str()
            .is_some_and(|s| s.ends_with("/documents/418"))
    );
    Ok(())
}

pub async fn protected_original(env: &TestServer) -> Result<()> {
    let (alice, jwt) = (env.alice_web().await?, env.alice_jwt()?);
    let created = alice
        .post_json(
            "/api/connected-accounts",
            paperless_payload(env, "Scans"),
            StatusCode::CREATED,
        )
        .await?;
    let scan = lease(json_str(&created["connected_account"], "id")?);
    let import = json!({"items":[scan], "reason":"Keep the lease"});
    let saved = env.tool_ok(&jwt, "import_connected_items", import).await?;
    let id = json_str(&saved, "id")?;
    alice.set_sensitive(id, true).await?;
    let ask = json!({"action":"delete", "items":[scan], "reason":"Duplicate"});
    let error = env
        .tool_err(&jwt, MANAGE, ask.clone(), "APPROVAL_REQUIRED")
        .await?;
    assert!(error.to_string().contains(id));
    assert!(error["error"]["details"].get("links").is_none());
    delete(&alice, &record(&alice, &json!(id)).await?).await?;
    env.tool_err(&jwt, MANAGE, ask, "NOT_FOUND").await?;
    Ok(())
}
