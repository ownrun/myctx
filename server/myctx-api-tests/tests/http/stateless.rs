use std::ops::AsyncFnOnce;
use std::sync::Arc;

use anyhow::Context as _;
use axum::body::Body;
use http::{Method, Request, StatusCode, header};
use myctx_api_tests::with_server;
use myctx_blobs::LocalPlaintextBlobStore;
use myctx_config::DbRole;
use myctx_core::db::DbPools;
use myctx_files::{ApprovedDownload, FilesState, MintUploadRequest, UploadLinkTarget, UploadState};
use myctx_http::file_links::router;
use myctx_test_support::fixtures::{TestServer, with_fixture};
use myctx_types::{AgentId, AuthScope, EffectiveScopes, TokenHash};
use rstest::rstest;
use tower::ServiceExt as _;
use uuid::Uuid;

async fn replica(env: &TestServer) -> anyhow::Result<Arc<FilesState>> {
    let mut cfg = (*env.config).clone();
    cfg.files.max_concurrent_transfers = 1;
    Ok(Arc::new(FilesState::new(
        Arc::new(cfg),
        DbPools::connect(&env.config).await?,
        Arc::new(LocalPlaintextBlobStore::open(env.blob_dir.clone())?),
    )))
}

#[rstest]
#[case::busy_download(busy_secret_download_keeps_one_redemption_available)]
#[case::multipart_init(
    cap_multipart_init_route_enforces_csrf_schema_and_reverts_cap_on_local_store
)]
#[case::raw_upload(put_upload_raw_enforces_origin_headers_and_token_checks)]
#[tokio::test]
async fn file_routes<F>(#[case] scenario: F) -> anyhow::Result<()>
where
    F: AsyncFnOnce(&TestServer, &Arc<FilesState>) -> anyhow::Result<()>,
{
    with_fixture("", Default::default(), None, async |env| {
        let state = replica(env).await?;
        scenario(env, &state).await
    })
    .await
}

#[tokio::test]
async fn file_links_survive_replica_and_connection_failures() -> anyhow::Result<()> {
    with_server(async |env| {
        let state = replica(env).await?;
        shared_state(env, &state).await
    })
    .await
}

async fn busy_secret_download_keeps_one_redemption_available(
    env: &TestServer,
    state: &Arc<FilesState>,
) -> anyhow::Result<()> {
    let caps = state.links();
    let grant = myctx_types::ApprovalUuid::now_v7();
    let (token, _) = caps
        .mint_download(
            myctx_types::FileUuid::now_v7(),
            env.alice_id,
            DbRole::parse("alice")?,
            "test".into(),
            EffectiveScopes::from_scopes([AuthScope::VaultRead])?,
            Some(ApprovedDownload {
                grant,
                client: "test-client".to_string().into(),
            }),
        )
        .await?;
    let held = state.transfers.acquire().await?;
    let app = router(state.clone());
    for (tok, status) in [
        ("missing", StatusCode::NOT_FOUND),
        (token.as_str(), StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let response = app
            .clone()
            .oneshot(Request::post(format!("/f/{tok}/secret")).body(Body::empty())?)
            .await?;
        assert_eq!(response.status(), status);
    }
    drop(held);
    let stored: Option<Uuid> = sqlx::query_scalar(
        "SELECT (payload->'approval'->>0)::uuid FROM mcp.file_links WHERE digest=$1",
    )
    .bind(TokenHash::of(&token).to_bytes())
    .fetch_optional(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(stored, Some(grant.into_uuid()));
    Ok(())
}

async fn put_upload_raw_enforces_origin_headers_and_token_checks(
    env: &TestServer,
    state: &Arc<FilesState>,
) -> anyhow::Result<()> {
    let app = router(state.clone());
    let caps = state.links();

    let request = MintUploadRequest {
        document_id: myctx_types::DocumentUuid::now_v7(),
        document_title: "Passport".to_string(),
        space: myctx_types::SpaceName::try_new("alice")?,
        user_id: env.alice_id,
        db_role: DbRole::parse("alice")?,
        actor: "claude-mcp".to_string(),
        scopes: myctx_types::EffectiveScopes::from_scopes([
            myctx_types::AuthScope::VaultRead,
            myctx_types::AuthScope::VaultWrite,
        ])?,
        description: myctx_types::ShortDescription::try_new("Scan")?,
        target: UploadLinkTarget::AttachNew,
        reason: Some(myctx_types::AuditReason::try_new("Upload")?),
    };
    let (tok, _) = caps.mint_upload(request).await?;

    // 1. Any Origin header -> 403 Forbidden, zero CORS headers, token stays Idle
    let resp_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/u/{tok}/raw"))
                .header(
                    header::ORIGIN,
                    state.config.server.public_base_url_trimmed(),
                )
                .header("x-filename", "scan.pdf")
                .body(Body::from("%PDF-1.7\nhello"))?,
        )
        .await?;
    assert_eq!(resp_origin.status(), StatusCode::FORBIDDEN);
    assert!(
        !resp_origin
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    );
    assert_eq!(
        caps.get_upload(&tok)
            .await?
            .context("upload cap missing")?
            .state,
        UploadState::Idle { failed_attempts: 0 }
    );

    // 2. Missing filename (no X-Filename and no ?filename=) -> 400 Bad Request, token stays Idle
    let resp_missing = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/u/{tok}/raw"))
                .body(Body::from("hello"))?,
        )
        .await?;
    assert_eq!(resp_missing.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        caps.get_upload(&tok)
            .await?
            .context("upload cap missing")?
            .state,
        UploadState::Idle { failed_attempts: 0 }
    );

    // 3. Traversal-only filename -> 400 Bad Request
    let resp_traversal = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/u/{tok}/raw"))
                .header("x-filename", "../../..")
                .body(Body::from("hello"))?,
        )
        .await?;
    assert_eq!(resp_traversal.status(), StatusCode::BAD_REQUEST);

    // 4. Invalid Content-Type -> 400 Bad Request
    let resp_ct = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/u/{tok}/raw"))
                .header("x-filename", "scan.pdf")
                .header(header::CONTENT_TYPE, "invalid mime type")
                .body(Body::from("hello"))?,
        )
        .await?;
    assert_eq!(resp_ct.status(), StatusCode::BAD_REQUEST);

    // 5. Oversized X-Description (> 4 KiB) -> 413 Payload Too Large
    let resp_desc = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/u/{tok}/raw"))
                .header("x-filename", "scan.pdf")
                .header("x-description", "a".repeat(8192))
                .body(Body::from("hello"))?,
        )
        .await?;
    assert_eq!(resp_desc.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Even a control character beyond the limit must fail before acquiring the link.
    let invalid = format!(
        "{}\tmore",
        "a".repeat(myctx_types::ShortDescription::MAX_CHARS)
    );
    let bad_desc = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/u/{tok}/raw"))
                .header("x-filename", "scan.pdf")
                .header("x-description", invalid)
                .body(Body::from("hello"))?,
        )
        .await?;
    assert_eq!(bad_desc.status(), StatusCode::BAD_REQUEST);

    // The raw endpoint must use the same bounded slot as downloads.

    let held = state.transfers.acquire().await?;
    let busy = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/u/{tok}/raw"))
                .header("x-filename", "scan.pdf")
                .body(Body::from("hello"))?,
        )
        .await?;
    assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        caps.get_upload(&tok).await?.context("cap missing")?.state,
        UploadState::Idle { failed_attempts: 0 }
    );
    drop(held);

    // 6. Unknown token -> 404 Not Found
    let resp_unknown = app
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/u/nonexistent-token/raw?filename=notes.txt")
                .body(Body::from("hello"))?,
        )
        .await?;
    assert_eq!(resp_unknown.status(), StatusCode::NOT_FOUND);

    assert_eq!(
        myctx_test_support::fixtures::count_disk_blobs(&env.blob_dir),
        0
    );
    Ok(())
}

async fn cap_multipart_init_route_enforces_csrf_schema_and_reverts_cap_on_local_store(
    env: &TestServer,
    state: &Arc<FilesState>,
) -> anyhow::Result<()> {
    let app = router(state.clone());
    let caps = state.links();
    let (tok, _) = caps
        .mint_upload(MintUploadRequest {
            document_id: myctx_types::DocumentUuid::now_v7(),
            document_title: "Video".to_string(),
            space: myctx_types::SpaceName::try_new("alice")?,
            user_id: env.alice_id,
            db_role: DbRole::parse("alice")?,
            actor: "claude-mcp".to_string(),
            scopes: myctx_types::EffectiveScopes::from_scopes([
                myctx_types::AuthScope::VaultRead,
                myctx_types::AuthScope::VaultWrite,
            ])?,
            description: myctx_types::ShortDescription::try_new("Clip")?,
            target: UploadLinkTarget::AttachNew,
            reason: Some(myctx_types::AuditReason::try_new("Upload")?),
        })
        .await?;

    // 1. Foreign Origin -> 403 Forbidden, capability stays Idle (failed_attempts = 0)
    let resp_foreign = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/u/{tok}/multipart/init"))
                .header(header::ORIGIN, "https://evil.example")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"filename":"clip.mp4","total_size_bytes":20000000}"#,
                ))?,
        )
        .await?;
    assert_eq!(resp_foreign.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        caps.get_upload(&tok).await?.context("cap missing")?.state,
        UploadState::Idle { failed_attempts: 0 }
    );

    // 2. Spoofed document_id in JSON body -> rejected (deny_unknown_fields), cap untouched
    let resp_spoof = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/u/{tok}/multipart/init"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    r#"{{"filename":"clip.mp4","total_size_bytes":20000000,"document_id":"{}"}}"#,
                    Uuid::now_v7()
                )))?,
        )
        .await?;
    assert!(resp_spoof.status().is_client_error());
    assert_eq!(
        caps.get_upload(&tok).await?.context("cap missing")?.state,
        UploadState::Idle { failed_attempts: 0 }
    );

    // 3. Valid CLI request (no Origin) against local default_store -> 400 MULTIPART_UNSUPPORTED_STORE
    //    and UploadCap reverts cleanly (not permanently Consumed!)
    let resp_local = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/u/{tok}/multipart/init"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"filename":"clip.mp4","total_size_bytes":20000000}"#,
                ))?,
        )
        .await?;
    assert_eq!(resp_local.status(), StatusCode::BAD_REQUEST);
    let body_bytes = axum::body::to_bytes(resp_local.into_body(), 16 * 1024).await?;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes)?;
    assert_eq!(json["code"], "MULTIPART_UNSUPPORTED_STORE");
    assert_eq!(
        caps.get_upload(&tok).await?.context("cap missing")?.state,
        UploadState::Idle { failed_attempts: 0 }
    );

    // 4. Same-origin browser request against unknown token -> 404 Not Found
    let resp_unknown = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/u/unknown-token/multipart/init")
                .header(
                    header::ORIGIN,
                    state.config.server.public_base_url_trimmed(),
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"filename":"clip.mp4","total_size_bytes":20000000}"#,
                ))?,
        )
        .await?;
    assert_eq!(resp_unknown.status(), StatusCode::NOT_FOUND);

    Ok(())
}

#[expect(clippy::disallowed_methods, reason = "link cleanup runs in mcp.*")]
async fn shared_state(env: &TestServer, peer: &Arc<FilesState>) -> anyhow::Result<()> {
    use myctx_test_support::fixtures::{json_str, json_uuid};
    use serde_json::json;

    let owner = env.alice_id;
    let jwt = env.alice_jwt()?;
    let doc = env
        .tool_ok(
            &jwt,
            "save_document",
            json!({"title":"Replica test","reason":"test links"}),
        )
        .await?;
    let doc_id = json_uuid(&doc, "id")?;
    let link = env
        .tool_ok(
            &jwt,
            "create_upload_link",
            json!({"document_id":doc_id,"reason":"test takeover"}),
        )
        .await?;
    let token = json_str(&link, "upload_url")?
        .rsplit('/')
        .next()
        .context("token")?;
    let issuer = FilesState::new(env.config.clone(), env.pools.clone(), peer.blobs.clone());
    let abandoned = issuer.reserve_upload(token).await?;
    assert!(peer.reserve_upload(token).await.is_err());
    sqlx::query("UPDATE mcp.file_links SET lease_until='-infinity' WHERE digest=$1")
        .bind(TokenHash::of(token).to_bytes())
        .execute(&env.ephemeral_admin_pool)
        .await?;
    let successor = peer.reserve_upload(token).await?;
    let stale: Result<(), _> = abandoned
        .run(async { Err(myctx_core::error::AppError::BadRequest("late error".into())) })
        .await;
    assert!(stale.is_err());
    assert!(issuer.reserve_upload(token).await.is_err());
    let failed: Result<(), _> = successor
        .run(async { Err(myctx_core::error::AppError::BadRequest("retry".into())) })
        .await;
    assert!(failed.is_err());
    assert_eq!(
        issuer
            .links()
            .get_upload(token)
            .await?
            .context("retry")?
            .state,
        UploadState::Idle { failed_attempts: 1 }
    );

    let upload = || {
        Request::put(format!("/u/{token}/raw"))
            .header("x-filename", "replica.pdf")
            .body(Body::from("%PDF-1.4\n%one file\n%%EOF\n"))
    };

    // Interrupt the claim after PostgreSQL updates the row but before it
    // commits. Only the claiming connection in this test database exits.
    sqlx::raw_sql(
        "CREATE FUNCTION mcp.disconnect_test_claim() RETURNS trigger LANGUAGE plpgsql
            SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
            BEGIN
                PERFORM pg_terminate_backend(pg_backend_pid());
                RETURN NEW;
            END;
        $$;
        CREATE TRIGGER disconnect_test_claim AFTER UPDATE OF attempt ON mcp.file_links
            FOR EACH ROW WHEN (NEW.attempt IS NOT NULL)
            EXECUTE FUNCTION mcp.disconnect_test_claim()",
    )
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let interrupted = router(peer.clone()).oneshot(upload()?).await?;
    sqlx::raw_sql(
        "DROP TRIGGER disconnect_test_claim ON mcp.file_links;
         DROP FUNCTION mcp.disconnect_test_claim()",
    )
    .execute(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(interrupted.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        issuer
            .links()
            .get_upload(token)
            .await?
            .context("rolled back claim")?
            .state,
        UploadState::Idle { failed_attempts: 1 }
    );

    // Retry the same link on both replicas. Only one file may be published.
    let form = Request::post(format!("/u/{token}"))
        .header(header::ORIGIN, env.config.server.public_base_url_trimmed())
        .header(
            header::CONTENT_TYPE,
            "multipart/form-data; boundary=replica",
        )
        .body(Body::from(
            myctx_test_support::fixtures::build_multipart_body(
                "replica",
                &[],
                Some((
                    "file",
                    "replica.pdf",
                    "application/pdf",
                    b"%PDF-1.4\n%one file\n%%EOF\n",
                )),
            ),
        ))?;
    let (first, second) = tokio::try_join!(
        router(peer.clone()).oneshot(form),
        router(Arc::new(issuer.clone())).oneshot(upload()?)
    )?;
    assert!(
        matches!(
            (first.status(), second.status()),
            (StatusCode::OK, StatusCode::CONFLICT) | (StatusCode::CONFLICT, StatusCode::CREATED)
        ),
        "form {}, raw {}",
        first.status(),
        second.status()
    );
    drop((first, second));
    assert_eq!(
        router(peer.clone()).oneshot(upload()?).await?.status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        issuer
            .links()
            .get_upload(token)
            .await?
            .context("receipt")?
            .state,
        UploadState::Consumed
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM vault.entries WHERE document_id=$1")
        .bind(doc_id)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(count, 1);
    let id: Uuid = sqlx::query_scalar("SELECT f.id FROM vault.file_versions f JOIN vault.entries e ON e.id=f.entry_id WHERE e.document_id=$1")
        .bind(doc_id)
        .fetch_one(&env.ephemeral_admin_pool)
        .await?;
    let new_link = || {
        env.tool_ok(
            &jwt,
            "create_upload_link",
            json!({"document_id":doc_id,"reason":"late upload"}),
        )
    };
    let late = new_link().await?;
    let late_token = json_str(&late, "upload_url")?
        .rsplit('/')
        .next()
        .context("token")?;
    let accepted = peer.reserve_upload(late_token).await?;
    sqlx::query("UPDATE mcp.file_links SET issued_at=now()-interval '2 minutes',expires_at=now()-interval '1 minute'
        WHERE digest=$1").bind(TokenHash::of(late_token).to_bytes()).execute(&env.ephemeral_admin_pool).await?;
    sqlx::query("SELECT mcp.prune_links()")
        .execute(env.pools.main_pool())
        .await?;
    assert!(issuer.reserve_upload(late_token).await.is_err());
    let bytes = b"%PDF-1.4\n%slow upload\n%%EOF\n".to_vec();
    let staged = peer
        .blobs
        .put(Box::pin(std::io::Cursor::new(bytes)), 1024)
        .await?;
    let published = accepted
        .run(accepted.publish(
            "late.pdf".into(),
            None,
            "application/pdf".into(),
            staged,
            "Slow upload",
        ))
        .await?;
    assert_eq!(published.document_id.into_uuid(), doc_id);
    assert!(issuer.reserve_upload(late_token).await.is_err());

    let retry = new_link().await?;
    let retry_token = json_str(&retry, "upload_url")?
        .rsplit('/')
        .next()
        .context("token")?;
    for _ in 0..5 {
        let reservation = issuer.reserve_upload(retry_token).await?;
        let err: Result<(), _> = reservation
            .run(async {
                Err(myctx_core::error::AppError::BadRequest(
                    "invalid upload".into(),
                ))
            })
            .await;
        assert!(err.is_err());
    }
    let exhausted = router(peer.clone())
        .oneshot(Request::get(format!("/u/{retry_token}")).body(Body::empty())?)
        .await?;
    assert_eq!(exhausted.status(), StatusCode::GONE);
    let text = axum::body::to_bytes(exhausted.into_body(), 16384).await?;
    assert!(std::str::from_utf8(&text)?.contains("Upload retry limit reached"));

    let agent: String =
        sqlx::query_scalar("SELECT agent_id FROM vault.agents WHERE user_id = $1 LIMIT 1")
            .bind(owner.as_uuid())
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    let (download, _) = issuer
        .links()
        .mint_download(
            myctx_types::FileUuid::from_non_nil(id)?,
            owner,
            DbRole::parse(&env.alice_space)?,
            "e2e".into(),
            EffectiveScopes::from_scopes([
                AuthScope::ContextRead,
                AuthScope::VaultRead,
                AuthScope::VaultWrite,
            ])?
            .with_agent(Some(AgentId::try_new(agent)?)),
            None,
        )
        .await?;
    let stored = peer
        .links()
        .get_download(&download)
        .await?
        .context("download permission")?;
    assert_eq!(stored.scopes.to_strings(), ["vault:read"]);
    let fetch = || {
        Request::get("/f/raw")
            .header(header::AUTHORIZATION, format!("Bearer {download}"))
            .body(Body::empty())
    };
    let app = router(Arc::new(issuer));
    let mut range = fetch()?;
    range
        .headers_mut()
        .insert(header::RANGE, "bytes=0-2".parse()?);
    let response = router(peer.clone()).oneshot(range).await?;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        &axum::body::to_bytes(response.into_body(), 3).await?[..],
        b"%PD"
    );
    assert_eq!(
        app.clone().oneshot(fetch()?).await?.status(),
        StatusCode::OK
    );
    peer.pools.close().await;
    assert_eq!(
        router(peer.clone()).oneshot(upload()?).await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    sqlx::query("UPDATE context.users SET enabled=false WHERE id=$1")
        .bind(owner.as_uuid())
        .execute(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(app.oneshot(fetch()?).await?.status(), StatusCode::NOT_FOUND);
    Ok(())
}

#[expect(
    clippy::disallowed_methods,
    reason = "tests the pool, not what a person can see"
)]
#[tokio::test]
async fn a_connection_returns_to_the_pool_without_role_settings_and_locks() -> anyhow::Result<()> {
    with_server(async |env| {
        let mut config = env.config.as_ref().clone();
        config.server.db_max_connections = 1;
        let pools = DbPools::connect(&config).await?;
        let mut conn = pools.main_pool().acquire().await?;
        let before: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *conn)
            .await?;
        sqlx::raw_sql(
            "SET ROLE myctx_user; SET myctx.scopes = 'console:full'; SELECT pg_advisory_lock(1)",
        )
        .execute(&mut *conn)
        .await?;
        drop(conn);
        let after: (i32, String, String, i64) = sqlx::query_as(
            "SELECT pg_backend_pid(), current_user::text,
                    COALESCE(current_setting('myctx.scopes', true), ''),
                    (SELECT count(*) FROM pg_locks
                     WHERE locktype = 'advisory' AND pid = pg_backend_pid())",
        )
        .fetch_one(pools.main_pool())
        .await?;
        assert_eq!(after, (before, "myctx_mcp".into(), String::new(), 0));
        Ok(())
    })
    .await
}
