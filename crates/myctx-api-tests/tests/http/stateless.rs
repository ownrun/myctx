use std::ops::AsyncFnOnce;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use axum::Router;
use axum::body::Body;
use futures_util::{StreamExt as _, stream};
use http::{Method, Request, StatusCode, header};
use myctx_api_tests::with_server;
use myctx_blobs::LocalPlaintextBlobStore;
use myctx_database::db::DbPools;
use myctx_database::records::files::place::UploadPlace;
use myctx_database::{Caller, Database, TokenHash};
use myctx_sealing::Keys;
use myctx_server::options::pool_options;
use myctx_server::{ServerComponents, build_app};
use myctx_test_server::fixtures::{TestServer, count_disk_blobs, json_str};
use myctx_transfers::{FileStore, FileTransfers, NewUploadLink, UploadState, UploadToken};
use myctx_types::{AgentId, AuthScope, DbRole, EffectiveScopes};
use rstest::rstest;
use tower::ServiceExt as _;
use uuid::Uuid;

#[expect(clippy::disallowed_methods, reason = "a caller of the tests")]
fn alice_with(env: &TestServer, scopes: EffectiveScopes) -> Caller {
    Caller::new(env.alice_id, scopes, "claude-mcp")
}

/// The token in the answer of `create_upload_link`.
fn upload_token(link: &serde_json::Value) -> anyhow::Result<UploadToken> {
    let token = json_str(link, "upload_url")?.rsplit('/').next();
    Ok(UploadToken::new(token.context("token")?.into()))
}

fn replica_app(
    env: &TestServer,
    transfers: &Arc<FileTransfers>,
    (pools, keys): (&DbPools, &Keys),
) -> anyhow::Result<Router> {
    build_app(ServerComponents {
        config: env.config.clone(),
        database: Database::new(pools.clone(), keys.clone(), env.config.server.trash_days),
        pools: pools.clone(),
        keys: keys.clone(),
        oauth: env.oauth.clone(),
        transfers: transfers.clone(),
        connected_accounts: None,
    })
}

/// Another server for the same data, with its connections to the database and the key that it opened itself.
async fn replica(env: &TestServer) -> anyhow::Result<(Arc<FileTransfers>, DbPools, Keys)> {
    let mut options = (**env.transfers.options()).clone();
    options.max_concurrent_transfers = 1;
    let pool_options = pool_options(&env.config)?;
    let pools = DbPools::connect(&pool_options).await?;
    let database_key = env.config.server.database_key.as_deref();
    let keys = myctx_schema::check_and_open_keys(
        pool_options.url.as_ref(),
        database_key,
        myctx_schema::KeyUse::Check,
    )
    .await?;
    let transfers = FileTransfers::new(
        Arc::new(options),
        Database::new(pools.clone(), keys.clone(), env.config.server.trash_days),
        pools.clone(),
        keys.clone(),
        FileStore::new(Arc::new(LocalPlaintextBlobStore::open(
            env.blob_dir.clone(),
        )?)),
    );
    Ok((Arc::new(transfers), pools, keys))
}

#[rstest]
#[case::multipart_init(
    link_multipart_init_route_enforces_csrf_schema_and_frees_the_link_on_local_store
)]
#[case::raw_upload(put_upload_raw_enforces_origin_headers_and_token_checks)]
#[tokio::test]
async fn file_routes<F>(#[case] scenario: F) -> anyhow::Result<()>
where
    F: AsyncFnOnce(&TestServer, &Arc<FileTransfers>) -> anyhow::Result<()>,
{
    with_server(async |env| {
        let (transfers, ..) = replica(env).await?;
        scenario(env, &transfers).await
    })
    .await
}

#[tokio::test]
async fn file_links_survive_replica_and_connection_failures() -> anyhow::Result<()> {
    with_server(async |env| {
        let (transfers, pools, keys) = replica(env).await?;
        Box::pin(shared_state(env, &transfers, (&pools, &keys))).await
    })
    .await
}

#[tokio::test]
async fn a_broken_connection_does_not_use_up_an_upload_link() -> anyhow::Result<()> {
    with_server(async |env| {
        let (transfers, ..) = replica(env).await?;
        only_a_wrong_upload_uses_up_a_try_of_the_link(env, &transfers).await
    })
    .await
}

async fn only_a_wrong_upload_uses_up_a_try_of_the_link(
    env: &TestServer,
    transfers: &Arc<FileTransfers>,
) -> anyhow::Result<()> {
    let app = replica_app(env, transfers, (&env.pools, &env.keys))?;
    let link = env
        .tool_ok(
            &env.alice_jwt()?,
            "create_upload_link",
            serde_json::json!({"reason": "a bad connection"}),
        )
        .await?;
    let token = upload_token(&link)?;
    let path = format!("/u/{}", token.as_ref().expose());
    let raw = || Request::put(format!("{path}/raw")).header("x-filename", "scan.pdf");
    let form = || {
        Request::post(&path)
            .header(header::ORIGIN, env.config.server.public_base_url_trimmed())
            .header(header::CONTENT_TYPE, "multipart/form-data; boundary=b")
    };
    const START: &str = "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"scan.pdf\"\r\n\r\n%PDF-1.7\nhello, this is the start of a file";
    // The server already stores the start of the file when the error comes.
    let breaks_after = |text: &'static str| {
        Body::from_stream(stream::iter([Ok(text)]).chain(stream::once(async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
        })))
    };

    let maximum = transfers.options().max_blob_bytes as usize;
    let too_large = Body::from_stream(stream::iter([
        Ok::<_, std::io::Error>(vec![b'a'; maximum]),
        Ok(vec![b'a']),
    ]));

    for (what, request, failed_attempts) in [
        ("raw, at once", raw().body(breaks_after("%PDF"))?, 0),
        (
            "raw, in the file",
            raw().body(breaks_after("%PDF-1.7\nhello"))?,
            0,
        ),
        ("form, in the file", form().body(breaks_after(START))?, 0),
        (
            "form, in its first line",
            form().body(breaks_after("--b"))?,
            0,
        ),
        ("raw, an empty file", raw().body(Body::empty())?, 1),
        (
            "form, complete but without its end",
            form().body(Body::from(START))?,
            2,
        ),
        ("raw, too large", raw().body(too_large)?, 3),
    ] {
        let response = app.clone().oneshot(request).await?;
        let status = match what {
            "raw, too large" => StatusCode::PAYLOAD_TOO_LARGE,
            _ => StatusCode::BAD_REQUEST,
        };
        assert_eq!(response.status(), status, "{what}");
        if status == StatusCode::PAYLOAD_TOO_LARGE {
            let body = axum::body::to_bytes(response.into_body(), 4096).await?;
            let expected = myctx_types::format_bytes(maximum as u64);
            assert!(std::str::from_utf8(&body)?.contains(&expected), "{what}");
        }
        let link = transfers.links().get_upload(&token).await?;
        let state = link.context("upload link")?.state;
        assert_eq!(state, UploadState::Idle { failed_attempts }, "{what}");
    }
    assert_eq!(count_disk_blobs(&env.blob_dir), 0);
    Ok(())
}

async fn put_upload_raw_enforces_origin_headers_and_token_checks(
    env: &TestServer,
    transfers: &Arc<FileTransfers>,
) -> anyhow::Result<()> {
    let app = replica_app(env, transfers, (&env.pools, &env.keys))?;
    let links = transfers.links();

    // A real one: the rights are checked before a slot, and both before the first byte.
    let link = env
        .tool_ok(
            &env.alice_jwt()?,
            "create_upload_link",
            serde_json::json!({"reason": "Upload"}),
        )
        .await?;
    let tok = upload_token(&link)?;
    let text = tok.as_ref().expose();
    let jwt = env.alice_jwt()?;
    let note = serde_json::json!({"space": env.alice_space, "title": "Trip", "text": "x", "reason": "test"});
    let note = env.tool_ok(&jwt, "save_record", note).await?;
    let on_note = serde_json::json!({"document_id": note["id"], "reason": "Upload"});
    let on_archived = upload_token(&env.tool_ok(&jwt, "create_upload_link", on_note).await?)?;
    sqlx::query("UPDATE context.records SET archived_at = now() WHERE id = $1::uuid")
        .bind(json_str(&note, "id")?)
        .execute(&env.ephemeral_admin_pool)
        .await?;

    // 1. Any Origin header -> 403 Forbidden, zero CORS headers, token stays Idle
    let resp_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/u/{text}/raw"))
                .header(header::ORIGIN, env.config.server.public_base_url_trimmed())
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
        links
            .get_upload(&tok)
            .await?
            .context("upload link missing")?
            .state,
        UploadState::Idle { failed_attempts: 0 }
    );

    // 2. Missing filename (no X-Filename and no ?filename=) -> 400 Bad Request, token stays Idle
    let resp_missing = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/u/{text}/raw"))
                .body(Body::from("hello"))?,
        )
        .await?;
    assert_eq!(resp_missing.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        links
            .get_upload(&tok)
            .await?
            .context("upload link missing")?
            .state,
        UploadState::Idle { failed_attempts: 0 }
    );

    // 3. Traversal-only filename -> 400 Bad Request
    let resp_traversal = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/u/{text}/raw"))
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
                .uri(format!("/u/{text}/raw"))
                .header("x-filename", "scan.pdf")
                .header(header::CONTENT_TYPE, "invalid mime type")
                .body(Body::from("hello"))?,
        )
        .await?;
    assert_eq!(resp_ct.status(), StatusCode::BAD_REQUEST);

    // 5. Oversized X-Description (> 64 KiB) -> 413 Payload Too Large
    let resp_desc = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/u/{text}/raw"))
                .header("x-filename", "scan.pdf")
                .header("x-description", "a".repeat(64 * 1024 + 1))
                .body(Body::from("hello"))?,
        )
        .await?;
    assert_eq!(resp_desc.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // The raw endpoint must use the same bounded slot as downloads.

    let held = transfers.acquire().await?;
    let busy = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/u/{text}/raw"))
                .header("x-filename", "scan.pdf")
                .body(Body::from("hello"))?,
        )
        .await?;
    assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        links.get_upload(&tok).await?.context("link missing")?.state,
        UploadState::Idle { failed_attempts: 0 }
    );

    // A link whose document is in the trash says so at once. It does not wait for a slot.
    let gone = app
        .clone()
        .oneshot(
            Request::put(format!("/u/{}/raw", on_archived.as_ref().expose()))
                .header("x-filename", "scan.pdf")
                .body(Body::from("hello"))?,
        )
        .await?;
    assert_eq!(gone.status(), StatusCode::CONFLICT);

    // 6. Unknown token -> 404 Not Found, also while no slot is free. Only PostgreSQL can say that nobody made this one.
    let unknown = "a".repeat(text.len());
    let resp_unknown = app
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/u/{unknown}/raw?filename=notes.txt"))
                .body(Body::from("hello"))?,
        )
        .await?;
    assert_eq!(resp_unknown.status(), StatusCode::NOT_FOUND);
    drop(held);

    assert_eq!(count_disk_blobs(&env.blob_dir), 0);
    Ok(())
}

async fn link_multipart_init_route_enforces_csrf_schema_and_frees_the_link_on_local_store(
    env: &TestServer,
    transfers: &Arc<FileTransfers>,
) -> anyhow::Result<()> {
    let app = replica_app(env, transfers, (&env.pools, &env.keys))?;
    let links = transfers.links();
    let (tok, _) = links
        .mint_upload(NewUploadLink {
            place: UploadPlace::New {
                space: None,
                prefix: myctx_types::RecordPrefix::default(),
                sensitive: false,
                attach_to: Some(myctx_types::RecordUuid::now_v7()),
                details: Default::default(),
            },
            caller: alice_with(
                env,
                myctx_types::EffectiveScopes::from_scopes([
                    myctx_types::AuthScope::VaultRead,
                    myctx_types::AuthScope::VaultWrite,
                ])?,
            ),
            db_role: DbRole::parse("alice")?,
            description: myctx_types::RecordText::try_new("Clip".into())?,
            reason: Some(myctx_types::AuditReason::try_new("Upload")?),
        })
        .await?;
    let text = tok.as_ref().expose();

    // 1. Foreign Origin -> 403 Forbidden, the link stays Idle (failed_attempts = 0)
    let resp_foreign = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/u/{text}/multipart/init"))
                .header(header::ORIGIN, "https://evil.example")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"filename":"clip.mp4","total_size_bytes":20000000}"#,
                ))?,
        )
        .await?;
    assert_eq!(resp_foreign.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        links.get_upload(&tok).await?.context("link missing")?.state,
        UploadState::Idle { failed_attempts: 0 }
    );

    // 2. Spoofed document_id in JSON body -> rejected (deny_unknown_fields), link untouched
    let resp_spoof = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/u/{text}/multipart/init"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    r#"{{"filename":"clip.mp4","total_size_bytes":20000000,"document_id":"{}"}}"#,
                    Uuid::now_v7()
                )))?,
        )
        .await?;
    assert!(resp_spoof.status().is_client_error());
    assert_eq!(
        links.get_upload(&tok).await?.context("link missing")?.state,
        UploadState::Idle { failed_attempts: 0 }
    );

    // 3. Valid CLI request (no Origin) against local default_store -> 400 MULTIPART_UNSUPPORTED_STORE
    //    and UploadLink reverts cleanly (not permanently Consumed!)
    let resp_local = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/u/{text}/multipart/init"))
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
        links.get_upload(&tok).await?.context("link missing")?.state,
        UploadState::Idle { failed_attempts: 0 }
    );

    // 4. Same-origin browser request against unknown token -> 404 Not Found
    let resp_unknown = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/u/unknown-token/multipart/init")
                .header(header::ORIGIN, env.config.server.public_base_url_trimmed())
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"filename":"clip.mp4","total_size_bytes":20000000}"#,
                ))?,
        )
        .await?;
    assert_eq!(resp_unknown.status(), StatusCode::NOT_FOUND);

    Ok(())
}

async fn shared_state(
    env: &TestServer,
    peer: &Arc<FileTransfers>,
    (peer_pools, peer_keys): (&DbPools, &Keys),
) -> anyhow::Result<()> {
    use myctx_test_server::fixtures::json_uuid;
    use myctx_transfers::{AllowedTypes, UploadName};
    use serde_json::json;

    let owner = env.alice_id;
    let jwt = env.alice_jwt()?;
    let doc = env
        .tool_ok(
            &jwt,
            "save_record",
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
    let token = upload_token(&link)?;
    let issuer = Arc::new(FileTransfers::new(
        env.transfers.options().clone(),
        Database::new(
            env.pools.clone(),
            env.keys.clone(),
            env.config.server.trash_days,
        ),
        env.pools.clone(),
        env.keys.clone(),
        FileStore::new(env.blobs.clone()),
    ));
    let abandoned = issuer.reserve_upload(&token).await?;
    assert!(peer.reserve_upload(&token).await.is_err());
    sqlx::query("UPDATE mcp.file_links SET lease_until='-infinity' WHERE digest=$1")
        .bind(TokenHash::of(token.as_ref().expose()).to_bytes())
        .execute(&env.ephemeral_admin_pool)
        .await?;
    let successor = peer.reserve_upload(&token).await?;
    let stale: Result<(), _> = abandoned
        .run(async { Err(myctx_transfers::TransferError::Invalid("late error".into())) })
        .await;
    assert!(stale.is_err());
    assert!(issuer.reserve_upload(&token).await.is_err());
    let failed: Result<(), _> = successor
        .run(async { Err(myctx_transfers::TransferError::Invalid("retry".into())) })
        .await;
    assert!(failed.is_err());
    assert_eq!(
        issuer
            .links()
            .get_upload(&token)
            .await?
            .context("retry")?
            .state,
        UploadState::Idle { failed_attempts: 1 }
    );

    let upload = || {
        Request::put(format!("/u/{}/raw", token.as_ref().expose()))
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
    let interrupted = replica_app(env, peer, (peer_pools, peer_keys))?
        .oneshot(upload()?)
        .await?;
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
            .get_upload(&token)
            .await?
            .context("rolled back claim")?
            .state,
        UploadState::Idle { failed_attempts: 1 }
    );

    // Retry the same link on both replicas. Only one file may be published.
    let form = Request::post(format!("/u/{}", token.as_ref().expose()))
        .header(header::ORIGIN, env.config.server.public_base_url_trimmed())
        .header(
            header::CONTENT_TYPE,
            "multipart/form-data; boundary=replica",
        )
        .body(Body::from(
            myctx_test_server::fixtures::build_multipart_body(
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
        replica_app(env, peer, (peer_pools, peer_keys))?.oneshot(form),
        replica_app(env, &issuer, (&env.pools, &env.keys))?.oneshot(upload()?)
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
        replica_app(env, peer, (peer_pools, peer_keys))?
            .oneshot(upload()?)
            .await?
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        issuer
            .links()
            .get_upload(&token)
            .await?
            .context("receipt")?
            .state,
        UploadState::Consumed
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM context.record_links WHERE from_id=$1 AND relation='attachment'",
    )
    .bind(doc_id)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(count, 1);
    let id: Uuid = sqlx::query_scalar("SELECT v.id FROM context.record_versions v JOIN context.record_links l ON l.to_id=v.record_id WHERE l.from_id=$1")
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
    let late_token = upload_token(&late)?;
    let accepted = peer.reserve_upload(&late_token).await?;
    let unused = new_link().await?;
    let unused_token = upload_token(&unused)?;
    let digests = [&late_token, &unused_token]
        .map(|token| TokenHash::of(token.as_ref().expose()).to_bytes().to_vec());
    sqlx::query("UPDATE mcp.file_links SET issued_at=now()-interval '2 minutes',expires_at=now()-interval '1 minute'
        WHERE digest=ANY($1)").bind(&digests[..]).execute(&env.ephemeral_admin_pool).await?;
    peer.links().prune().await?;
    // The upload that is still running keeps its link.
    let left: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT digest FROM mcp.file_links WHERE digest=ANY($1)")
            .bind(&digests[..])
            .fetch_all(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(left, digests[..1]);
    assert!(issuer.reserve_upload(&late_token).await.is_err());
    let published = accepted
        .run(async {
            let pdf = "%PDF-1.4\n%slow upload\n%%EOF\n";
            let bytes = futures_util::stream::iter([Ok(pdf.into())]);
            let incoming = accepted.begin_upload().await?;
            let file = incoming
                .receive(UploadName::Path("late.pdf"), None, AllowedTypes::Any, bytes)
                .await?;
            accepted.publish(file, None, "Slow upload").await
        })
        .await?;
    assert_eq!(
        published.document_id.context("document")?.into_uuid(),
        doc_id
    );
    assert!(issuer.reserve_upload(&late_token).await.is_err());

    let retry = new_link().await?;
    let retry_token = upload_token(&retry)?;
    for _ in 0..5 {
        let reservation = issuer.reserve_upload(&retry_token).await?;
        let err: Result<(), _> = reservation
            .run(async {
                Err(myctx_transfers::TransferError::Invalid(
                    "invalid upload".into(),
                ))
            })
            .await;
        assert!(err.is_err());
    }
    let exhausted = replica_app(env, peer, (peer_pools, peer_keys))?
        .oneshot(Request::get(format!("/u/{}", retry_token.as_ref().expose())).body(Body::empty())?)
        .await?;
    assert_eq!(exhausted.status(), StatusCode::GONE);
    let text = axum::body::to_bytes(exhausted.into_body(), 16384).await?;
    assert!(std::str::from_utf8(&text)?.contains("Upload retry limit reached"));

    let agent: String =
        sqlx::query_scalar("SELECT agent_id FROM context.agents WHERE user_id = $1 LIMIT 1")
            .bind(owner.as_uuid())
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    let (download, _) = issuer
        .links()
        .mint_download(
            myctx_types::VersionUuid::from_non_nil(id)?,
            DbRole::parse(&env.alice_space)?,
            &alice_with(
                env,
                EffectiveScopes::from_scopes([
                    AuthScope::ContextRead,
                    AuthScope::VaultRead,
                    AuthScope::VaultWrite,
                ])?
                .with_agent(Some(AgentId::try_new(agent)?)),
            ),
        )
        .await?;
    let stored = peer
        .links()
        .get_download(&download)
        .await?
        .context("download permission")?;
    assert_eq!(stored.caller.scopes().to_strings(), ["vault:read"]);
    let fetch = || {
        Request::get("/f/raw")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", download.as_ref().expose()),
            )
            .body(Body::empty())
    };
    let app = replica_app(env, &issuer, (&env.pools, &env.keys))?;
    let mut range = fetch()?;
    range
        .headers_mut()
        .insert(header::RANGE, "bytes=0-2".parse()?);
    let response = replica_app(env, peer, (peer_pools, peer_keys))?
        .oneshot(range)
        .await?;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        &axum::body::to_bytes(response.into_body(), 3).await?[..],
        b"%PD"
    );
    assert_eq!(
        app.clone().oneshot(fetch()?).await?.status(),
        StatusCode::OK
    );
    peer_pools.close().await;
    assert_eq!(
        replica_app(env, peer, (peer_pools, peer_keys))?
            .oneshot(upload()?)
            .await?
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    sqlx::query("UPDATE context.users SET enabled=false WHERE id=$1")
        .bind(owner.as_uuid())
        .execute(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(app.oneshot(fetch()?).await?.status(), StatusCode::NOT_FOUND);
    Ok(())
}
