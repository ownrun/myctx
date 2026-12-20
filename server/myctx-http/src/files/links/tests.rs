use std::sync::Arc;

use anyhow::Context as _;
use axum::body::Body;
use axum::extract::{FromRequest, Multipart};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use bytes::Bytes;
use myctx_blobs::BlobStore;
use myctx_core::error::AppError;
use myctx_core::types::{UploadState, UploadTarget};
use myctx_core::validated::{UploadFilename, UserId};
use myctx_files::StagedUpload;
use myctx_files::test_support::local_files;
use uuid::Uuid;

use super::download::gateway_download;
use super::multipart::verify_capability_multipart_origin;
use super::page::{UploadPageRenderParams, render_upload_page};
use super::upload::{parse_and_stage_gateway_multipart, stage_raw_body_stream};
use super::*;
use crate::error::HttpError as _;
use crate::files::download::{Download, ManagedBlob};
use crate::files::form::{MAX_DESCRIPTION_BYTES, read_bounded_multipart_text_field};

async fn extract_first_field_text(
    body_value: &str,
    max_bytes: usize,
) -> anyhow::Result<Result<String, AppError>> {
    let boundary = "BOUNDARY123";
    let payload = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"description\"\r\n\r\n{body_value}\r\n--{boundary}--\r\n"
    );
    let req = Request::builder()
        .method("POST")
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(Body::from(payload))?;
    let mut mp = Multipart::from_request(req, &()).await?;
    let field = mp.next_field().await?.context("missing multipart field")?;
    Ok(read_bounded_multipart_text_field(field, "description", max_bytes, max_bytes as u64).await)
}

#[tokio::test]
async fn bounded_description_reads_empty_and_rejects_oversized() -> anyhow::Result<()> {
    // Explicitly cleared description must succeed and return empty string
    let empty = extract_first_field_text("   ", MAX_DESCRIPTION_BYTES).await??;
    assert_eq!(empty.trim(), "");

    // Normal UTF-8 description within cap succeeds
    let ok = extract_first_field_text("Passport bio page", MAX_DESCRIPTION_BYTES).await??;
    assert_eq!(ok, "Passport bio page");

    // Oversized description (> 4 KiB) is rejected before unbounded allocation
    let oversized = "a".repeat(MAX_DESCRIPTION_BYTES + 1);
    let err = extract_first_field_text(&oversized, MAX_DESCRIPTION_BYTES)
        .await?
        .err()
        .context("oversized description must fail")?;
    assert!(matches!(err, AppError::PayloadTooLarge(_)));
    Ok(())
}

#[tokio::test]
async fn upload_error_response_maps_read_only_forbidden_to_403_html() -> anyhow::Result<()> {
    let resp = upload_error_response(AppError::Forbidden(
        "You have read-only access to this document and cannot attach files.".to_string(),
    ));
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = axum::body::to_bytes(resp.into_body(), 16 * 1024).await?;
    let html = std::str::from_utf8(&body)?;
    assert!(html.contains("Access denied"));
    assert!(html.contains("read-only access"));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn busy_secret_download_keeps_one_redemption_available() -> anyhow::Result<()> {
    use myctx_core::config::DbRole;
    use myctx_core::types::ApprovedDownload;
    use myctx_core::validated::{AuthScope, EffectiveScopes};
    use tower::ServiceExt as _;

    let fixture = local_files()?;
    let caps = &fixture.state.caps;
    let grant = Uuid::now_v7();
    let (token, _) = caps.mint_download(
        Uuid::now_v7(),
        UserId::from_non_nil(Uuid::now_v7())?,
        DbRole::parse("alice")?,
        "test".into(),
        EffectiveScopes::from_scopes([AuthScope::VaultRead])?,
        Some(ApprovedDownload {
            grant,
            client: "test-client".to_string().into(),
        }),
    )?;
    let held = fixture.state.transfers.acquire().await?;
    let app = router(fixture.state.clone());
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
    let approval = caps
        .take_secret_download(&token)
        .and_then(|cap| cap.approval)
        .context("busy POST consumed the URL")?;
    assert_eq!(approval.grant, grant);
    assert!(!caps.has_secret_download(&token));
    assert!(caps.take_secret_download(&token).is_none());
    Ok(())
}

#[tokio::test]
async fn put_upload_raw_enforces_origin_headers_and_token_checks() -> anyhow::Result<()> {
    use axum::http::Method;
    use myctx_core::config::DbRole;
    use myctx_core::types::MintUploadRequest;
    use tower::ServiceExt as _;

    let fixture = local_files()?;
    let app = router(fixture.state.clone());
    let caps = &fixture.state.caps;
    let blobs = &fixture.blobs;
    let (tok, _) = caps.mint_upload(MintUploadRequest {
        document_id: Uuid::now_v7(),
        document_title: "Passport".to_string(),
        space: "alice".to_string(),
        user_id: UserId::from_non_nil(Uuid::now_v7())?,
        db_role: DbRole::parse("alice")?,
        actor: "claude-mcp".to_string(),
        scopes: myctx_core::validated::EffectiveScopes::from_scopes([
            myctx_core::validated::AuthScope::VaultRead,
            myctx_core::validated::AuthScope::VaultWrite,
        ])?,
        description: "Scan".to_string(),
        target: UploadTarget::AttachNew,
        reason: "Upload".to_string(),
    })?;

    // 1. Any Origin header -> 403 Forbidden, zero CORS headers, token stays Idle
    let resp_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/u/{tok}/raw"))
                .header(header::ORIGIN, "https://ctx.example.com")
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
        caps.get_upload(&tok).context("upload cap missing")?.state,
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
        caps.get_upload(&tok).context("upload cap missing")?.state,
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
                .header("x-description", "a".repeat(MAX_DESCRIPTION_BYTES + 1))
                .body(Body::from("hello"))?,
        )
        .await?;
    assert_eq!(resp_desc.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Even a control character beyond the limit must fail before acquiring the link.
    let invalid = format!(
        "{}\tmore",
        "a".repeat(myctx_core::validated::ShortDescription::MAX_CHARS)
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
    tokio::time::pause();
    let held = fixture.state.transfers.acquire().await?;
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
        caps.get_upload(&tok).context("cap missing")?.state,
        UploadState::Idle { failed_attempts: 0 }
    );
    drop(held);
    tokio::time::resume();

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

    assert!(blobs.list_all_local().await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn stage_raw_body_stream_rejects_empty_and_oversized_and_streams_blob() -> anyhow::Result<()>
{
    use myctx_blobs::LocalFsBlobStore;
    use myctx_blobs::test_helpers::TestTempDir;

    let root = TestTempDir::uncreated("rawstream-test");
    let local_blobs = Arc::new(LocalFsBlobStore::open(root.path().to_path_buf())?);
    let blobs: Arc<dyn BlobStore> = local_blobs.clone();

    // 1. 0-byte body -> 400 BadRequest
    let err_empty = stage_raw_body_stream(blobs.as_ref(), Body::empty(), "empty", None, 0, 1024)
        .await
        .err()
        .context("empty body must fail")?;
    assert!(matches!(err_empty, AppError::BadRequest(_)));

    // 2. Oversized body -> 413 PayloadTooLarge and zero blobs written
    let err_big = stage_raw_body_stream(
        blobs.as_ref(),
        Body::from(vec![b'A'; 2048]),
        "big",
        None,
        0,
        1024,
    )
    .await
    .err()
    .context("oversized body must fail")?;
    assert!(matches!(err_big, AppError::PayloadTooLarge(_)));
    assert!(local_blobs.list_all_local().await?.is_empty());

    // 3. Valid PDF with curl default Content-Type -> upgrades MIME to application/pdf & stores blob
    let pdf_bytes = b"%PDF-1.7\nraw put stream payload".to_vec();
    let too_long = "x".repeat(myctx_core::validated::UploadFilename::MAX_CHARS);
    assert!(matches!(
        stage_raw_body_stream(
            blobs.as_ref(),
            Body::from(pdf_bytes.clone()),
            &too_long,
            None,
            0,
            4096
        )
        .await,
        Err(AppError::Validation(_))
    ));
    assert!(local_blobs.list_all_local().await?.is_empty());
    let (filename, mime, staged) = stage_raw_body_stream(
        blobs.as_ref(),
        Body::from(pdf_bytes.clone()),
        "scan",
        Some("application/x-www-form-urlencoded"),
        0,
        4096,
    )
    .await?;
    assert_eq!(filename, "scan.pdf");
    assert_eq!(mime, "application/pdf");
    match staged {
        StagedUpload::Blob {
            blob_ref,
            size_bytes,
            ..
        } => {
            assert_eq!(size_bytes, pdf_bytes.len() as u64);
            assert!(blobs.stat(&blob_ref).await?.is_some());
        }
        StagedUpload::Inline { .. } => {
            anyhow::bail!("expected Blob storage when inline_threshold=0")
        }
    }

    // 4. Inline threshold active -> keeps small text payload inline
    let (_, mime_txt, staged_inline) = stage_raw_body_stream(
        blobs.as_ref(),
        Body::from("hello raw inline"),
        "hello.txt",
        Some("text/plain"),
        1024,
        4096,
    )
    .await?;
    assert_eq!(mime_txt, "text/plain");
    assert!(matches!(
        staged_inline,
        StagedUpload::Inline { size_bytes: 16, .. }
    ));

    Ok(())
}

#[tokio::test]
async fn raw_put_oversized_and_broken_stream_return_413_400_with_zero_orphan_blobs()
-> anyhow::Result<()> {
    use axum::http::Method;
    use myctx_blobs::LocalFsBlobStore;
    use myctx_blobs::test_helpers::TestTempDir;
    use tower::ServiceExt as _;

    let root = TestTempDir::uncreated("rawlimit-test");
    let local_blobs = Arc::new(LocalFsBlobStore::open(root.path().to_path_buf())?);
    let blobs: Arc<dyn BlobStore> = local_blobs.clone();
    let max_blob_bytes: u64 = 1024;

    let handler = move |body: Body| {
        let blobs = blobs.clone();
        async move {
            match stage_raw_body_stream(blobs.as_ref(), body, "sample", None, 0, max_blob_bytes)
                .await
            {
                Ok(_) => StatusCode::CREATED.into_response(),
                Err(err) => err.into_response(),
            }
        }
    };
    let app = Router::new().route("/u/{tok}/raw", put(handler));

    // 1. max_blob_bytes + 1 streamed in multiple chunks -> 413 Payload Too Large, zero blobs
    let over_by_one_chunks = futures_util::stream::iter(vec![
        Ok::<Bytes, std::io::Error>(Bytes::from(vec![b'a'; 512])),
        Ok(Bytes::from(vec![b'b'; 512])),
        Ok(Bytes::from(vec![b'c'; 1])),
    ]);
    let resp_plus_one = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/u/test-tok/raw")
                .body(Body::from_stream(over_by_one_chunks))?,
        )
        .await?;
    assert_eq!(resp_plus_one.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(local_blobs.list_all_local().await?.is_empty());

    // 2. A single oversized chunk must also fail before storing any bytes.
    let huge_chunk = vec![b'y'; 2 * max_blob_bytes as usize];
    let resp_huge = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/u/test-tok/raw")
                .body(Body::from(huge_chunk))?,
        )
        .await?;
    assert_eq!(resp_huge.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(local_blobs.list_all_local().await?.is_empty());

    // 3. Mid-stream network error after first chunk -> 400 Bad Request, zero partial orphan blobs
    let broken_chunks = futures_util::stream::iter(vec![
        Ok::<Bytes, std::io::Error>(Bytes::from(vec![b'p'; 256])),
        Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "connection reset by peer",
        )),
    ]);
    let resp_broken = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/u/test-tok/raw")
                .body(Body::from_stream(broken_chunks))?,
        )
        .await?;
    assert_eq!(resp_broken.status(), StatusCode::BAD_REQUEST);
    assert!(local_blobs.list_all_local().await?.is_empty());

    // Exactly the configured limit remains valid even when the last byte
    // arrives in a separate chunk.
    let exact = futures_util::stream::iter([
        Ok::<_, std::io::Error>(Bytes::from(vec![b'x'; max_blob_bytes as usize - 1])),
        Ok(Bytes::from_static(b"y")),
    ]);
    let resp = app
        .oneshot(Request::put("/u/test-tok/raw").body(Body::from_stream(exact))?)
        .await?;
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert_eq!(local_blobs.list_all_local().await?.len(), 1);

    Ok(())
}

#[tokio::test]
async fn managed_blob_head_ignores_range_with_zero_s3_calls_and_handles_zero_byte_suffix()
-> anyhow::Result<()> {
    use age::secrecy::ExposeSecret as _;
    use myctx_blobs::crypto::{GenKekEnvelope, encrypt_gen_kek_envelope};
    use myctx_blobs::mock_s3::MockS3Server;
    use myctx_blobs::s3_store::S3BlobStore;
    use myctx_core::config::{
        DEFAULT_S3_CONNECT_TIMEOUT_SECS, DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
        DEFAULT_S3_PROVIDER_MAX_PART_BYTES, DEFAULT_S3_REQUEST_TIMEOUT_SECS, EncryptionMode,
        FilesConfig, GenerationConfig, RecipientPolicy, S3Credentials, S3SseMode, S3StoreConfig,
        StoreEncryptionConfig,
    };
    use myctx_core::validated::{AgeRecipient, S3Bucket, S3Prefix, S3Region, StoreId, StoreName};
    use secrecy::SecretString;

    let mock = MockS3Server::start("head-test").await?;
    let pq_id = age::pq::Identity::generate();
    let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
    let store_id = StoreId::now_v7();
    let (env, _kek, commitment) = GenKekEnvelope::generate(store_id, 1)?;
    let env_ct = encrypt_gen_kek_envelope(
        &env,
        std::slice::from_ref(&recipient),
        RecipientPolicy::PqRequired,
    )?;
    mock.put_raw_object("keys/gen-1.age", env_ct);

    let store_cfg = S3StoreConfig {
        endpoint: mock.endpoint(),
        region: S3Region::try_new("auto")?,
        bucket: S3Bucket::try_new("head-test")?,
        prefix: S3Prefix::try_new("")?,
        path_style: true,
        allow_insecure_http: true,
        upload_cutoff_bytes: None,
        chunks_per_part: None,
        provider_max_part_bytes: DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
        provider_max_object_bytes: DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
        sse: S3SseMode::None,
        request_timeout_secs: DEFAULT_S3_REQUEST_TIMEOUT_SECS,
        connect_timeout_secs: DEFAULT_S3_CONNECT_TIMEOUT_SECS,
        encryption: StoreEncryptionConfig {
            mode: EncryptionMode::Encrypted,
            store_id: Some(store_id),
            recipient_policy: RecipientPolicy::PqRequired,
            active_gen: Some(1),
            min_next_gen: Some(2),
            generations: vec![GenerationConfig { id: 1, commitment }],
            recipients: vec![recipient],
        },
    };
    let creds = S3Credentials {
        access_key_id: SecretString::from("AKIA_HEAD".to_string()),
        access_key_id_path: None,
        secret_access_key: SecretString::from("SECRET_HEAD".to_string()),
        secret_access_key_path: None,
        session_token: None,
        session_token_path: None,
    };
    let s3 = Arc::new(
        S3BlobStore::open(
            StoreName::try_new("myb2")?,
            store_cfg,
            &FilesConfig::default(),
            &creds,
            &SecretString::from(pq_id.to_string().expose_secret().to_string()),
        )
        .await?,
    );
    let blobs: Arc<dyn BlobStore> = s3;
    let fixture = local_files()?;
    let transfers = &fixture.state.transfers;

    // Put non-empty PDF blob
    let payload = b"%PDF-1.7 test document bytes".to_vec();
    let put = blobs
        .put(Box::pin(std::io::Cursor::new(payload.clone())), 4096)
        .await?;

    // 1. Ranged HEAD with persisted external_size_bytes -> 200 OK (NOT 206!), full Content-Length,
    //    NO Content-Range, and ZERO S3 calls!
    mock.reset_request_count();
    let mut range_headers = HeaderMap::new();
    range_headers.insert(header::RANGE, HeaderValue::from_static("bytes=0-3"));
    let blob = ManagedBlob::new(
        blobs.as_ref(),
        &put.blob_ref,
        Some(put.size_bytes.try_into()?),
        &put.sha256_hex,
    );
    let request = blob.request(transfers, &range_headers, true, false).await?;
    let head_resp = gateway_download(
        blob,
        request,
        "doc.pdf",
        "application/pdf",
        true,
        Uuid::now_v7(),
        "alice",
    )
    .await;
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert_eq!(mock.request_count(), 0);
    assert_eq!(
        head_resp.headers().get(header::CONTENT_LENGTH),
        Some(&HeaderValue::from_str(&payload.len().to_string())?)
    );
    assert!(head_resp.headers().get(header::CONTENT_RANGE).is_none());
    assert_eq!(
        head_resp.headers().get(header::ACCEPT_RANGES),
        Some(&HeaderValue::from_static("bytes"))
    );

    // 2. Ranged GET -> 206 Partial Content with exact slice
    let get_range_resp = gateway_download(
        ManagedBlob::new(
            blobs.as_ref(),
            &put.blob_ref,
            Some(put.size_bytes.try_into()?),
            &put.sha256_hex,
        ),
        Download::get(transfers, &range_headers, false).await?,
        "doc.pdf",
        "application/pdf",
        true,
        Uuid::now_v7(),
        "alice",
    )
    .await;
    assert_eq!(get_range_resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        get_range_resp.headers().get(header::CONTENT_RANGE),
        Some(&HeaderValue::from_str(&format!(
            "bytes 0-3/{}",
            payload.len()
        ))?)
    );
    let range_body = axum::body::to_bytes(get_range_resp.into_body(), 1024).await?;
    assert_eq!(&range_body[..], b"%PDF");

    // Sniffing a leading range should cost exactly the same number of store
    // requests as serving it directly, even with encrypted object framing.
    range_headers.insert(header::RANGE, HeaderValue::from_static("bytes=0-17"));
    let mut requests = Vec::new();
    for sniff in [false, true] {
        mock.reset_request_count();
        let blob = ManagedBlob::new(
            blobs.as_ref(),
            &put.blob_ref,
            Some(put.size_bytes.try_into()?),
            &put.sha256_hex,
        );
        let response = blob
            .serve(
                Download::get(transfers, &range_headers, sniff).await?,
                |_, _, prefix| assert_eq!(prefix, sniff.then_some(&payload[..16])),
            )
            .await?
            .context("missing blob")?;
        let bytes = axum::body::to_bytes(response.into_body(), 1024).await?;
        assert_eq!(bytes.as_ref(), &payload[..18]);
        requests.push(mock.request_count());
    }
    assert!(requests[0] > 0);
    assert_eq!(
        requests[0], requests[1],
        "leading bytes should be fetched only once"
    );

    // 3. 0-byte blob: nonzero suffix range -> authenticated empty 200 OK; bytes=0-0 -> 416
    let empty_put = blobs
        .put(Box::pin(std::io::Cursor::new(Vec::new())), 4096)
        .await?;
    assert_eq!(empty_put.size_bytes, 0);

    let mut suffix_hdrs = HeaderMap::new();
    suffix_hdrs.insert(header::RANGE, HeaderValue::from_static("bytes=-100"));
    let resp_empty_suffix = gateway_download(
        ManagedBlob::new(
            blobs.as_ref(),
            &empty_put.blob_ref,
            Some(0),
            &empty_put.sha256_hex,
        ),
        Download::get(transfers, &suffix_hdrs, false).await?,
        "empty.bin",
        "application/octet-stream",
        false,
        Uuid::now_v7(),
        "alice",
    )
    .await;
    assert_eq!(resp_empty_suffix.status(), StatusCode::OK);
    assert_eq!(
        resp_empty_suffix.headers().get(header::CONTENT_LENGTH),
        Some(&HeaderValue::from_static("0"))
    );

    let mut zero_explicit = HeaderMap::new();
    zero_explicit.insert(header::RANGE, HeaderValue::from_static("bytes=0-0"));
    let resp_416 = gateway_download(
        ManagedBlob::new(
            blobs.as_ref(),
            &empty_put.blob_ref,
            Some(0),
            &empty_put.sha256_hex,
        ),
        Download::get(transfers, &zero_explicit, false).await?,
        "empty.bin",
        "application/octet-stream",
        false,
        Uuid::now_v7(),
        "alice",
    )
    .await;
    assert_eq!(resp_416.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        resp_416.headers().get(header::CONTENT_RANGE),
        Some(&HeaderValue::from_static("bytes */0"))
    );
    Ok(())
}

#[test]
fn capability_multipart_origin_allows_cli_and_same_origin_and_blocks_foreign() {
    let base = "https://ctx.example.com";

    // CLI without Origin or Sec-Fetch-Site -> allowed
    assert!(verify_capability_multipart_origin(&HeaderMap::new(), base));

    // Same-origin browser Origin -> allowed
    let mut same = HeaderMap::new();
    same.insert(header::ORIGIN, HeaderValue::from_static(base));
    assert!(verify_capability_multipart_origin(&same, base));

    // Foreign browser Origin -> blocked
    let mut foreign = HeaderMap::new();
    foreign.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://evil.test"),
    );
    assert!(!verify_capability_multipart_origin(&foreign, base));

    // Origin: null -> blocked
    let mut null_orig = HeaderMap::new();
    null_orig.insert(header::ORIGIN, HeaderValue::from_static("null"));
    assert!(!verify_capability_multipart_origin(&null_orig, base));

    // Cross-site Sec-Fetch-Site without Origin -> blocked
    let mut cross_sfs = HeaderMap::new();
    cross_sfs.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
    assert!(!verify_capability_multipart_origin(&cross_sfs, base));

    // Same-origin Sec-Fetch-Site without Origin -> allowed
    let mut same_sfs = HeaderMap::new();
    same_sfs.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    assert!(verify_capability_multipart_origin(&same_sfs, base));
}

#[tokio::test]
async fn cap_multipart_init_route_enforces_csrf_schema_and_reverts_cap_on_local_store()
-> anyhow::Result<()> {
    use axum::http::Method;
    use myctx_core::config::DbRole;
    use myctx_core::types::MintUploadRequest;
    use tower::ServiceExt as _;

    let fixture = local_files()?;
    let app = router(fixture.state.clone());
    let caps = &fixture.state.caps;
    let (tok, _) = caps.mint_upload(MintUploadRequest {
        document_id: Uuid::now_v7(),
        document_title: "Video".to_string(),
        space: "alice".to_string(),
        user_id: UserId::from_non_nil(Uuid::now_v7())?,
        db_role: DbRole::parse("alice")?,
        actor: "claude-mcp".to_string(),
        scopes: myctx_core::validated::EffectiveScopes::from_scopes([
            myctx_core::validated::AuthScope::VaultRead,
            myctx_core::validated::AuthScope::VaultWrite,
        ])?,
        description: "Clip".to_string(),
        target: UploadTarget::AttachNew,
        reason: "Upload".to_string(),
    })?;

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
        caps.get_upload(&tok).context("cap missing")?.state,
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
        caps.get_upload(&tok).context("cap missing")?.state,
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
        caps.get_upload(&tok).context("cap missing")?.state,
        UploadState::Idle { failed_attempts: 1 }
    );

    // 4. Same-origin browser request against unknown token -> 404 Not Found
    let resp_unknown = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/u/unknown-token/multipart/init")
                .header(header::ORIGIN, "https://ctx.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"filename":"clip.mp4","total_size_bytes":20000000}"#,
                ))?,
        )
        .await?;
    assert_eq!(resp_unknown.status(), StatusCode::NOT_FOUND);

    Ok(())
}

#[tokio::test]
async fn gateway_multipart_checks_framing_and_final_filename() -> anyhow::Result<()> {
    use axum::http::Method;
    use tower::ServiceExt as _;

    let fixture = local_files()?;
    let blobs: Arc<dyn BlobStore> = fixture.blobs.clone();
    let max_bytes: u64 = 128;

    let app = Router::new().route(
        "/upload",
        post({
            let blobs = blobs.clone();
            move |multipart: Multipart| {
                let blobs = blobs.clone();
                async move {
                    match parse_and_stage_gateway_multipart(
                        blobs.as_ref(),
                        None,
                        multipart,
                        Default::default(),
                        max_bytes,
                        0,
                    )
                    .await
                    {
                        Ok(file) => file.filename.into_response(),
                        Err(err) => upload_error_response(err),
                    }
                }
            }
        })
        .layer(DefaultBodyLimit::max(512)),
    );

    let boundary = "----lc-gw-limit";
    let ct = format!("multipart/form-data; boundary={boundary}");

    for (filename, status) in [
        (None, StatusCode::OK),
        (Some(String::new()), StatusCode::OK),
        (
            Some("a".repeat(UploadFilename::MAX_CHARS)),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some("a".repeat(UploadFilename::MAX_CHARS + 1)),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let param = filename
            .map(|name| format!("; filename=\"{name}\""))
            .unwrap_or_default();
        let body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"{param}\r\n\r\n%PDF-1.4\n%%EOF\r\n--{boundary}--\r\n"
        );
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/upload")
                    .header(header::CONTENT_TYPE, &ct)
                    .body(Body::from(body))?,
            )
            .await?;
        assert_eq!(resp.status(), status, "{param}");
        if status.is_success() {
            assert_eq!(
                axum::body::to_bytes(resp.into_body(), 128).await?,
                "upload.pdf"
            );
        }
    }

    // 1. Oversized multipart framing/preamble triggers `LengthLimitError` inside
    //    `multipart.next_field()` and MUST map to 413 Payload Too Large (not 400).
    let oversized_preamble = format!(
        "{}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.pdf\"\r\n\r\n%PDF-1.4\n%%EOF\r\n--{boundary}--\r\n",
        "x".repeat(512),
    );
    let resp_413 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/upload")
                .header(header::CONTENT_TYPE, &ct)
                .body(Body::from(oversized_preamble))?,
        )
        .await?;
    assert_eq!(resp_413.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 2. Malformed multipart stream within the body limit maps to 400 Bad Request.
    let malformed = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"");
    let resp_400 = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/upload")
                .header(header::CONTENT_TYPE, &ct)
                .body(Body::from(malformed))?,
        )
        .await?;
    assert_eq!(resp_400.status(), StatusCode::BAD_REQUEST);

    Ok(())
}

#[test]
fn render_upload_page_interpolates_all_placeholders_without_leftovers() {
    let html = render_upload_page(&UploadPageRenderParams {
        remaining_mins: 15,
        max_label: "25 MiB",
        format_hint: "PDF, JPEG, PNG, GIF, WebP, HEIC",
        replace_notice: "",
        escaped_tok: "tok123",
        accept_attr: r#" accept="application/pdf,image/*""#,
        script_nonce: "nonceXYZ",
        max_bytes: 26_214_400,
        multipart_enabled: true,
        upload_cutoff_bytes: 5_242_880,
    });
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.ends_with("</html>"));
    assert!(!html.contains("{{"));
    assert!(!html.contains("}}"));
    assert!(html.contains(r#"action="/u/tok123""#));
    assert!(html.contains(r#"<script nonce="nonceXYZ">"#));
    assert!(html.contains(&format!(
        r#"maxlength="{}""#,
        myctx_core::validated::ShortDescription::MAX_CHARS
    )));
    assert!(html.contains("var maxBytes = 26214400;"));
    assert!(html.contains("var multipartEnabled = true;"));
    assert!(html.contains("var uploadCutoffBytes = 5242880;"));
}
