use std::time::{Duration, Instant};

use anyhow::Result;
use bytes::Bytes;
use futures_util::StreamExt as _;
use http::{HeaderMap, HeaderValue, StatusCode};
use myctx_config::{
    DEFAULT_S3_CONNECT_TIMEOUT_SECS, DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
    DEFAULT_S3_PROVIDER_MAX_PART_BYTES, DEFAULT_S3_REQUEST_TIMEOUT_SECS, EncryptionMode,
    RecipientPolicy, S3Credentials, S3SseMode, S3StoreConfig, StoreEncryptionConfig,
};
use myctx_types::validated::{AgeRecipient, S3Bucket, S3Prefix, S3Region, StoreId};
use secrecy::SecretString;
use tokio::io::AsyncReadExt as _;
use tokio::net::TcpListener;

use super::client::{build_request_url_and_host_for_test, parse_last_modified};
use super::types::{
    MAX_STREAM_DOWNLOAD_TIMEOUT, MIN_STREAM_DOWNLOAD_TIMEOUT, compute_stream_download_timeout,
};
use super::xml::{
    build_complete_multipart_xml, build_delete_objects_xml, parse_delete_objects_xml,
    parse_list_objects_v2_xml, try_parse_s3_xml_error,
};
use super::*;

#[test]
fn url_builder_handles_path_style_and_virtual_host_and_rfc3986_encoding() -> Result<()> {
    let pq_id = age::pq::Identity::generate();
    let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
    let base_cfg = S3StoreConfig {
        endpoint: "https://s3.us-east-1.amazonaws.com".parse()?,
        region: S3Region::try_new("us-east-1")?,
        bucket: S3Bucket::try_new("my-vault-bucket")?,
        prefix: S3Prefix::try_new("prod")?,
        path_style: true,
        allow_insecure_http: false,
        upload_cutoff_bytes: None,
        chunks_per_part: None,
        provider_max_part_bytes: DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
        provider_max_object_bytes: DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
        sse: S3SseMode::None,
        request_timeout_secs: DEFAULT_S3_REQUEST_TIMEOUT_SECS,
        connect_timeout_secs: DEFAULT_S3_CONNECT_TIMEOUT_SECS,
        encryption: StoreEncryptionConfig {
            mode: EncryptionMode::Encrypted,
            store_id: Some(StoreId::now_v7()),
            recipient_policy: RecipientPolicy::PqRequired,
            active_gen: Some(1),
            min_next_gen: Some(2),
            generations: Vec::new(),
            recipients: vec![recipient],
        },
    };
    let creds = S3Credentials {
        access_key_id: SecretString::from("AKIA".to_string()),
        access_key_id_path: None,
        secret_access_key: SecretString::from("SECRET".to_string()),
        secret_access_key_path: None,
        session_token: None,
        session_token_path: None,
    };

    let path_client = S3Client::new(&base_cfg, &creds)?;
    let (url, host) = build_request_url_and_host_for_test(
        &path_client,
        Some("prod/blobs/aa/bb/id"),
        &[("continuation-token", "a/b+c=d"), ("list-type", "2")],
    )?;
    assert_eq!(host, "s3.us-east-1.amazonaws.com");
    assert_eq!(
        url,
        "https://s3.us-east-1.amazonaws.com/my-vault-bucket/prod/blobs/aa/bb/id?continuation-token=a%2Fb%2Bc%3Dd&list-type=2"
    );

    let mut vhost_cfg = base_cfg;
    vhost_cfg.path_style = false;
    let vhost_client = S3Client::new(&vhost_cfg, &creds)?;
    let (vurl, vhost) =
        build_request_url_and_host_for_test(&vhost_client, Some("prod/keys/gen-1.age"), &[])?;
    assert_eq!(vhost, "my-vault-bucket.s3.us-east-1.amazonaws.com");
    assert_eq!(
        vurl,
        "https://my-vault-bucket.s3.us-east-1.amazonaws.com/prod/keys/gen-1.age"
    );
    Ok(())
}

#[test]
fn normalize_etag_rejects_weak_etags_and_list_v2_fails_closed_on_bad_xml() {
    assert!(normalize_etag("W/\"abc123\"").is_err());
    assert!(normalize_etag("w/\"abc123\"").is_err());
    assert_eq!(
        normalize_etag("\"abc123\"").ok().as_deref(),
        Some("\"abc123\"")
    );

    // Missing <LastModified> must fail closed (never UNIX_EPOCH)
    let missing_lm = r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>k1</Key><Size>10</Size></Contents></ListBucketResult>"#;
    assert!(parse_list_objects_v2_xml(missing_lm).is_err());

    // Unparseable <LastModified> must fail closed
    let bad_lm = r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>k1</Key><Size>10</Size><LastModified>not-a-date</LastModified></Contents></ListBucketResult>"#;
    assert!(parse_list_objects_v2_xml(bad_lm).is_err());

    // IsTruncated=true without NextContinuationToken must fail closed
    let missing_tok = r#"<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>k1</Key><Size>10</Size><LastModified>2026-12-15T00:00:00Z</LastModified></Contents></ListBucketResult>"#;
    assert!(parse_list_objects_v2_xml(missing_tok).is_err());
}

#[test]
fn xml_serde_handles_error_root_interleaved_delete_result_and_httpdate() -> Result<()> {
    // Only top-level <Error> matches try_parse_s3_xml_error (not CompleteMultipartUploadResult)
    let ok_complete = r#"<?xml version="1.0" encoding="UTF-8"?><CompleteMultipartUploadResult><ETag>"abc"</ETag></CompleteMultipartUploadResult>"#;
    assert!(try_parse_s3_xml_error(ok_complete, StatusCode::OK, None).is_none());

    let err_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Error xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Code>InternalError</Code><Message>try again</Message></Error>"#;
    let parsed_err = try_parse_s3_xml_error(err_xml, StatusCode::OK, None);
    assert!(matches!(
        parsed_err,
        Some(S3Error::HttpStatus { status: 200, ref code, ref message, .. })
            if code == "InternalError" && message == "try again"
    ));

    // Interleaved <Deleted> and <Error> in <DeleteResult> (requires overlapped-lists)
    let interleaved = r#"<DeleteResult><Deleted><Key>a&amp;1</Key></Deleted><Error><Key>b</Key><Code>AccessDenied</Code><Message>denied</Message></Error><Deleted><Key>c</Key></Deleted></DeleteResult>"#;
    let del = parse_delete_objects_xml(interleaved)?;
    assert_eq!(del.deleted, vec!["a&1".to_string(), "c".to_string()]);
    assert_eq!(del.errors.len(), 1);
    assert_eq!(del.errors[0].key, "b");
    assert_eq!(del.errors[0].code, "AccessDenied");

    // XML encoders escape entities cleanly
    let cmp_xml = build_complete_multipart_xml(&[CompletedPart {
        part_number: 1,
        etag: "\"etag\"".to_string(),
    }])?;
    assert_eq!(
        std::str::from_utf8(&cmp_xml)?,
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"etag\"</ETag></Part></CompleteMultipartUpload>"
    );
    let del_req = build_delete_objects_xml(&["a&b".to_string()])?;
    assert_eq!(
        std::str::from_utf8(&del_req)?,
        "<Delete><Quiet>false</Quiet><Object><Key>a&amp;b</Key></Object></Delete>"
    );

    // parse_last_modified supports all RFC 9110 HTTP-date formats via httpdate
    [
        "Sun, 06 Nov 1994 08:49:37 GMT",
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
    ]
    .into_iter()
    .try_for_each(|date_str| {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::LAST_MODIFIED,
            HeaderValue::from_str(date_str)?,
        );
        assert!(
            parse_last_modified(&headers).is_some(),
            "failed on {date_str}"
        );
        anyhow::Ok(())
    })?;
    Ok(())
}

#[tokio::test]
async fn conditional_put_object_does_not_retry_on_ambiguous_500() -> Result<()> {
    let mock = crate::mock_s3::MockS3Server::start("cond-no-retry").await?;
    let pq_id = age::pq::Identity::generate();
    let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
    let cfg = S3StoreConfig {
        endpoint: mock.endpoint().parse()?,
        region: S3Region::try_new("us-east-1")?,
        bucket: S3Bucket::try_new(mock.bucket())?,
        prefix: S3Prefix::try_new("prod")?,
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
            store_id: Some(StoreId::now_v7()),
            recipient_policy: RecipientPolicy::PqRequired,
            active_gen: Some(1),
            min_next_gen: Some(2),
            generations: Vec::new(),
            recipients: vec![recipient],
        },
    };
    let creds = S3Credentials {
        access_key_id: SecretString::from("AKIA".to_string()),
        access_key_id_path: None,
        secret_access_key: SecretString::from("SECRET".to_string()),
        secret_access_key_path: None,
        session_token: None,
        session_token_path: None,
    };
    let client = S3Client::new(&cfg, &creds)?;

    mock.reset_request_count();
    mock.inject_next_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "InternalError",
        "ambiguous",
    );
    let Err(err) = client
        .put_object(
            "prod/keys/gen-1.age",
            Bytes::from_static(b"envelope"),
            None,
            PutCondition::IfNoneMatchStar,
        )
        .await
    else {
        anyhow::bail!("conditional PutObject must not retry on ambiguous 500");
    };
    assert!(matches!(err, S3Error::HttpStatus { status: 500, .. }));
    assert_eq!(
        mock.request_count(),
        1,
        "conditional PutObject must issue strictly 1 attempt on ambiguous 500 (zero retries)"
    );
    Ok(())
}

fn test_s3_config_and_creds(
    endpoint: String,
    bucket: &str,
    request_timeout_secs: u64,
) -> Result<(S3StoreConfig, S3Credentials)> {
    let pq_id = age::pq::Identity::generate();
    let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
    let cfg = S3StoreConfig {
        endpoint: endpoint.parse()?,
        region: S3Region::try_new("us-east-1")?,
        bucket: S3Bucket::try_new(bucket)?,
        prefix: S3Prefix::try_new("prod")?,
        path_style: true,
        allow_insecure_http: true,
        upload_cutoff_bytes: None,
        chunks_per_part: None,
        provider_max_part_bytes: DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
        provider_max_object_bytes: DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
        sse: S3SseMode::None,
        request_timeout_secs,
        connect_timeout_secs: DEFAULT_S3_CONNECT_TIMEOUT_SECS,
        encryption: StoreEncryptionConfig {
            mode: EncryptionMode::Encrypted,
            store_id: Some(StoreId::now_v7()),
            recipient_policy: RecipientPolicy::PqRequired,
            active_gen: Some(1),
            min_next_gen: Some(2),
            generations: Vec::new(),
            recipients: vec![recipient],
        },
    };
    let creds = S3Credentials {
        access_key_id: SecretString::from("AKIA".to_string()),
        access_key_id_path: None,
        secret_access_key: SecretString::from("SECRET".to_string()),
        secret_access_key_path: None,
        session_token: None,
        session_token_path: None,
    };
    Ok((cfg, creds))
}

#[test]
fn compute_stream_download_timeout_scales_with_size_and_clamps() {
    assert_eq!(
        compute_stream_download_timeout(Duration::from_secs(120), None),
        MIN_STREAM_DOWNLOAD_TIMEOUT
    );
    assert_eq!(
        compute_stream_download_timeout(Duration::from_secs(600), None),
        Duration::from_secs(600)
    );
    assert_eq!(
        compute_stream_download_timeout(Duration::from_secs(120), Some(50 * 1024 * 1024)),
        Duration::from_secs(360 + 800)
    );
    assert_eq!(
        compute_stream_download_timeout(Duration::from_secs(120), Some(10 * 1024 * 1024 * 1024)),
        MAX_STREAM_DOWNLOAD_TIMEOUT
    );
}

#[tokio::test]
async fn streaming_upload_part_times_out_on_stalled_body_write() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let accept_task = tokio::spawn(async move {
        if let Ok((_sock, _peer)) = listener.accept().await {
            // Keep the TCP connection open without reading or responding.
            std::future::pending::<()>().await;
        }
    });

    let (cfg, creds) = test_s3_config_and_creds(format!("http://{addr}"), "test-bucket", 10)?;
    let client = S3Client::new(&cfg, &creds)?;
    assert_eq!(client.streaming_upload_timeout(), Duration::from_secs(360));
    let client = client.with_streaming_upload_timeout(Duration::from_millis(150));

    // Yield one initial chunk and then stall indefinitely so reqwest's response read_timeout
    // is never armed and only the streaming upload total timeout can abort the request.
    let stalled_stream = futures_util::stream::once(async {
        Ok::<Bytes, std::io::Error>(Bytes::from_static(b"partial-chunk"))
    })
    .chain(futures_util::stream::pending());
    let body = reqwest::Body::wrap_stream(stalled_stream);

    let started = Instant::now();
    let Err(err) = client
        .upload_part_stream("prod/blobs/part", "upload-1", 1, 1024 * 1024, body)
        .await
    else {
        anyhow::bail!("stalled upload_part_stream must time out");
    };
    let elapsed = started.elapsed();
    assert!(
        matches!(err, S3Error::Transport(ref req_err) if req_err.is_timeout()),
        "expected reqwest timeout error, got: {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "stalled upload took too long to time out: {elapsed:?}"
    );

    accept_task.abort();
    Ok(())
}

#[tokio::test]
async fn get_object_slow_drip_bounds_async_read_into_bytes_and_error_body() -> Result<()> {
    use axum::Router;
    use axum::body::Body;
    use axum::response::Response;
    use axum::routing::get;

    fn trickle_body() -> Body {
        let stream = futures_util::stream::unfold(0usize, |n| async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            Some((Ok::<Bytes, std::io::Error>(Bytes::from_static(b"x")), n + 1))
        });
        Body::from_stream(stream)
    }

    let app = Router::new()
        .route(
            "/test-bucket/slow-stream",
            get(|| async {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(trickle_body())
                    .unwrap_or_else(|_| Response::new(Body::empty()))
            }),
        )
        .route(
            "/test-bucket/slow-bytes",
            get(|| async {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(trickle_body())
                    .unwrap_or_else(|_| Response::new(Body::empty()))
            }),
        )
        .route(
            "/test-bucket/slow-error",
            get(|| async {
                Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(trickle_body())
                    .unwrap_or_else(|_| Response::new(Body::empty()))
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_task = tokio::spawn(async move { axum::serve(listener, app).await });

    // 1s request_timeout > 30ms chunk interval, so reqwest per-chunk read_timeout never fires.
    let (cfg, creds) = test_s3_config_and_creds(format!("http://{addr}"), "test-bucket", 1)?;
    let client = S3Client::new(&cfg, &creds)?;

    // 1. Slow-drip streaming download terminates with TimedOut at the configured stream deadline.
    let out = client
        .get_object("slow-stream", None, None)
        .await?
        .with_stream_deadline(Duration::from_millis(150));
    let mut reader = out.into_async_read();
    let mut buf = Vec::new();
    let started = Instant::now();
    let Err(io_err) = reader.read_to_end(&mut buf).await else {
        anyhow::bail!("slow-drip into_async_read must fail with TimedOut");
    };
    assert_eq!(io_err.kind(), std::io::ErrorKind::TimedOut);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "slow-drip stream exceeded expected deadline: {:?}",
        started.elapsed()
    );

    // 2. Slow-drip into_bytes_bounded terminates at request_timeout (1s) despite 30ms chunks.
    let out_bytes = client.get_object("slow-bytes", None, None).await?;
    let started = Instant::now();
    let Err(bytes_err) = out_bytes.into_bytes_bounded(64 * 1024).await else {
        anyhow::bail!("slow-drip into_bytes_bounded must time out");
    };
    assert!(
        matches!(bytes_err, S3Error::Protocol(ref msg) if msg.contains("timed out")),
        "expected protocol timeout error, got: {bytes_err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "slow-drip into_bytes_bounded took too long: {:?}",
        started.elapsed()
    );

    // 3. Slow-drip error body terminates cleanly at request_timeout (1s) instead of hanging.
    let started = Instant::now();
    let Err(err_resp) = client.get_object("slow-error", None, None).await else {
        anyhow::bail!("slow-drip 400 response must return an error");
    };
    assert!(
        matches!(err_resp, S3Error::HttpStatus { status: 400, .. }),
        "expected HttpStatus 400, got: {err_resp:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "slow-drip error body took too long: {:?}",
        started.elapsed()
    );

    server_task.abort();
    Ok(())
}
