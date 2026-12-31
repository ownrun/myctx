use std::time::Duration;

use anyhow::{Context as _, Result};
use bytes::Bytes;
use futures_util::StreamExt as _;
use http::StatusCode;
use myctx_test_stores::MockS3Server;
use myctx_types::{BlobId, S3Bucket, S3Prefix, S3Region};
use rstest::rstest;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

use super::*;
use crate::options::{S3AccessKeyId, S3Connection, S3Credentials, S3SecretAccessKey, S3SseMode};
use crate::s3::client::normalize_etag;
use crate::s3::types::{
    ContentRangeHeader, MAX_STREAM_DOWNLOAD_TIMEOUT, MIN_STREAM_DOWNLOAD_TIMEOUT,
    compute_stream_download_timeout,
};
use crate::s3::xml::{
    build_complete_multipart_xml, build_delete_objects_xml, parse_delete_objects_xml,
    parse_list_objects_v2_xml, try_parse_s3_xml_error,
};

#[test]
fn url_builder_handles_path_style_and_virtual_host_and_rfc3986_encoding() -> Result<()> {
    let (base, creds) = test_s3_connection_and_creds(
        "https://s3.us-east-1.amazonaws.com".to_string(),
        "my-vault-bucket",
        120,
    )?;

    let path_client = S3Client::new(&base, &creds)?;
    let (url, host) = path_client.build_request_url_and_host(
        Some("prod/blobs/aa/bb/id"),
        &[("continuation-token", "a/b+c=d"), ("list-type", "2")],
    )?;
    assert_eq!(host, "s3.us-east-1.amazonaws.com");
    assert_eq!(
        url,
        "https://s3.us-east-1.amazonaws.com/my-vault-bucket/prod/blobs/aa/bb/id?continuation-token=a%2Fb%2Bc%3Dd&list-type=2"
    );

    let vhost = S3Connection {
        path_style: false,
        ..base
    };
    let vhost_client = S3Client::new(&vhost, &creds)?;
    let (vurl, vhost) =
        vhost_client.build_request_url_and_host(Some("prod/keys/gen-1.age"), &[])?;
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

#[rstest]
#[case::without_quotes("abc", Some("\"abc\""))]
#[case::empty("", None)]
#[case::empty_in_quotes("\"\"", None)]
#[case::control_character("a\tb", None)]
fn an_etag_gets_quotes_or_is_refused(#[case] raw: &str, #[case] expected: Option<&str>) {
    assert_eq!(normalize_etag(raw).ok().as_deref(), expected);
}

#[rstest]
#[case::whole_file("bytes 0-9/10", Some((0, 9, 10)))]
#[case::last_byte("bytes 9-9/10", Some((9, 9, 10)))]
#[case::end_after_the_file("bytes 0-10/10", None)]
#[case::end_before_the_start("bytes 5-4/10", None)]
#[case::no_range("bytes */10", None)]
#[case::no_unit("0-9/10", None)]
fn a_content_range_must_fit_together(#[case] raw: &str, #[case] expected: Option<(u64, u64, u64)>) {
    let read = ContentRangeHeader::parse(raw).ok();
    assert_eq!(read.map(|r| (r.start, r.end_inclusive, r.total)), expected);
}

#[test]
fn xml_serde_handles_error_root_and_interleaved_delete_result() -> Result<()> {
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
    Ok(())
}

#[tokio::test]
async fn conditional_put_object_does_not_retry_on_ambiguous_500() -> Result<()> {
    let mock = MockS3Server::start("cond-no-retry").await?;
    let (connection, creds) = test_s3_connection_and_creds(mock.endpoint(), mock.bucket(), 120)?;
    let client = S3Client::new(&connection, &creds)?;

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

#[tokio::test]
async fn a_request_is_tried_four_times() -> Result<()> {
    let mock = MockS3Server::start("four-times").await?;
    let (connection, creds) = test_s3_connection_and_creds(mock.endpoint(), mock.bucket(), 120)?;
    let client = S3Client::new(&connection, &creds)?;
    (0..5).for_each(|_| {
        mock.inject_next_error(StatusCode::SERVICE_UNAVAILABLE, "SlowDown", "later");
    });

    let refused = client.head_object("prod/keys/gen-1.age").await;
    assert!(matches!(
        refused,
        Err(S3Error::HttpStatus { status: 503, .. })
    ));
    assert_eq!(mock.request_count(), 4);
    Ok(())
}

/// The status 400 is not tried again, so nothing waits here.
#[rstest]
#[case::two_seconds(2, 2)]
#[case::one_hour(3600, 10)]
#[tokio::test]
async fn s3_cannot_ask_for_a_longer_pause_than_ten_seconds(
    #[case] asked: u64,
    #[case] allowed: u64,
) -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    let answer = tokio::spawn(async move {
        let (mut socket, _peer) = listener.accept().await?;
        let received = socket.read(&mut [0; 4096]).await?;
        anyhow::ensure!(received > 0, "no request");
        let head = format!("HTTP/1.1 400 Bad Request\r\nRetry-After: {asked}\r\n\r\n");
        anyhow::Ok(socket.write_all(head.as_bytes()).await?)
    });

    let (connection, creds) = test_s3_connection_and_creds(endpoint, "test-bucket", 10)?;
    let refused = S3Client::new(&connection, &creds)?
        .head_object("prod/keys/gen-1.age")
        .await
        .err()
        .context("must be refused")?;
    answer.await??;
    assert_eq!(refused.retry_after(), Some(Duration::from_secs(allowed)));
    Ok(())
}

#[test]
fn object_keys_start_with_the_prefix_and_spread_blobs_over_folders() -> Result<()> {
    let (connection, _creds) =
        test_s3_connection_and_creds("https://s3.example.com".to_string(), "myctx-blobs", 120)?;
    assert_eq!(connection.gen_key_object_key(1), "prod/keys/gen-1.age");
    let blob_id = BlobId::parse("01950a1b-0000-7000-8000-00000000abef")?;
    assert_eq!(
        connection.blob_object_key(blob_id),
        "prod/blobs/ab/ef/01950a1b-0000-7000-8000-00000000abef"
    );
    Ok(())
}

pub(crate) fn test_s3_connection_and_creds(
    endpoint: String,
    bucket: &str,
    request_timeout_secs: u64,
) -> Result<(S3Connection, S3Credentials)> {
    let connection = S3Connection {
        endpoint: endpoint.parse()?,
        region: S3Region::try_new("us-east-1")?,
        bucket: S3Bucket::try_new(bucket)?,
        prefix: S3Prefix::try_new("prod")?,
        path_style: true,
        sse: S3SseMode::None,
        request_timeout: Duration::from_secs(request_timeout_secs),
        connect_timeout: Duration::from_secs(10),
    };
    let credentials = S3Credentials {
        access_key_id: S3AccessKeyId::new("AKIA".into()),
        secret_access_key: S3SecretAccessKey::new("SECRET".into()),
        session_token: None,
    };
    Ok((connection, credentials))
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

/// Without the short limit, the same error would come only after minutes.
#[rstest]
#[timeout(Duration::from_secs(10))]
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

    let (cfg, creds) = test_s3_connection_and_creds(format!("http://{addr}"), "test-bucket", 10)?;
    let client = S3Client::new(&cfg, &creds)?;
    assert_eq!(client.streaming_upload_timeout(), Duration::from_secs(360));
    let client = client.with_streaming_upload_timeout(Duration::from_millis(150));

    // Yield one initial chunk and then stall, so that only the streaming upload timeout can end the request.
    let stalled_stream = futures_util::stream::once(async {
        Ok::<Bytes, std::io::Error>(Bytes::from_static(b"partial-chunk"))
    })
    .chain(futures_util::stream::pending());
    let body = reqwest::Body::wrap_stream(stalled_stream);

    let Err(err) = client
        .upload_part_stream("prod/blobs/part", "upload-1", 1, 1024 * 1024, body)
        .await
    else {
        anyhow::bail!("stalled upload_part_stream must time out");
    };
    assert!(
        matches!(err, S3Error::Transport(ref req_err) if req_err.is_timeout()),
        "expected reqwest timeout error, got: {err:?}"
    );

    accept_task.abort();
    Ok(())
}

#[tokio::test]
async fn a_streamed_part_may_take_longer_than_the_request_timeout() -> Result<()> {
    let mock = MockS3Server::start("test-bucket").await?;
    let (mut connection, creds) =
        test_s3_connection_and_creds(mock.endpoint(), mock.bucket(), 120)?;
    let key = "prod/blobs/part";
    let upload_id = S3Client::new(&connection, &creds)?
        .create_multipart_upload(key)
        .await?;

    connection.request_timeout = Duration::from_millis(200);
    let slow_body = futures_util::stream::iter(0..4).then(|_| async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        Ok::<Bytes, std::io::Error>(Bytes::from_static(b"0123456789"))
    });
    let part = S3Client::new(&connection, &creds)?
        .upload_part_stream(
            key,
            &upload_id,
            1,
            40,
            reqwest::Body::wrap_stream(slow_body),
        )
        .await?;
    assert_eq!(part.part_number, 1);
    Ok(())
}

/// The server never stops sending. Without the short limits, an error would come late or never.
#[rstest]
#[timeout(Duration::from_secs(10))]
#[tokio::test]
async fn get_object_slow_drip_bounds_async_read_into_bytes_and_error_body() -> Result<()> {
    let mock = MockS3Server::start("test-bucket").await?;
    mock.put_raw_object("slow", b"replaced".to_vec());
    mock.set_drip_bodies(true);

    // 1s request_timeout > 30ms chunk interval, so reqwest per-chunk read_timeout never fires.
    let (cfg, creds) = test_s3_connection_and_creds(mock.endpoint(), mock.bucket(), 1)?;
    let client = S3Client::new(&cfg, &creds)?;

    // 1. Slow-drip streaming download terminates with TimedOut at the configured stream deadline.
    let out = client
        .get_object("slow", None, None)
        .await?
        .with_stream_deadline(Duration::from_millis(150));
    let mut reader = out.into_async_read();
    let mut buf = Vec::new();
    let Err(io_err) = reader.read_to_end(&mut buf).await else {
        anyhow::bail!("slow-drip into_async_read must fail with TimedOut");
    };
    assert_eq!(io_err.kind(), std::io::ErrorKind::TimedOut);

    // 2. Slow-drip into_bytes_bounded terminates at request_timeout (1s) despite 30ms chunks.
    let out_bytes = client.get_object("slow", None, None).await?;
    let Err(bytes_err) = out_bytes.into_bytes_bounded(64 * 1024).await else {
        anyhow::bail!("slow-drip into_bytes_bounded must time out");
    };
    assert!(
        matches!(bytes_err, S3Error::AnswerTimeout(_)),
        "{bytes_err:?}"
    );

    // 3. Slow-drip error body terminates cleanly at request_timeout (1s) instead of hanging.
    mock.inject_next_error(StatusCode::BAD_REQUEST, "InvalidRequest", "replaced");
    let Err(err_resp) = client.get_object("slow", None, None).await else {
        anyhow::bail!("slow-drip 400 response must return an error");
    };
    assert!(
        matches!(err_resp, S3Error::HttpStatus { status: 400, .. }),
        "expected HttpStatus 400, got: {err_resp:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_failure_of_s3_is_tried_again_or_reported() -> Result<()> {
    let mock = MockS3Server::start("myctx-r2").await?;
    let (connection, login) = test_s3_connection_and_creds(mock.endpoint(), mock.bucket(), 120)?;
    let client = S3Client::new(&connection, &login)?;

    // 1. HTTP 200 OK with <Error> XML on CompleteMultipartUpload detected as error
    let uid = client.create_multipart_upload("r2/http200-err").await?;
    let p = client
        .upload_part("r2/http200-err", &uid, 1, Bytes::from_static(b"final-part"))
        .await?;
    mock.inject_complete_http200_error("InternalError", "Simulated async S3 error");
    let err200 = client
        .complete_multipart_upload("r2/http200-err", &uid, &[p])
        .await
        .err()
        .context("HTTP 200 <Error> XML must be rejected")?;
    assert!(matches!(
        err200,
        S3Error::HttpStatus { status: 200, ref code, .. } if code == "InternalError"
    ));
    client
        .abort_multipart_upload("r2/http200-err", &uid)
        .await?;

    // 2. Transient 503 SlowDown retried automatically on buffered PutObject
    mock.inject_next_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "SlowDown",
        "Please reduce your request rate.",
    );
    mock.inject_next_error(StatusCode::TOO_MANY_REQUESTS, "SlowDown", "Rate limited");
    let put = client
        .put_object(
            "r2/retry-ok",
            Bytes::from_static(b"retried-payload"),
            PutCondition::IfNoneMatchStar,
        )
        .await?;
    assert!(!put.etag.is_empty());

    // 3. S3 returning 200 OK on Range GET rejected with Protocol error
    mock.set_ignore_range_return_200(true);
    let err_range200 = client
        .get_object("r2/retry-ok", Some("bytes=0-3"), None)
        .await
        .err()
        .context("200 OK on Range GET must be rejected")?;
    assert!(matches!(err_range200, S3Error::Protocol(_)));
    mock.set_ignore_range_return_200(false);

    // 4. Partial failure reporting in DeleteObjects
    client
        .put_object(
            "r2/fail-del",
            Bytes::from_static(b"sticky"),
            PutCondition::None,
        )
        .await?;
    mock.set_delete_error_keys(["r2/fail-del".to_string()]);
    let del = client
        .delete_objects(&["r2/retry-ok".to_string(), "r2/fail-del".to_string()])
        .await?;
    assert_eq!(del.deleted, vec!["r2/retry-ok".to_string()]);
    assert_eq!(del.errors.len(), 1);
    assert_eq!(del.errors[0].key, "r2/fail-del");
    assert_eq!(del.errors[0].code, "AccessDenied");
    Ok(())
}

#[rstest]
#[case::the_last_page_has_no_token(
    "false",
    "<NextContinuationToken>more</NextContinuationToken>",
    Some(None)
)]
#[case::a_page_in_the_middle(
    "true",
    "<NextContinuationToken>more</NextContinuationToken>",
    Some(Some("more"))
)]
#[case::an_empty_token("true", "<NextContinuationToken></NextContinuationToken>", None)]
#[case::no_token("true", "", None)]
fn a_list_goes_on_only_if_s3_says_so_and_how(
    #[case] truncated: &str,
    #[case] token: &str,
    #[case] next: Option<Option<&str>>,
) {
    let xml = format!(
        "<ListBucketResult><IsTruncated>{truncated}</IsTruncated>{token}</ListBucketResult>"
    );
    let page = parse_list_objects_v2_xml(&xml).ok();
    assert_eq!(
        page.as_ref()
            .map(|page| page.next_continuation_token.as_deref()),
        next
    );
}
