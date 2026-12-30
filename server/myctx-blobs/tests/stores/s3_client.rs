use anyhow::{Context as _, Result};
use bytes::Bytes;
use http::StatusCode;
use myctx_blobs::options::S3SessionToken;
use myctx_blobs::{
    PutCondition, S3Client, S3Connection, S3Credentials, S3Error, S3SseMode,
    run_s3_provider_qualification,
};
use myctx_test_stores::{MockS3Server, test_s3_connection, test_s3_credentials};

fn connection_and_login(
    mock: &MockS3Server,
    sse: S3SseMode,
    session_token: Option<&str>,
) -> Result<(S3Connection, S3Credentials)> {
    let connection = S3Connection {
        sse,
        ..test_s3_connection(&mock.endpoint(), mock.bucket(), "prod")?
    };
    let credentials = S3Credentials {
        session_token: session_token.map(|t| S3SessionToken::new(t.into())),
        ..test_s3_credentials("AKIAEXAMPLE", "secret-key-example")
    };
    Ok((connection, credentials))
}

fn make_client_for_mock(
    mock: &MockS3Server,
    sse: S3SseMode,
    session_token: Option<&str>,
) -> Result<S3Client> {
    let (connection, credentials) = connection_and_login(mock, sse, session_token)?;
    S3Client::new(&connection, &credentials)
}

#[tokio::test]
async fn provider_qualification_suite_passes_against_strict_r2_mock() -> Result<()> {
    let mock = MockS3Server::start("myctx-test").await?;
    let (connection, login) =
        connection_and_login(&mock, S3SseMode::Aes256, Some("temp-sts-token"))?;
    let report = run_s3_provider_qualification(&connection, &login, "prod").await?;
    assert!(report.conditional_put);

    assert!(!mock.seen_session_tokens().is_empty());
    assert!(
        mock.seen_session_tokens()
            .iter()
            .all(|t| t == "temp-sts-token")
    );
    assert!(mock.seen_sse_headers().iter().any(|h| h == "AES256"));
    assert_eq!(mock.active_multipart_uploads(), 0);
    Ok(())
}

#[tokio::test]
async fn provider_qualification_auto_falls_back_on_501_like_b2() -> Result<()> {
    let mock = MockS3Server::start("myctx-b2-test").await?;
    mock.set_reject_conditional_put(true);

    // Zero-config: detects 501 NotImplemented on conditional PutObject, reports
    // conditional_put = false, passes GetObject Range+If-Match, HeadObject, multipart,
    // ListObjectsV2, and DeleteObjects probes, and leaves zero probe keys behind.
    let (connection, login) = connection_and_login(&mock, S3SseMode::None, None)?;
    let report = run_s3_provider_qualification(&connection, &login, "prod").await?;
    assert!(!report.conditional_put);
    assert!(mock.list_keys().is_empty());
    assert_eq!(mock.active_multipart_uploads(), 0);
    Ok(())
}

#[tokio::test]
async fn r2_mock_rejects_unequal_non_final_parts_and_detects_http200_error_and_retries()
-> Result<()> {
    let mock = MockS3Server::start_with_min_part_bytes("myctx-r2", 16).await?;
    let client = make_client_for_mock(&mock, S3SseMode::None, None)?;

    // 1. Strict R2 rule: unequal non-final part sizes rejected with 400 InvalidPart
    let uid = client.create_multipart_upload("r2/bad-parts", None).await?;
    let p1 = client
        .upload_part("r2/bad-parts", &uid, 1, Bytes::from(vec![1u8; 32]))
        .await?;
    let p2 = client
        .upload_part("r2/bad-parts", &uid, 2, Bytes::from(vec![2u8; 40]))
        .await?;
    let p3 = client
        .upload_part("r2/bad-parts", &uid, 3, Bytes::from(vec![3u8; 10]))
        .await?;
    let err = client
        .complete_multipart_upload("r2/bad-parts", &uid, &[p1, p2, p3])
        .await
        .err()
        .context("unequal non-final parts must fail under R2 rules")?;
    assert!(matches!(
        err,
        S3Error::HttpStatus { status: 400, ref code, .. } if code == "InvalidPart"
    ));
    client.abort_multipart_upload("r2/bad-parts", &uid).await?;

    // 2. HTTP 200 OK with <Error> XML on CompleteMultipartUpload detected as error
    let uid2 = client
        .create_multipart_upload("r2/http200-err", None)
        .await?;
    let p = client
        .upload_part(
            "r2/http200-err",
            &uid2,
            1,
            Bytes::from_static(b"final-part"),
        )
        .await?;
    mock.inject_complete_http200_error("InternalError", "Simulated async S3 error");
    let err200 = client
        .complete_multipart_upload("r2/http200-err", &uid2, &[p])
        .await
        .err()
        .context("HTTP 200 <Error> XML must be rejected")?;
    assert!(matches!(
        err200,
        S3Error::HttpStatus { status: 200, ref code, .. } if code == "InternalError"
    ));
    client
        .abort_multipart_upload("r2/http200-err", &uid2)
        .await?;

    // 3. Transient 503 SlowDown retried automatically on buffered PutObject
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
            None,
            PutCondition::IfNoneMatchStar,
        )
        .await?;
    assert!(!put.etag.is_empty());

    // 4. S3 returning 200 OK on Range GET rejected with Protocol error
    mock.set_ignore_range_return_200(true);
    let err_range200 = client
        .get_object("r2/retry-ok", Some("bytes=0-3"), None)
        .await
        .err()
        .context("200 OK on Range GET must be rejected")?;
    assert!(matches!(err_range200, S3Error::Protocol(_)));
    mock.set_ignore_range_return_200(false);

    // 5. Partial failure reporting in DeleteObjects
    client
        .put_object(
            "r2/fail-del",
            Bytes::from_static(b"sticky"),
            None,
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
