use anyhow::{Context as _, Result};
use myctx_blobs::options::{S3Connection, S3Credentials, S3SessionToken, S3SseMode};
use myctx_blobs::run_s3_provider_qualification;
use myctx_test_stores::{MockS3Server, test_s3_connection, test_s3_credentials};
use rstest::rstest;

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
    assert!(mock.list_keys().is_empty());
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

#[rstest]
#[case::it_ignores_ranges(
    |mock: &MockS3Server| mock.set_ignore_range_return_200(true),
    "200 OK instead of 206"
)]
#[case::it_cannot_join_parts(
    |mock: &MockS3Server| mock.inject_complete_http200_error("Broken", "cannot join"),
    "CompleteMultipartUpload failed"
)]
#[tokio::test]
async fn a_provider_that_fails_does_not_pass_and_keeps_nothing(
    #[case] break_provider: fn(&MockS3Server),
    #[case] reason: &str,
) -> Result<()> {
    let mock = MockS3Server::start("myctx-broken").await?;
    break_provider(&mock);
    let (connection, login) = connection_and_login(&mock, S3SseMode::None, None)?;
    let error = run_s3_provider_qualification(&connection, &login, "prod")
        .await
        .err()
        .context("the provider passed")?;
    assert!(format!("{error:#}").contains(reason), "{error:#}");
    assert!(mock.list_keys().is_empty());
    assert_eq!(mock.active_multipart_uploads(), 0);
    Ok(())
}
