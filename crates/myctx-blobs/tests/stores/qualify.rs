use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use anyhow::{Context as _, Result};
use myctx_blobs::maintenance::{qualify_local_store, qualify_s3_store};
use myctx_blobs::options::{
    RecipientPolicy, S3Connection, S3Credentials, S3SessionToken, S3SseMode,
};
use myctx_test_basics::TestTempDir;
use myctx_test_stores::{
    MockS3Server, TestLocalEncFixture, test_s3_connection, test_s3_credentials,
};
use rstest::rstest;

fn connection_and_login(
    mock: &MockS3Server,
    sse: S3SseMode,
    session_token: Option<&str>,
) -> Result<(S3Connection, S3Credentials)> {
    let connection = S3Connection {
        sse,
        ..test_s3_connection(&mock.endpoint(), mock.bucket())?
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
    let report = qualify_s3_store(&connection, &login, "prod").await?;
    assert!(report.conditional_put);

    assert!(!mock.seen_session_tokens().is_empty());
    assert!(
        mock.seen_session_tokens()
            .iter()
            .all(|t| t == "temp-sts-token")
    );
    // Four objects and two uploads in parts.
    assert_eq!(mock.seen_sse_headers(), ["AES256"; 6]);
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
    let report = qualify_s3_store(&connection, &login, "prod").await?;
    assert!(!report.conditional_put);
    assert!(mock.list_keys().is_empty());
    assert_eq!(mock.active_multipart_uploads(), 0);
    Ok(())
}

#[rstest]
#[case::it_ignores_if_none_match(
    |mock: &MockS3Server| mock.set_ignore_if_none_match(true),
    "provider ignored If-None-Match"
)]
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
    let error = qualify_s3_store(&connection, &login, "prod")
        .await
        .err()
        .context("the provider passed")?;
    assert!(format!("{error:#}").contains(reason), "{error:#}");
    assert!(mock.list_keys().is_empty());
    assert_eq!(mock.active_multipart_uploads(), 0);
    Ok(())
}

#[test]
fn a_folder_can_be_checked_before_it_exists_and_is_not_made() -> Result<()> {
    let root = TestTempDir::uncreated("qualify-new");
    let report = qualify_local_store(root.path(), true)?;
    assert!(report.passed, "{report:?}");
    assert!(!root.path().exists());
    Ok(())
}

#[tokio::test]
async fn local_qualify_probes_tmp_to_blobs_shard_and_cleans_up_artifacts() -> Result<()> {
    let fx = TestLocalEncFixture::open_new(
        "local-enc-qualify-cross",
        "local_enc",
        RecipientPolicy::PqRequired,
    )
    .await?;

    let report = qualify_local_store(&fx.root, true)?;
    assert!(report.passed, "local-qualify failed: {report:?}");

    let blobs_check = report
        .checks
        .iter()
        .find(|c| c.name == "atomic_publish_blobs_and_fsync")
        .context("missing atomic_publish_blobs_and_fsync check")?;
    assert!(blobs_check.passed);
    assert!(
        blobs_check.detail.contains(".tmp") && blobs_check.detail.contains("blobs/.qualify-shard-"),
        "expected .tmp -> blobs/.qualify-shard- probe detail, got: {}",
        blobs_check.detail
    );

    let keys_check = report
        .checks
        .iter()
        .find(|c| c.name == "atomic_publish_keys_and_fsync")
        .context("missing atomic_publish_keys_and_fsync check")?;
    assert!(keys_check.passed);
    assert!(
        keys_check.detail.contains("keys"),
        "expected keys probe detail, got: {}",
        keys_check.detail
    );

    // Zero leftover qualification artifacts in root, .tmp/, blobs/, or keys/.
    [
        &fx.root,
        &fx.root.join(".tmp"),
        &fx.root.join("blobs"),
        &fx.root.join("keys"),
    ]
    .into_iter()
    .try_for_each(|dir| {
        fs::read_dir(dir)?.into_iter().try_for_each(|entry| {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            assert!(
                !name.contains("qualify"),
                "leftover qualification artifact {name:?} in {}",
                dir.display()
            );
            anyhow::Ok(())
        })?;
        anyhow::Ok(())
    })?;

    // Non-root: read-only blobs/ fails atomic_publish_blobs_and_fsync while still cleaning up.
    {
        use std::os::unix::fs::MetadataExt as _;
        if fs::metadata(&fx.root)?.uid() != 0 {
            let blobs_dir = fx.root.join("blobs");
            fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o500))?;
            let ro_report = qualify_local_store(&fx.root, true)?;
            fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o700))?;
            assert!(!ro_report.passed);
            let failed_blobs = ro_report
                .checks
                .iter()
                .find(|c| c.name == "atomic_publish_blobs_and_fsync")
                .context("missing blobs check")?;
            assert!(!failed_blobs.passed);
            assert!(fs::read_dir(fx.root.join(".tmp"))?.next().is_none());
            fs::read_dir(&fx.root)?.into_iter().try_for_each(|entry| {
                let name = entry?.file_name().to_string_lossy().to_string();
                assert!(
                    !name.starts_with(".qualify-probe-"),
                    "leftover probe dir {name:?} after failed blobs check"
                );
                anyhow::Ok(())
            })?;
        }
    }

    Ok(())
}
