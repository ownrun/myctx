use anyhow::Result;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode};
use lifecontext_config::{
    DEFAULT_S3_CONNECT_TIMEOUT_SECS, DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
    DEFAULT_S3_PROVIDER_MAX_PART_BYTES, DEFAULT_S3_REQUEST_TIMEOUT_SECS, EncryptionMode,
    RecipientPolicy, S3Credentials, S3SseMode, S3StoreConfig, StoreEncryptionConfig,
};
use lifecontext_types::validated::{AgeRecipient, S3Bucket, S3Prefix, S3Region, StoreId};
use secrecy::SecretString;

use super::client::{build_request_url_and_host_for_test, parse_last_modified};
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
        endpoint: "https://s3.us-east-1.amazonaws.com".to_string(),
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
    for date_str in [
        "Sun, 06 Nov 1994 08:49:37 GMT",
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::LAST_MODIFIED,
            HeaderValue::from_str(date_str)?,
        );
        assert!(
            parse_last_modified(&headers).is_some(),
            "failed on {date_str}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn conditional_put_object_does_not_retry_on_ambiguous_500() -> Result<()> {
    let mock = crate::mock_s3::MockS3Server::start("cond-no-retry").await?;
    let pq_id = age::pq::Identity::generate();
    let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
    let cfg = S3StoreConfig {
        endpoint: mock.endpoint(),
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
