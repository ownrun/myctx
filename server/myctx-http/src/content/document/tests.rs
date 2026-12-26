use axum::body::Body;
use axum::http::{StatusCode, header};
use rstest::rstest;
use uuid::Uuid;

use super::*;
use crate::content::dto::*;
use crate::http::api_json;
use crate::http::assert_no_store_headers;

#[rstest]
#[case::disabled_server((false, true, true, true), true, AclRole::Owner, false, (false, false))]
#[case::no_vault_usage((true, false, true, true), true, AclRole::Owner, false, (false, false))]
#[case::no_select_priv((true, true, false, true), true, AclRole::Owner, false, (false, false))]
#[case::no_write_priv((true, true, true, false), true, AclRole::Owner, false, (true, false))]
#[case::no_secret_writable((true, true, true, true), false, AclRole::Write, false, (false, true))]
#[case::read_only_member((true, true, true, true), true, AclRole::Read, false, (true, false))]
#[case::archived_owner((true, true, true, true), true, AclRole::Owner, true, (true, false))]
#[case::active_owner_with_secret((true, true, true, true), true, AclRole::Owner, false, (true, true))]
fn compute_secret_capabilities_cases(
    #[case] flags: (bool, bool, bool, bool),
    #[case] has_secret: bool,
    #[case] my_access: AclRole,
    #[case] is_archived: bool,
    #[case] expected: (bool, bool),
) {
    let (allow_secrets, can_access_vault, can_select_secrets, can_write_secrets) = flags;
    assert_eq!(
        compute_secret_capabilities(
            allow_secrets,
            can_access_vault,
            can_select_secrets,
            can_write_secrets,
            has_secret,
            my_access,
            is_archived,
        ),
        expected
    );
}

#[test]
fn update_document_request_validation_and_normalization() -> anyhow::Result<()> {
    // Full edit: trims title, preserves body whitespace/newlines, normalizes/sorts/dedups tags, trims reason.
    let full_req: UpdateContentDocumentRequest = serde_json::from_str(
        r###"{
            "expected_version": 4,
            "title": "  Family Travel Notes  ",
            "body": "## Plan\n\n- Pack passports\t(2)\n",
            "tags": ["Travel", "  ", "Школа", "travel", "Kid1", "школа"],
            "reason": "  Updated flight dates  "
        }"###,
    )?;
    let validated = validate_update_document_request(full_req)?;
    assert_eq!(validated.expected_version, 4);
    assert_eq!(validated.title.as_deref(), Some("Family Travel Notes"));
    assert_eq!(
        validated.body.as_deref(),
        Some("## Plan\n\n- Pack passports\t(2)\n")
    );
    assert_eq!(
        validated.tags,
        Some(vec![
            "kid1".to_string(),
            "travel".to_string(),
            "школа".to_string(),
        ])
    );
    assert_eq!(validated.reason, "Updated flight dates");

    // Partial updates: title-only, empty body, empty tags (clears tags), default reason.
    let title_only = validate_update_document_request(UpdateContentDocumentRequest {
        expected_version: 1,
        title: Some(DocumentTitle::try_new("Renamed")?),
        body: None,
        tags: None,
        reason: None,
    })?;
    assert_eq!(title_only.title.as_deref(), Some("Renamed"));
    assert_eq!(title_only.body, None);
    assert_eq!(title_only.tags, None);
    assert_eq!(title_only.reason, "Edited in web console");

    let empty_body_raw: RawUpdateContentDocumentInput =
        serde_json::from_str(r#"{"expected_version": 2, "body": "", "reason": "   "}"#)?;
    let empty_body =
        validate_update_document_request(UpdateContentDocumentRequest::try_from(empty_body_raw)?)?;
    assert_eq!(empty_body.body.as_deref(), Some(""));
    assert_eq!(empty_body.reason, "Edited in web console");

    let clear_tags = validate_update_document_request(UpdateContentDocumentRequest {
        expected_version: 3,
        title: None,
        body: None,
        tags: Some(vec![]),
        reason: None,
    })?;
    assert_eq!(clear_tags.tags, Some(vec![]));

    // Unknown JSON fields rejected by deny_unknown_fields.
    assert!(
        serde_json::from_str::<UpdateContentDocumentRequest>(
            r#"{"expected_version": 1, "title": "Ok", "space": "other"}"#
        )
        .is_err()
    );

    // Invalid expected_version (< 1).
    let ok_title = DocumentTitle::try_new("Ok")?;
    [0, -1, i32::MIN].into_iter().for_each(|bad_ver| {
        assert!(
            validate_update_document_request(UpdateContentDocumentRequest {
                expected_version: bad_ver,
                title: Some(ok_title.clone()),
                body: None,
                tags: None,
                reason: None,
            })
            .is_err()
        );
    });

    // No editable fields provided.
    assert!(
        validate_update_document_request(UpdateContentDocumentRequest {
            expected_version: 1,
            title: None,
            body: None,
            tags: None,
            reason: Some(AuditReason::try_new("Reason without fields")?),
        })
        .is_err()
    );

    // Title bounds and control chars: 1..=300 chars, no control chars.
    assert!(
        validate_update_document_request(UpdateContentDocumentRequest {
            expected_version: 1,
            title: Some(DocumentTitle::try_new(
                "a".repeat(DocumentTitle::MAX_CHARS)
            )?),
            body: None,
            tags: None,
            reason: None,
        })
        .is_ok()
    );
    [
        "".to_string(),
        "   \t ".to_string(),
        "a".repeat(DocumentTitle::MAX_CHARS + 1),
        "Line 1\nLine 2".to_string(),
        "Tab\there".to_string(),
        "Null\0byte".to_string(),
    ]
    .into_iter()
    .for_each(|bad_title| {
        assert!(
            UpdateContentDocumentRequest::try_from(RawUpdateContentDocumentInput {
                expected_version: 1,
                title: Some(bad_title),
                body: None,
                tags: None,
                reason: None,
            })
            .is_err()
        );
    });

    // Body bounds and NUL byte rejection: 0..=250_000 chars, no NUL bytes.
    assert!(
        validate_update_document_request(UpdateContentDocumentRequest {
            expected_version: 1,
            title: None,
            body: Some("x".repeat(MAX_DOCUMENT_BODY_CHARS)),
            tags: None,
            reason: None,
        })
        .is_ok()
    );
    assert!(
        validate_update_document_request(UpdateContentDocumentRequest {
            expected_version: 1,
            title: None,
            body: Some("x".repeat(MAX_DOCUMENT_BODY_CHARS + 1)),
            tags: None,
            reason: None,
        })
        .is_err()
    );
    assert!(
        validate_update_document_request(UpdateContentDocumentRequest {
            expected_version: 1,
            title: None,
            body: Some("hello\0world".to_string()),
            tags: None,
            reason: None,
        })
        .is_err()
    );

    // Tags bounds: <= 50 tags, each <= 64 chars, no control chars.
    let fifty_tags: Vec<String> = (0..Tag::MAX_PER_DOCUMENT)
        .map(|i| format!("t{i}"))
        .collect();
    assert!(
        validate_update_document_request(UpdateContentDocumentRequest {
            expected_version: 1,
            title: None,
            body: None,
            tags: Some(fifty_tags),
            reason: None,
        })
        .is_ok()
    );
    let fifty_one_tags: Vec<String> = (0..=Tag::MAX_PER_DOCUMENT)
        .map(|i| format!("t{i}"))
        .collect();
    assert!(
        validate_update_document_request(UpdateContentDocumentRequest {
            expected_version: 1,
            title: None,
            body: None,
            tags: Some(fifty_one_tags),
            reason: None,
        })
        .is_err()
    );
    assert!(
        validate_update_document_request(UpdateContentDocumentRequest {
            expected_version: 1,
            title: None,
            body: None,
            tags: Some(vec!["a".repeat(Tag::MAX_CHARS)]),
            reason: None,
        })
        .is_ok()
    );
    assert!(
        validate_update_document_request(UpdateContentDocumentRequest {
            expected_version: 1,
            title: None,
            body: None,
            tags: Some(vec!["a".repeat(Tag::MAX_CHARS + 1)]),
            reason: None,
        })
        .is_err()
    );
    assert!(
        validate_update_document_request(UpdateContentDocumentRequest {
            expected_version: 1,
            title: None,
            body: None,
            tags: Some(vec!["bad\ntag".to_string()]),
            reason: None,
        })
        .is_err()
    );

    // Reason bounds and control chars.
    assert!(
        UpdateContentDocumentRequest::try_from(RawUpdateContentDocumentInput {
            expected_version: 1,
            title: Some("Ok".to_string()),
            body: None,
            tags: None,
            reason: Some("r".repeat(501)),
        })
        .is_err()
    );
    assert!(
        UpdateContentDocumentRequest::try_from(RawUpdateContentDocumentInput {
            expected_version: 1,
            title: Some("Ok".to_string()),
            body: None,
            tags: None,
            reason: Some("bad\nreason".to_string()),
        })
        .is_err()
    );

    Ok(())
}

#[tokio::test]
async fn patch_body_limit_and_validation() -> anyhow::Result<()> {
    use axum::Router;
    use axum::body::to_bytes;
    use axum::routing::patch;
    use tower::ServiceExt as _;

    let document_id = Uuid::now_v7();
    // 3. Verify route-scoped DefaultBodyLimit override inside a 64 KiB outer router
    //    (matching auth_api's exact layering), plus 400 / 413 / 422 responses.
    async fn test_patch_handler(
        axum::extract::Path(raw_id): axum::extract::Path<String>,
        payload: Result<Json<RawUpdateContentDocumentInput>, JsonRejection>,
    ) -> crate::http::ApiResult {
        let _id = crate::http::parse_document_id(&raw_id)?;
        let raw = parse_patch_json(payload)?;
        let req = UpdateContentDocumentRequest::try_from(raw).map_err(unprocessable_entity)?;
        let validated = validate_update_document_request(req).map_err(unprocessable_entity)?;
        Ok(api_json(
            StatusCode::OK,
            &serde_json::json!({
                "body_len": validated.body.as_deref().map(str::len).unwrap_or(0),
            }),
        ))
    }

    let inner_limit = 128 * 1024;
    let patch_router = Router::new()
        .route(
            "/api/content/documents/{id}",
            patch(test_patch_handler).layer(DefaultBodyLimit::max(inner_limit)),
        )
        .layer(DefaultBodyLimit::max(64 * 1024));

    // 3a. 90 KiB payload (> outer 64 KiB, < inner 128 KiB) succeeds.
    let body_90k = format!(
        r#"{{"expected_version":1,"body":"{}"}}"#,
        "b".repeat(90 * 1024)
    );
    let ok_resp = patch_router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::PATCH)
                .uri(format!("/api/content/documents/{document_id}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body_90k))?,
        )
        .await?;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(ok_resp.into_body(), 4096).await?)?;
    assert_eq!(ok_json["body_len"], 90 * 1024);

    // 3b. 140 KiB payload (> inner 128 KiB limit) returns 413 payload_too_large.
    let body_140k = format!(
        r#"{{"expected_version":1,"body":"{}"}}"#,
        "c".repeat(140 * 1024)
    );
    let big_resp = patch_router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::PATCH)
                .uri(format!("/api/content/documents/{document_id}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body_140k))?,
        )
        .await?;
    assert_eq!(big_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_no_store_headers(big_resp.headers());
    let big_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(big_resp.into_body(), 4096).await?)?;
    assert_eq!(big_json["code"], "payload_too_large");

    // 3c. Semantic validation failure returns 422 invalid_input.
    let bad_val_resp = patch_router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::PATCH)
                .uri(format!("/api/content/documents/{document_id}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"expected_version":1,"title":"   "}"#))?,
        )
        .await?;
    assert_eq!(bad_val_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_no_store_headers(bad_val_resp.headers());
    let bad_val_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(bad_val_resp.into_body(), 4096).await?)?;
    assert_eq!(bad_val_json["code"], "invalid_input");

    // 3d. Unknown JSON field returns 400 Bad Request.
    let unknown_resp = patch_router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::PATCH)
                .uri(format!("/api/content/documents/{document_id}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"expected_version":1,"title":"Ok","space":"evil"}"#,
                ))?,
        )
        .await?;
    assert_eq!(unknown_resp.status(), StatusCode::BAD_REQUEST);

    // 3e. Malformed UUID in path returns 400 Bad Request.
    let bad_id_resp = patch_router
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::PATCH)
                .uri("/api/content/documents/not-a-uuid")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"expected_version":1,"title":"Ok"}"#))?,
        )
        .await?;
    assert_eq!(bad_id_resp.status(), StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn file_sizes_skip_known_lengths_and_bound_ordered_legacy_lookups() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::SystemTime;

    use jiff::Timestamp;
    use myctx_core::types::BlobMeta;

    use crate::test_support::TestBlobStore;

    let calls = AtomicUsize::new(0);
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let blobs = TestBlobStore(|| {
        let size_bytes = calls.fetch_add(1, Ordering::SeqCst) as u64;
        let (active, peak) = (active.clone(), peak.clone());
        async move {
            let count = active.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(count, Ordering::SeqCst);
            tokio::task::yield_now().await;
            if size_bytes == 0 {
                tokio::task::yield_now().await;
            }
            active.fetch_sub(1, Ordering::SeqCst);
            Some(BlobMeta {
                size_bytes,
                modified_at: SystemTime::UNIX_EPOCH,
            })
        }
    });
    let rows = (0..10)
        .map(|idx| RawFileRow {
            id: myctx_types::FileUuid::now_v7(),
            document_id: myctx_types::DocumentUuid::now_v7(),
            filename: idx.to_string(),
            description: String::new(),
            revision: 1,
            is_secret: false,
            mime_type: "text/plain".into(),
            has_data: false,
            external_uri: Some(format!("blob:sha256/{idx:064x}")),
            size_bytes: (idx == 0).then_some(100),
            external_size_bytes: (idx == 1).then_some(101),
            checksum: String::new(),
            created_by: "alice".into(),
            created_at: Timestamp::now(),
        })
        .collect();
    let files = resolve_files(&blobs, rows).await;
    assert_eq!(calls.into_inner(), 8);
    assert_eq!(peak.load(Ordering::SeqCst), 4);
    assert_eq!(files.len(), 10);
    files.iter().enumerate().for_each(|(idx, file)| {
        assert_eq!(file.filename, idx.to_string());
        assert_eq!(
            file.size_bytes,
            Some(if idx < 2 {
                100 + idx as u64
            } else {
                idx as u64 - 2
            })
        );
    });
}
