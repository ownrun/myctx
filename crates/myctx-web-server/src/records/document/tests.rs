use anyhow::Context as _;
use axum::body::Body;
use axum::http::{StatusCode, header};
use myctx_console_api::records::UpdateContentDocumentRequest;
use uuid::Uuid;

use super::*;
use crate::http::api_json;
use crate::http::assert_no_store_headers;

#[test]
fn update_document_request_validation_and_normalization() -> anyhow::Result<()> {
    // Full edit: trims title, preserves body whitespace/newlines, normalizes/sorts/dedups tags, trims reason.
    let full_req: UpdateContentDocumentRequest = serde_json::from_str(
        r###"{
            "expected_revision": 4,
            "title": "  Family Travel Notes  ",
            "text": "## Plan\n\n- Pack passports\t(2)\n",
            "tags": ["Travel", "  ", "Школа", "travel", "Kid1", "школа"],
            "reason": "  Updated flight dates  "
        }"###,
    )?;
    let validated = validate_update_document_request(full_req)?;
    assert_eq!(validated.expected_revision.into_inner(), 4);
    assert_eq!(
        validated.patch.title.as_ref().map(|title| title.as_str()),
        Some("Family Travel Notes")
    );
    assert_eq!(
        validated
            .patch
            .body
            .as_ref()
            .map(|body| body.as_ref().expose()),
        Some("## Plan\n\n- Pack passports\t(2)\n")
    );
    assert_eq!(
        validated.patch.tags,
        Some(vec![
            "kid1".to_string(),
            "travel".to_string(),
            "школа".to_string(),
        ])
    );
    assert_eq!(validated.reason, "Updated flight dates");

    // Partial updates: title-only, empty body, empty tags (clears tags), default reason.
    let title_only = validate_update_document_request(UpdateContentDocumentRequest {
        expected_revision: 1,
        external_key: None,
        title: Some(RecordTitle::try_new("Renamed")?),
        text: None,
        tags: None,
        prefix: None,
        starts_on: None,
        ends_on: None,
        search_aliases: None,
        reason: None,
    })?;
    assert_eq!(
        title_only.patch.title.as_ref().map(|title| title.as_str()),
        Some("Renamed")
    );
    assert_eq!(title_only.patch.body, None);
    assert_eq!(title_only.patch.tags, None);
    assert_eq!(title_only.reason, "Edited in web console");

    let empty_body_raw: RawUpdateContentDocumentInput =
        serde_json::from_str(r#"{"expected_revision": 2, "text": "", "reason": "   "}"#)?;
    let empty_body =
        validate_update_document_request(UpdateContentDocumentRequest::try_from(empty_body_raw)?)?;
    assert_eq!(
        empty_body
            .patch
            .body
            .as_ref()
            .map(|body| body.as_ref().expose()),
        Some("")
    );
    assert_eq!(empty_body.reason, "Edited in web console");

    let clear_tags = validate_update_document_request(UpdateContentDocumentRequest {
        expected_revision: 3,
        external_key: None,
        title: None,
        text: None,
        tags: Some(vec![]),
        prefix: None,
        starts_on: None,
        ends_on: None,
        search_aliases: None,
        reason: None,
    })?;
    assert_eq!(clear_tags.patch.tags, Some(vec![]));

    // A date with `null` is removed, and a missing one stays. An empty prefix removes it.
    let dates: RawUpdateContentDocumentInput =
        serde_json::from_str(r#"{"expected_revision": 2, "prefix": "", "ends_on": null}"#)?;
    let dates = validate_update_document_request(UpdateContentDocumentRequest::try_from(dates)?)?;
    assert_eq!(dates.patch.starts_on, None);
    assert_eq!(dates.patch.ends_on, Some(None));
    assert_eq!(dates.patch.prefix, Some(RecordPrefix::default()));

    let words: RawUpdateContentDocumentInput = serde_json::from_str(
        r#"{"expected_revision": 2, "search_aliases": [" Flat ", "rent", "flat"]}"#,
    )?;
    let words = validate_update_document_request(UpdateContentDocumentRequest::try_from(words)?)?;
    assert_eq!(
        words.patch.search_aliases,
        Some(vec!["flat".to_string(), "rent".to_string()])
    );

    // Unknown JSON fields rejected by deny_unknown_fields.
    assert!(
        serde_json::from_str::<UpdateContentDocumentRequest>(
            r#"{"expected_revision": 1, "title": "Ok", "space": "other"}"#
        )
        .is_err()
    );

    // Invalid expected_revision (< 1).
    let ok_title = RecordTitle::try_new("Ok")?;
    [0, -1, i32::MIN].into_iter().for_each(|bad_ver| {
        assert!(
            validate_update_document_request(UpdateContentDocumentRequest {
                expected_revision: bad_ver,
                external_key: None,
                title: Some(ok_title.clone()),
                text: None,
                tags: None,
                prefix: None,
                starts_on: None,
                ends_on: None,
                search_aliases: None,
                reason: None,
            })
            .is_err()
        );
    });

    // No editable fields provided. The error names them as the request does.
    let nothing = validate_update_document_request(UpdateContentDocumentRequest {
        expected_revision: 1,
        external_key: None,
        title: None,
        text: None,
        tags: None,
        prefix: None,
        starts_on: None,
        ends_on: None,
        search_aliases: None,
        reason: Some(AuditReason::try_new("Reason without fields")?),
    });
    let refused = nothing
        .err()
        .context("nothing to change")?
        .public_message()
        .into_owned();
    assert!(refused.contains("title, text, tags"), "{refused}");

    // Title bounds and control chars: 1..=300 chars, no control chars.
    assert!(
        validate_update_document_request(UpdateContentDocumentRequest {
            expected_revision: 1,
            external_key: None,
            title: Some(RecordTitle::try_new("a".repeat(RecordTitle::MAX_CHARS))?),
            text: None,
            tags: None,
            prefix: None,
            starts_on: None,
            ends_on: None,
            search_aliases: None,
            reason: None,
        })
        .is_ok()
    );
    [
        "".to_string(),
        "   \t ".to_string(),
        "a".repeat(RecordTitle::MAX_CHARS + 1),
        "Line 1\nLine 2".to_string(),
        "Tab\there".to_string(),
        "Null\0byte".to_string(),
    ]
    .into_iter()
    .for_each(|bad_title| {
        assert!(
            UpdateContentDocumentRequest::try_from(RawUpdateContentDocumentInput {
                expected_revision: 1,
                external_key: None,
                title: Some(bad_title),
                text: None,
                tags: None,
                prefix: None,
                starts_on: None,
                ends_on: None,
                search_aliases: None,
                reason: None,
            })
            .is_err()
        );
    });

    // Text with a NUL byte.
    ["hello\0world".to_string()]
        .into_iter()
        .for_each(|bad_body| {
            assert!(
                UpdateContentDocumentRequest::try_from(RawUpdateContentDocumentInput {
                    expected_revision: 1,
                    external_key: None,
                    title: None,
                    text: Some(bad_body),
                    tags: None,
                    prefix: None,
                    starts_on: None,
                    ends_on: None,
                    search_aliases: None,
                    reason: None,
                })
                .is_err()
            );
        });

    // Tags bounds: <= 50 tags, each <= 64 chars, no control chars.
    let fifty_tags: Vec<String> = (0..Tag::MAX_PER_DOCUMENT)
        .map(|i| format!("t{i}"))
        .collect();
    assert!(
        validate_update_document_request(UpdateContentDocumentRequest {
            expected_revision: 1,
            external_key: None,
            title: None,
            text: None,
            tags: Some(fifty_tags),
            prefix: None,
            starts_on: None,
            ends_on: None,
            search_aliases: None,
            reason: None,
        })
        .is_ok()
    );
    let fifty_one_tags: Vec<String> = (0..=Tag::MAX_PER_DOCUMENT)
        .map(|i| format!("t{i}"))
        .collect();
    assert!(
        validate_update_document_request(UpdateContentDocumentRequest {
            expected_revision: 1,
            external_key: None,
            title: None,
            text: None,
            tags: Some(fifty_one_tags),
            prefix: None,
            starts_on: None,
            ends_on: None,
            search_aliases: None,
            reason: None,
        })
        .is_err()
    );
    assert!(
        validate_update_document_request(UpdateContentDocumentRequest {
            expected_revision: 1,
            external_key: None,
            title: None,
            text: None,
            tags: Some(vec!["a".repeat(Tag::MAX_CHARS)]),
            prefix: None,
            starts_on: None,
            ends_on: None,
            search_aliases: None,
            reason: None,
        })
        .is_ok()
    );
    assert!(
        validate_update_document_request(UpdateContentDocumentRequest {
            expected_revision: 1,
            external_key: None,
            title: None,
            text: None,
            tags: Some(vec!["a".repeat(Tag::MAX_CHARS + 1)]),
            prefix: None,
            starts_on: None,
            ends_on: None,
            search_aliases: None,
            reason: None,
        })
        .is_err()
    );
    assert!(
        validate_update_document_request(UpdateContentDocumentRequest {
            expected_revision: 1,
            external_key: None,
            title: None,
            text: None,
            tags: Some(vec!["bad\ntag".to_string()]),
            prefix: None,
            starts_on: None,
            ends_on: None,
            search_aliases: None,
            reason: None,
        })
        .is_err()
    );

    // Reason bounds and control chars.
    assert!(
        UpdateContentDocumentRequest::try_from(RawUpdateContentDocumentInput {
            expected_revision: 1,
            external_key: None,
            title: Some("Ok".to_string()),
            text: None,
            tags: None,
            prefix: None,
            starts_on: None,
            ends_on: None,
            search_aliases: None,
            reason: Some("r".repeat(501)),
        })
        .is_err()
    );
    assert!(
        UpdateContentDocumentRequest::try_from(RawUpdateContentDocumentInput {
            expected_revision: 1,
            external_key: None,
            title: Some("Ok".to_string()),
            text: None,
            tags: None,
            prefix: None,
            starts_on: None,
            ends_on: None,
            search_aliases: None,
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
        let raw = parse_save_json(payload, 128 * 1024)?;
        let req = UpdateContentDocumentRequest::try_from(raw).map_err(unprocessable_entity)?;
        let validated = validate_update_document_request(req).map_err(unprocessable_entity)?;
        Ok(api_json(
            StatusCode::OK,
            &serde_json::json!({
                "body_len": validated.patch.body.as_ref().map(|body| body.as_ref().expose()).map(str::len).unwrap_or(0),
            }),
        ))
    }

    let inner_limit = 128 * 1024;
    let patch_router = Router::new()
        .route(
            "/api/content/records/{id}",
            patch(test_patch_handler).layer(DefaultBodyLimit::max(inner_limit)),
        )
        .layer(DefaultBodyLimit::max(64 * 1024));

    // 3a. 90 KiB payload (> outer 64 KiB, < inner 128 KiB) succeeds.
    let body_90k = format!(
        r#"{{"expected_revision":1,"text":"{}"}}"#,
        "b".repeat(90 * 1024)
    );
    let ok_resp = patch_router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::PATCH)
                .uri(format!("/api/content/records/{document_id}"))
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
        r#"{{"expected_revision":1,"text":"{}"}}"#,
        "c".repeat(140 * 1024)
    );
    let big_resp = patch_router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::PATCH)
                .uri(format!("/api/content/records/{document_id}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body_140k))?,
        )
        .await?;
    assert_eq!(big_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_no_store_headers(big_resp.headers());
    let big_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(big_resp.into_body(), 4096).await?)?;
    assert_eq!(big_json["code"], "payload_too_large");
    let message = big_json["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("more than 128"), "{big_json}");

    // 3c. Semantic validation failure returns 422 invalid_input.
    let bad_val_resp = patch_router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::PATCH)
                .uri(format!("/api/content/records/{document_id}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"expected_revision":1,"title":"   "}"#))?,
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
                .uri(format!("/api/content/records/{document_id}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"expected_revision":1,"title":"Ok","space":"evil"}"#,
                ))?,
        )
        .await?;
    assert_eq!(unknown_resp.status(), StatusCode::BAD_REQUEST);

    // 3e. Malformed UUID in path returns 400 Bad Request.
    let bad_id_resp = patch_router
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::PATCH)
                .uri("/api/content/records/not-a-uuid")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"expected_revision":1,"title":"Ok"}"#))?,
        )
        .await?;
    assert_eq!(bad_id_resp.status(), StatusCode::BAD_REQUEST);

    Ok(())
}
