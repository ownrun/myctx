use std::sync::Arc;

use anyhow::Context as _;
use axum::body::Body;
use axum::extract::{FromRequest, Multipart};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use myctx_blobs::BlobStore;
use myctx_database::records::files::place::UploadPlace;
use myctx_database::{Caller, ServiceError};
use myctx_transfers::TransferError;
use myctx_types::{EffectiveScopes, SpaceName, UploadFilename, UserId, Username, VersionUuid};

use super::*;
use crate::test_support::{local_files, stored_files};
use crate::transfers::download::{Download, ManagedBlob};
use crate::transfers::form::{MAX_DESCRIPTION_BYTES, read_bounded_multipart_text_field};
use crate::transfers::links::download::gateway_download;
use crate::transfers::links::multipart::verify_link_multipart_origin;
use crate::transfers::links::page::{UploadPageRenderParams, place_notice, render_upload_page};
use crate::transfers::links::upload::parse_and_stage_gateway_multipart;

async fn extract_first_field_text(
    body_value: &str,
    max_bytes: usize,
) -> anyhow::Result<Result<String, TransferError>> {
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

    // Oversized description is rejected before unbounded allocation
    let oversized = "a".repeat(MAX_DESCRIPTION_BYTES + 1);
    let err = extract_first_field_text(&oversized, MAX_DESCRIPTION_BYTES)
        .await?
        .err()
        .context("oversized description must fail")?;
    assert!(matches!(err, TransferError::TooLarge(_)));
    Ok(())
}

#[tokio::test]
async fn upload_error_response_maps_read_only_forbidden_to_403_html() -> anyhow::Result<()> {
    let resp = upload_error_response(
        ServiceError::NotAllowed(
            "You have read-only access to this document and cannot attach files.".to_string(),
        )
        .into(),
    );
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = axum::body::to_bytes(resp.into_body(), 16 * 1024).await?;
    let html = std::str::from_utf8(&body)?;
    assert!(html.contains("Access denied"));
    assert!(html.contains("read-only access"));
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn managed_blob_head_ignores_range_with_zero_s3_calls_and_handles_zero_byte_suffix()
-> anyhow::Result<()> {
    use myctx_test_stores::TestS3Fixture;

    let TestS3Fixture { mock, store, .. } =
        TestS3Fixture::open_default("head-test", "myb2").await?;
    let blobs: Arc<dyn BlobStore> = Arc::new(store);
    let fixture = local_files()?;
    let transfers = &fixture.transfers;

    // Put non-empty PDF blob
    let payload = b"%PDF-1.7 test document bytes".to_vec();
    let put = blobs
        .put(Box::pin(std::io::Cursor::new(payload.clone())), 4096)
        .await?;

    let empty_put = blobs
        .put(Box::pin(std::io::Cursor::new(Vec::new())), 4096)
        .await?;
    assert_eq!(empty_put.size_bytes, 0);
    let contents = [
        (&put, Some(put.size_bytes.try_into()?)),
        (&empty_put, Some(0)),
    ];
    let [file, empty] = stored_files(blobs, contents).await?;

    // 1. Ranged HEAD with persisted external_size_bytes -> 200 OK (NOT 206!), full Content-Length,
    //    NO Content-Range, and ZERO S3 calls!
    mock.reset_request_count();
    let mut range_headers = HeaderMap::new();
    range_headers.insert(header::RANGE, HeaderValue::from_static("bytes=0-3"));
    let blob = ManagedBlob::of(&file);
    let request = blob.request(transfers, &range_headers, true, false).await?;
    let head_resp = gateway_download(
        blob,
        request,
        "doc.pdf",
        "application/pdf",
        VersionUuid::now_v7(),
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
        ManagedBlob::of(&file),
        Download::get(transfers, &range_headers, false).await?,
        "doc.pdf",
        "application/pdf",
        VersionUuid::now_v7(),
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
        let blob = ManagedBlob::of(&file);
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
    let mut suffix_hdrs = HeaderMap::new();
    suffix_hdrs.insert(header::RANGE, HeaderValue::from_static("bytes=-100"));
    let resp_empty_suffix = gateway_download(
        ManagedBlob::of(&empty),
        Download::get(transfers, &suffix_hdrs, false).await?,
        "empty.bin",
        "application/octet-stream",
        VersionUuid::now_v7(),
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
        ManagedBlob::of(&empty),
        Download::get(transfers, &zero_explicit, false).await?,
        "empty.bin",
        "application/octet-stream",
        VersionUuid::now_v7(),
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
fn link_multipart_origin_allows_cli_and_same_origin_and_blocks_foreign() {
    let base = "https://ctx.example.com";

    // CLI without Origin or Sec-Fetch-Site -> allowed
    assert!(verify_link_multipart_origin(&HeaderMap::new(), base));

    // Same-origin browser Origin -> allowed
    let mut same = HeaderMap::new();
    same.insert(header::ORIGIN, HeaderValue::from_static(base));
    assert!(verify_link_multipart_origin(&same, base));

    // Foreign browser Origin -> blocked
    let mut foreign = HeaderMap::new();
    foreign.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://evil.test"),
    );
    assert!(!verify_link_multipart_origin(&foreign, base));

    // Origin: null -> blocked
    let mut null_orig = HeaderMap::new();
    null_orig.insert(header::ORIGIN, HeaderValue::from_static("null"));
    assert!(!verify_link_multipart_origin(&null_orig, base));

    // Cross-site Sec-Fetch-Site without Origin -> blocked
    let mut cross_sfs = HeaderMap::new();
    cross_sfs.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
    assert!(!verify_link_multipart_origin(&cross_sfs, base));

    // Same-origin Sec-Fetch-Site without Origin -> allowed
    let mut same_sfs = HeaderMap::new();
    same_sfs.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    assert!(verify_link_multipart_origin(&same_sfs, base));
}

#[tokio::test]
async fn gateway_multipart_checks_framing_and_final_filename() -> anyhow::Result<()> {
    use axum::http::Method;
    use tower::ServiceExt as _;

    let fixture = local_files()?;
    let transfers = Arc::new(fixture.transfers);
    #[expect(clippy::disallowed_methods, reason = "a caller of the test")]
    let caller = Caller::new(
        UserId::from_non_nil(uuid::Uuid::now_v7())?,
        EffectiveScopes::console_full(),
        "test",
    );

    let app = Router::new().route(
        "/upload",
        post(move |multipart: Multipart| async move {
            let place = UploadPlace::Replace {
                version: VersionUuid::now_v7(),
            };
            let parsed = async {
                let incoming = transfers.begin_upload(&caller, &place).await?;
                parse_and_stage_gateway_multipart(&transfers, incoming, &place, multipart).await
            };
            match parsed.await {
                Ok(form) => form.file.filename().to_owned().into_response(),
                Err(err) => upload_error_response(err),
            }
        })
        .layer(DefaultBodyLimit::max(2048)),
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

    // A small Office document goes through this form, even on a store that accepts other types in parts.
    let document = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"notes.docx\"\r\n\r\nPK\x03\x04demo document\r\n--{boundary}--\r\n"
    );
    let refused = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/upload")
                .header(header::CONTENT_TYPE, &ct)
                .body(Body::from(document))?,
        )
        .await?;
    assert_eq!(refused.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let body = axum::body::to_bytes(refused.into_body(), 16 * 1024).await?;
    assert!(std::str::from_utf8(&body)?.contains(&myctx_transfers::known_upload_format_names()));

    // 1. Oversized multipart framing/preamble triggers `LengthLimitError` inside
    //    `multipart.next_field()` and MUST map to 413 Payload Too Large (not 400).
    let oversized_preamble = format!(
        "{}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.pdf\"\r\n\r\n%PDF-1.4\n%%EOF\r\n--{boundary}--\r\n",
        "x".repeat(2048),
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
fn the_upload_page_names_who_can_open_the_file() -> anyhow::Result<()> {
    let readers = |others| {
        anyhow::Ok(myctx_database::records::files::place::UploadReaders {
            space: SpaceName::try_new("family")?,
            sensitive: others == 1,
            people: vec![Username::try_new("alice")?, Username::try_new("bob")?],
            others,
        })
    };
    assert!(place_notice(false, &readers(0)?).contains("<strong>alice, bob</strong></div>"));
    let one = place_notice(false, &readers(1)?);
    assert!(one.contains("alice, bob, 1 other person") && one.contains("It is sensitive"));
    assert!(place_notice(true, &readers(2)?).contains("alice, bob, 2 other people"));
    Ok(())
}

fn upload_page() -> UploadPageRenderParams<'static> {
    UploadPageRenderParams {
        remaining: jiff::SignedDuration::from_mins(15),
        strict_mime: false,
        place_notice: "",
        description_attr: "",
        escaped_tok: "tok123",
        script_nonce: "nonceXYZ",
        max_bytes: 26_214_400,
        multipart_enabled: true,
        upload_cutoff_bytes: 5_242_880,
    }
}

#[rstest::rstest]
#[case::disabled(false, false, 10_000_000, false)]
#[case::strict(true, true, 10_000_000, false)]
#[case::below_cutoff(true, false, 5_242_880, false)]
#[case::at_cutoff(true, false, 5_242_881, false)]
#[case::one_byte_above(true, false, 5_242_882, true)]
fn the_picker_offers_other_formats_only_if_a_file_can_use_them(
    #[case] multipart_enabled: bool,
    #[case] strict_mime: bool,
    #[case] max_bytes: u64,
    #[case] other_formats: bool,
) {
    // This cutoff rounds to the same label as both adjacent sizes.
    let html = render_upload_page(&UploadPageRenderParams {
        multipart_enabled,
        strict_mime,
        max_bytes,
        upload_cutoff_bytes: 5_242_881,
        ..upload_page()
    });
    assert!(html.contains(&myctx_transfers::known_upload_format_names()));
    assert!(html.contains("var uploadCutoffBytes = 5242881;"));
    assert!(html.contains("multipartEnabled && f.size > uploadCutoffBytes"));
    if other_formats {
        assert!(!html.contains(" accept="));
        assert!(html.contains("up to and including 5242881 bytes"));
        assert!(html.contains("Larger files can use any format with JavaScript enabled."));
    } else {
        assert!(html.contains(
            r#" accept="application/pdf,image/jpeg,image/png,image/gif,image/webp,image/heic""#
        ));
        assert!(html.contains("Only these formats are allowed."));
        assert!(!html.contains("any format"));
    }
}

#[test]
fn render_upload_page_interpolates_all_placeholders_without_leftovers() {
    let html = render_upload_page(&upload_page());
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.ends_with("</html>"));
    assert!(!html.contains("{{"));
    assert!(!html.contains("}}"));
    assert!(html.contains(r#"action="/u/tok123""#));
    assert!(html.contains(r#"<script nonce="nonceXYZ">"#));
    assert!(html.contains("var maxBytes = 26214400;"));
    assert!(
        html.split_once(r#"name="description""#)
            .is_some_and(|(before, after)| {
                !before.contains(r#"name="file""#) && after.contains(r#"name="file""#)
            })
    );
    assert!(html.contains("var multipartEnabled = true;"));
    assert!(html.contains("var uploadCutoffBytes = 5242880;"));
}

/// A browser sends the form, so each error has to be a page.
#[tokio::test]
async fn a_broken_form_gets_a_page() -> anyhow::Result<()> {
    let files = local_files()?;
    let base = "https://ctx.example.com";
    let (_, uploads) = split_routers(Arc::new(files.transfers), base);
    let request = Request::builder()
        .method("POST")
        .uri("/u/tok")
        .header(header::ORIGIN, base)
        .body(Body::from("no form"))?;
    let answer = tower::ServiceExt::oneshot(uploads, request).await?;
    assert_eq!(answer.status(), StatusCode::BAD_REQUEST);
    let kind = answer.headers().get(header::CONTENT_TYPE).context("type")?;
    assert!(kind.to_str()?.starts_with("text/html"), "{kind:?}");
    assert!(
        answer
            .headers()
            .contains_key(header::CONTENT_SECURITY_POLICY)
    );
    Ok(())
}
