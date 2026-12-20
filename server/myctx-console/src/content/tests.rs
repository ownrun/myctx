use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use axum::body::{Body, Bytes};
use axum::extract::multipart::MultipartRejection;
use axum::extract::{Multipart, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use myctx_blobs::BlobStore;
use myctx_blobs::registry::StoreRegistry;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use myctx_core::types::{BlobRef, MAX_QUERY_CHARS};
use myctx_core::validated::{
    EffectiveScopes, MAX_LINK_RELATION_CHARS, MAX_SECRET_KEY_CHARS, MAX_SHORT_DESCRIPTION_CHARS,
};
use myctx_files::security::resolve_and_enforce_upload_policy;
use myctx_files::upload::{MAX_DESCRIPTION_BYTES, StagedUpload, map_multipart_rejection};
use myctx_sources::store::AUDIT_ACTOR_UI;
use myctx_store::documents::DocumentSortOrder as SortOrder;
use myctx_store::secrets::{MAX_SECRET_DATA_BYTES, MAX_SECRET_KEYS};
use myctx_store::{access_level_str, compute_body_pagination};
use rstest::rstest;
use tokio::io::AsyncReadExt as _;
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use super::dto::*;
use super::files::*;
use super::mutations::*;
use super::parsing::*;
use super::upload::*;
use crate::routes::api_json;

fn seg(text: &str, highlight: bool) -> SnippetSegment {
    SnippetSegment {
        text: text.to_string(),
        highlight,
    }
}

#[rstest]
#[case::empty("", "", vec![])]
#[case::plain_only("Plain summary text", "Plain summary text", vec![seg("Plain summary text", false)])]
#[case::single_match("Renew **passport** soon", "Renew passport soon", vec![seg("Renew ", false), seg("passport", true), seg(" soon", false)])]
#[case::multiple_matches("**Alice** renewed **passport** in **2026**", "Alice renewed passport in 2026", vec![seg("Alice", true), seg(" renewed ", false), seg("passport", true), seg(" in ", false), seg("2026", true)])]
#[case::unterminated_trailing("Truncated **passpor", "Truncated passpor", vec![seg("Truncated passpor", false)])]
#[case::empty_markers("Before **** after", "Before  after", vec![seg("Before  after", false)])]
#[case::bilingual_ru("Нужно продлить **паспорт** до **весны**", "Нужно продлить паспорт до весны", vec![seg("Нужно продлить ", false), seg("паспорт", true), seg(" до ", false), seg("весны", true)])]
#[case::literal_html_untouched("Check <b>tag</b> and **match**", "Check <b>tag</b> and match", vec![seg("Check <b>tag</b> and ", false), seg("match", true)])]
fn parse_search_snippet_cases(
    #[case] raw: &str,
    #[case] expected_plain: &str,
    #[case] expected_segments: Vec<SnippetSegment>,
) {
    let (plain, segments) = parse_search_snippet(raw);
    assert_eq!(plain, expected_plain);
    assert_eq!(segments, expected_segments);
}

#[rstest]
#[case::plain("Hello world 2026.", "Hello world 2026.")]
#[case::markdown_table(
    "## Italy 2026 | City | Dates | |---|---| | Rome | Jun 1 |",
    "Italy 2026 City Dates Rome Jun 1"
)]
#[case::only_dividers("| --- | :---: | --- |", "")]
fn clean_browse_snippet_cases(#[case] raw: &str, #[case] expected: &str) {
    assert_eq!(clean_browse_snippet(raw), expected);
}

#[test]
fn documents_query_clamping_and_defaults() -> anyhow::Result<()> {
    let defaults =
        parse_documents_params(&DocumentsQuery::default()).map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(defaults.query, None);
    assert_eq!(defaults.space, None);
    assert!(defaults.tags.is_empty());
    assert_eq!(defaults.origin, None);
    assert_eq!(defaults.source_prefix, None);
    assert_eq!(defaults.expiring_days, None);
    assert!(!defaults.include_archived);
    assert_eq!(defaults.sort, None);
    assert_eq!(defaults.limit, 30);
    assert_eq!(defaults.offset, 0);

    // Empty strings treated cleanly as omitted
    let empties = parse_documents_params(&DocumentsQuery {
        q: Some("   ".into()),
        space: Some("".into()),
        tag: Some("  ".into()),
        tags: Some(" , , ".into()),
        origin: Some("  ".into()),
        source_prefix: Some(" ".into()),
        expiring_days: Some("".into()),
        include_archived: Some("".into()),
        sort: Some("  ".into()),
        limit: Some("".into()),
        offset: Some("".into()),
    })
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(empties, defaults);

    // Out-of-range values clamp cleanly; multi-tag merges legacy `tag` + `tags` with Unicode folding & dedup
    let clamped_hi = parse_documents_params(&DocumentsQuery {
        q: Some("  Passport  ".into()),
        space: Some(" Family ".into()),
        tag: Some(" Travel ".into()),
        tags: Some("Школа, travel , Kid1 ".into()),
        origin: Some("EMAIL".into()),
        source_prefix: Some("019A2B3C4D5E".into()),
        expiring_days: Some("99999".into()),
        include_archived: Some("true".into()),
        sort: Some(" TITLE ".into()),
        limit: Some("999".into()),
        offset: Some("99999".into()),
    })
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(clamped_hi.query.as_deref(), Some("Passport"));
    assert_eq!(clamped_hi.space.as_deref(), Some("family"));
    assert_eq!(clamped_hi.tags, vec!["школа", "travel", "kid1"]);
    assert_eq!(clamped_hi.origin, Some(OriginFilter::Email));
    assert_eq!(
        clamped_hi.source_prefix.as_deref(),
        Some("email:019a2b3c4d5e:")
    );
    assert_eq!(clamped_hi.expiring_days, Some(3650));
    assert!(clamped_hi.include_archived);
    assert_eq!(clamped_hi.sort, Some(SortOrder::Title));
    assert_eq!(clamped_hi.limit, 50);
    assert_eq!(clamped_hi.offset, 5000);

    let clamped_lo = parse_documents_params(&DocumentsQuery {
        origin: Some("note".into()),
        expiring_days: Some("-10".into()),
        limit: Some("0".into()),
        offset: Some("-5".into()),
        ..Default::default()
    })
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(clamped_lo.origin, Some(OriginFilter::Note));
    assert_eq!(clamped_lo.expiring_days, Some(1));
    assert_eq!(clamped_lo.limit, 1);
    assert_eq!(clamped_lo.offset, 0);
    Ok(())
}

#[test]
fn documents_query_rejects_invalid_tags_origin_and_source_prefix() -> anyhow::Result<()> {
    // >10 distinct tags rejected
    let eleven_tags = (0..=MAX_FILTER_TAGS_COUNT)
        .map(|i| format!("t{i}"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(
        parse_documents_params(&DocumentsQuery {
            tags: Some(eleven_tags),
            ..Default::default()
        })
        .is_err()
    );
    // Exactly 10 tags accepted
    let ten_tags = (0..MAX_FILTER_TAGS_COUNT)
        .map(|i| format!("t{i}"))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        parse_documents_params(&DocumentsQuery {
            tags: Some(ten_tags),
            ..Default::default()
        })
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .tags
        .len(),
        MAX_FILTER_TAGS_COUNT
    );

    // Invalid origin allowlist
    assert!(
        parse_documents_params(&DocumentsQuery {
            origin: Some("sms".into()),
            ..Default::default()
        })
        .is_err()
    );

    // Invalid source_prefix: too short, too long, non-hex
    for bad in ["1234567", &"a".repeat(33), "zzzzzzzz", "1234-5678"] {
        assert!(
            parse_documents_params(&DocumentsQuery {
                source_prefix: Some(bad.into()),
                ..Default::default()
            })
            .is_err(),
            "expected source_prefix `{bad}` to be rejected"
        );
    }
    // Valid 8-char and 32-char hex prefixes accepted
    assert_eq!(
        parse_source_prefix(Some("deadbeef"))
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .as_deref(),
        Some("email:deadbeef:")
    );
    let hex32 = "0123456789abcdef0123456789abcdef";
    assert_eq!(
        parse_source_prefix(Some(hex32))
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .as_deref(),
        Some(format!("email:{hex32}:").as_str())
    );
    Ok(())
}

#[test]
fn documents_query_rejects_oversized_q_and_malformed_numbers() -> anyhow::Result<()> {
    let too_long = "a".repeat(MAX_QUERY_CHARS + 1);
    let Err(err) = parse_documents_params(&DocumentsQuery {
        q: Some(too_long),
        ..Default::default()
    }) else {
        anyhow::bail!("expected error for oversized query");
    };
    assert!(err.contains("maximum length"));

    let at_limit = "a".repeat(MAX_QUERY_CHARS);
    assert!(
        parse_documents_params(&DocumentsQuery {
            q: Some(at_limit),
            ..Default::default()
        })
        .is_ok()
    );

    assert!(
        parse_documents_params(&DocumentsQuery {
            limit: Some("abc".into()),
            ..Default::default()
        })
        .is_err()
    );
    assert!(
        parse_documents_params(&DocumentsQuery {
            include_archived: Some("maybe".into()),
            ..Default::default()
        })
        .is_err()
    );
    Ok(())
}

#[rstest]
#[case::omitted(None, Ok(None))]
#[case::empty(Some(""), Ok(None))]
#[case::whitespace(Some("   "), Ok(None))]
#[case::updated(Some("updated"), Ok(Some(SortOrder::Updated)))]
#[case::created(Some("  CREATED "), Ok(Some(SortOrder::Created)))]
#[case::title(Some("Title"), Ok(Some(SortOrder::Title)))]
#[case::expiring(Some("expiring"), Ok(Some(SortOrder::Expiring)))]
#[case::version(Some("VERSION"), Ok(Some(SortOrder::Version)))]
#[case::relevance(Some("relevance"), Ok(Some(SortOrder::Relevance)))]
#[case::rejects_unknown(Some("drop_table"), Err("Invalid sort parameter."))]
#[case::rejects_sql_injection(
    Some("updated; DROP TABLE context.documents"),
    Err("Invalid sort parameter.")
)]
#[case::rejects_desc_suffix(Some("updated_desc"), Err("Invalid sort parameter."))]
fn parse_sort_param_cases(
    #[case] raw: Option<&str>,
    #[case] expected: Result<Option<SortOrder>, &str>,
) {
    assert_eq!(parse_sort_param(raw), expected.map_err(str::to_string));
}

#[test]
fn detail_query_clamping_and_pagination() -> anyhow::Result<()> {
    let defaults =
        parse_detail_params(&DocumentDetailQuery::default()).map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(defaults.body_offset, 0);
    assert_eq!(defaults.max_body_chars, 50_000);
    assert!(!defaults.include_archived);

    let clamped = parse_detail_params(&DocumentDetailQuery {
        focus_file: None,
        body_offset: Some("-50".into()),
        max_body_chars: Some("500".into()),
        include_archived: Some("1".into()),
    })
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(clamped.body_offset, 0);
    assert_eq!(clamped.max_body_chars, 1_000);
    assert!(clamped.include_archived);

    let clamped_hi = parse_detail_params(&DocumentDetailQuery {
        focus_file: None,
        body_offset: Some("1000".into()),
        max_body_chars: Some("999999".into()),
        include_archived: None,
    })
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(clamped_hi.body_offset, 1000);
    assert_eq!(clamped_hi.max_body_chars, 100_000);

    let max_offset = parse_detail_params(&DocumentDetailQuery {
        focus_file: None,
        body_offset: Some(i32::MAX.to_string()),
        max_body_chars: None,
        include_archived: None,
    })
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(max_offset.body_offset, i32::MAX - 1);
    assert_eq!(
        normalize_opt_filter(Some("  Школа ")).as_deref(),
        Some("школа")
    );
    assert_eq!(clamped_hi.max_body_chars, 100_000);

    // Body pagination math
    assert_eq!(
        compute_body_pagination(0, 120_000, 50_000),
        (120_000, 0, true, Some(50_000))
    );
    assert_eq!(
        compute_body_pagination(100_000, 120_000, 20_000),
        (120_000, 100_000, false, None)
    );
    assert_eq!(
        compute_body_pagination(200_000, 120_000, 0),
        (120_000, 200_000, false, None)
    );
    Ok(())
}

#[test]
fn classify_file_for_ui_hides_blob_uri_and_keeps_external_refs() {
    let hex = "a".repeat(64);
    let blob_uri = format!("blob:sha256/{hex}");
    let (dl, blob_ref, pub_uri) = classify_file_for_ui(false, Some(&blob_uri));
    assert!(dl);
    assert_eq!(blob_ref.as_ref().map(BlobRef::to_uri), Some(blob_uri));
    assert_eq!(pub_uri, None);

    let store_uri = format!("store:myb2/v1/{}", Uuid::now_v7());
    let (dl, blob_ref, pub_uri) = classify_file_for_ui(false, Some(&store_uri));
    assert!(dl);
    assert_eq!(blob_ref.as_ref().map(BlobRef::to_uri), Some(store_uri));
    assert_eq!(pub_uri, None);

    let (dl, blob_ref, pub_uri) = classify_file_for_ui(false, Some("store:malformed/bad"));
    assert!(!dl);
    assert_eq!(blob_ref, None);
    assert_eq!(pub_uri, None);

    let (dl, blob_ref, pub_uri) = classify_file_for_ui(false, Some("blob:sha256/nothex"));
    assert!(!dl);
    assert_eq!(blob_ref, None);
    assert_eq!(pub_uri, None);

    let (dl, blob_ref, pub_uri) = classify_file_for_ui(true, None);
    assert!(dl);
    assert_eq!(blob_ref, None);
    assert_eq!(pub_uri, None);

    let (dl, blob_ref, pub_uri) = classify_file_for_ui(false, Some("paperless:doc/142"));
    assert!(!dl);
    assert_eq!(blob_ref, None);
    assert_eq!(pub_uri.as_deref(), Some("paperless:doc/142"));

    let (dl, blob_ref, pub_uri) = classify_file_for_ui(false, Some("immich:asset/1234"));
    assert!(!dl);
    assert_eq!(blob_ref, None);
    assert_eq!(pub_uri.as_deref(), Some("immich:asset/1234"));
}

#[rstest]
#[case::pdf(true, "application/pdf", Some("pdf"))]
#[case::png(true, "image/png", Some("image"))]
#[case::jpeg_upper(true, "IMAGE/JPEG", Some("image"))]
#[case::heic(true, "image/heic", Some("image"))]
#[case::text_plain(true, "text/plain; charset=utf-8", Some("text"))]
#[case::markdown(true, "text/markdown", Some("text"))]
#[case::json(true, "application/json", Some("text"))]
#[case::yaml(true, "application/x-yaml", Some("text"))]
#[case::rejects_svg(true, "image/svg+xml", None)]
#[case::rejects_html(true, "text/html", None)]
#[case::rejects_octet(true, "application/octet-stream", None)]
#[case::not_downloadable(false, "application/pdf", None)]
fn classify_preview_kind_cases(
    #[case] downloadable: bool,
    #[case] mime: &str,
    #[case] expected: Option<&'static str>,
) {
    assert_eq!(classify_preview_kind(downloadable, mime), expected);
}

#[test]
fn content_download_headers_force_attachment_and_sandbox() -> anyhow::Result<()> {
    let mut headers = HeaderMap::new();
    apply_content_file_headers(
        &mut headers,
        "паспорт scan.pdf",
        "application/pdf",
        ContentFileDisposition::Attachment,
        1234,
        true,
        None,
    );
    let cd = headers
        .get(header::CONTENT_DISPOSITION)
        .context("missing content-disposition")?
        .to_str()?;
    assert!(cd.starts_with("attachment; "));
    assert!(cd.contains("filename*=UTF-8''"));
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .context("missing content-type")?,
        "application/pdf"
    );
    assert_eq!(
        headers
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .context("missing x-content-type-options")?,
        "nosniff"
    );
    assert_eq!(
        headers
            .get(header::CONTENT_SECURITY_POLICY)
            .context("missing content-security-policy")?,
        CSP_ATTACHMENT_SANDBOX
    );
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .context("missing cache-control")?,
        "private, no-store"
    );
    assert_eq!(
        headers.get(header::PRAGMA).context("missing pragma")?,
        "no-cache"
    );
    assert_eq!(
        headers
            .get(header::REFERRER_POLICY)
            .context("missing referrer-policy")?,
        "no-referrer"
    );
    assert_eq!(
        headers.get(HEADER_CORP).context("missing corp header")?,
        "same-origin"
    );
    assert_eq!(
        headers
            .get(header::X_FRAME_OPTIONS)
            .context("missing x-frame-options")?,
        "DENY"
    );
    assert_eq!(
        headers
            .get(header::ACCEPT_RANGES)
            .context("missing accept-ranges")?,
        "bytes"
    );
    Ok(())
}

#[test]
fn content_inline_headers_and_magic_byte_fail_closed() -> anyhow::Result<()> {
    // 1. HTML disguised as application/pdf -> fails closed to attachment + octet-stream + sandbox + DENY
    let (disp, mime) = resolve_content_file_mode(
        true,
        "application/pdf",
        Some(b"<!DOCTYPE html><script>alert(1)</script>"),
    );
    assert_eq!(disp, ContentFileDisposition::Attachment);
    assert_eq!(mime, "application/octet-stream");
    let mut h_spoof = HeaderMap::new();
    apply_content_file_headers(&mut h_spoof, "fake.pdf", &mime, disp, 40, false, None);
    assert!(
        h_spoof
            .get(header::CONTENT_DISPOSITION)
            .context("missing content-disposition")?
            .to_str()?
            .starts_with("attachment; ")
    );
    assert_eq!(
        h_spoof
            .get(header::CONTENT_TYPE)
            .context("missing content-type")?,
        "application/octet-stream"
    );
    assert_eq!(
        h_spoof
            .get(header::CONTENT_SECURITY_POLICY)
            .context("missing content-security-policy")?,
        CSP_ATTACHMENT_SANDBOX
    );
    assert_eq!(
        h_spoof
            .get(header::X_FRAME_OPTIONS)
            .context("missing x-frame-options")?,
        "DENY"
    );
    assert_eq!(
        h_spoof.get(HEADER_CORP).context("missing corp header")?,
        "same-origin"
    );

    // 2. Valid PNG disguised as application/pdf -> fails closed
    let png_head = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
    let (disp_mismatch, mime_mismatch) =
        resolve_content_file_mode(true, "application/pdf", Some(png_head));
    assert_eq!(disp_mismatch, ContentFileDisposition::Attachment);
    assert_eq!(mime_mismatch, "application/octet-stream");

    // 3. Disallowed SVG / text/html -> fails closed
    let (disp_svg, mime_svg) =
        resolve_content_file_mode(true, "image/svg+xml", Some(b"<svg></svg>"));
    assert_eq!(disp_svg, ContentFileDisposition::Attachment);
    assert_eq!(mime_svg, "application/octet-stream");

    // 4. Verified PDF -> inline + application/pdf + object-src 'self' + frame-ancestors 'self' + SAMEORIGIN
    let (disp_pdf, mime_pdf) =
        resolve_content_file_mode(true, "application/pdf", Some(b"%PDF-1.7\n..."));
    assert_eq!(disp_pdf, ContentFileDisposition::InlinePdf);
    assert_eq!(mime_pdf, "application/pdf");
    let mut h_pdf = HeaderMap::new();
    apply_content_file_headers(&mut h_pdf, "scan.pdf", &mime_pdf, disp_pdf, 100, true, None);
    assert!(
        h_pdf
            .get(header::CONTENT_DISPOSITION)
            .context("missing content-disposition")?
            .to_str()?
            .starts_with("inline; ")
    );
    assert_eq!(
        h_pdf
            .get(header::CONTENT_TYPE)
            .context("missing content-type")?,
        "application/pdf"
    );
    assert_eq!(
        h_pdf
            .get(header::CONTENT_SECURITY_POLICY)
            .context("missing content-security-policy")?,
        CSP_INLINE_PDF
    );
    assert_eq!(
        h_pdf
            .get(header::X_FRAME_OPTIONS)
            .context("missing x-frame-options")?,
        "SAMEORIGIN"
    );
    assert_eq!(
        h_pdf.get(HEADER_CORP).context("missing corp header")?,
        "same-origin"
    );

    // 5. Verified PNG -> inline + image/png + sandbox CSP + DENY
    let (disp_png, mime_png) = resolve_content_file_mode(true, "IMAGE/PNG", Some(png_head));
    assert_eq!(disp_png, ContentFileDisposition::InlineImage("image/png"));
    assert_eq!(mime_png, "image/png");
    let mut h_png = HeaderMap::new();
    apply_content_file_headers(
        &mut h_png,
        "photo.png",
        &mime_png,
        disp_png,
        100,
        true,
        None,
    );
    assert!(
        h_png
            .get(header::CONTENT_DISPOSITION)
            .context("missing content-disposition")?
            .to_str()?
            .starts_with("inline; ")
    );
    assert_eq!(
        h_png
            .get(header::CONTENT_TYPE)
            .context("missing content-type")?,
        "image/png"
    );
    assert_eq!(
        h_png
            .get(header::CONTENT_SECURITY_POLICY)
            .context("missing content-security-policy")?,
        CSP_ATTACHMENT_SANDBOX
    );
    assert_eq!(
        h_png
            .get(header::X_FRAME_OPTIONS)
            .context("missing x-frame-options")?,
        "DENY"
    );
    assert_eq!(
        h_png.get(HEADER_CORP).context("missing corp header")?,
        "same-origin"
    );
    Ok(())
}

#[test]
fn content_file_etag_revalidation_and_headers() -> anyhow::Result<()> {
    let sha = "a".repeat(64);
    let etag_inline = build_content_file_etag(&sha, true).context("expected inline etag")?;
    let etag_dl = build_content_file_etag(&sha, false).context("expected dl etag")?;
    assert_eq!(etag_inline, format!("\"sha256:{sha}-inline\""));
    assert_eq!(etag_dl, format!("\"sha256:{sha}-dl\""));
    assert_ne!(etag_inline, etag_dl);
    assert!(build_content_file_etag("", true).is_none());
    assert!(build_content_file_etag("not-a-sha256", true).is_none());

    // If-None-Match matching: exact, weak prefix, comma list, wildcard, mismatch.
    for (hdr, expected) in [
        (etag_inline.as_str(), true),
        (&format!("W/{etag_inline}"), true),
        (&format!("\"other\", {etag_inline}, \"third\""), true),
        ("*", true),
        (etag_dl.as_str(), false),
        ("\"different\"", false),
    ] {
        let mut req_h = HeaderMap::new();
        req_h.insert(header::IF_NONE_MATCH, HeaderValue::from_str(hdr)?);
        assert_eq!(
            if_none_match_matches(&req_h, &etag_inline),
            expected,
            "If-None-Match={hdr}"
        );
    }

    // 200 headers with ETag use `private, no-cache` + `Vary: Cookie`.
    let mut ok_h = HeaderMap::new();
    apply_content_file_headers(
        &mut ok_h,
        "passport.jpg",
        "image/jpeg",
        ContentFileDisposition::InlineImage("image/jpeg"),
        4096,
        true,
        Some(&etag_inline),
    );
    assert_eq!(
        ok_h.get(header::ETAG).context("missing etag")?,
        etag_inline.as_str()
    );
    assert_eq!(
        ok_h.get(header::CACHE_CONTROL)
            .context("missing cache-control")?,
        "private, no-cache"
    );
    assert_eq!(ok_h.get(header::VARY).context("missing vary")?, "Cookie");
    assert!(ok_h.get(header::PRAGMA).is_none());

    // 304 headers preserve ETag, Cache-Control, Vary, and security headers.
    let mut nm_h = HeaderMap::new();
    apply_content_file_not_modified_headers(&mut nm_h, &etag_inline);
    assert_eq!(
        nm_h.get(header::ETAG).context("missing 304 etag")?,
        etag_inline.as_str()
    );
    assert_eq!(
        nm_h.get(header::CACHE_CONTROL)
            .context("missing 304 cache-control")?,
        "private, no-cache"
    );
    assert_eq!(
        nm_h.get(header::VARY).context("missing 304 vary")?,
        "Cookie"
    );
    assert_eq!(
        nm_h.get(header::X_CONTENT_TYPE_OPTIONS)
            .context("missing nosniff")?,
        "nosniff"
    );
    assert_eq!(
        nm_h.get(HEADER_CORP).context("missing corp")?,
        "same-origin"
    );
    Ok(())
}

#[tokio::test]
async fn read_sniff_prefix_preserves_exact_stream_bytes_for_all_lengths() -> anyhow::Result<()> {
    for payload in [
        Vec::new(),
        b"short".to_vec(),
        b"0123456789abcdef".to_vec(),
        b"%PDF-1.7\nfull payload longer than sixteen bytes!".to_vec(),
    ] {
        let mut reader = Cursor::new(payload.clone());
        let prefix = read_sniff_prefix(&mut reader).await?;
        assert_eq!(prefix.len(), payload.len().min(16));
        let mut combined = Cursor::new(prefix).chain(reader);
        let mut reconstructed = Vec::new();
        combined.read_to_end(&mut reconstructed).await?;
        assert_eq!(reconstructed, payload);
    }
    Ok(())
}

#[test]
fn extract_body_uuids_handles_dedup_self_exclusion_and_boundaries() -> anyhow::Result<()> {
    let self_id = Uuid::parse_str("019450a1-0000-7000-8000-000000000001")?;
    let ref_a = Uuid::parse_str("019450a1-0000-7000-8000-000000000002")?;
    let ref_b = Uuid::parse_str("019450a1-0000-7000-8000-000000000003")?;
    let ref_c = Uuid::parse_str("019450a1-0000-7000-8000-000000000004")?;

    let body = format!(
        "Self: {self_id}\nSee also [{ref_a}](documents/{ref_a}) and ({ref_b}).\n\
         Invalid hex boundary: f{ref_c} or {ref_c}a.\n\
         Valid third: {ref_c}"
    );
    assert_eq!(
        extract_body_uuids(&body, self_id, 5),
        vec![ref_a, ref_b, ref_c]
    );
    assert_eq!(extract_body_uuids(&body, self_id, 2), vec![ref_a, ref_b]);
    assert!(extract_body_uuids("no uuids here", self_id, 5).is_empty());
    Ok(())
}

#[test]
fn version_detail_query_clamping() -> anyhow::Result<()> {
    let defaults = parse_version_detail_params(&VersionDetailQuery::default())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(defaults.body_offset, 0);
    assert_eq!(defaults.max_body_chars, 50_000);

    let clamped = parse_version_detail_params(&VersionDetailQuery {
        body_offset: Some(i32::MAX.to_string()),
        max_body_chars: Some("500".into()),
    })
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(clamped.body_offset, i32::MAX - 1);
    assert_eq!(clamped.max_body_chars, 1_000);
    Ok(())
}

#[test]
fn content_mutation_validation_and_access_level_mapping() -> anyhow::Result<()> {
    assert_eq!(access_level_str(3), "owner");
    assert_eq!(access_level_str(2), "write");
    assert_eq!(access_level_str(1), "read");
    assert_eq!(access_level_str(0), "read");

    // Reason defaults, trims, enforces 500-char limit and blocks control chars
    assert_eq!(
        validate_mutation_reason(None, "Archived from web console")
            .map_err(|e| anyhow::anyhow!("{e}"))?,
        "Archived from web console"
    );
    assert_eq!(
        validate_mutation_reason(Some("   "), "Restored from web console")
            .map_err(|e| anyhow::anyhow!("{e}"))?,
        "Restored from web console"
    );
    assert_eq!(
        validate_mutation_reason(Some("  Superseded by 2026 scan  "), "default")
            .map_err(|e| anyhow::anyhow!("{e}"))?,
        "Superseded by 2026 scan"
    );
    assert!(validate_mutation_reason(Some(&"a".repeat(500)), "d").is_ok());
    assert!(validate_mutation_reason(Some(&"a".repeat(501)), "d").is_err());
    assert!(validate_mutation_reason(Some("bad\nnewline"), "d").is_err());
    assert!(validate_mutation_reason(Some("bad\0nul"), "d").is_err());

    // Bulk archive IDs validation: 1..=100, deduplicates preserving order
    assert!(validate_bulk_archive_ids(&[]).is_err());
    let a = Uuid::now_v7();
    let b = Uuid::now_v7();
    let c = Uuid::now_v7();
    assert_eq!(
        validate_bulk_archive_ids(&[a, b, a, c, b]).map_err(|e| anyhow::anyhow!("{e}"))?,
        vec![a, b, c]
    );
    let over_limit: Vec<Uuid> = (0..101).map(|_| Uuid::now_v7()).collect();
    assert!(validate_bulk_archive_ids(&over_limit).is_err());
    let at_limit: Vec<Uuid> = (0..100).map(|_| Uuid::now_v7()).collect();
    assert_eq!(
        validate_bulk_archive_ids(&at_limit)
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .len(),
        100
    );

    // Request payloads reject unknown fields
    let ok_mut: ContentDocumentMutationRequest =
        serde_json::from_str(r#"{"expected_version": 3}"#)?;
    assert_eq!(ok_mut.expected_version, 3);
    assert!(ok_mut.reason.is_none());
    assert!(
        serde_json::from_str::<ContentDocumentMutationRequest>(
            r#"{"expected_version": 3, "extra": true}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<ContentBulkArchiveRequest>(r#"{"ids": [], "unknown": 1}"#).is_err()
    );
    Ok(())
}

#[test]
fn secret_reveal_validation_and_debug_redaction() -> Result<(), Box<dyn std::error::Error>> {
    let (ver, reason) = parse_secret_reveal_body(&Bytes::new())?;
    assert_eq!(ver, None);
    assert_eq!(reason, "Revealed secret in web console");

    let (ver2, reason2) = parse_secret_reveal_body(&Bytes::from_static(b"{}"))?;
    assert_eq!(ver2, None);
    assert_eq!(reason2, "Revealed secret in web console");

    let (ver3, reason3) = parse_secret_reveal_body(&Bytes::from_static(
        br#"{"version": 2, "reason": "Check passport number"}"#,
    ))?;
    assert_eq!(ver3, Some(2));
    assert_eq!(reason3, "Check passport number");

    assert!(parse_secret_reveal_body(&Bytes::from_static(br#"{"version": 0}"#)).is_err());
    assert!(parse_secret_reveal_body(&Bytes::from_static(br#"{"version": -1}"#)).is_err());
    assert!(parse_secret_reveal_body(&Bytes::from_static(br#"{"extra": true}"#)).is_err());
    assert!(parse_secret_reveal_body(&Bytes::from_static(br#"{"reason": "bad\nline"}"#)).is_err());

    let sample = SecretRevealResponse {
        document_id: Uuid::now_v7(),
        space: "alice".to_string(),
        version: 1,
        latest_version: 1,
        is_historical: false,
        updated_by: "alice".to_string(),
        updated_at: "2026-12-14T00:00:00Z".to_string(),
        data: serde_json::json!({"ssn": "123-45-6789"}),
    };
    let dbg = format!("{sample:?}");
    assert!(!dbg.contains("123-45-6789"));
    assert!(!dbg.contains("ssn"));
    assert!(dbg.contains("[REDACTED]"));
    Ok(())
}

#[rstest]
#[case::disabled_server((false, true, true, true), true, 3, false, (false, false))]
#[case::no_vault_usage((true, false, true, true), true, 3, false, (false, false))]
#[case::no_select_priv((true, true, false, true), true, 3, false, (false, false))]
#[case::no_write_priv((true, true, true, false), true, 3, false, (true, false))]
#[case::no_secret_writable((true, true, true, true), false, 2, false, (false, true))]
#[case::read_only_member((true, true, true, true), true, 1, false, (true, false))]
#[case::archived_owner((true, true, true, true), true, 3, true, (true, false))]
#[case::active_owner_with_secret((true, true, true, true), true, 3, false, (true, true))]
fn compute_secret_capabilities_cases(
    #[case] flags: (bool, bool, bool, bool),
    #[case] has_secret: bool,
    #[case] my_access: i16,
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
fn put_secret_request_validation_and_debug_redaction() -> anyhow::Result<()> {
    let req = PutSecretRequest {
        data: serde_json::json!({
            "  passport_number  ": "AB1234567",
            "pin": 9876,
            "active": true,
            "note": null,
        }),
        expected_version: Some(0),
        reason: None,
    };

    // Custom Debug must NEVER leak secret keys or values.
    let dbg = format!("{req:?}");
    assert!(!dbg.contains("AB1234567"));
    assert!(!dbg.contains("passport_number"));
    assert!(!dbg.contains("9876"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(dbg.contains("expected_version: Some(0)"));

    // Valid normalization & default reason.
    let (normalized, exp_ver, reason) =
        validate_put_secret_payload(&req).map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(exp_ver, Some(0));
    assert_eq!(reason, "Updated secret in web console");
    assert_eq!(normalized["passport_number"], "AB1234567");
    assert_eq!(normalized["pin"], 9876);
    assert_eq!(normalized["active"], true);
    assert!(normalized["note"].is_null());

    // Reject unknown fields via deny_unknown_fields.
    assert!(
        serde_json::from_str::<PutSecretRequest>(
            r#"{"data":{"a":"b"},"expected_version":1,"extra":true}"#
        )
        .is_err()
    );

    // Reject non-object data and empty object.
    for bad_data in [
        serde_json::json!([]),
        serde_json::json!("secret"),
        serde_json::json!(123),
        serde_json::json!(null),
        serde_json::json!({}),
    ] {
        let bad = PutSecretRequest {
            data: bad_data,
            expected_version: None,
            reason: None,
        };
        assert!(validate_put_secret_payload(&bad).is_err());
    }

    // Key count boundary: 64 accepted, 65 rejected.
    let mut map_64 = serde_json::Map::new();
    for i in 0..MAX_SECRET_KEYS {
        map_64.insert(format!("k{i}"), serde_json::json!("v"));
    }
    assert!(
        validate_put_secret_payload(&PutSecretRequest {
            data: serde_json::Value::Object(map_64.clone()),
            expected_version: None,
            reason: None,
        })
        .is_ok()
    );
    map_64.insert("k_extra".to_string(), serde_json::json!("v"));
    assert!(
        validate_put_secret_payload(&PutSecretRequest {
            data: serde_json::Value::Object(map_64),
            expected_version: None,
            reason: None,
        })
        .is_err()
    );

    // Key length & char checks: 128 accepted, 129 rejected, blank/control/duplicate rejected.
    let ok_key = "a".repeat(MAX_SECRET_KEY_CHARS);
    let mut m_ok = serde_json::Map::new();
    m_ok.insert(ok_key, serde_json::json!("ok"));
    assert!(
        validate_put_secret_payload(&PutSecretRequest {
            data: serde_json::Value::Object(m_ok),
            expected_version: None,
            reason: None,
        })
        .is_ok()
    );

    for bad_key in [
        "   ".to_string(),
        "a".repeat(MAX_SECRET_KEY_CHARS + 1),
        "bad\nkey".to_string(),
        "bad\0key".to_string(),
        "bad\tkey".to_string(),
    ] {
        let mut m = serde_json::Map::new();
        m.insert(bad_key, serde_json::json!("val"));
        assert!(
            validate_put_secret_payload(&PutSecretRequest {
                data: serde_json::Value::Object(m),
                expected_version: None,
                reason: None,
            })
            .is_err()
        );
    }

    // Duplicate key after trimming rejected.
    assert!(
        validate_put_secret_payload(&PutSecretRequest {
            data: serde_json::json!({"ssn": "1", " ssn ": "2"}),
            expected_version: None,
            reason: None,
        })
        .is_err()
    );

    // NUL byte inside value rejected.
    assert!(
        validate_put_secret_payload(&PutSecretRequest {
            data: serde_json::json!({"ssn": "123\x00456"}),
            expected_version: None,
            reason: None,
        })
        .is_err()
    );

    // Serialized payload size boundary: <= 65_536 bytes ok, > 65_536 rejected.
    let overhead = r#"{"k":""}"#.len();
    let at_limit = "x".repeat(MAX_SECRET_DATA_BYTES - overhead);
    assert!(
        validate_put_secret_payload(&PutSecretRequest {
            data: serde_json::json!({"k": at_limit}),
            expected_version: None,
            reason: None,
        })
        .is_ok()
    );
    let over_limit = "x".repeat(MAX_SECRET_DATA_BYTES - overhead + 1);
    assert!(
        validate_put_secret_payload(&PutSecretRequest {
            data: serde_json::json!({"k": over_limit}),
            expected_version: None,
            reason: None,
        })
        .is_err()
    );

    // Negative expected_version and control-char reason rejected.
    assert!(
        validate_put_secret_payload(&PutSecretRequest {
            data: serde_json::json!({"k": "v"}),
            expected_version: Some(-1),
            reason: None,
        })
        .is_err()
    );
    assert!(
        validate_put_secret_payload(&PutSecretRequest {
            data: serde_json::json!({"k": "v"}),
            expected_version: Some(1),
            reason: Some("bad\nreason".to_string()),
        })
        .is_err()
    );

    Ok(())
}

#[rstest]
#[case::part_of("part_of", Some("part_of"))]
#[case::evidence_for("  Evidence_For  ", Some("evidence_for"))]
#[case::supersedes("supersedes", Some("supersedes"))]
#[case::related_to("related_to", Some("related_to"))]
#[case::custom_slug("exhibit_2a", Some("exhibit_2a"))]
#[case::empty("", None)]
#[case::whitespace("   ", None)]
#[case::leading_digit("1part_of", None)]
#[case::leading_underscore("_part_of", None)]
#[case::dash("part-of", None)]
#[case::space_inside("part of", None)]
#[case::non_ascii("связь", None)]
fn document_link_relation_validation_cases(#[case] raw: &str, #[case] expected: Option<&str>) {
    assert_eq!(
        normalize_document_link_relation(raw).ok().as_deref(),
        expected
    );
}

#[test]
fn document_link_create_and_delete_validation() -> anyhow::Result<()> {
    let a = Uuid::now_v7();
    let b = Uuid::now_v7();

    // Relation max length boundary: 32 accepted, 33 rejected.
    assert!(normalize_document_link_relation(&"a".repeat(MAX_LINK_RELATION_CHARS)).is_ok());
    assert!(normalize_document_link_relation(&"a".repeat(MAX_LINK_RELATION_CHARS + 1)).is_err());

    // Note validation: omitted/blank -> "", trims, enforces 500-char limit and rejects control chars.
    assert_eq!(
        validate_document_link_note(None).map_err(|e| anyhow::anyhow!("{e}"))?,
        ""
    );
    assert_eq!(
        validate_document_link_note(Some("   ")).map_err(|e| anyhow::anyhow!("{e}"))?,
        ""
    );
    assert_eq!(
        validate_document_link_note(Some("  Joint lease exhibit A  "))
            .map_err(|e| anyhow::anyhow!("{e}"))?,
        "Joint lease exhibit A"
    );
    assert!(validate_document_link_note(Some(&"n".repeat(MAX_SHORT_DESCRIPTION_CHARS))).is_ok());
    assert!(
        validate_document_link_note(Some(&"n".repeat(MAX_SHORT_DESCRIPTION_CHARS + 1))).is_err()
    );
    assert!(validate_document_link_note(Some("bad\nnewline")).is_err());
    assert!(validate_document_link_note(Some("bad\0nul")).is_err());
    assert!(validate_document_link_note(Some("bad\ttab")).is_err());

    // Direction parsing: None defaults to Outgoing, case-insensitive, rejects unknown values.
    assert_eq!(
        parse_document_link_direction(None).map_err(|e| anyhow::anyhow!("{e}"))?,
        DocumentLinkDirection::Outgoing
    );
    assert_eq!(
        parse_document_link_direction(Some(" outgoing ")).map_err(|e| anyhow::anyhow!("{e}"))?,
        DocumentLinkDirection::Outgoing
    );
    assert_eq!(
        parse_document_link_direction(Some("INCOMING")).map_err(|e| anyhow::anyhow!("{e}"))?,
        DocumentLinkDirection::Incoming
    );
    assert!(parse_document_link_direction(Some("")).is_err());
    assert!(parse_document_link_direction(Some("both")).is_err());

    // Create validation: valid + self-link rejection + unknown fields rejection.
    let created = validate_create_document_link(
        a,
        &CreateDocumentLinkRequest {
            to_id: b,
            relation: " Evidence_For ".to_string(),
            note: Some("  Exhibit A ".to_string()),
            reason: None,
        },
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(created.from_id, a);
    assert_eq!(created.to_id, b);
    assert_eq!(created.relation, "evidence_for");
    assert_eq!(created.note, "Exhibit A");
    assert_eq!(created.reason, "Linked document in web console");

    assert!(
        validate_create_document_link(
            a,
            &CreateDocumentLinkRequest {
                to_id: a,
                relation: "related_to".to_string(),
                note: None,
                reason: None,
            },
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<CreateDocumentLinkRequest>(&format!(
            r#"{{"to_id":"{b}","relation":"part_of","extra":1}}"#
        ))
        .is_err()
    );

    // Delete validation: outgoing vs incoming endpoint mapping, self-link & unknown field rejection.
    let del_out = validate_delete_document_link(
        a,
        &DeleteDocumentLinkRequest {
            to_id: b,
            relation: "Part_Of".to_string(),
            direction: None,
            reason: None,
        },
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(del_out.from_id, a);
    assert_eq!(del_out.to_id, b);
    assert_eq!(del_out.direction, DocumentLinkDirection::Outgoing);
    assert_eq!(del_out.relation, "part_of");
    assert_eq!(del_out.reason, "Removed document link in web console");

    let del_in = validate_delete_document_link(
        a,
        &DeleteDocumentLinkRequest {
            to_id: b,
            relation: "evidence_for".to_string(),
            direction: Some("incoming".to_string()),
            reason: Some("  Cleanup duplicate link ".to_string()),
        },
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(del_in.from_id, b);
    assert_eq!(del_in.to_id, a);
    assert_eq!(del_in.direction, DocumentLinkDirection::Incoming);
    assert_eq!(del_in.relation, "evidence_for");
    assert_eq!(del_in.reason, "Cleanup duplicate link");

    assert!(
        validate_delete_document_link(
            a,
            &DeleteDocumentLinkRequest {
                to_id: a,
                relation: "part_of".to_string(),
                direction: None,
                reason: None,
            },
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<DeleteDocumentLinkRequest>(&format!(
            r#"{{"to_id":"{b}","relation":"part_of","extra":true}}"#
        ))
        .is_err()
    );

    Ok(())
}

#[test]
fn single_shot_body_limit_and_query_parsing() -> anyhow::Result<()> {
    assert_eq!(single_shot_body_limit(1024), 1024 + 256 * 1024);
    assert_eq!(single_shot_body_limit(0), 256 * 1024);
    assert_eq!(single_shot_body_limit(u64::MAX), usize::MAX);

    let empty_q = SingleShotUploadQuery::default();
    assert_eq!(parse_single_shot_replace_file_id(&empty_q)?, None);

    let target = Uuid::now_v7();
    let valid_q = SingleShotUploadQuery {
        is_secret: false,
        replace_file_id: Some(format!("  {target}  ")),
    };
    assert_eq!(parse_single_shot_replace_file_id(&valid_q)?, Some(target));

    for bad in ["", "   ", "not-a-uuid"] {
        let Err(err) = parse_single_shot_replace_file_id(&SingleShotUploadQuery {
            is_secret: false,
            replace_file_id: Some(bad.to_string()),
        }) else {
            anyhow::bail!("invalid replace_file_id `{bad}` must fail");
        };
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    }

    // Unknown query parameter rejected by deny_unknown_fields.
    let unknown_res: Result<SingleShotUploadQuery, _> =
        serde_json::from_str(r#"{"replace_file_id":null,"extra":"nope"}"#);
    assert!(unknown_res.is_err());

    Ok(())
}

#[test]
fn single_shot_mime_and_filename_policy_matches_multipart_contract() -> anyhow::Result<()> {
    let pdf_prefix = b"%PDF-1.4\n1 0 obj\n";
    let png_prefix: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
    ];
    let text_prefix = b"hello plain text attachment";

    // Empty / traversal-only filenames fail closed with 400.
    for bad in ["", "   ", "../..", "..."] {
        let Err(err) = resolve_and_enforce_upload_policy(bad, None, pdf_prefix, false) else {
            anyhow::bail!("bad filename `{bad}` must fail");
        };
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    }

    // Non-strict mode: upgrades octet-stream PDF and enforces safe extension.
    let (name, mime) = resolve_and_enforce_upload_policy(
        "../../evil.html",
        Some("application/octet-stream"),
        pdf_prefix,
        false,
    )?;
    assert_eq!(mime, "application/pdf");
    assert_eq!(name, "evil.html.pdf");

    // Non-strict mode: allows text/plain and arbitrary valid MIME types.
    let (txt_name, txt_mime) =
        resolve_and_enforce_upload_policy("notes.txt", Some("text/plain"), text_prefix, false)?;
    assert_eq!(txt_name, "notes.txt");
    assert_eq!(txt_mime, "text/plain");

    // Malformed declared MIME fails with 400.
    let Err(bad_mime) =
        resolve_and_enforce_upload_policy("notes.txt", Some("not a mime"), text_prefix, false)
    else {
        anyhow::bail!("malformed MIME must fail");
    };
    assert_eq!(bad_mime.status_code(), StatusCode::BAD_REQUEST);

    // Strict mode: accepts real PDF / PNG when sniffed matches resolved.
    let (strict_pdf_name, strict_pdf_mime) =
        resolve_and_enforce_upload_policy("scan.pdf", Some("application/pdf"), pdf_prefix, true)?;
    assert_eq!(strict_pdf_name, "scan.pdf");
    assert_eq!(strict_pdf_mime, "application/pdf");

    let (strict_png_name, strict_png_mime) =
        resolve_and_enforce_upload_policy("photo.png", None, png_prefix, true)?;
    assert_eq!(strict_png_name, "photo.png");
    assert_eq!(strict_png_mime, "image/png");

    // Strict mode: rejects text/plain, spoofed PDF header, and declared/sniffed mismatch with 415.
    for (raw_name, declared, bytes) in [
        ("notes.txt", Some("text/plain"), text_prefix.as_slice()),
        ("fake.pdf", Some("application/pdf"), text_prefix.as_slice()),
        ("mismatch.png", Some("image/png"), pdf_prefix.as_slice()),
    ] {
        let Err(err) = resolve_and_enforce_upload_policy(raw_name, declared, bytes, true) else {
            anyhow::bail!("strict MIME mismatch `{raw_name}` must fail");
        };
        assert_eq!(err.status_code(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    Ok(())
}

type MultipartPartSpec<'a> = (&'a str, Option<&'a str>, Option<&'a str>, &'a [u8]);

fn build_multipart_body(boundary: &str, parts: &[MultipartPartSpec<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, filename, content_type, data) in parts {
        out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        match filename {
            Some(fname) => out.extend_from_slice(
                format!(
                    "Content-Disposition: form-data; name=\"{name}\"; filename=\"{fname}\"\r\n"
                )
                .as_bytes(),
            ),
            None => out.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n").as_bytes(),
            ),
        }
        if let Some(ct) = content_type {
            out.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(data);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    out
}

#[derive(Clone)]
struct SingleShotTestHarness {
    blobs: Arc<dyn BlobStore>,
    registry: Option<Arc<StoreRegistry>>,
    max_bytes: u64,
    strict_mime: bool,
    captured: Option<Arc<tokio::sync::Mutex<Option<ParsedSingleShotUpload>>>>,
}

fn single_shot_test_router(harness: SingleShotTestHarness) -> axum::Router {
    use axum::Router;
    use axum::extract::DefaultBodyLimit;
    use axum::routing::post;

    async fn upload_handler(
        State(st): State<SingleShotTestHarness>,
        multipart: Result<Multipart, MultipartRejection>,
    ) -> Response {
        let multipart = match multipart {
            Ok(mp) => mp,
            Err(rej) => {
                return console_multipart_err(map_multipart_rejection(rej, st.max_bytes));
            }
        };
        match parse_and_stage_single_shot_multipart(
            &st.blobs,
            st.registry.as_ref(),
            st.strict_mime,
            multipart,
            Default::default(),
            st.max_bytes,
        )
        .await
        {
            Ok(parsed) => {
                if let Some(slot) = &st.captured {
                    *slot.lock().await = Some(parsed);
                    return StatusCode::CREATED.into_response();
                }
                let (blob_ref_uri, sha256, size_bytes) = match parsed.staged {
                    StagedUpload::Blob {
                        blob_ref,
                        sha256_hex,
                        size_bytes,
                    } => (blob_ref.to_uri(), sha256_hex, size_bytes),
                    StagedUpload::Inline { .. } => {
                        return console_multipart_err(AppError::Internal(anyhow::anyhow!(
                            "single-shot upload must never stage inline"
                        )));
                    }
                };
                api_json(
                    StatusCode::CREATED,
                    &serde_json::json!({
                        "filename": parsed.filename,
                        "mime_type": parsed.mime_type,
                        "description": parsed.description,
                        "reason": parsed.reason,
                        "uri": blob_ref_uri,
                        "sha256": sha256,
                        "size_bytes": size_bytes,
                    }),
                )
            }
            Err(err) => console_multipart_err(err),
        }
    }

    let limit = single_shot_body_limit(harness.max_bytes);
    Router::new()
        .route("/upload", post(upload_handler))
        .layer(DefaultBodyLimit::max(limit))
        .with_state(harness)
}

async fn post_multipart(
    app: &axum::Router,
    content_type: &str,
    body: Body,
) -> anyhow::Result<Response> {
    use tower::ServiceExt as _;

    Ok(app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::POST)
                .uri("/upload")
                .header(header::CONTENT_TYPE, content_type)
                .body(body)?,
        )
        .await?)
}

#[tokio::test]
async fn single_shot_multipart_hygiene_limits_and_fragmented_prefix_replay() -> anyhow::Result<()> {
    use axum::body::to_bytes;
    use myctx_blobs::LocalFsBlobStore;
    use myctx_blobs::test_helpers::TestTempDir;
    use tokio::io::AsyncWriteExt as _;

    let tmp_dir = TestTempDir::new("console-ss")?;
    let blobs: Arc<dyn BlobStore> = Arc::new(LocalFsBlobStore::open(tmp_dir.path().to_path_buf())?);
    let max_bytes: u64 = 256;
    let app = single_shot_test_router(SingleShotTestHarness {
        blobs: blobs.clone(),
        registry: None,
        max_bytes,
        strict_mime: false,
        captured: None,
    });

    let boundary = "----lc-test-boundary";
    let ct = format!("multipart/form-data; boundary={boundary}");

    // 1. Fragmented 2-byte chunks across the 12-byte sniffing boundary replay prefix exactly once.
    let pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n".to_vec();
    let valid_body = build_multipart_body(
        boundary,
        &[
            ("description", None, None, b"  Passport scan  "),
            (
                "file",
                Some("passport.html"),
                Some("application/octet-stream"),
                &pdf_bytes,
            ),
            ("reason", None, None, b"Upload from console"),
        ],
    );
    let (mut writer, reader) = tokio::io::duplex(64);
    let body_clone = valid_body.clone();
    tokio::spawn(async move {
        for chunk in body_clone.chunks(2) {
            if writer.write_all(chunk).await.is_err() {
                break;
            }
        }
    });
    let frag_resp = post_multipart(
        &app,
        &ct,
        Body::from_stream(ReaderStream::with_capacity(reader, 2)),
    )
    .await?;
    assert_eq!(frag_resp.status(), StatusCode::CREATED);
    crate::routes::assert_no_store_headers(frag_resp.headers());
    let frag_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(frag_resp.into_body(), 8192).await?)?;
    assert_eq!(frag_json["filename"], "passport.html.pdf");
    assert_eq!(frag_json["mime_type"], "application/pdf");
    assert_eq!(frag_json["description"], "Passport scan");
    assert_eq!(frag_json["reason"], "Upload from console");
    assert_eq!(frag_json["size_bytes"], pdf_bytes.len() as u64);

    let uri = frag_json["uri"]
        .as_str()
        .context("uri string must be present")?;
    let blob_ref = BlobRef::parse_uri(uri).context("valid blob ref")?;
    let mut opened = blobs.open_range(&blob_ref, 0, None, None, None).await?;
    let mut read_back = Vec::new();
    opened.reader.read_to_end(&mut read_back).await?;
    assert_eq!(read_back, pdf_bytes);

    // 2. Non-multipart Content-Type (MultipartRejection) returns 400 Console JSON error payload.
    let rej_resp = post_multipart(&app, "application/json", Body::from("{}")).await?;
    assert_eq!(rej_resp.status(), StatusCode::BAD_REQUEST);
    crate::routes::assert_no_store_headers(rej_resp.headers());
    let rej_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(rej_resp.into_body(), 4096).await?)?;
    assert!(rej_json["error"]["message"].as_str().is_some());
    assert!(rej_json["error"]["code"].as_str().is_some());

    // 3. Stream overflow (max_bytes + 1 = 257 bytes, well under DefaultBodyLimit) -> 413.
    let mut over_file = b"%PDF-1.4\n".to_vec();
    over_file.resize((max_bytes + 1) as usize, b'A');
    let over_stream_body = build_multipart_body(
        boundary,
        &[("file", Some("big.pdf"), Some("application/pdf"), &over_file)],
    );
    let over_stream_resp = post_multipart(&app, &ct, Body::from(over_stream_body)).await?;
    assert_eq!(over_stream_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let over_stream_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(over_stream_resp.into_body(), 4096).await?)?;
    assert!(over_stream_json["error"]["message"].as_str().is_some());
    assert!(over_stream_json["error"]["code"].as_str().is_some());

    // 4. Bounded DefaultBodyLimit overflow (body > max_bytes + 256 KiB via framing/preamble) -> 413.
    let mut huge_framing = vec![b'P'; single_shot_body_limit(max_bytes) + 1024];
    huge_framing.extend_from_slice(b"\r\n");
    huge_framing.extend_from_slice(&valid_body);
    let over_limit_resp = post_multipart(&app, &ct, Body::from(huge_framing)).await?;
    assert_eq!(over_limit_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let over_limit_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(over_limit_resp.into_body(), 4096).await?)?;
    assert!(over_limit_json["error"]["message"].as_str().is_some());
    assert!(over_limit_json["error"]["code"].as_str().is_some());

    // 5. Strict field hygiene rejections (400 Bad Request, or 413 for oversized text fields).
    let oversize_text = vec![b'x'; MAX_DESCRIPTION_BYTES + 1];
    let bad_cases: Vec<(&str, StatusCode, Vec<u8>)> = vec![
        (
            "0-byte file",
            StatusCode::BAD_REQUEST,
            build_multipart_body(boundary, &[("file", Some("empty.pdf"), None, b"")]),
        ),
        (
            "missing file field",
            StatusCode::BAD_REQUEST,
            build_multipart_body(boundary, &[("description", None, None, b"only desc")]),
        ),
        (
            "unknown field before file",
            StatusCode::BAD_REQUEST,
            build_multipart_body(
                boundary,
                &[
                    ("extra", None, None, b"nope"),
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                ],
            ),
        ),
        (
            "unknown field after file",
            StatusCode::BAD_REQUEST,
            build_multipart_body(
                boundary,
                &[
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                    ("extra", None, None, b"nope"),
                ],
            ),
        ),
        (
            "duplicate file",
            StatusCode::BAD_REQUEST,
            build_multipart_body(
                boundary,
                &[
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                    ("file", Some("b.pdf"), None, &pdf_bytes),
                ],
            ),
        ),
        (
            "duplicate description",
            StatusCode::BAD_REQUEST,
            build_multipart_body(
                boundary,
                &[
                    ("description", None, None, b"one"),
                    ("description", None, None, b"two"),
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                ],
            ),
        ),
        (
            "duplicate reason",
            StatusCode::BAD_REQUEST,
            build_multipart_body(
                boundary,
                &[
                    ("reason", None, None, b"one"),
                    ("reason", None, None, b"two"),
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                ],
            ),
        ),
        (
            "description > 4 KiB",
            StatusCode::PAYLOAD_TOO_LARGE,
            build_multipart_body(
                boundary,
                &[
                    ("description", None, None, &oversize_text),
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                ],
            ),
        ),
        (
            "reason > 4 KiB",
            StatusCode::PAYLOAD_TOO_LARGE,
            build_multipart_body(
                boundary,
                &[
                    ("reason", None, None, &oversize_text),
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                ],
            ),
        ),
        (
            "description as file upload",
            StatusCode::BAD_REQUEST,
            build_multipart_body(
                boundary,
                &[
                    ("description", Some("d.txt"), None, b"hello"),
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                ],
            ),
        ),
        (
            "missing field name",
            StatusCode::BAD_REQUEST,
            build_multipart_body(
                boundary,
                &[
                    ("", None, None, b"bad"),
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                ],
            ),
        ),
        (
            "> 4 fields",
            StatusCode::BAD_REQUEST,
            build_multipart_body(
                boundary,
                &[
                    ("description", None, None, b"a"),
                    ("reason", None, None, b"b"),
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                    ("x1", None, None, b"1"),
                    ("x2", None, None, b"2"),
                ],
            ),
        ),
        (
            "missing filename on file field",
            StatusCode::BAD_REQUEST,
            build_multipart_body(boundary, &[("file", None, None, &pdf_bytes)]),
        ),
    ];

    for (label, expected_status, body) in bad_cases {
        let resp = post_multipart(&app, &ct, Body::from(body)).await?;
        assert_eq!(
            resp.status(),
            expected_status,
            "case `{label}` must return {expected_status}"
        );
        let json: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await?)?;
        assert!(
            json["error"]["message"].as_str().is_some(),
            "case `{label}` must emit error.message"
        );
    }

    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn single_shot_encrypted_local_store_write_lock_and_inline_bypass() -> anyhow::Result<()> {
    use std::collections::BTreeMap;

    use myctx_blobs::test_helpers::TestLocalEncFixture;
    use myctx_blobs::{LocalEncryptedBlobStore, MAINTENANCE_LOCK_FILE, StoreRegistry};
    use myctx_core::config::{Config, RecipientPolicy};

    let fix =
        TestLocalEncFixture::open_new("console-enc", "local_enc", RecipientPolicy::PqRequired)
            .await?;
    let files_toml = format!(
        "[files]\n\
         default_store = \"local_enc\"\n\
         inline_threshold_bytes = 65536\n\
         max_blob_bytes = 1048576\n\
         multipart_strict_mime_allowlist = true\n\n\
         {}",
        fix.toml_block()
    );
    let files_cfg = Config::from_toml_files_only(&files_toml)?;
    assert_eq!(files_cfg.inline_threshold_bytes, 65_536);

    let store = Arc::new(
        LocalEncryptedBlobStore::open(
            fix.store_name.clone(),
            fix.config.clone(),
            &files_cfg,
            &fix.identities_raw,
        )
        .await?,
    );
    let mut local_enc_map = BTreeMap::new();
    local_enc_map.insert(fix.store_name.clone(), store);
    let registry = Arc::new(StoreRegistry::from_all_parts(
        fix.store_name.clone(),
        None,
        local_enc_map,
        BTreeMap::new(),
    )?);
    let blobs: Arc<dyn BlobStore> = registry.clone();

    let captured: Arc<tokio::sync::Mutex<Option<ParsedSingleShotUpload>>> =
        Arc::new(tokio::sync::Mutex::new(None));
    let app = single_shot_test_router(SingleShotTestHarness {
        blobs: blobs.clone(),
        registry: Some(registry),
        max_bytes: 1024 * 1024,
        strict_mime: true,
        captured: Some(captured.clone()),
    });

    let boundary = "----lc-enc-boundary";
    let ct = format!("multipart/form-data; boundary={boundary}");
    let secret_marker = b"TOP-SECRET-PASSPORT-PLAINTEXT-MARKER";
    let mut pdf_bytes = b"%PDF-1.4\n%".to_vec();
    pdf_bytes.extend_from_slice(secret_marker);
    pdf_bytes.extend_from_slice(b"\n%%EOF\n");

    // 1. Valid encrypted upload succeeds, bypasses inline_threshold_bytes, holds shared lock,
    //    writes ciphertext (never plaintext) to disk, and decrypts back identically.
    let body = build_multipart_body(
        boundary,
        &[(
            "file",
            Some("secret-doc.pdf"),
            Some("application/pdf"),
            &pdf_bytes,
        )],
    );
    let resp = post_multipart(&app, &ct, Body::from(body)).await?;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let parsed = captured
        .lock()
        .await
        .take()
        .context("expected parsed encrypted upload")?;
    assert_eq!(parsed.filename, "secret-doc.pdf");
    assert_eq!(parsed.mime_type, "application/pdf");

    // Shared write lock MUST currently be held until dropped (exclusive try_lock fails).
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fix.root.join(MAINTENANCE_LOCK_FILE))?;
    assert!(
        lock_file.try_lock().is_err(),
        "exclusive lock must be blocked while single-shot shared write lock is held"
    );

    let (blob_ref, blob_id) = match &parsed.staged {
        StagedUpload::Blob {
            blob_ref: br @ BlobRef::StoreV1 { store, blob_id },
            size_bytes,
            ..
        } => {
            assert_eq!(store.as_str(), "local_enc");
            assert_eq!(*size_bytes, pdf_bytes.len() as u64);
            (br.clone(), *blob_id)
        }
        other => anyhow::bail!(
            "expected encrypted StoreV1 blob bypassing inline_threshold_bytes, got {}",
            match other {
                StagedUpload::Inline { .. } => "Inline",
                StagedUpload::Blob { .. } => "non-StoreV1 Blob",
            }
        ),
    };

    // Ciphertext on disk must NOT contain plaintext marker.
    let (hh, jj) = blob_id.shard_components();
    let disk_path = fix
        .root
        .join("blobs")
        .join(hh)
        .join(jj)
        .join(blob_id.to_string());
    let raw_on_disk = std::fs::read(&disk_path)?;
    assert!(
        !raw_on_disk
            .windows(secret_marker.len())
            .any(|w| w == secret_marker),
        "on-disk encrypted blob must never contain plaintext"
    );

    // Authenticated readback decrypts to exact original plaintext.
    let mut opened = blobs.open_range(&blob_ref, 0, None, None, None).await?;
    let mut decrypted = Vec::new();
    opened.reader.read_to_end(&mut decrypted).await?;
    assert_eq!(decrypted, pdf_bytes);

    // Dropping parsed releases the shared write lock so exclusive maintenance lock succeeds.
    drop(parsed);
    lock_file
        .try_lock()
        .context("exclusive lock must succeed once shared write lock drops")?;
    drop(lock_file);

    // 2. Trailing unknown field after file must fail with 400 AND clean up the uncommitted
    //    encrypted blob so no orphan ciphertext remains in blobs/.
    let bad_trailing = build_multipart_body(
        boundary,
        &[
            (
                "file",
                Some("orphan-check.pdf"),
                Some("application/pdf"),
                &pdf_bytes,
            ),
            ("unexpected", None, None, b"boom"),
        ],
    );
    let bad_resp = post_multipart(&app, &ct, Body::from(bad_trailing)).await?;
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

    // Only the 1 committed test blob from step 1 should exist under blobs/.
    let mut blob_files = 0usize;
    for hh in std::fs::read_dir(fix.root.join("blobs"))? {
        let hh = hh?;
        if hh.file_type()?.is_dir() {
            for jj in std::fs::read_dir(hh.path())? {
                let jj = jj?;
                if jj.file_type()?.is_dir() {
                    for entry in std::fs::read_dir(jj.path())? {
                        if entry?.file_type()?.is_file() {
                            blob_files += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(
        blob_files, 1,
        "uncommitted encrypted blob must be cleaned up"
    );

    // 3. Failed `commit_staged_upload` (e.g. lost PG commit ACK or DB error) MUST NOT
    //    delete the staged `StoreV1` ciphertext blob, while still releasing the shared lock.
    let commit_err_body = build_multipart_body(
        boundary,
        &[(
            "file",
            Some("commit-ack-loss.pdf"),
            Some("application/pdf"),
            &pdf_bytes,
        )],
    );
    let commit_stage_resp = post_multipart(&app, &ct, Body::from(commit_err_body)).await?;
    assert_eq!(commit_stage_resp.status(), StatusCode::CREATED);

    let parsed_for_commit_err = captured
        .lock()
        .await
        .take()
        .context("expected staged encrypted upload for commit-error test")?;
    let commit_err_blob_ref = match &parsed_for_commit_err.staged {
        StagedUpload::Blob {
            blob_ref: br @ BlobRef::StoreV1 { .. },
            ..
        } => br.clone(),
        _ => anyhow::bail!("expected StoreV1 staged blob"),
    };

    let unreachable_pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:1/context")?;
    let failing_pools =
        DbPools::from_pools(unreachable_pool.clone(), unreachable_pool, 5_000, 30_000);
    let write_ctx = TxContext::read_write(
        myctx_core::validated::UserId::from_non_nil(Uuid::now_v7())?,
        EffectiveScopes::console_full(),
        AUDIT_ACTOR_UI.to_string(),
        Some(parsed_for_commit_err.reason.clone()),
        30_000,
    );

    let commit_err = commit_single_shot_upload(
        failing_pools,
        write_ctx,
        myctx_files::UploadDestination::Existing(Uuid::now_v7()),
        None,
        false,
        parsed_for_commit_err,
    )
    .await;
    assert!(
        commit_err.is_err(),
        "commit against unreachable pool must fail"
    );

    // The StoreV1 ciphertext MUST remain intact and decryptable after a commit error.
    let mut preserved_opened = blobs
        .open_range(&commit_err_blob_ref, 0, None, None, None)
        .await
        .context("StoreV1 blob must NOT be deleted when commit_staged_upload fails")?;
    let mut preserved_plaintext = Vec::new();
    preserved_opened
        .reader
        .read_to_end(&mut preserved_plaintext)
        .await?;
    assert_eq!(preserved_plaintext, pdf_bytes);

    // Shared write lock must be released once `commit_single_shot_upload` returns.
    let lock_file_after_err = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fix.root.join(MAINTENANCE_LOCK_FILE))?;
    lock_file_after_err
        .try_lock()
        .context("exclusive lock must succeed after commit_single_shot_upload error")?;

    Ok(())
}

#[tokio::test]
async fn single_shot_streaming_pump_aborts_immediately_when_blob_store_fails() -> anyhow::Result<()>
{
    use std::pin::Pin;

    use axum::body::to_bytes;
    use myctx_blobs::BlobRangeStream;
    use myctx_core::types::{BlobError, BlobMeta, BlobPutResult};
    use tokio::io::{AsyncRead, AsyncWriteExt as _};

    struct FailAfterPrefixBlobStore {
        read_before_fail: bool,
    }

    impl BlobStore for FailAfterPrefixBlobStore {
        fn put<'a>(
            &'a self,
            mut reader: Pin<Box<dyn AsyncRead + Send + 'a>>,
            _max_bytes: u64,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<BlobPutResult, BlobError>> + Send + 'a>>
        {
            let read_before_fail = self.read_before_fail;
            Box::pin(async move {
                if read_before_fail {
                    let mut buf = [0u8; 64];
                    let _ = reader.read(&mut buf).await;
                }
                drop(reader);
                Err(BlobError::Internal(anyhow::anyhow!(
                    "simulated storage write failure (ENOSPC)"
                )))
            })
        }

        fn open_range(
            &self,
            _blob_ref: &BlobRef,
            _offset: u64,
            _length: Option<u64>,
            _expected_size: Option<u64>,
            _expected_sha256: Option<&str>,
        ) -> Pin<
            Box<dyn std::future::Future<Output = Result<BlobRangeStream, BlobError>> + Send + '_>,
        > {
            Box::pin(async { Err(BlobError::NotFound("noop".into())) })
        }

        fn delete(
            &self,
            _blob_ref: &BlobRef,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<bool, BlobError>> + Send + '_>>
        {
            Box::pin(async { Ok(false) })
        }

        fn stat(
            &self,
            _blob_ref: &BlobRef,
        ) -> Pin<
            Box<dyn std::future::Future<Output = Result<Option<BlobMeta>, BlobError>> + Send + '_>,
        > {
            Box::pin(async { Ok(None) })
        }
    }

    let boundary = "----lc-stalled-boundary";
    let ct = format!("multipart/form-data; boundary={boundary}");
    // Headers + 24 bytes of PDF data, WITHOUT closing boundary so `field.chunk()` stalls forever.
    let initial_part = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"stalled.pdf\"\r\nContent-Type: application/pdf\r\n\r\n%PDF-1.4\n1 0 obj\n<< >>\n"
    );

    for read_before_fail in [false, true] {
        let blobs: Arc<dyn BlobStore> = Arc::new(FailAfterPrefixBlobStore { read_before_fail });
        let app = single_shot_test_router(SingleShotTestHarness {
            blobs,
            registry: None,
            max_bytes: 1024 * 1024,
            strict_mime: false,
            captured: None,
        });

        let (mut writer, reader) = tokio::io::duplex(1024);
        writer.write_all(initial_part.as_bytes()).await?;
        // Keep `writer` alive so the body stream never reaches EOF while awaiting the handler.
        let _keep_stream_open = writer;

        let resp = tokio::time::timeout(
            Duration::from_secs(2),
            post_multipart(
                &app,
                &ct,
                Body::from_stream(ReaderStream::with_capacity(reader, 64)),
            ),
        )
        .await
        .context(
            "streaming pump must stop immediately when blob store fails instead of hanging",
        )??;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let err_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await?)?;
        assert!(err_json["error"]["message"].as_str().is_some());
    }

    Ok(())
}

#[tokio::test]
async fn single_shot_error_payload_contracts() -> anyhow::Result<()> {
    use axum::body::to_bytes;

    // Error responses match parseMultipartErrorPayload (`error.message` + `error.code`)
    // and carry strict security headers (plus Retry-After on 503).
    for (err, expected_status) in [
        (
            AppError::BadRequest("bad field".into()),
            StatusCode::BAD_REQUEST,
        ),
        (
            AppError::Forbidden("no write".into()),
            StatusCode::FORBIDDEN,
        ),
        (
            AppError::NotFound("no document".into()),
            StatusCode::NOT_FOUND,
        ),
        (
            AppError::Conflict("replace gone".into()),
            StatusCode::CONFLICT,
        ),
        (
            AppError::PayloadTooLarge("too big".into()),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            AppError::UnsupportedMediaType("bad mime".into()),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
        (
            AppError::ServiceUnavailable("busy".into()),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        let err_resp = console_multipart_err(err);
        assert_eq!(err_resp.status(), expected_status);
        crate::routes::assert_no_store_headers(err_resp.headers());
        if expected_status == StatusCode::SERVICE_UNAVAILABLE {
            assert_eq!(
                err_resp
                    .headers()
                    .get(header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()),
                Some("5")
            );
        }
        let err_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(err_resp.into_body(), 4096).await?)?;
        assert!(err_json["error"]["message"].as_str().is_some());
        assert!(err_json["error"]["code"].as_str().is_some());
    }

    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn single_shot_commit_timeout_retains_write_lock_until_inner_commit_completes()
-> anyhow::Result<()> {
    use std::collections::BTreeMap;

    use axum::Router;
    use axum::middleware;
    use axum::routing::post;
    use myctx_blobs::test_helpers::TestLocalEncFixture;
    use myctx_blobs::{LocalEncryptedBlobStore, MAINTENANCE_LOCK_FILE, StoreRegistry};
    use myctx_core::config::{Config, RecipientPolicy};
    use tower::ServiceExt as _;

    let fix = TestLocalEncFixture::open_new(
        "console-lock-handoff",
        "local_enc",
        RecipientPolicy::PqRequired,
    )
    .await?;
    let files_toml = format!(
        "[files]\n\
         default_store = \"local_enc\"\n\
         inline_threshold_bytes = 0\n\
         max_blob_bytes = 1048576\n\n\
         {}",
        fix.toml_block()
    );
    let files_cfg = Config::from_toml_files_only(&files_toml)?;
    let store = Arc::new(
        LocalEncryptedBlobStore::open(
            fix.store_name.clone(),
            fix.config.clone(),
            &files_cfg,
            &fix.identities_raw,
        )
        .await?,
    );
    let mut local_enc_map = BTreeMap::new();
    local_enc_map.insert(fix.store_name.clone(), store);
    let registry = Arc::new(StoreRegistry::from_all_parts(
        fix.store_name.clone(),
        None,
        local_enc_map,
        BTreeMap::new(),
    )?);

    let (commit_started_tx, commit_started_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_commit_tx, release_commit_rx) = tokio::sync::oneshot::channel::<()>();
    let (commit_done_tx, commit_done_rx) = tokio::sync::oneshot::channel::<()>();

    let channels = Arc::new(tokio::sync::Mutex::new(Some((
        commit_started_tx,
        release_commit_rx,
        commit_done_tx,
    ))));

    let app = Router::new()
        .route(
            "/commit",
            post(move || {
                let registry = registry.clone();
                let channels = channels.clone();
                async move {
                    let Ok(write_lock) = registry.acquire_default_write_lock().await else {
                        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                    };
                    let Some((started_tx, release_rx, done_tx)) = channels.lock().await.take()
                    else {
                        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                    };
                    let _ = run_commit_holding_write_lock(write_lock, async move {
                        let _ = started_tx.send(());
                        let _ = release_rx.await;
                        let _ = done_tx.send(());
                        Ok(())
                    })
                    .await;
                    StatusCode::CREATED.into_response()
                }
            }),
        )
        .layer(middleware::from_fn_with_state(
            Duration::from_millis(30),
            crate::routes::single_shot_timeout_middleware,
        ));

    let resp_fut = app.oneshot(
        axum::http::Request::builder()
            .method(Method::POST)
            .uri("/commit")
            .body(Body::empty())?,
    );

    // Drive both the timed-out HTTP request and the inner commit-started signal together.
    let (resp, started_res) = tokio::join!(resp_fut, commit_started_rx);
    started_res.context("inner commit task must start before timeout")?;
    let resp = resp?;
    assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);

    // Even after the outer HTTP future was dropped by `single_shot_timeout_middleware`,
    // the spawned commit task MUST still hold the shared `.maintenance.lock`.
    tokio::task::yield_now().await;
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fix.root.join(MAINTENANCE_LOCK_FILE))?;
    assert!(
        lock_file.try_lock().is_err(),
        "exclusive lock must remain blocked while detached commit task is unresolved"
    );

    // Allow the inner commit to finish; once it returns, `_write_lock` must be dropped.
    release_commit_tx
        .send(())
        .map_err(|()| anyhow::anyhow!("release_commit_rx dropped unexpectedly"))?;
    commit_done_rx
        .await
        .context("inner commit task must run to completion")?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if lock_file.try_lock().is_ok() {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!(
                "exclusive lock must succeed once detached commit task completes and drops _write_lock"
            );
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    Ok(())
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
    let validated =
        validate_update_document_request(&full_req).map_err(|e| anyhow::anyhow!("{e}"))?;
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
    let title_only = validate_update_document_request(&UpdateContentDocumentRequest {
        expected_version: 1,
        title: Some("Renamed".to_string()),
        body: None,
        tags: None,
        reason: None,
    })
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(title_only.title.as_deref(), Some("Renamed"));
    assert_eq!(title_only.body, None);
    assert_eq!(title_only.tags, None);
    assert_eq!(title_only.reason, "Edited in web console");

    let empty_body = validate_update_document_request(&UpdateContentDocumentRequest {
        expected_version: 2,
        title: None,
        body: Some(String::new()),
        tags: None,
        reason: Some("   ".to_string()),
    })
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(empty_body.body.as_deref(), Some(""));
    assert_eq!(empty_body.reason, "Edited in web console");

    let clear_tags = validate_update_document_request(&UpdateContentDocumentRequest {
        expected_version: 3,
        title: None,
        body: None,
        tags: Some(vec![]),
        reason: None,
    })
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(clear_tags.tags, Some(vec![]));

    // Unknown JSON fields rejected by deny_unknown_fields.
    assert!(
        serde_json::from_str::<UpdateContentDocumentRequest>(
            r#"{"expected_version": 1, "title": "Ok", "space": "other"}"#
        )
        .is_err()
    );

    // Invalid expected_version (< 1).
    for bad_ver in [0, -1, i32::MIN] {
        assert!(
            validate_update_document_request(&UpdateContentDocumentRequest {
                expected_version: bad_ver,
                title: Some("Ok".to_string()),
                body: None,
                tags: None,
                reason: None,
            })
            .is_err()
        );
    }

    // No editable fields provided.
    assert!(
        validate_update_document_request(&UpdateContentDocumentRequest {
            expected_version: 1,
            title: None,
            body: None,
            tags: None,
            reason: Some("Reason without fields".to_string()),
        })
        .is_err()
    );

    // Title bounds and control chars: 1..=300 chars, no control chars.
    assert!(
        validate_update_document_request(&UpdateContentDocumentRequest {
            expected_version: 1,
            title: Some("a".repeat(myctx_core::validated::MAX_DOCUMENT_TITLE_CHARS)),
            body: None,
            tags: None,
            reason: None,
        })
        .is_ok()
    );
    for bad_title in [
        "".to_string(),
        "   \t ".to_string(),
        "a".repeat(myctx_core::validated::MAX_DOCUMENT_TITLE_CHARS + 1),
        "Line 1\nLine 2".to_string(),
        "Tab\there".to_string(),
        "Null\0byte".to_string(),
    ] {
        assert!(
            validate_update_document_request(&UpdateContentDocumentRequest {
                expected_version: 1,
                title: Some(bad_title),
                body: None,
                tags: None,
                reason: None,
            })
            .is_err()
        );
    }

    // Body bounds and NUL byte rejection: 0..=250_000 chars, no NUL bytes.
    assert!(
        validate_update_document_request(&UpdateContentDocumentRequest {
            expected_version: 1,
            title: None,
            body: Some("x".repeat(MAX_DOCUMENT_BODY_CHARS)),
            tags: None,
            reason: None,
        })
        .is_ok()
    );
    assert!(
        validate_update_document_request(&UpdateContentDocumentRequest {
            expected_version: 1,
            title: None,
            body: Some("x".repeat(MAX_DOCUMENT_BODY_CHARS + 1)),
            tags: None,
            reason: None,
        })
        .is_err()
    );
    assert!(
        validate_update_document_request(&UpdateContentDocumentRequest {
            expected_version: 1,
            title: None,
            body: Some("hello\0world".to_string()),
            tags: None,
            reason: None,
        })
        .is_err()
    );

    // Tags bounds: <= 50 tags, each <= 64 chars, no control chars.
    let fifty_tags: Vec<String> = (0..myctx_core::validated::MAX_DOCUMENT_TAGS)
        .map(|i| format!("t{i}"))
        .collect();
    assert!(
        validate_update_document_request(&UpdateContentDocumentRequest {
            expected_version: 1,
            title: None,
            body: None,
            tags: Some(fifty_tags),
            reason: None,
        })
        .is_ok()
    );
    let fifty_one_tags: Vec<String> = (0..=myctx_core::validated::MAX_DOCUMENT_TAGS)
        .map(|i| format!("t{i}"))
        .collect();
    assert!(
        validate_update_document_request(&UpdateContentDocumentRequest {
            expected_version: 1,
            title: None,
            body: None,
            tags: Some(fifty_one_tags),
            reason: None,
        })
        .is_err()
    );
    assert!(
        validate_update_document_request(&UpdateContentDocumentRequest {
            expected_version: 1,
            title: None,
            body: None,
            tags: Some(vec!["a".repeat(myctx_core::validated::MAX_TAG_CHARS)]),
            reason: None,
        })
        .is_ok()
    );
    assert!(
        validate_update_document_request(&UpdateContentDocumentRequest {
            expected_version: 1,
            title: None,
            body: None,
            tags: Some(vec!["a".repeat(myctx_core::validated::MAX_TAG_CHARS + 1)]),
            reason: None,
        })
        .is_err()
    );
    assert!(
        validate_update_document_request(&UpdateContentDocumentRequest {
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
        validate_update_document_request(&UpdateContentDocumentRequest {
            expected_version: 1,
            title: Some("Ok".to_string()),
            body: None,
            tags: None,
            reason: Some("r".repeat(501)),
        })
        .is_err()
    );
    assert!(
        validate_update_document_request(&UpdateContentDocumentRequest {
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
async fn classify_document_update_miss_maps_status_codes_and_envelopes() -> anyhow::Result<()> {
    use axum::body::to_bytes;
    use chrono::Utc;

    let now = Utc::now();

    // 1. Invisible or nonexistent -> 404 not_found.
    let resp_404 = crate::routes::app_error_response(classify_document_update_miss(3, None));
    assert_eq!(resp_404.status(), StatusCode::NOT_FOUND);
    crate::routes::assert_no_store_headers(resp_404.headers());
    let j404: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp_404.into_body(), 4096).await?)?;
    assert_eq!(j404["code"], "not_found");
    assert_eq!(j404["error"]["code"], "not_found");

    // 2. Read-only access takes priority over archived & version mismatch -> 403 write_access_denied.
    let resp_403 = crate::routes::app_error_response(classify_document_update_miss(
        3,
        Some(DocumentWriteDiag {
            my_access: 1,
            archived_at: Some(now),
            version: 9,
            updated_by: "alice".to_string(),
            updated_at: now,
        }),
    ));
    assert_eq!(resp_403.status(), StatusCode::FORBIDDEN);
    crate::routes::assert_no_store_headers(resp_403.headers());
    let j403: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp_403.into_body(), 4096).await?)?;
    assert_eq!(j403["code"], "write_access_denied");
    assert_eq!(j403["error"]["code"], "write_access_denied");

    // 3. Writable archived document -> 409 document_archived.
    let resp_arch = crate::routes::app_error_response(classify_document_update_miss(
        3,
        Some(DocumentWriteDiag {
            my_access: 2,
            archived_at: Some(now),
            version: 5,
            updated_by: "alice".to_string(),
            updated_at: now,
        }),
    ));
    assert_eq!(resp_arch.status(), StatusCode::CONFLICT);
    crate::routes::assert_no_store_headers(resp_arch.headers());
    let j_arch: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp_arch.into_body(), 4096).await?)?;
    assert_eq!(j_arch["code"], "document_archived");
    assert_eq!(j_arch["error"]["code"], "document_archived");

    // 4. Writable active document with version mismatch -> 409 version_conflict + details.
    let resp_conflict = crate::routes::app_error_response(classify_document_update_miss(
        3,
        Some(DocumentWriteDiag {
            my_access: 3,
            archived_at: None,
            version: 5,
            updated_by: "bob".to_string(),
            updated_at: now,
        }),
    ));
    assert_eq!(resp_conflict.status(), StatusCode::CONFLICT);
    crate::routes::assert_no_store_headers(resp_conflict.headers());
    let j_conf: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp_conflict.into_body(), 4096).await?)?;
    assert_eq!(j_conf["code"], "version_conflict");
    assert_eq!(j_conf["error"]["code"], "version_conflict");
    assert!(
        j_conf["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("Reload and try again."))
    );
    assert_eq!(j_conf["error"]["details"]["expected_version"], 3);
    assert_eq!(j_conf["error"]["details"]["current_version"], 5);
    assert_eq!(j_conf["error"]["details"]["updated_by"], "bob");
    assert!(j_conf["error"]["details"]["updated_at"].as_str().is_some());

    Ok(())
}
