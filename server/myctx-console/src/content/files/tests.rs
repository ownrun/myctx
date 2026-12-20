use std::io::Cursor;

use anyhow::Context as _;
use axum::http::{HeaderMap, HeaderValue, header};

use super::*;

fn assert_sandboxed(headers: &HeaderMap) {
    assert_eq!(
        headers[header::CONTENT_SECURITY_POLICY],
        "default-src 'none'; sandbox; frame-ancestors 'none'"
    );
    assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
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
    assert_sandboxed(&headers);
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
    assert_sandboxed(&h_spoof);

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
        "default-src 'none'; script-src 'none'; object-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
    );
    assert_eq!(
        h_pdf
            .get(header::X_FRAME_OPTIONS)
            .context("missing x-frame-options")?,
        "SAMEORIGIN"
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
    assert_sandboxed(&h_png);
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
