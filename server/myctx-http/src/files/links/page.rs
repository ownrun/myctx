use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use jiff::{SignedDuration, Timestamp};
use myctx_core::error::AppError;
use myctx_files::{UploadPlace, UploadState, format_bytes};
use myctx_oauth::generate_random_token;
use myctx_types::ShortDescription;

use super::{FilesState, apply_interstitial_headers, html_error_page, upload_error_response};
use crate::error::HttpError as _;
use crate::http_util::escape_html;

const UPLOAD_PAGE_TEMPLATE: &str = include_str!("upload_page.html");

pub struct UploadPageRenderParams<'a> {
    pub remaining: SignedDuration,
    pub max_label: &'a str,
    pub format_hint: &'a str,
    pub replace_notice: &'a str,
    pub description_attr: &'a str,
    pub escaped_tok: &'a str,
    pub accept_attr: &'a str,
    pub script_nonce: &'a str,
    pub max_bytes: u64,
    pub multipart_enabled: bool,
    pub upload_cutoff_bytes: u64,
}

pub fn render_upload_page(params: &UploadPageRenderParams<'_>) -> String {
    let remaining_mins = params.remaining.as_mins().max(1);
    UPLOAD_PAGE_TEMPLATE
        .trim_end_matches('\n')
        .replace("{{REMAINING_MINS}}", &remaining_mins.to_string())
        .replace("{{MAX_LABEL}}", params.max_label)
        .replace("{{FORMAT_HINT}}", params.format_hint)
        .replace("{{REPLACE_NOTICE}}", params.replace_notice)
        .replace("{{DESCRIPTION_ATTR}}", params.description_attr)
        .replace("{{ESCAPED_TOK}}", params.escaped_tok)
        .replace("{{ACCEPT_ATTR}}", params.accept_attr)
        .replace(
            "{{MAX_DESCRIPTION_CHARS}}",
            &ShortDescription::MAX_CHARS.to_string(),
        )
        .replace("{{SCRIPT_NONCE}}", params.script_nonce)
        .replace("{{MAX_BYTES}}", &params.max_bytes.to_string())
        .replace(
            "{{MULTIPART_ENABLED}}",
            &params.multipart_enabled.to_string(),
        )
        .replace(
            "{{UPLOAD_CUTOFF_BYTES}}",
            &params.upload_cutoff_bytes.to_string(),
        )
}

/// `GET /u/{tok}`: HTML-escaped 1-file mobile upload page with per-request nonce-CSP JS.
pub async fn get_upload_page(
    State(state): State<Arc<FilesState>>,
    Path(tok): Path<String>,
) -> Response {
    let Some(cap) = (match state.links().get_upload(&tok).await {
        Ok(cap) => cap,
        Err(e) => return e.into_response(),
    }) else {
        return html_error_page(
            StatusCode::NOT_FOUND,
            "Upload link expired",
            "This upload link is invalid or has expired. Ask your assistant for a new link.",
        );
    };

    match cap.state {
        UploadState::Consumed => {
            return html_error_page(
                StatusCode::GONE,
                "Already uploaded",
                "This upload is complete. Ask your assistant for a new link to add another file.",
            );
        }
        UploadState::Multipart => {
            return html_error_page(
                StatusCode::GONE,
                "Upload already started",
                "This link already started a multipart upload. Resume it in the original client or request a new link.",
            );
        }
        UploadState::Exhausted => {
            return html_error_page(
                StatusCode::GONE,
                "Upload retry limit reached",
                "This link has no retries left. Ask your assistant for a new link.",
            );
        }
        UploadState::Idle { .. } | UploadState::InFlight { .. } => {}
    }

    // Check access again before rendering, without naming the document or file in the page.
    match state.preflight_upload_link(&cap).await {
        Ok(_) => {}
        Err(AppError::NotFound(_)) => {
            return html_error_page(
                StatusCode::NOT_FOUND,
                "Upload no longer possible",
                "The document or file for this upload is archived or no longer accessible.",
            );
        }
        Err(err) => return upload_error_response(err),
    }

    let script_nonce = generate_random_token();
    let max_bytes = state.config.files.max_blob_bytes;
    let max_label = format_bytes(max_bytes);
    let remaining = cap.expires_at.duration_since(Timestamp::now());
    let multipart_enabled = state.transfers.is_s3_default_store();
    let upload_cutoff_bytes = state.transfers.default_upload_cutoff_bytes();
    let strict_mime = state.config.files.multipart_strict_mime_allowlist;

    let escaped_tok = escape_html(&tok);

    // A new version keeps the description of the file.
    let (replace_notice, description_attr) = match cap.place {
        UploadPlace::Replace { .. } => (
            r#"<div class="notice">This adds a new version of an existing file. The previous one stays in its history.</div>"#,
            " hidden",
        ),
        UploadPlace::New { .. } => ("", ""),
    };

    let (accept_attr, format_hint) = if multipart_enabled && !strict_mime {
        ("", "resumable chunked uploads enabled for large files")
    } else {
        (
            r#" accept="application/pdf,image/*""#,
            "PDF, JPEG, PNG, GIF, WebP, HEIC",
        )
    };

    let html = render_upload_page(&UploadPageRenderParams {
        remaining,
        max_label: &max_label,
        format_hint,
        replace_notice,
        description_attr,
        escaped_tok: &escaped_tok,
        accept_attr,
        script_nonce: &script_nonce,
        max_bytes,
        multipart_enabled,
        upload_cutoff_bytes,
    });

    let csp = format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{script_nonce}'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'"
    );
    let mut resp = (StatusCode::OK, Html(html)).into_response();
    apply_interstitial_headers(resp.headers_mut(), &csp);
    resp
}
