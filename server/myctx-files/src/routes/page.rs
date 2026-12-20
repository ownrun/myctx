use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use chrono::Utc;
use myctx_core::db::TxContext;
use myctx_core::error::AppError;
use myctx_core::types::{UploadState, UploadTarget};
use myctx_core::validated::MAX_SHORT_DESCRIPTION_CHARS;

use super::{
    FilesState, apply_interstitial_headers, html_error_page, is_cap_user_active,
    upload_error_response,
};
use crate::capability::generate_nonce_128;
use crate::security::{escape_html, format_bytes};
use crate::upload::{ReplaceMissingBehavior, verify_upload_preflight};

const UPLOAD_PAGE_TEMPLATE: &str = include_str!("upload_page.html");

pub struct UploadPageRenderParams<'a> {
    pub remaining_mins: i64,
    pub max_label: &'a str,
    pub format_hint: &'a str,
    pub replace_notice: &'a str,
    pub escaped_tok: &'a str,
    pub accept_attr: &'a str,
    pub script_nonce: &'a str,
    pub max_bytes: u64,
    pub multipart_enabled: bool,
    pub upload_cutoff_bytes: u64,
}

pub fn render_upload_page(params: &UploadPageRenderParams<'_>) -> String {
    UPLOAD_PAGE_TEMPLATE
        .trim_end_matches('\n')
        .replace("{{REMAINING_MINS}}", &params.remaining_mins.to_string())
        .replace("{{MAX_LABEL}}", params.max_label)
        .replace("{{FORMAT_HINT}}", params.format_hint)
        .replace("{{REPLACE_NOTICE}}", params.replace_notice)
        .replace("{{ESCAPED_TOK}}", params.escaped_tok)
        .replace("{{ACCEPT_ATTR}}", params.accept_attr)
        .replace(
            "{{MAX_DESCRIPTION_CHARS}}",
            &MAX_SHORT_DESCRIPTION_CHARS.to_string(),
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
    let Some(cap) = state.caps.get_upload(&tok) else {
        return html_error_page(
            StatusCode::NOT_FOUND,
            "Upload link expired",
            "This upload link is invalid or has expired. Ask your assistant for a new link.",
        );
    };

    if cap.state == UploadState::Consumed {
        return html_error_page(
            StatusCode::GONE,
            "Already uploaded",
            "This upload link has already been used. Ask your assistant for a new link to attach another file.",
        );
    }

    if !is_cap_user_active(&state.pools, cap.user_id, cap.issued_at).await {
        return html_error_page(
            StatusCode::NOT_FOUND,
            "Upload link expired",
            "This upload link is invalid or has expired. Ask your assistant for a new link.",
        );
    }

    // Re-verify active parent document, write access (`access_level >= 2`), and vault privileges
    // under SET LOCAL ROLE (`run_user_tx` also enforces `mcp.users_ro.enabled = TRUE`; omit private
    // title/space/description from unauthenticated GET HTML so link unfurlers learn nothing).
    let tx_ctx = TxContext::read_only(
        cap.user_id,
        cap.scopes.clone(),
        cap.actor.clone(),
        state.pools.default_statement_timeout_ms(),
    );
    let document_id = cap.document_id;
    let replace_file_id = cap.target.replace_file_id();
    let document_res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                verify_upload_preflight(
                    tx,
                    document_id,
                    replace_file_id,
                    ReplaceMissingBehavior::Conflict,
                )
                .await
            })
        })
        .await;

    match document_res {
        Ok(_) => {}
        Err(AppError::NotFound(_)) => {
            return html_error_page(
                StatusCode::NOT_FOUND,
                "Document unavailable",
                "The target document is archived or no longer accessible.",
            );
        }
        Err(err) => return upload_error_response(err),
    }

    let script_nonce = generate_nonce_128();
    let max_bytes = state.config.files.max_blob_bytes;
    let max_label = format_bytes(max_bytes);
    let remaining_mins = (cap.expires_at - Utc::now()).num_minutes().max(1);
    let multipart_enabled = state.multipart.is_s3_default_store();
    let upload_cutoff_bytes = state.multipart.default_upload_cutoff_bytes();
    let strict_mime = state.config.files.multipart_strict_mime_allowlist;

    let escaped_tok = escape_html(&tok);

    let replace_notice = match cap.target {
        UploadTarget::ReplaceExisting { .. } => {
            r#"<div class="notice">Replacing an existing attachment (the previous file stays archived).</div>"#
        }
        UploadTarget::AttachNew => "",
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
        remaining_mins,
        max_label: &max_label,
        format_hint,
        replace_notice,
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
