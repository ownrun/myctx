use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use jiff::{SignedDuration, Timestamp};
use myctx_database::records::files::place::UploadReaders;
use myctx_secret::SecretText;
use myctx_transfers::{
    FileTransfers, NoUpload, UploadOffer, UploadToken, known_upload_format_names,
    known_upload_types,
};
use myctx_types::format_bytes;

use crate::http::escape_html;
use crate::transfers::links::{apply_interstitial_headers, html_error_page, upload_error_response};

const UPLOAD_PAGE_TEMPLATE: &str = include_str!("upload_page.html");

pub struct UploadPageRenderParams<'a> {
    pub remaining: SignedDuration,
    pub strict_mime: bool,
    pub place_notice: &'a str,
    pub description_attr: &'a str,
    pub escaped_tok: &'a str,
    pub script_nonce: &'a str,
    pub max_bytes: u64,
    pub multipart_enabled: bool,
    pub upload_cutoff_bytes: u64,
}

pub fn render_upload_page(params: &UploadPageRenderParams<'_>) -> String {
    let remaining_mins = params.remaining.as_mins().max(1);
    // The form always checks the contents. Only larger files go in parts, and
    // the browser cannot filter its file picker differently for each size.
    let cutoff = params.upload_cutoff_bytes;
    let (accept_attr, format_hint) = if params.multipart_enabled
        && !params.strict_mime
        && cutoff < params.max_bytes
    {
        (
            String::new(),
            format!(
                "For files up to and including {cutoff} bytes (about {}), choose one of these formats. \
                 Larger files can use any format with JavaScript enabled.",
                format_bytes(cutoff)
            ),
        )
    } else {
        let types = known_upload_types()
            .map(|(kind, _)| kind.mime)
            .collect::<Vec<_>>()
            .join(",");
        (
            format!(r#" accept="{types}""#),
            "Only these formats are allowed.".to_owned(),
        )
    };
    UPLOAD_PAGE_TEMPLATE
        .trim_end_matches('\n')
        .replace("{{REMAINING_MINS}}", &remaining_mins.to_string())
        .replace("{{MAX_LABEL}}", &format_bytes(params.max_bytes))
        .replace("{{FORMATS}}", &known_upload_format_names())
        .replace("{{FORMAT_HINT}}", &format_hint)
        .replace("{{PLACE_NOTICE}}", params.place_notice)
        .replace("{{DESCRIPTION_ATTR}}", params.description_attr)
        .replace("{{ESCAPED_TOK}}", params.escaped_tok)
        .replace("{{ACCEPT_ATTR}}", &accept_attr)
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

/// Whoever chooses the file did not choose its place, so say who can open it there.
pub fn place_notice(replaces: bool, readers: &UploadReaders) -> String {
    let what = if replaces {
        "This adds a new version of an existing file. The previous one stays in its history."
    } else {
        "This adds a new file."
    };
    let others = match readers.others {
        0 => None,
        1 => Some("1 other person".to_owned()),
        n => Some(format!("{n} other people")),
    };
    let people = readers
        .people
        .iter()
        .map(|name| escape_html(name.as_str()))
        .chain(others)
        .collect::<Vec<_>>()
        .join(", ");
    let sensitive = if readers.sensitive {
        "<br>It is sensitive, so an assistant needs an approval to open it."
    } else {
        ""
    };
    format!(
        r#"<div class="notice">{what}<br>Space: <strong>{}</strong><br>Who can open it now: <strong>{people}</strong>{sensitive}</div>"#,
        escape_html(readers.space.as_str())
    )
}

/// Why there is no page to choose a file.
fn no_upload_page(why: NoUpload) -> Response {
    let (status, title, text) = match why {
        NoUpload::Unknown => (
            StatusCode::NOT_FOUND,
            "Upload link expired",
            "This upload link is invalid or has expired. Ask your assistant for a new link.",
        ),
        NoUpload::Published => (
            StatusCode::GONE,
            "Already uploaded",
            "This upload is complete. Ask your assistant for a new link to add another file.",
        ),
        NoUpload::StartedInParts => (
            StatusCode::GONE,
            "Upload already started",
            "This link already started a multipart upload. Resume it in the original client or request a new link.",
        ),
        NoUpload::NoRetriesLeft => (
            StatusCode::GONE,
            "Upload retry limit reached",
            "This link has no retries left. Ask your assistant for a new link.",
        ),
        NoUpload::PlaceGone => (
            StatusCode::NOT_FOUND,
            "Upload no longer possible",
            "The document or file for this upload is archived or no longer accessible.",
        ),
    };
    html_error_page(status, title, text)
}

/// `GET /u/{tok}`: HTML-escaped 1-file mobile upload page with per-request nonce-CSP JS.
pub async fn get_upload_page(
    State(transfers): State<Arc<FileTransfers>>,
    Path(tok): Path<UploadToken>,
) -> Response {
    // The page says who can open the file, but does not name a document or file.
    let UploadOffer {
        replaces,
        readers,
        expires_at,
    } = match transfers.upload_offer(&tok).await {
        Ok(Ok(offer)) => offer,
        Ok(Err(why)) => return no_upload_page(why),
        Err(err) => return upload_error_response(err.into()),
    };

    let script_nonce = SecretText::generate();
    let script_nonce = script_nonce.expose();
    let max_bytes = transfers.options().max_blob_bytes;
    let remaining = expires_at.duration_since(Timestamp::now());
    let multipart_enabled = transfers.accepts_uploads_in_parts();
    let upload_cutoff_bytes = transfers.default_upload_cutoff_bytes();
    let strict_mime = transfers.options().multipart_strict_mime_allowlist;

    let escaped_tok = escape_html(tok.as_ref().expose());

    // A new version keeps the description of the file.
    let place_notice = place_notice(replaces, &readers);
    let description_attr = if replaces { " hidden" } else { "" };

    let html = render_upload_page(&UploadPageRenderParams {
        remaining,
        strict_mime,
        place_notice: &place_notice,
        description_attr,
        escaped_tok: &escaped_tok,
        script_nonce,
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
