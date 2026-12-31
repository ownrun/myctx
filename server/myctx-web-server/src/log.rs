//! What the log says about a request: its ID, method and address, without secrets.

use std::borrow::Cow;

use axum::Router;
use axum::http::{HeaderName, HeaderValue, Request};
use tower_http::request_id::{
    MakeRequestId, PropagateRequestIdLayer, RequestId, SetRequestIdLayer,
};
use tower_http::trace::TraceLayer;
use uuid::Uuid;

const HEADER_REQUEST_ID: &str = "x-request-id";

#[derive(Clone, Default)]
struct UuidV7RequestId;

impl MakeRequestId for UuidV7RequestId {
    fn make_request_id<B>(&mut self, _request: &Request<B>) -> Option<RequestId> {
        let id = Uuid::now_v7().to_string();
        HeaderValue::from_str(&id).ok().map(RequestId::new)
    }
}

/// Give each request an ID, and log it with the address from [`redact_log_path`].
pub fn logged(routes: Router) -> Router {
    let req_id_header = HeaderName::from_static(HEADER_REQUEST_ID);
    routes
        .layer(
            TraceLayer::new_for_http().make_span_with(|req: &Request<_>| {
                let req_id = req
                    .headers()
                    .get(HEADER_REQUEST_ID)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("-");
                let path = redact_log_path(req.uri().path());
                tracing::info_span!(
                    "http_request",
                    request_id = %req_id,
                    method = %req.method(),
                    path = %path,
                )
            }),
        )
        .layer(PropagateRequestIdLayer::new(req_id_header.clone()))
        .layer(SetRequestIdLayer::new(req_id_header, UuidV7RequestId))
}

/// Redact capability, draft, and invite token path segments (`/f/<tok>`, `/f/<tok>/raw`, `/u/<tok>`,
/// `/u/<tok>/raw`, `/u/<tok>/multipart/...`, `/api/connected-accounts/draft/<tok>`, and its old addresses
/// `/api/plugins/draft/<tok>`, `/api/draft/<tok>` and `/sources/api/draft/<tok>`, `/invite/<tok>`) before writing structured logs. Query strings are never passed to this function
/// or logged anywhere.
fn redact_log_path(path: &str) -> Cow<'_, str> {
    if let Some(rest) = path.strip_prefix("/f/") {
        if rest.ends_with("/raw") {
            return Cow::Borrowed("/f/[REDACTED]/raw");
        }
        return Cow::Borrowed("/f/[REDACTED]");
    }
    if let Some(rest) = path.strip_prefix("/u/") {
        if let Some((_, tail)) = rest.split_once('/')
            && (tail == "multipart" || tail.starts_with("multipart/"))
        {
            return Cow::Owned(format!("/u/[REDACTED]/{tail}"));
        }
        if rest.ends_with("/raw") {
            return Cow::Borrowed("/u/[REDACTED]/raw");
        }
        return Cow::Borrowed("/u/[REDACTED]");
    }
    if path.starts_with("/api/connected-accounts/draft/") {
        return Cow::Borrowed("/api/connected-accounts/draft/[REDACTED]");
    }
    if path.starts_with("/api/plugins/draft/") {
        return Cow::Borrowed("/api/plugins/draft/[REDACTED]");
    }
    if path.starts_with("/api/draft/") {
        return Cow::Borrowed("/api/draft/[REDACTED]");
    }
    if path.starts_with("/sources/api/draft/") {
        return Cow::Borrowed("/sources/api/draft/[REDACTED]");
    }
    if path.starts_with("/invite/") {
        return Cow::Borrowed("/invite/[REDACTED]");
    }
    Cow::Borrowed(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[rstest::rstest]
    #[case::file_token("/f/secret-tok", "/f/[REDACTED]")]
    #[case::file_raw_token("/f/secret-tok/raw", "/f/[REDACTED]/raw")]
    #[case::upload_token("/u/secret-tok", "/u/[REDACTED]")]
    #[case::upload_raw_token("/u/secret-tok/raw", "/u/[REDACTED]/raw")]
    #[case::upload_multipart_init("/u/secret-tok/multipart/init", "/u/[REDACTED]/multipart/init")]
    #[case::upload_multipart_part(
        "/u/secret-tok/multipart/01950a1b-0000-7000-8000-000000000001/parts/3",
        "/u/[REDACTED]/multipart/01950a1b-0000-7000-8000-000000000001/parts/3"
    )]
    #[case::upload_multipart_status(
        "/u/secret-tok/multipart/01950a1b-0000-7000-8000-000000000001/status",
        "/u/[REDACTED]/multipart/01950a1b-0000-7000-8000-000000000001/status"
    )]
    #[case::upload_multipart_complete(
        "/u/secret-tok/multipart/01950a1b-0000-7000-8000-000000000001/complete",
        "/u/[REDACTED]/multipart/01950a1b-0000-7000-8000-000000000001/complete"
    )]
    #[case::upload_multipart_abort(
        "/u/secret-tok/multipart/01950a1b-0000-7000-8000-000000000001",
        "/u/[REDACTED]/multipart/01950a1b-0000-7000-8000-000000000001"
    )]
    #[case::api_draft_token(
        "/api/connected-accounts/draft/secret-draft-tok",
        "/api/connected-accounts/draft/[REDACTED]"
    )]
    #[case::plugin_draft_token(
        "/api/plugins/draft/secret-draft-tok",
        "/api/plugins/draft/[REDACTED]"
    )]
    #[case::old_draft_token("/api/draft/secret-draft-tok", "/api/draft/[REDACTED]")]
    #[case::legacy_draft_token(
        "/sources/api/draft/secret-draft-tok",
        "/sources/api/draft/[REDACTED]"
    )]
    #[case::invite_token("/invite/secret-invite-tok", "/invite/[REDACTED]")]
    #[case::invite_accept("/invite/accept", "/invite/[REDACTED]")]
    #[case::mcp_unchanged("/mcp", "/mcp")]
    #[case::healthz_unchanged("/healthz", "/healthz")]
    fn log_path_redaction_cases(#[case] raw: &str, #[case] expected: &str) {
        assert_eq!(redact_log_path(raw), expected);
    }
}
