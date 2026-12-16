use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

/// Strict HTML entity escaper for all DB-sourced and dynamic strings interpolated into HTML.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

/// Extract a named cookie value from the HTTP `Cookie` request header.
pub fn extract_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(s) = val.to_str() else {
            continue;
        };
        for pair in s.split(';') {
            let Some((k, v)) = pair.trim().split_once('=') else {
                continue;
            };
            if k.trim() == name {
                return Some(v.trim());
            }
        }
    }
    None
}

/// Apply standard no-store, nosniff, and no-referrer security headers to JSON/API/redirect responses.
pub fn apply_json_security_headers(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

/// Apply strict no-store, no-cache, nosniff, and no-referrer headers to a response.
pub fn add_no_store_headers(resp: &mut Response) {
    let headers = resp.headers_mut();
    apply_json_security_headers(headers);
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

/// Build an HTTP redirect response with `Location` and standard no-store security headers.
pub fn redirect_with_status(status: StatusCode, location: &str) -> Response {
    let mut resp = status.into_response();
    if let Ok(val) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(header::LOCATION, val);
    }
    apply_json_security_headers(resp.headers_mut());
    resp
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
    use axum::response::IntoResponse;

    use super::*;

    #[test]
    fn escape_html_escapes_all_five_metacharacters() {
        assert_eq!(
            escape_html(r#"<script>alert("x" & 'y')</script>"#),
            "&lt;script&gt;alert(&quot;x&quot; &amp; &#x27;y&#x27;)&lt;/script&gt;"
        );
    }

    #[test]
    fn extract_cookie_finds_named_cookie_across_headers() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("a=1; lc_tx=tok123"),
        );
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("lc_session=sess456"),
        );
        assert_eq!(extract_cookie(&headers, "lc_tx"), Some("tok123"));
        assert_eq!(extract_cookie(&headers, "lc_session"), Some("sess456"));
        assert_eq!(extract_cookie(&headers, "missing"), None);
    }

    #[test]
    fn apply_json_security_headers_sets_expected_values() {
        let mut headers = HeaderMap::new();
        apply_json_security_headers(&mut headers);
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            headers
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            headers
                .get(header::REFERRER_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
        assert!(headers.get(header::PRAGMA).is_none());
    }

    #[test]
    fn add_no_store_headers_includes_pragma() {
        let mut resp = StatusCode::OK.into_response();
        add_no_store_headers(&mut resp);
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            resp.headers()
                .get(header::PRAGMA)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()
                .get(header::REFERRER_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
    }

    #[test]
    fn redirect_with_status_sets_location_and_security_headers() {
        let resp = redirect_with_status(StatusCode::SEE_OTHER, "/?tab=sources");
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some("/?tab=sources")
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()
                .get(header::REFERRER_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
    }
}
