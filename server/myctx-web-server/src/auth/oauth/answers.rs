//! The pages and JSON errors of sign-in.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use myctx_database::auth::sign_ins::ReturnTo;

use crate::headers::add_no_store_headers;
use crate::http::escape_html;
use crate::options::HttpOptions;

/// Render the self-contained HTML provider-chooser page for `/login` when multiple
/// OIDC providers are configured and `?provider=` was omitted.
pub fn render_web_provider_chooser_response(
    options: &HttpOptions,
    return_to: &ReturnTo,
    fresh: bool,
) -> Response {
    let return_to = return_to.as_ref().expose();
    let choices: Vec<(String, String)> = options
        .providers
        .iter()
        .map(|p| {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            ser.append_pair("provider", p.id.as_str());
            if return_to != "/" {
                ser.append_pair("return_to", return_to);
            }
            if fresh {
                ser.append_pair("fresh", "1");
            }
            let href = format!("/login?{}", ser.finish());
            (p.display_name.clone(), href)
        })
        .collect();
    provider_chooser_html_response(
        "Sign in to myctx",
        "Choose an identity provider to sign in to the myctx console.",
        &choices,
    )
}

/// Render an HTTP 400 HTML error page for an unknown `?provider=` query parameter.
pub fn render_unknown_provider_response() -> Response {
    error_html_response(
        StatusCode::BAD_REQUEST,
        "Unknown identity provider",
        "The requested identity provider is not configured on this server.",
    )
}

pub fn json_error(status: StatusCode, error: &str, description: &str) -> Response {
    let mut resp = (
        status,
        Json(serde_json::json!({
            "error": error,
            "error_description": description,
        })),
    )
        .into_response();
    add_no_store_headers(&mut resp);
    resp
}

pub fn error_html_response(status: StatusCode, title: &str, message: &str) -> Response {
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{}</title><style>body{{font-family:system-ui,-apple-system,sans-serif;max-width:460px;margin:64px auto;padding:0 20px;color:#111}}h1{{font-size:1.35rem}}p{{color:#444;line-height:1.5}}a{{color:#111}}</style></head><body><h1>{}</h1><p>{}</p><p><a href="/">Return to myctx</a></p></body></html>"#,
        escape_html(title),
        escape_html(title),
        escape_html(message)
    );
    let mut resp = (status, html).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        ),
    );
    add_no_store_headers(&mut resp);
    resp
}

fn provider_chooser_html_response(
    title: &str,
    subtitle: &str,
    options: &[(String, String)],
) -> Response {
    let links: String = options
        .iter()
        .map(|(name, href)| {
            format!(
                r#"<a class="btn" href="{}">Continue with {}</a>"#,
                escape_html(href),
                escape_html(name)
            )
        })
        .collect();
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{}</title><style>body{{font-family:system-ui,-apple-system,sans-serif;max-width:460px;margin:64px auto;padding:0 20px;color:#111}}h1{{font-size:1.35rem}}p{{color:#444;line-height:1.5}}.btn{{display:block;text-align:center;text-decoration:none;margin-top:12px;padding:12px 16px;border-radius:8px;background:#111;color:#fff;font-size:1rem}}</style></head><body><h1>{}</h1><p>{}</p>{}</body></html>"#,
        escape_html(title),
        escape_html(title),
        escape_html(subtitle),
        links
    );
    let mut resp = (StatusCode::OK, html).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        ),
    );
    add_no_store_headers(&mut resp);
    resp
}
