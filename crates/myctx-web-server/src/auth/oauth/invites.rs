//! The page of an invite, and the sign-in that accepts it.

use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use myctx_identity::{CsrfToken, InviteError, InviteToken};
use myctx_secret::SecretText;
use serde::Deserialize;

use crate::auth::oauth::SignInState;
use crate::auth::oauth::answers::{error_html_response, render_unknown_provider_response};
use crate::cookies::{
    AuthCookie, read_invite_csrf_token, set_auth_tx_token, set_invite_csrf_token,
};
use crate::headers::add_no_store_headers;
use crate::http::{escape_html, redirect_found};

/// The invite may well be valid.
fn invite_unavailable() -> Response {
    error_html_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "Try again",
        "Could not open the invite. Please open its link again in a moment.",
    )
}

pub async fn invite_get(
    State(SignInState { options, oauth }): State<SignInState>,
    Path(token): Path<SecretText>,
) -> Response {
    let Some(token) = InviteToken::from_request(token.expose()) else {
        return error_html_response(
            StatusCode::BAD_REQUEST,
            "Invalid invite link",
            "This invite link is malformed.",
        );
    };
    let invite = match oauth.pending_invite(&token).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return error_html_response(
                StatusCode::GONE,
                "Invite expired or unavailable",
                "This invite link is invalid, expired, or has already been redeemed.",
            );
        }
        Err(err) => {
            tracing::error!(error = %err, "failed checking invite status");
            return invite_unavailable();
        }
    };

    let summary = invite.summary();
    let mut eligible_providers = invite.providers().peekable();
    if eligible_providers.peek().is_none() {
        return error_html_response(
            StatusCode::FORBIDDEN,
            "Identity provider unavailable",
            "No configured identity provider matches this invite's allowed issuer.",
        );
    }

    let csrf_token = CsrfToken::generate();
    let label = if summary.display_name.trim().is_empty() {
        summary.username.clone()
    } else {
        format!("{} ({})", summary.display_name, summary.username)
    };
    let buttons_html: String = eligible_providers.map(|(id, name)| {
        let pid = escape_html(id);
        let pname = escape_html(name);
        format!(
            r#"<button type="submit" name="provider" value="{pid}" class="btn">Continue with {pname}</button>"#
        )
    }).collect();
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Accept myctx invite</title><style>body{{font-family:system-ui,-apple-system,sans-serif;max-width:460px;margin:64px auto;padding:0 20px;color:#111}}h1{{font-size:1.35rem}}p{{color:#444;line-height:1.5}}.btn{{display:block;width:100%;margin-top:12px;padding:12px 16px;border:0;border-radius:8px;background:#111;color:#fff;font-size:1rem;cursor:pointer}}</style></head><body><h1>Accept myctx invite</h1><p>Sign in to link your account for <strong>{}</strong>. Expires {}.</p><form method="post" action="/invite/accept"><input type="hidden" name="token" value="{}"><input type="hidden" name="csrf" value="{}">{}</form></body></html>"#,
        escape_html(&label),
        escape_html(&format!("{:.0}", summary.expires_at)),
        escape_html(token.as_ref().expose()),
        escape_html(csrf_token.as_ref().expose()),
        buttons_html
    );

    let mut resp = (StatusCode::OK, html).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    set_invite_csrf_token(&options, resp.headers_mut(), &csrf_token);
    add_no_store_headers(&mut resp);
    resp
}

#[derive(Debug, Deserialize)]
pub struct InviteAcceptForm {
    token: Option<SecretText>,
    csrf: Option<SecretText>,
    provider: Option<String>,
}

pub async fn invite_accept(
    State(SignInState { options, oauth }): State<SignInState>,
    headers: HeaderMap,
    Form(form): Form<InviteAcceptForm>,
) -> Response {
    let attach_clear = |mut resp: Response| -> Response {
        AuthCookie::InviteCsrf.clear(&options, resp.headers_mut());
        resp
    };

    let submitted = form.token.as_ref();
    let Some(token) = submitted.and_then(|token| InviteToken::from_request(token.expose())) else {
        return attach_clear(error_html_response(
            StatusCode::BAD_REQUEST,
            "Invalid invite request",
            "Missing invite token.",
        ));
    };
    let submitted_csrf = form.csrf.as_ref();
    let Some(submitted_csrf) =
        submitted_csrf.and_then(|token| CsrfToken::from_request(token.expose()))
    else {
        return attach_clear(error_html_response(
            StatusCode::BAD_REQUEST,
            "Invalid invite request",
            "Missing CSRF token.",
        ));
    };
    let Some(cookie_csrf) = read_invite_csrf_token(&options, &headers) else {
        return attach_clear(error_html_response(
            StatusCode::BAD_REQUEST,
            "Invalid invite request",
            "Missing CSRF cookie. Reload the invite link and try again.",
        ));
    };
    if cookie_csrf != submitted_csrf {
        return attach_clear(error_html_response(
            StatusCode::FORBIDDEN,
            "CSRF validation failed",
            "Reload the invite link and try again.",
        ));
    }

    let invite = match oauth.pending_invite(&token).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return attach_clear(error_html_response(
                StatusCode::GONE,
                "Invite expired or unavailable",
                "This invite link is invalid, expired, or has already been redeemed.",
            ));
        }
        Err(err) => {
            tracing::error!(error = %err, "failed checking invite on accept");
            return attach_clear(invite_unavailable());
        }
    };

    match invite.begin(form.provider.as_deref()).await {
        Err(InviteError::UnknownProvider) => attach_clear(render_unknown_provider_response()),
        Err(InviteError::MissingIssuer) => attach_clear(error_html_response(
            StatusCode::FORBIDDEN,
            "Identity provider unavailable",
            "No configured identity provider matches this invite's allowed issuer.",
        )),
        Err(InviteError::IssuerMismatch) => attach_clear(error_html_response(
            StatusCode::FORBIDDEN,
            "Identity provider mismatch",
            "This invite link is restricted to a different identity provider.",
        )),
        Ok(start) => {
            let mut resp = redirect_found(&start.authorize_url);
            set_auth_tx_token(&options, resp.headers_mut(), &start.tx_token);
            attach_clear(resp)
        }
        Err(InviteError::Provider(err)) => {
            tracing::error!(error = %format!("{err:#}"), "failed initiating invite OIDC flow");
            attach_clear(error_html_response(
                StatusCode::BAD_GATEWAY,
                "Identity provider unavailable",
                "Failed to initiate sign-in with identity provider.",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_text_shows_the_tokens_of_an_invite() {
        let form = InviteAcceptForm {
            token: Some("secret".into()),
            csrf: Some("secret".into()),
            provider: None,
        };
        let text = format!("{form:?}");
        assert!(!text.contains("secret"), "{text}");
    }
}
