use std::sync::Arc;

use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use myctx_database::{AuthUser, ErrorCode};
use myctx_identity::{ConsoleSessionError, CsrfToken, WebSessionUser};
use myctx_types::OidcProviderId;

use crate::ConsoleState;
use crate::cookies::read_session_token;
use crate::headers::verify_same_origin;
use crate::http::{ConsoleRouter, api_error, api_error_with_code, api_reauth_error};

pub fn protected(routes: ConsoleRouter, state: &Arc<ConsoleState>) -> ConsoleRouter {
    routes.route_layer(middleware::from_fn_with_state(state.clone(), authenticate))
}

async fn authenticate(
    State(state): State<Arc<ConsoleState>>,
    mut req: Request,
    next: Next,
) -> Result<Response, Response> {
    let session = verify_console_session(&state, req.headers()).await?;
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        check_api_guards(&state, req.headers(), &session)?;
    }
    req.extensions_mut().insert(session);
    Ok(next.run(req).await)
}

/// Move the already verified session into the handler without cloning it or rereading the cookie.
pub struct Session(pub WebSessionUser);

impl FromRequestParts<Arc<ConsoleState>> for Session {
    type Rejection = Response;

    fn from_request_parts(
        parts: &mut Parts,
        _: &Arc<ConsoleState>,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> {
        let session = parts
            .extensions
            .remove::<WebSessionUser>()
            .map(Self)
            .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "Sign in required."));
        std::future::ready(session)
    }
}

const HEADER_CSRF_TOKEN: &str = "x-csrf-token";

async fn verify_console_session(
    state: &ConsoleState,
    headers: &HeaderMap,
) -> Result<WebSessionUser, Response> {
    let Some(token) = read_session_token(&state.options, headers) else {
        return Err(api_error(StatusCode::UNAUTHORIZED, "Sign in required."));
    };
    match state.oauth.verify_web_session(&token).await {
        Ok(session) => Ok(session),
        Err(ConsoleSessionError::Unauthorized) => {
            Err(api_error(StatusCode::UNAUTHORIZED, "Sign in required."))
        }
        Err(ConsoleSessionError::EligibilityRecheckRequired { provider_id, .. }) => {
            Err(eligibility_recheck_required(&provider_id))
        }
        Err(ConsoleSessionError::Unavailable) => Err(session_unavailable()),
    }
}

/// Who is signed in, for the functions that assistants call too.
pub fn web_session_auth_user(session: &WebSessionUser) -> AuthUser {
    AuthUser {
        caller: session
            .caller()
            .with_credential_id(Some(session.session_id.to_string())),
        db_role: session.db_role.clone(),
    }
}

/// The page that starts a sign-in at this provider.
pub fn login_url(provider_id: &OidcProviderId) -> String {
    format!("/login?provider={}", provider_id.as_str())
}

pub fn eligibility_recheck_required(provider_id: &OidcProviderId) -> Response {
    api_reauth_error(
        StatusCode::UNAUTHORIZED,
        "eligibility_recheck_required",
        "Please re-verify your identity provider group membership to continue.",
        &login_url(provider_id),
    )
}

pub const SESSION_UNAVAILABLE: &str = "Could not check your sign-in. Please try again in a moment.";

/// The browser keeps its cookie, because the session may be valid.
pub fn session_unavailable() -> Response {
    api_error_with_code(
        StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::Unavailable.slug(),
        SESSION_UNAVAILABLE,
    )
}

/// Does the request have the token of this session against forged requests?
pub fn verify_csrf(session: &WebSessionUser, headers: &HeaderMap) -> bool {
    headers
        .get(HEADER_CSRF_TOKEN)
        .and_then(|value| value.to_str().ok())
        .and_then(CsrfToken::from_request)
        .is_some_and(|token| token == session.csrf_token)
}

fn check_api_guards(
    state: &ConsoleState,
    headers: &HeaderMap,
    session: &WebSessionUser,
) -> Result<(), Response> {
    if !verify_same_origin(headers, &state.options.public_base_url) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "Cross-origin request rejected.",
        ));
    }
    if !verify_csrf(session, headers) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "Session security token expired or invalid. Please reload and retry.",
        ));
    }
    Ok(())
}
