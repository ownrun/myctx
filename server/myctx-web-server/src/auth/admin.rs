use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use myctx_caller::ServiceError;
use myctx_console_api::OkResponse;
use myctx_console_api::auth::{LinkIdentityResponse, LogoutAllResponse};
use myctx_console_api::endpoints;

use super::invalidate_feed_cache;
use super::{LinkIdentityPayload, attach_session_clear_headers, require_fresh_auth};
use crate::ConsoleState;
use crate::cookies::AuthCookie;
use crate::http::ConsoleRouter;
use crate::http::EndpointRouter as _;
use crate::http::{ApiResult, api_error, api_json, bad_request, parse_json, parse_uuid};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .on(endpoints::LOG_OUT_ALL, post_api_auth_logout_all)
        .on(endpoints::REVOKE_SESSION, delete_api_auth_session)
        .on(endpoints::LINK_IDENTITY, post_api_auth_link_identity)
        .on(endpoints::UNLINK_IDENTITY, delete_api_auth_identity)
}

async fn delete_api_auth_session(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let target_id = parse_uuid(&raw_id, "session")?;

    let revoked = state
        .oauth
        .revoke_single_session(&session, target_id)
        .await
        .map_err(ServiceError::Internal)?;
    if !revoked {
        return Err(api_error(StatusCode::NOT_FOUND, "Session not found.").into());
    }
    let resp = api_json(StatusCode::OK, &OkResponse::OK);
    if target_id != session.session_id {
        return Ok(resp);
    }
    invalidate_feed_cache(&state, session.user_id);
    Ok(attach_session_clear_headers(&state, resp))
}

async fn post_api_auth_logout_all(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    require_fresh_auth(&state, &session)?;

    let revoked_count = state
        .oauth
        .logout_all_sessions(&session)
        .await
        .map_err(ServiceError::Internal)?;
    invalidate_feed_cache(&state, session.user_id);

    let resp = api_json(
        StatusCode::OK,
        &LogoutAllResponse {
            ok: true,
            revoked_count,
        },
    );
    Ok(attach_session_clear_headers(&state, resp))
}

async fn post_api_auth_link_identity(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<LinkIdentityPayload>, JsonRejection>,
) -> ApiResult {
    require_fresh_auth(&state, &session)?;
    let payload = parse_json(payload)?;

    let provider_id = payload.provider_id.as_str();
    if !state.oauth.has_provider(provider_id) {
        return Err(bad_request("Unknown identity provider."));
    }

    let start = state
        .oauth
        .begin_identity_link(session.user_id, provider_id, "/?tab=auth")
        .await
        .map_err(|err| {
            tracing::error!(error = %err, provider_id, "failed starting OIDC identity link flow");
            api_error(
                StatusCode::BAD_GATEWAY,
                "Unable to start provider link flow. Please retry.",
            )
        })?;
    let mut resp = api_json(
        StatusCode::OK,
        &LinkIdentityResponse {
            authorize_url: start.authorize_url,
        },
    );
    let set_tx_cookie = AuthCookie::AuthTx.set(&state.options, &start.tx_token);
    if let Ok(val) = HeaderValue::from_str(&set_tx_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    Ok(resp)
}

async fn delete_api_auth_identity(
    State(state): State<Arc<ConsoleState>>,
    Path(identity_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    require_fresh_auth(&state, &session)?;

    state.oauth.unlink_identity(&session, &identity_id).await?;
    Ok(api_json(StatusCode::OK, &OkResponse::OK))
}
