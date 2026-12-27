use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::routing::{delete, get, post};
use myctx_core::error::AppError;
use myctx_oauth::audit::list_user_auth_audit_log;
use myctx_oauth::db::{list_user_identities, list_user_web_sessions};
use myctx_wire::OkResponse;
use myctx_wire::auth::{LinkIdentityResponse, LogoutAllResponse};

use super::invalidate_feed_cache;
use super::{
    AuthActivityResponse, AuthIdentitiesResponse, AuthSessionsResponse, LinkIdentityPayload,
    attach_session_clear_headers, auth_audit_entry_view, require_fresh_auth, user_identity_view,
    web_session_view,
};
use crate::ConsoleState;
use crate::cookies::AuthCookie;
use crate::http::ConsoleRouter;
use crate::http::{ApiResult, api_error, api_json, bad_request, parse_json, parse_uuid};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .route("/api/auth/logout-all", post(post_api_auth_logout_all))
        .route("/api/auth/sessions", get(get_api_auth_sessions))
        .route("/api/auth/sessions/{id}", delete(delete_api_auth_session))
        .route("/api/auth/identities", get(get_api_auth_identities))
        .route(
            "/api/auth/identities/link",
            post(post_api_auth_link_identity),
        )
        .route(
            "/api/auth/identities/{id}",
            delete(delete_api_auth_identity),
        )
        .route("/api/auth/activity", get(get_api_auth_activity))
}

async fn get_api_auth_sessions(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    let raw_sessions = list_user_web_sessions(&state.pools, session.user_id)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, db_role = %session.db_role, "failed listing user web sessions");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading active browser sessions.",
            )
        })?;
    let sessions = raw_sessions
        .into_iter()
        .map(|rec| web_session_view(rec, session.session_id, &state.config))
        .collect();
    Ok(api_json(
        StatusCode::OK,
        &AuthSessionsResponse {
            current_session_id: session.session_id,
            sessions,
        },
    ))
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
        .map_err(AppError::Internal)?;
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
        .map_err(AppError::Internal)?;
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

async fn get_api_auth_identities(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    let raw_identities = list_user_identities(&state.pools, session.user_id)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, db_role = %session.db_role, "failed listing user OIDC identities");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading linked sign-in identities.",
            )
        })?;
    let identities = raw_identities
        .into_iter()
        .map(|rec| user_identity_view(rec, &state.config))
        .collect();
    Ok(api_json(
        StatusCode::OK,
        &AuthIdentitiesResponse { identities },
    ))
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
    let set_tx_cookie = AuthCookie::AuthTx.set(&state.config, &start.tx_token);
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

async fn get_api_auth_activity(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    let rows = list_user_auth_audit_log(&state.pools, session.user_id, 50)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, db_role = %session.db_role, "failed listing user auth activity");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading recent security activity.",
            )
        })?;
    let entries = rows.into_iter().map(auth_audit_entry_view).collect();
    Ok(api_json(StatusCode::OK, &AuthActivityResponse { entries }))
}
