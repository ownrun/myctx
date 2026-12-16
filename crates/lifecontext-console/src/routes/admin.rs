use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use lifecontext_core::audit::list_user_auth_audit_log;
use lifecontext_core::error::AppError;

use super::auth::{
    AuthActivityResponse, AuthIdentitiesResponse, AuthSessionsResponse, LinkIdentityPayload,
    UserIdentityView, WebSessionView, attach_session_clear_headers, check_api_guards,
    require_fresh_auth, verify_console_session,
};
use super::sources::{invalidate_feed_cache, parse_uuid};
use super::{SourcesState, api_error, api_json};
use crate::circles::{ApiResult, bad_request, parse_json};

pub async fn get_api_auth_sessions(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
) -> ApiResult {
    let session = verify_console_session(&state, &headers).await?;

    let raw_sessions = state
        .pools
        .list_user_web_sessions(session.user_id)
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
        .map(|rec| WebSessionView::from_record(rec, session.session_id, &state.config))
        .collect();
    Ok(api_json(
        StatusCode::OK,
        &AuthSessionsResponse {
            current_session_id: session.session_id,
            sessions,
        },
    ))
}

pub async fn delete_api_auth_session(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let session = verify_console_session(&state, &headers).await?;
    check_api_guards(&state, &headers, &session)?;
    let target_id = parse_uuid(&raw_id, "session")?;

    let revoked = state
        .oauth
        .revoke_single_session(&session, target_id)
        .await
        .map_err(AppError::Internal)?;
    if !revoked {
        return Err(api_error(StatusCode::NOT_FOUND, "Session not found.").into());
    }
    let resp = api_json(StatusCode::OK, &serde_json::json!({ "ok": true }));
    if target_id != session.session_id {
        return Ok(resp);
    }
    invalidate_feed_cache(&state, session.user_id);
    Ok(attach_session_clear_headers(&state, resp))
}

pub async fn post_api_auth_logout_all(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
) -> ApiResult {
    let session = verify_console_session(&state, &headers).await?;
    check_api_guards(&state, &headers, &session)?;
    require_fresh_auth(&state, &session)?;

    let revoked_count = state
        .oauth
        .logout_all_sessions(&session)
        .await
        .map_err(AppError::Internal)?;
    invalidate_feed_cache(&state, session.user_id);

    let resp = api_json(
        StatusCode::OK,
        &serde_json::json!({ "ok": true, "revoked_count": revoked_count }),
    );
    Ok(attach_session_clear_headers(&state, resp))
}

pub async fn get_api_auth_identities(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
) -> ApiResult {
    let session = verify_console_session(&state, &headers).await?;

    let raw_identities = state
        .pools
        .list_user_identities(session.user_id)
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
        .map(|rec| UserIdentityView::from_record(rec, &state.config))
        .collect();
    Ok(api_json(
        StatusCode::OK,
        &AuthIdentitiesResponse { identities },
    ))
}

pub async fn post_api_auth_link_identity(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
    payload: Result<Json<LinkIdentityPayload>, JsonRejection>,
) -> ApiResult {
    let session = verify_console_session(&state, &headers).await?;
    check_api_guards(&state, &headers, &session)?;
    require_fresh_auth(&state, &session)?;
    let payload = parse_json(payload)?;

    let provider_id = payload.provider_id.trim();
    if provider_id.is_empty() || !state.oauth.has_provider(provider_id) {
        return Err(bad_request("Unknown identity provider."));
    }

    let (authorize_url, set_tx_cookie) = state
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
        &serde_json::json!({ "authorize_url": authorize_url }),
    );
    if let Ok(val) = HeaderValue::from_str(&set_tx_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    Ok(resp)
}

pub async fn delete_api_auth_identity(
    State(state): State<Arc<SourcesState>>,
    Path(identity_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let session = verify_console_session(&state, &headers).await?;
    check_api_guards(&state, &headers, &session)?;
    require_fresh_auth(&state, &session)?;

    state.oauth.unlink_identity(&session, &identity_id).await?;
    Ok(api_json(StatusCode::OK, &serde_json::json!({ "ok": true })))
}

pub async fn get_api_auth_activity(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
) -> ApiResult {
    let session = verify_console_session(&state, &headers).await?;

    let rows = list_user_auth_audit_log(state.pools.main_pool(), session.user_id, 50)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, db_role = %session.db_role, "failed listing user auth activity");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading recent security activity.",
            )
        })?;
    let entries = rows.into_iter().map(Into::into).collect();
    Ok(api_json(StatusCode::OK, &AuthActivityResponse { entries }))
}
