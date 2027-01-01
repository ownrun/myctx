use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use myctx_console_api::OkResponse;
use myctx_console_api::auth::LinkIdentityResponse;
use myctx_console_api::endpoints;
use myctx_database::ServiceError;
use myctx_database::auth::sign_ins::ReturnTo;
use myctx_identity::{StartError, UnlinkError};

use crate::ConsoleState;
use crate::auth::{
    LinkIdentityPayload, attach_session_clear_headers, invalidate_feed_cache, require_fresh_auth,
};
use crate::cookies::set_auth_tx_token;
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
        return Err(ServiceError::NotFound("Session not found.".into()).into());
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

    state
        .oauth
        .logout_all_sessions(&session)
        .await
        .map_err(ServiceError::Internal)?;
    invalidate_feed_cache(&state, session.user_id);

    let resp = api_json(StatusCode::OK, &OkResponse::OK);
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
    let start = state
        .oauth
        .begin_identity_link(
            session.user_id,
            provider_id,
            ReturnTo::sanitize("/?tab=auth"),
        )
        .await
        .map_err(|err| match err {
            StartError::UnknownProvider => bad_request("Unknown identity provider."),
            StartError::Failed(err) => {
                tracing::error!(error = %format!("{err:#}"), provider_id, "failed starting OIDC identity link flow");
                api_error(
                    StatusCode::BAD_GATEWAY,
                    "Unable to start provider link flow. Please retry.",
                )
                .into()
            }
        })?;
    let mut resp = api_json(
        StatusCode::OK,
        &LinkIdentityResponse {
            authorize_url: start.authorize_url,
        },
    );
    set_auth_tx_token(&state.options, resp.headers_mut(), &start.tx_token);
    Ok(resp)
}

async fn delete_api_auth_identity(
    State(state): State<Arc<ConsoleState>>,
    Path(identity_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    require_fresh_auth(&state, &session)?;

    state
        .oauth
        .unlink_identity(&session, &identity_id)
        .await
        .map_err(|err| match err {
            UnlinkError::Database(err) => err,
            UnlinkError::WrongId => ServiceError::Invalid(err.to_string()),
        })?;
    Ok(api_json(StatusCode::OK, &OkResponse::OK))
}
