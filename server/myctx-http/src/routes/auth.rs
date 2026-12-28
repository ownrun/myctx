mod admin;

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use axum::routing::{any, get, post};
use myctx_config::Config;
use myctx_core::error::AppError;
use myctx_oauth::audit::{AuthAuditRow, list_user_auth_audit_log};
use myctx_oauth::db::{
    OidcIdentityRecord, WebSessionRecord, list_user_identities, list_user_web_sessions,
};
use myctx_oauth::{ConsoleSessionError, WebSessionUser, encode_identity_id};
use myctx_store::approvals::activity_names;
use myctx_types::{AgentId, RecordUuid, SessionUuid, SpaceName};
use myctx_wire::auth::{
    AuthActivityResponse, AuthAuditEntryView, AuthIdentitiesResponse, AuthInfoResponse,
    AuthProviderView, AuthProvidersResponse, AuthSessionsResponse, ConsoleFlashError,
    LinkIdentityPayload, LoginQuery, LogoutResponse, MeResponse, UploadCapabilitiesView,
    UserIdentityView, WebSessionView,
};
use myctx_wire::endpoints;

use super::sources::{SourceDefaultsView, invalidate_feed_cache, load_source_views};
use crate::ConsoleState;
use crate::cookies::AuthCookie;
use crate::files::headers::verify_same_origin;
use crate::http::ApiResult;
use crate::http::ConsoleRouter;
use crate::http::EndpointRouter as _;
use crate::http::{api_error, api_json, api_reauth_error, redirect_found, redirect_with_err};
use crate::session::{Session, submitted_csrf_header, verify_csrf};

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .on(endpoints::GET_AUTH, get_api_auth)
        .merge(admin::router())
}

pub fn public_routes() -> ConsoleRouter {
    ConsoleRouter::new()
        .route("/login", get(get_console_login))
        .on(endpoints::LIST_AUTH_PROVIDERS, get_api_auth_providers)
        .on(endpoints::GET_ME, get_api_me)
        .on(endpoints::LOG_OUT, post_api_logout)
        .route("/api/logout", post(post_api_logout))
        .route(
            "/api/auth/sessions/revoke-all",
            any(|| async { api_error(StatusCode::NOT_FOUND, "Not found.") }),
        )
}

fn web_session_view(
    rec: WebSessionRecord,
    current_session_id: SessionUuid,
    config: &Config,
) -> WebSessionView {
    let provider_id = config
        .auth
        .provider_by_issuer(&rec.identity_issuer)
        .map(|p| p.id.clone());
    WebSessionView {
        id: rec.id,
        provider_id,
        issuer: rec.identity_issuer,
        user_agent: rec.user_agent,
        created_at: rec.created_at,
        last_seen_at: rec.last_seen_at,
        idle_expires_at: rec.idle_expires_at,
        absolute_expires_at: rec.absolute_expires_at,
        is_current: rec.id == current_session_id,
    }
}

fn user_identity_view(rec: OidcIdentityRecord, config: &Config) -> UserIdentityView {
    let id = encode_identity_id(&rec.issuer, &rec.subject);
    let provider_id = config
        .auth
        .provider_by_issuer(&rec.issuer)
        .map(|p| p.id.clone());
    UserIdentityView {
        id,
        provider_id,
        issuer: rec.issuer,
        subject: rec.subject,
        email: rec.email,
        email_verified: rec.email_verified,
        created_at: rec.created_at,
        last_login_at: rec.last_login_at,
    }
}

fn auth_audit_entry_view(mut r: AuthAuditRow) -> AuthAuditEntryView {
    // Present older events with today's keys without rewriting audit history.
    let (old, new): (&[_], _) = match r.action.as_str() {
        "agent.access" => (&["items", "documents"], "records"),
        action if action.starts_with("secret.") => (&["item_id", "document_id"], "record_id"),
        _ => (&[], ""),
    };
    if let Some(details) = r.details.as_object_mut() {
        old.iter().rev().for_each(|key| {
            if let Some(value) = details.remove(*key) {
                details.entry(new).or_insert(value);
            }
        });
    }
    AuthAuditEntryView {
        id: r.id,
        occurred_at: r.occurred_at,
        action: r.action.into_inner(),
        actor: r.actor,
        provider_id: r.provider_id,
        session_id: r.session_id,
        details: r.details,
    }
}

/// The last events of the person. The log has only IDs, so `details` gets `title` for `record_id` and `agent_name` for
/// `agent_id`, as far as the person can still see them.
async fn load_activity(
    state: &ConsoleState,
    session: &WebSessionUser,
) -> Result<Vec<AuthAuditEntryView>, AppError> {
    let mut entries: Vec<_> = list_user_auth_audit_log(&state.pools, session.user_id, 50)
        .await?
        .into_iter()
        .map(auth_audit_entry_view)
        .collect();
    let ids = |key: &str| {
        entries
            .iter()
            .filter_map(|entry| entry.details[key].as_str())
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let records: Vec<RecordUuid> = ids("record_id")
        .iter()
        .filter_map(|id| id.parse().ok())
        .collect();
    let agents: Vec<AgentId> = ids("agent_id")
        .into_iter()
        .filter_map(|id| AgentId::try_new(id).ok())
        .collect();
    let names = state
        .pools
        .with_user_tx(&state.read_tx(session.user_id), move |tx| {
            Box::pin(async move { activity_names(tx, &records, &agents).await })
        })
        .await?;
    entries
        .iter_mut()
        .filter_map(|entry| entry.details.as_object_mut())
        .for_each(|details| {
            [("record_id", "title"), ("agent_id", "agent_name")]
                .into_iter()
                .for_each(|(id, name)| {
                    let found = details.get(id).and_then(|id| names.get(id.as_str()?));
                    if let Some(found) = found.cloned() {
                        details.insert(name.to_owned(), found.into());
                    }
                });
        });
    Ok(entries)
}

fn build_upload_capabilities(state: &ConsoleState) -> UploadCapabilitiesView {
    let single_shot_enabled = state
        .config
        .files
        .default_store_config()
        .is_some_and(|s| s.is_writable());
    UploadCapabilitiesView {
        multipart_enabled: state.transfers.is_s3_default_store(),
        single_shot_enabled,
        upload_cutoff_bytes: state.transfers.default_upload_cutoff_bytes(),
        max_blob_bytes: state.config.files.max_blob_bytes,
    }
}

fn require_fresh_auth(state: &ConsoleState, session: &WebSessionUser) -> Result<(), Response> {
    if session.is_fresh(state.config.auth.sessions.fresh_auth_ttl) {
        return Ok(());
    }
    let provider_id = session
        .provider_id
        .as_ref()
        .map(myctx_types::OidcProviderId::as_str)
        .unwrap_or_else(|| state.config.auth.default_provider().id_str());
    let reauth_url = format!("/login?provider={provider_id}&fresh=1");
    Err(api_reauth_error(
        StatusCode::FORBIDDEN,
        "fresh_auth_required",
        "Please re-authenticate to perform this sensitive action.",
        &reauth_url,
    ))
}

fn parse_fresh_flag(raw: Option<&str>) -> bool {
    matches!(
        raw.map(str::trim).map(str::to_ascii_lowercase).as_deref(),
        Some("1" | "true" | "yes")
    )
}

fn attach_session_clear_headers(state: &ConsoleState, mut resp: Response) -> Response {
    let clear_cookie = AuthCookie::WebSession.clear(&state.config);
    if let Ok(val) = HeaderValue::from_str(&clear_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    resp.headers_mut().insert(
        header::HeaderName::from_static("clear-site-data"),
        HeaderValue::from_static("\"cache\""),
    );
    resp
}

async fn get_console_login(
    State(state): State<Arc<ConsoleState>>,
    Query(query): Query<LoginQuery>,
) -> Response {
    let return_to = query
        .return_to
        .as_deref()
        .or(query.next.as_deref())
        .unwrap_or("/");
    let requested_provider = query
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let fresh = parse_fresh_flag(query.fresh.as_deref());

    let login_res = match requested_provider {
        Some(raw_id) => {
            if !state.oauth.has_provider(raw_id) {
                return crate::oauth::render_unknown_provider_response();
            }
            state
                .oauth
                .begin_web_login_for_provider(raw_id, return_to, fresh)
                .await
        }
        None if state.oauth.has_multiple_providers() => {
            let mut resp =
                crate::oauth::render_web_provider_chooser_response(&state.oauth, return_to, fresh);
            resp.headers_mut()
                .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
            return resp;
        }
        None => state.oauth.begin_web_login(return_to, fresh).await,
    };

    match login_res {
        Ok(start) => {
            let mut resp = redirect_found(&start.authorize_url);
            let set_cookie = AuthCookie::AuthTx.set(&state.config, &start.tx_token);
            if let Ok(val) = HeaderValue::from_str(&set_cookie) {
                resp.headers_mut().append(header::SET_COOKIE, val);
            }
            resp
        }
        Err(err) => {
            tracing::error!(error = %err, "failed to start OIDC web login for /");
            redirect_with_err(ConsoleFlashError::SignInStartFailed)
        }
    }
}

async fn get_api_auth_providers(State(state): State<Arc<ConsoleState>>) -> Response {
    let providers = state
        .config
        .auth
        .providers()
        .iter()
        .map(|p| AuthProviderView {
            id: p.id.clone(),
            display_name: p.display_name.clone(),
            registration: p.registration,
        })
        .collect();
    api_json(StatusCode::OK, &AuthProvidersResponse { providers })
}

async fn get_api_auth(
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

    let raw_identities = list_user_identities(&state.pools, session.user_id)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, db_role = %session.db_role, "failed listing user OIDC identities");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading linked sign-in identities.",
            )
        })?;

    let audit_log = load_activity(&state, &session)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, db_role = %session.db_role, "failed listing user auth audit log");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading recent security activity.",
            )
        })?;

    let sessions: Vec<WebSessionView> = raw_sessions
        .into_iter()
        .map(|rec| web_session_view(rec, session.session_id, &state.config))
        .collect();
    let identities: Vec<UserIdentityView> = raw_identities
        .into_iter()
        .map(|rec| user_identity_view(rec, &state.config))
        .collect();
    let fresh_auth_until = session.fresh_auth_until(state.config.auth.sessions.fresh_auth_ttl);
    let target_space = SpaceName::try_new(session.db_role.as_str())
        .map_err(|err| AppError::Internal(err.into()))?;

    Ok(api_json(
        StatusCode::OK,
        &AuthInfoResponse {
            user: session.db_role.clone(),
            user_id: session.user_id,
            target_space,
            mcp_url: state.config.server.mcp_resource_uri(),
            external_as_issuer: state.config.auth.external_as.issuer.clone(),
            current_session_id: session.session_id,
            authenticated_at: session.authenticated_at,
            fresh_auth_until,
            sessions,
            identities,
            audit_log,
        },
    ))
}

async fn get_api_me(State(state): State<Arc<ConsoleState>>, headers: HeaderMap) -> Response {
    let sources_enabled = state.sources.is_some();
    let oidc_display_name = state.config.auth.default_provider().display_name.clone();

    let session = match AuthCookie::WebSession.read(&state.config, &headers) {
        None => {
            return api_json(
                StatusCode::OK,
                &MeResponse::SignedOut {
                    authenticated: false,
                    sources_enabled,
                    oidc_display_name,
                },
            );
        }
        Some(raw) => match state.oauth.verify_web_session(raw).await {
            Ok(session) => session,
            Err(ConsoleSessionError::Unauthorized) => {
                return api_json(
                    StatusCode::OK,
                    &MeResponse::SignedOut {
                        authenticated: false,
                        sources_enabled,
                        oidc_display_name,
                    },
                );
            }
            Err(ConsoleSessionError::EligibilityRecheckRequired { reauth_url, .. }) => {
                return api_reauth_error(
                    StatusCode::UNAUTHORIZED,
                    "eligibility_recheck_required",
                    "Please re-verify your identity provider group membership to continue.",
                    &reauth_url,
                );
            }
        },
    };

    // Session verification already loads the current enabled profile from PostgreSQL.
    let username = session.username().clone();
    let target_space = match SpaceName::try_new(username.as_str()) {
        Ok(space) => space,
        Err(err) => {
            tracing::error!(error = %err, db_role = %username, "invalid personal target space");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed resolving user personal space.",
            );
        }
    };
    let (defaults, sources) = if let Some(services) = &state.sources {
        let views = match load_source_views(&state, &services.sync, &session).await {
            Ok(views) => views,
            Err(response) => return response,
        };

        (
            Some(SourceDefaultsView {
                max_initial_messages: state.config.sources.max_initial_messages,
                poll_interval: state.config.sources.default_poll_interval,
            }),
            views,
        )
    } else {
        (None, Vec::new())
    };

    api_json(
        StatusCode::OK,
        &MeResponse::SignedIn {
            authenticated: true,
            sources_enabled,
            user_id: session.user_id,
            user: username,
            display_name: session.display_name,
            target_space,
            csrf_token: session.csrf_token,
            oidc_display_name,
            uploads: build_upload_capabilities(&state),
            defaults,
            sources,
        },
    )
}

async fn post_api_logout(State(state): State<Arc<ConsoleState>>, headers: HeaderMap) -> Response {
    if !verify_same_origin(&headers, state.config.server.public_base_url_trimmed()) {
        return api_error(StatusCode::FORBIDDEN, "Cross-origin request rejected.");
    }

    let mut logout_url: Option<String> = None;
    if let Some(raw_token) = AuthCookie::WebSession.read(&state.config, &headers)
        && let Ok(session) = state.oauth.verify_web_session(raw_token).await
    {
        if !verify_csrf(&session, submitted_csrf_header(&headers)) {
            return api_error(
                StatusCode::FORBIDDEN,
                "Session security token expired or invalid. Please reload and retry.",
            );
        }
        match state.oauth.logout_web_session(raw_token).await {
            Ok(url) => logout_url = url,
            Err(err) => {
                tracing::warn!(error = %err, session_id = %session.session_id, "error revoking web session on logout");
            }
        }
        invalidate_feed_cache(&state, session.user_id);
    }

    let resp = api_json(
        StatusCode::OK,
        &LogoutResponse {
            ok: true,
            logout_url,
        },
    );
    attach_session_clear_headers(&state, resp)
}

#[cfg(test)]
mod tests;
