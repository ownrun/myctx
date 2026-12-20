mod admin;

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use axum::routing::{any, get, post};
use chrono::SecondsFormat;
use myctx_core::audit::list_user_auth_audit_log;
use myctx_core::config::{Config, ProviderRegistrationMode};
use myctx_core::types::{AuthAuditRow, OidcIdentityRecord, WebSessionRecord};
use myctx_core::validated::UserId;
use myctx_files::security::{extract_cookie, verify_same_origin};
use myctx_oauth::{ConsoleSessionError, WebSessionUser, encode_identity_id};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::sources::{SourceDefaultsView, SourceView, invalidate_feed_cache, load_source_views};
use crate::ConsoleState;
use crate::http::ApiResult;
use crate::http::ConsoleRouter;
use crate::http::{api_error, api_json, api_reauth_error, redirect_found, redirect_with_err};
use crate::session::{Session, submitted_csrf_header, verify_csrf};

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .route("/api/auth", get(get_api_auth))
        .merge(admin::router())
}

pub fn public_routes() -> ConsoleRouter {
    ConsoleRouter::new()
        .route("/login", get(get_console_login))
        .route("/api/auth/providers", get(get_api_auth_providers))
        .route("/api/me", get(get_api_me))
        .route("/api/auth/logout", post(post_api_logout))
        .route("/api/logout", post(post_api_logout))
        .route(
            "/api/auth/sessions/revoke-all",
            any(|| async { api_error(StatusCode::NOT_FOUND, "Not found.") }),
        )
}

#[derive(Debug, Deserialize, Default)]
struct LoginQuery {
    #[serde(default)]
    return_to: Option<String>,
    #[serde(default)]
    next: Option<String>,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    fresh: Option<String>,
}

#[derive(Debug, Serialize)]
struct WebSessionView {
    id: Uuid,
    provider_id: String,
    issuer: String,
    user_agent: String,
    created_at: String,
    last_seen_at: String,
    idle_expires_at: String,
    absolute_expires_at: String,
    is_current: bool,
}

impl WebSessionView {
    fn from_record(rec: WebSessionRecord, current_session_id: Uuid, config: &Config) -> Self {
        let provider_id = config
            .auth
            .provider_by_issuer(&rec.identity_issuer)
            .map(|p| p.id_str().to_string())
            .unwrap_or_default();
        Self {
            id: rec.id,
            provider_id,
            issuer: rec.identity_issuer,
            user_agent: rec.user_agent,
            created_at: rec.created_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            last_seen_at: rec.last_seen_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            idle_expires_at: rec
                .idle_expires_at
                .to_rfc3339_opts(SecondsFormat::Secs, true),
            absolute_expires_at: rec
                .absolute_expires_at
                .to_rfc3339_opts(SecondsFormat::Secs, true),
            is_current: rec.id == current_session_id,
        }
    }
}

#[derive(Debug, Serialize)]
struct UserIdentityView {
    id: String,
    provider_id: Option<String>,
    issuer: String,
    subject: String,
    email: String,
    email_verified: bool,
    created_at: String,
    last_login_at: Option<String>,
}

impl UserIdentityView {
    fn from_record(rec: OidcIdentityRecord, config: &Config) -> Self {
        let id = encode_identity_id(&rec.issuer, &rec.subject);
        let provider_id = config
            .auth
            .provider_by_issuer(&rec.issuer)
            .map(|p| p.id_str().to_string());
        Self {
            id,
            provider_id,
            issuer: rec.issuer,
            subject: rec.subject,
            email: rec.email,
            email_verified: rec.email_verified,
            created_at: rec.created_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            last_login_at: rec
                .last_login_at
                .map(|ts| ts.to_rfc3339_opts(SecondsFormat::Secs, true)),
        }
    }
}

#[derive(Debug, Serialize)]
struct AuthAuditEntryView {
    id: i64,
    occurred_at: String,
    action: String,
    actor: String,
    provider_id: Option<String>,
    session_id: Option<Uuid>,
    details: serde_json::Value,
}

impl From<AuthAuditRow> for AuthAuditEntryView {
    fn from(mut r: AuthAuditRow) -> Self {
        // Present older events with today's keys without rewriting audit history.
        let rename = match r.action.as_str() {
            "agent.access" => Some(("items", "documents")),
            action if action.starts_with("secret.") => Some(("item_id", "document_id")),
            _ => None,
        };
        if let Some((old, new)) = rename
            && let Some(details) = r.details.as_object_mut()
            && let Some(value) = details.remove(old)
        {
            details.entry(new).or_insert(value);
        }
        Self {
            id: r.id,
            occurred_at: r.occurred_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            action: r.action,
            actor: r.actor,
            provider_id: r.provider_id,
            session_id: r.session_id,
            details: r.details,
        }
    }
}

#[derive(Debug, Serialize)]
struct AuthInfoResponse {
    user: String,
    user_id: UserId,
    target_space: String,
    mcp_url: String,
    external_as_issuer: String,
    current_session_id: Uuid,
    authenticated_at: String,
    fresh_auth_until: String,
    sessions: Vec<WebSessionView>,
    identities: Vec<UserIdentityView>,
    audit_log: Vec<AuthAuditEntryView>,
}

#[derive(Debug, Serialize)]
struct AuthSessionsResponse {
    current_session_id: Uuid,
    sessions: Vec<WebSessionView>,
}

#[derive(Debug, Serialize)]
struct AuthIdentitiesResponse {
    identities: Vec<UserIdentityView>,
}

#[derive(Debug, Serialize)]
struct AuthActivityResponse {
    entries: Vec<AuthAuditEntryView>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkIdentityPayload {
    provider_id: String,
}

#[derive(Debug, Serialize)]
struct AuthProviderView {
    id: String,
    display_name: String,
    registration: &'static str,
}

fn registration_mode_str(mode: ProviderRegistrationMode) -> &'static str {
    match mode {
        ProviderRegistrationMode::InviteOnly => "invite_only",
        ProviderRegistrationMode::Group => "group",
        ProviderRegistrationMode::Anyone => "anyone",
    }
}

#[derive(Debug, Serialize)]
struct AuthProvidersResponse {
    providers: Vec<AuthProviderView>,
}

#[derive(Debug, Serialize)]
struct UploadCapabilitiesView {
    multipart_enabled: bool,
    single_shot_enabled: bool,
    upload_cutoff_bytes: u64,
    max_blob_bytes: u64,
}

fn build_upload_capabilities(state: &ConsoleState) -> UploadCapabilitiesView {
    let single_shot_enabled = state
        .config
        .files
        .default_store_config()
        .is_some_and(|s| s.is_writable());
    UploadCapabilitiesView {
        multipart_enabled: state.multipart.is_s3_default_store(),
        single_shot_enabled,
        upload_cutoff_bytes: state.multipart.default_upload_cutoff_bytes(),
        max_blob_bytes: state.config.files.max_blob_bytes,
    }
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum MeResponse {
    SignedOut {
        authenticated: bool,
        sources_enabled: bool,
        allow_secrets: bool,
        oidc_display_name: String,
    },
    SignedIn {
        authenticated: bool,
        sources_enabled: bool,
        allow_secrets: bool,
        user_id: UserId,
        user: String,
        display_name: String,
        target_space: String,
        csrf_token: String,
        oidc_display_name: String,
        uploads: UploadCapabilitiesView,
        defaults: Option<SourceDefaultsView>,
        sources: Vec<SourceView>,
    },
}

fn require_fresh_auth(state: &ConsoleState, session: &WebSessionUser) -> Result<(), Response> {
    if session.is_fresh(state.config.auth.sessions.fresh_auth_ttl_secs) {
        return Ok(());
    }
    let provider_id = session
        .provider_id
        .as_deref()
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
    let clear_cookie = state.oauth.build_clear_web_session_cookie();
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
                return state.oauth.render_unknown_provider_response();
            }
            state
                .oauth
                .begin_web_login_for_provider(raw_id, return_to, fresh)
                .await
        }
        None if state.oauth.has_multiple_providers() => {
            let mut resp = state
                .oauth
                .render_web_provider_chooser_response(return_to, fresh);
            resp.headers_mut()
                .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
            return resp;
        }
        None => state.oauth.begin_web_login(return_to, fresh).await,
    };

    match login_res {
        Ok((url, set_cookie)) => {
            let mut resp = redirect_found(&url);
            if let Ok(val) = HeaderValue::from_str(&set_cookie) {
                resp.headers_mut().append(header::SET_COOKIE, val);
            }
            resp
        }
        Err(err) => {
            tracing::error!(error = %err, "failed to start OIDC web login for /");
            redirect_with_err("Unable to start sign-in. Please retry.")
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
            id: p.id.as_str().to_string(),
            display_name: p.display_name.clone(),
            registration: registration_mode_str(p.registration),
        })
        .collect();
    api_json(StatusCode::OK, &AuthProvidersResponse { providers })
}

async fn get_api_auth(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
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

    let audit_rows = list_user_auth_audit_log(state.pools.main_pool(), session.user_id, 50)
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
        .map(|rec| WebSessionView::from_record(rec, session.session_id, &state.config))
        .collect();
    let identities: Vec<UserIdentityView> = raw_identities
        .into_iter()
        .map(|rec| UserIdentityView::from_record(rec, &state.config))
        .collect();
    let audit_log: Vec<AuthAuditEntryView> = audit_rows.into_iter().map(Into::into).collect();
    let fresh_auth_until = session
        .fresh_auth_until(state.config.auth.sessions.fresh_auth_ttl_secs)
        .to_rfc3339_opts(SecondsFormat::Secs, true);

    Ok(api_json(
        StatusCode::OK,
        &AuthInfoResponse {
            user: session.db_role.as_str().to_string(),
            user_id: session.user_id,
            target_space: session.db_role.as_str().to_string(),
            mcp_url: state.config.server.mcp_resource_uri(),
            external_as_issuer: state.config.auth.external_as.issuer.clone(),
            current_session_id: session.session_id,
            authenticated_at: session
                .authenticated_at
                .to_rfc3339_opts(SecondsFormat::Secs, true),
            fresh_auth_until,
            sessions,
            identities,
            audit_log,
        },
    ))
}

async fn get_api_me(State(state): State<Arc<ConsoleState>>, headers: HeaderMap) -> Response {
    let sources_enabled = state.sources.is_some();
    let allow_secrets = state.config.server.allow_secrets;
    let oidc_display_name = state.config.auth.default_provider().display_name.clone();

    let session = match extract_cookie(&headers, state.oauth.web_session_cookie_name()) {
        None => {
            return api_json(
                StatusCode::OK,
                &MeResponse::SignedOut {
                    authenticated: false,
                    sources_enabled,
                    allow_secrets,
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
                        allow_secrets,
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

    let db_user = match state.pools.lookup_user_by_id(session.user_id).await {
        Ok(Some(u)) if u.enabled => u,
        Ok(_) => {
            return api_json(
                StatusCode::OK,
                &MeResponse::SignedOut {
                    authenticated: false,
                    sources_enabled,
                    allow_secrets,
                    oidc_display_name,
                },
            );
        }
        Err(err) => {
            tracing::error!(error = %err, user_id = %session.user_id, db_role = %session.db_role, "failed loading user profile for /api/me");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading your account profile from the database.",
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
                poll_interval_secs: state.config.sources.default_poll_interval_secs,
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
            allow_secrets,
            user_id: db_user.user_id,
            user: db_user.username.as_str().to_string(),
            display_name: db_user.display_name,
            target_space: db_user.username.as_str().to_string(),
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
    if let Some(raw_token) = extract_cookie(&headers, state.oauth.web_session_cookie_name())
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
        &serde_json::json!({ "ok": true, "logout_url": logout_url }),
    );
    attach_session_clear_headers(&state, resp)
}

#[cfg(test)]
mod tests;
