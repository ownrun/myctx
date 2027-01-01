mod admin;
pub mod oauth;

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use axum::routing::{any, get, post};
use myctx_caller::ServiceError;
use myctx_console_api::auth::{
    AuthAuditEntryView, AuthInfoResponse, AuthProviderView, AuthProvidersResponse,
    ConsoleFlashError, LinkIdentityPayload, LogoutResponse, MeResponse, UploadCapabilitiesView,
    UserIdentityView, WebSessionView,
};
use myctx_console_api::endpoints;
use myctx_database::access::approvals::activity_names;
use myctx_database::auth::audit::{AuthAuditEvent, list_my_auth_audit_events};
use myctx_database::auth::identities::{LinkedIdentity, list_my_identities};
use myctx_database::auth::sessions::{WebSessionSummary, list_my_web_sessions};
use myctx_database::auth::sign_ins::ReturnTo;
use myctx_identity::{ConsoleSessionError, WebSessionUser, encode_identity_id};
use myctx_secret::SecretText;
use myctx_types::{AgentId, ConnectedAccountUuid, RecordUuid, SessionUuid, SpaceName};
use serde::Deserialize;

use crate::ConsoleState;
use crate::connected_accounts::{
    ConnectedAccountDefaultsView, invalidate_feed_cache, load_connected_account_views,
};
use crate::cookies::{AuthCookie, read_session_token, set_auth_tx_token};
use crate::headers::verify_same_origin;
use crate::http::ApiResult;
use crate::http::ConsoleRouter;
use crate::http::EndpointRouter as _;
use crate::http::{api_error, api_json, api_reauth_error, redirect_found, redirect_with_err};
use crate::options::HttpOptions;
use crate::session::{Session, session_unavailable, verify_csrf};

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
    rec: WebSessionSummary,
    current_session_id: SessionUuid,
    options: &HttpOptions,
) -> WebSessionView {
    let provider_id = options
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

fn user_identity_view(rec: LinkedIdentity, options: &HttpOptions) -> UserIdentityView {
    let id = encode_identity_id(&rec.issuer, &rec.subject);
    let provider_id = options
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

fn auth_audit_entry_view(mut r: AuthAuditEvent) -> AuthAuditEntryView {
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
/// `agent_id` and `account_name` for `connected_account_id`, as far as the person can still see them.
async fn load_activity(
    state: &ConsoleState,
    session: &WebSessionUser,
) -> Result<Vec<AuthAuditEntryView>, ServiceError> {
    let mut entries: Vec<_> = list_my_auth_audit_events(&state.database, &session.caller(), 50)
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
    let accounts: Vec<ConnectedAccountUuid> = ids("connected_account_id")
        .iter()
        .filter_map(|id| id.parse().ok())
        .collect();
    let caller = session.caller();
    let names = activity_names(&state.database, &caller, &records, &agents, &accounts).await?;
    entries
        .iter_mut()
        .filter_map(|entry| entry.details.as_object_mut())
        .for_each(|details| {
            [
                ("record_id", "title"),
                ("agent_id", "agent_name"),
                ("connected_account_id", "account_name"),
            ]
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
    UploadCapabilitiesView {
        multipart_enabled: state.transfers.is_s3_default_store(),
        single_shot_enabled: state.options.accepts_files,
        upload_cutoff_bytes: state.transfers.default_upload_cutoff_bytes(),
        max_blob_bytes: state.transfers.options().max_blob_bytes,
    }
}

fn require_fresh_auth(state: &ConsoleState, session: &WebSessionUser) -> Result<(), Response> {
    if session.is_fresh(state.options.fresh_auth_ttl) {
        return Ok(());
    }
    let provider_id = session
        .provider_id
        .as_ref()
        .map(myctx_types::OidcProviderId::as_str)
        .unwrap_or_else(|| state.options.default_provider().id.as_str());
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
    AuthCookie::WebSession.clear(&state.options, resp.headers_mut());
    resp.headers_mut().insert(
        header::HeaderName::from_static("clear-site-data"),
        HeaderValue::from_static("\"cache\""),
    );
    resp
}

/// Takes any text, so that an unknown `provider` gets our page and not an error of the framework. A `fresh` that we do
/// not know counts as `false`.
#[derive(Debug, Deserialize)]
struct LoginQuery {
    return_to: Option<SecretText>,
    /// The old name of `return_to`.
    next: Option<SecretText>,
    provider: Option<String>,
    fresh: Option<String>,
}

impl LoginQuery {
    fn return_to(&self) -> ReturnTo {
        let page = self.return_to.as_ref().or(self.next.as_ref());
        ReturnTo::sanitize(page.map_or("/", SecretText::expose))
    }
}

async fn get_console_login(
    State(state): State<Arc<ConsoleState>>,
    Query(query): Query<LoginQuery>,
) -> Response {
    let return_to = query.return_to();
    let requested_provider = query
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let fresh = parse_fresh_flag(query.fresh.as_deref());

    let login_res = match requested_provider {
        Some(raw_id) => {
            if !state.oauth.has_provider(raw_id) {
                return crate::auth::oauth::render_unknown_provider_response();
            }
            state
                .oauth
                .begin_web_login_for_provider(raw_id, return_to, fresh)
                .await
        }
        None if state.oauth.has_multiple_providers() => {
            let mut resp = crate::auth::oauth::render_web_provider_chooser_response(
                &state.options,
                &return_to,
                fresh,
            );
            resp.headers_mut()
                .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
            return resp;
        }
        None => state.oauth.begin_web_login(return_to, fresh).await,
    };

    match login_res {
        Ok(start) => {
            let mut resp = redirect_found(&start.authorize_url);
            set_auth_tx_token(&state.options, resp.headers_mut(), &start.tx_token);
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
        .options
        .providers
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
    let raw_sessions = list_my_web_sessions(&state.database, &session.caller())
        .await
        .map_err(|err| {
            tracing::error!(error = %err, db_role = %session.db_role, "failed listing user web sessions");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading active browser sessions.",
            )
        })?;

    let raw_identities = list_my_identities(&state.database, &session.caller())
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
        .map(|rec| web_session_view(rec, session.session_id, &state.options))
        .collect();
    let identities: Vec<UserIdentityView> = raw_identities
        .into_iter()
        .map(|rec| user_identity_view(rec, &state.options))
        .collect();
    let fresh_auth_until = session.fresh_auth_until(state.options.fresh_auth_ttl);
    let target_space = SpaceName::try_new(session.db_role.as_str())
        .map_err(|err| ServiceError::Internal(err.into()))?;

    Ok(api_json(
        StatusCode::OK,
        &AuthInfoResponse {
            user: session.db_role.clone(),
            user_id: session.user_id,
            target_space,
            mcp_url: state.options.mcp_resource.clone(),
            external_as_issuer: state.options.external_as.issuer.clone(),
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
    let connectors_enabled = state.connected_accounts.is_some();
    let oidc_display_name = state.options.default_provider().display_name.clone();

    let session = match read_session_token(&state.options, &headers) {
        None => {
            return api_json(
                StatusCode::OK,
                &MeResponse::SignedOut {
                    authenticated: false,
                    connectors_enabled,
                    oidc_display_name,
                },
            );
        }
        Some(token) => match state.oauth.verify_web_session(&token).await {
            Ok(session) => session,
            Err(ConsoleSessionError::Unauthorized) => {
                return api_json(
                    StatusCode::OK,
                    &MeResponse::SignedOut {
                        authenticated: false,
                        connectors_enabled,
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
            Err(ConsoleSessionError::Unavailable) => return session_unavailable(),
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
    let (defaults, connected_accounts) = if let Some(services) = &state.connected_accounts {
        let views = match load_connected_account_views(&state, &services.sync, &session).await {
            Ok(views) => views,
            Err(response) => return response,
        };

        (
            Some(ConnectedAccountDefaultsView {
                max_initial_messages: state
                    .options
                    .connected_account_defaults
                    .max_initial_messages,
                poll_interval: state.options.connected_account_defaults.poll_interval,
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
            connectors_enabled,
            user_id: session.user_id,
            user: username,
            display_name: session.display_name,
            target_space,
            csrf_token: session.csrf_token.as_ref().expose().to_owned(),
            oidc_display_name,
            uploads: build_upload_capabilities(&state),
            trash_days: state.options.trash_days,
            defaults,
            connected_accounts,
        },
    )
}

async fn post_api_logout(State(state): State<Arc<ConsoleState>>, headers: HeaderMap) -> Response {
    if !verify_same_origin(&headers, &state.options.public_base_url) {
        return api_error(StatusCode::FORBIDDEN, "Cross-origin request rejected.");
    }

    let session = match read_session_token(&state.options, &headers) {
        Some(token) => match state.oauth.verify_web_session(&token).await {
            Ok(session) if !verify_csrf(&session, &headers) => {
                return api_error(
                    StatusCode::FORBIDDEN,
                    "Session security token expired or invalid. Please reload and retry.",
                );
            }
            Ok(session) => Some(session),
            // The browser gets no CSRF token before the new check, so here the origin has to be enough.
            Err(ConsoleSessionError::EligibilityRecheckRequired { session, .. }) => Some(*session),
            Err(ConsoleSessionError::Unauthorized) => None,
            Err(ConsoleSessionError::Unavailable) => return session_unavailable(),
        },
        None => None,
    };
    let mut logout_url: Option<String> = None;
    if let Some(session) = session {
        let ended = state.oauth.logout_web_session(&session).await;
        invalidate_feed_cache(&state, session.user_id);
        match ended {
            Ok(url) => logout_url = url,
            Err(err) => {
                // The session goes on, so the browser keeps its cookie and the person can try again.
                tracing::error!(error = %format!("{err:#}"), session_id = %session.session_id, "failed signing out");
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Could not sign you out. Please try again.",
                );
            }
        }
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
