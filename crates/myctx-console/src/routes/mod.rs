mod admin;
mod assets;
mod auth;
mod sources;
#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post, put};
use axum::{Json, Router};
use myctx_blobs::BlobStore;
use myctx_core::config::Config;
use myctx_core::db::DbPools;
use myctx_core::error::{AppError, McpErrorCode};
use myctx_core::http_util::{apply_json_security_headers, redirect_with_status};
use myctx_files::multipart::MultipartUploadService;
use myctx_oauth::OAuthState;
use myctx_sources::draft::SourceDraftStore;
use myctx_sources::sync::SourceSyncEngine;
use serde::Serialize;
use tokio::sync::Semaphore;
use tower::limit::ConcurrencyLimitLayer;
use tower_http::timeout::TimeoutLayer;

use self::admin::{
    delete_api_auth_identity, delete_api_auth_session, get_api_auth_activity,
    get_api_auth_identities, get_api_auth_sessions, post_api_auth_link_identity,
    post_api_auth_logout_all,
};
use self::assets::{
    get_console_app_css, get_console_app_js, get_console_index, get_sources_legacy_redirect,
};
use self::auth::{
    get_api_auth, get_api_auth_providers, get_api_me, get_console_login, post_api_logout,
    verify_console_session,
};
use self::sources::{
    delete_api_source, get_api_draft, get_api_sources, post_api_create_source,
    post_api_dismiss_paperless, post_api_dismiss_source_email, post_api_import_paperless,
    post_api_import_source_email, post_api_import_source_email_thread, post_api_preview_paperless,
    post_api_preview_source_email, post_api_search_source_emails, post_api_sources_feed,
    post_api_sync_source, post_api_test_source, post_api_toggle_source,
    post_api_undismiss_paperless, post_api_undismiss_source_email, put_api_update_source,
    sources_disabled_response,
};
use crate::circles;
use crate::content;

pub use self::auth::{check_api_guards, current_session};

/// Shared state for the root web Console (`/`), content preview, auth, and optional IMAP sources.
#[derive(Clone)]
pub struct SourcesState {
    pub config: Arc<Config>,
    pub pools: DbPools,
    pub oauth: Arc<OAuthState>,
    pub sync: Option<Arc<SourceSyncEngine>>,
    pub drafts: Option<Arc<SourceDraftStore>>,
    pub blobs: Arc<dyn BlobStore>,
    pub transfer_semaphore: Arc<Semaphore>,
    pub multipart: Arc<MultipartUploadService>,
}

impl SourcesState {
    /// Returns `true` when `[sources] enabled = true` and the IMAP sync engine + draft store are wired.
    pub fn sources_enabled(&self) -> bool {
        self.sync.is_some() && self.drafts.is_some()
    }
}

/// Mount all root Console UI, static asset, login, content preview, auth, and source API routes
/// with route-scoped concurrency/timeout tiers and pre-body session authentication on authenticated APIs.
pub fn router(state: Arc<SourcesState>) -> Router {
    // Slow IMAP network actions (/feed, /test, /sync, /emails/{search,preview,import}) get their own
    // isolated 4-slot / 120s pool and fail fast (404 if sources disabled, 401 if signed out)
    // BEFORE reading bodies.
    let slow_api = Router::new()
        .route("/api/sources/feed", post(post_api_sources_feed))
        .route("/api/sources/{id}/test", post(post_api_test_source))
        .route("/api/sources/{id}/sync", post(post_api_sync_source))
        .route(
            "/api/sources/{id}/emails/search",
            post(post_api_search_source_emails),
        )
        .route(
            "/api/sources/{id}/emails/preview",
            post(post_api_preview_source_email),
        )
        .route(
            "/api/sources/{id}/emails/import",
            post(post_api_import_source_email),
        )
        .route(
            "/api/sources/{id}/emails/import-thread",
            post(post_api_import_source_email_thread),
        )
        .route(
            "/api/sources/{id}/paperless/preview",
            post(post_api_preview_paperless),
        )
        .route(
            "/api/sources/{id}/paperless/import",
            post(post_api_import_paperless),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_sources_enabled_and_session_middleware,
        ))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(ConcurrencyLimitLayer::new(4))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(120),
        ))
        .with_state(state.clone());

    // Source management, email/paperless triage, & draft routes fail fast (404 if sources disabled, 401 if
    // signed out) BEFORE Axum reads JSON payloads.
    let sources_api = Router::new()
        .route("/api/draft/{tok}", get(get_api_draft))
        .route(
            "/api/sources",
            get(get_api_sources).post(post_api_create_source),
        )
        .route(
            "/api/sources/{id}",
            put(put_api_update_source).delete(delete_api_source),
        )
        .route("/api/sources/{id}/toggle", post(post_api_toggle_source))
        .route(
            "/api/sources/{id}/emails/dismiss",
            post(post_api_dismiss_source_email),
        )
        .route(
            "/api/sources/{id}/emails/undismiss",
            post(post_api_undismiss_source_email),
        )
        .route(
            "/api/sources/{id}/paperless/dismiss",
            post(post_api_dismiss_paperless),
        )
        .route(
            "/api/sources/{id}/paperless/undismiss",
            post(post_api_undismiss_paperless),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_sources_enabled_and_session_middleware,
        ))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(ConcurrencyLimitLayer::new(16))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .with_state(state.clone());

    // Authenticated file preview/download routes get the configured file timeout tier.
    let file_timeout = Duration::from_secs(state.config.server.file_request_timeout_secs);
    let content_files_api = Router::new()
        .route(
            "/api/content/files/{id}",
            get(content::get_api_content_file),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_web_session_middleware,
        ))
        .layer(ConcurrencyLimitLayer::new(16))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            file_timeout,
        ))
        .with_state(state.clone());

    // Resumable multipart upload control routes (init, status, complete, abort).
    let multipart_control_api = Router::new()
        .route(
            "/api/content/documents/{id}/files/multipart/init",
            post(content::post_api_content_document_file_multipart_init),
        )
        .route(
            "/api/content/documents/{id}/files/multipart/{upload_id}/status",
            get(content::get_api_content_document_file_multipart_status),
        )
        .route(
            "/api/content/documents/{id}/files/multipart/{upload_id}/complete",
            post(content::post_api_content_document_file_multipart_complete),
        )
        .route(
            "/api/content/documents/{id}/files/multipart/{upload_id}",
            delete(content::delete_api_content_document_file_multipart_abort),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_web_session_middleware,
        ))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(ConcurrencyLimitLayer::new(16))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            file_timeout,
        ))
        .with_state(state.clone());

    // Resumable multipart upload part body route: extended timeout (>= 360s) for slow uplinks.
    // Raw-body size ceiling (`max_proxied_plaintext_part_bytes() + 64 KiB`) is enforced directly
    // inside `MultipartUploadService::upload_part` (Axum 0.8 `DefaultBodyLimit` does not wrap `Body`).
    let part_timeout = Duration::from_secs(state.config.server.file_request_timeout_secs.max(360));
    let multipart_part_api = Router::new()
        .route(
            "/api/content/documents/{id}/files/multipart/{upload_id}/parts/{part_number}",
            put(content::put_api_content_document_file_multipart_part),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_web_session_middleware,
        ))
        .layer(ConcurrencyLimitLayer::new(16))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            part_timeout,
        ))
        .with_state(state.clone());

    // Single-shot attachment upload fallback route (RFC 0008 Section 6.4):
    // Bounded route-scoped body limit (`max_blob_bytes + 256 KiB` framing headroom) PLUS
    // exact `max_blob_bytes` file-byte enforcement inside the streaming multipart handler.
    let single_shot_upload_api = Router::new()
        .route("/api/content/files", post(content::post_api_private_file))
        .route(
            "/api/content/documents/{id}/files",
            post(content::post_api_content_document_file_upload),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_web_session_middleware,
        ))
        .layer(DefaultBodyLimit::max(content::single_shot_body_limit(
            state.config.files.max_blob_bytes,
        )))
        .layer(ConcurrencyLimitLayer::new(16))
        .layer(middleware::from_fn_with_state(
            part_timeout,
            single_shot_timeout_middleware,
        ))
        .with_state(state.clone());

    // Authenticated metadata, content preview, & auth management API routes reject
    // unauthenticated requests BEFORE Axum reads JSON payloads (blocks slow-body DoS on /api/*).
    let auth_api = Router::new()
        .route("/api/auth", get(get_api_auth))
        .route(
            "/api/secret-agents/{agent}/name",
            put(content::put_agent_name),
        )
        .route(
            "/api/secret-agents/inactive",
            get(content::get_inactive_agents),
        )
        .route(
            "/api/secret-agents/{agent}/forget",
            post(content::forget_agent),
        )
        .route("/api/agents/{agent}/name", put(content::put_agent_name))
        .route("/api/agents", get(content::get_agents))
        .route(
            "/api/agents/{agent}",
            get(content::get_agent_documents).put(content::put_agent_access),
        )
        .route(
            "/api/content/files/{id}/versions",
            get(content::get_file_history),
        )
        .route(
            "/api/content/files/{id}/versions/{source}/restore",
            post(content::restore_file_version),
        )
        .route(
            "/api/content/files/{id}/protection",
            put(content::put_file_protection),
        )
        .route("/api/secret-approvals", get(content::get_approvals))
        .route("/api/secret-approvals/{id}", post(content::decide_approval))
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
        .route(
            "/api/circles",
            get(circles::get_api_circles).post(circles::post_api_create_circle),
        )
        .route("/api/circles/{name}", put(circles::put_api_update_circle))
        .route(
            "/api/circles/{name}/archive",
            post(circles::post_api_archive_circle),
        )
        .route(
            "/api/circles/{name}/restore",
            post(circles::post_api_restore_circle),
        )
        .route(
            "/api/circles/{name}/members",
            post(circles::post_api_invite_circle_member),
        )
        .route(
            "/api/circles/{name}/members/{member}",
            put(circles::put_api_set_circle_member_role)
                .delete(circles::delete_api_remove_circle_member),
        )
        .route(
            "/api/content/overview",
            get(content::get_api_content_overview),
        )
        .route("/api/content/files", get(content::get_api_content_files))
        .route(
            "/api/content/documents",
            get(content::get_api_content_documents),
        )
        .route(
            "/api/content/documents/bulk-archive",
            post(content::post_api_content_bulk_archive),
        )
        .route(
            "/api/content/documents/{id}",
            get(content::get_api_content_document)
                .patch(content::patch_api_content_document)
                .layer(DefaultBodyLimit::max(
                    state.config.server.mcp_max_request_body_bytes,
                )),
        )
        .route(
            "/api/content/documents/{id}/archive",
            post(content::post_api_content_document_archive),
        )
        .route(
            "/api/content/documents/{id}/restore",
            post(content::post_api_content_document_restore),
        )
        .route(
            "/api/content/documents/{id}/secret",
            put(content::put_api_content_document_secret).layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/api/content/documents/{id}/secret/versions",
            get(content::get_api_content_document_secret_versions),
        )
        .route(
            "/api/content/documents/{id}/secret/reveal",
            post(content::post_api_content_document_secret_reveal),
        )
        .route(
            "/api/content/documents/{id}/space",
            put(circles::put_api_move_document_space),
        )
        .route(
            "/api/content/documents/{id}/members",
            post(circles::post_api_add_document_member),
        )
        .route(
            "/api/content/documents/{id}/members/{member}",
            put(circles::put_api_set_document_member_role)
                .delete(circles::delete_api_remove_document_member),
        )
        .route(
            "/api/content/documents/{id}/circles",
            post(circles::post_api_link_document_circle),
        )
        .route(
            "/api/content/documents/{id}/circles/{circle}",
            put(circles::put_api_set_document_circle_access)
                .delete(circles::delete_api_unlink_document_circle),
        )
        .route(
            "/api/content/documents/{id}/versions",
            get(content::get_api_content_document_versions),
        )
        .route(
            "/api/content/documents/{id}/versions/{version}",
            get(content::get_api_content_document_version),
        )
        .route(
            "/api/content/documents/{id}/relations",
            get(content::get_api_content_document_relations),
        )
        .route(
            "/api/content/documents/{id}/links",
            post(content::post_api_content_document_link)
                .delete(content::delete_api_content_document_link),
        )
        .route(
            "/api/content/files/{id}/text",
            get(content::get_api_content_file_text),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_web_session_middleware,
        ))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(ConcurrencyLimitLayer::new(16))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .with_state(state.clone());

    // Public/unauthenticated UI shell, static assets, login, legacy redirects, /api/me,
    // /api/auth/providers, and /api/auth/logout (plus /api/logout alias).
    let public_ui = Router::new()
        .route("/", get(get_console_index))
        .route("/assets/app.js", get(get_console_app_js))
        .route("/assets/app.css", get(get_console_app_css))
        .route("/login", get(get_console_login))
        .route("/sources", get(get_sources_legacy_redirect))
        .route("/sources/", get(get_sources_legacy_redirect))
        .route("/api/auth/providers", get(get_api_auth_providers))
        .route("/api/me", get(get_api_me))
        .route("/api/auth/logout", post(post_api_logout))
        .route("/api/logout", post(post_api_logout))
        .route(
            "/api/auth/sessions/revoke-all",
            any(|| async { api_error(StatusCode::NOT_FOUND, "Not found.") }),
        )
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(ConcurrencyLimitLayer::new(16))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .with_state(state);

    public_ui
        .merge(auth_api)
        .merge(sources_api)
        .merge(content_files_api)
        .merge(multipart_control_api)
        .merge(multipart_part_api)
        .merge(single_shot_upload_api)
        .merge(slow_api)
}

async fn require_web_session_middleware(
    State(state): State<Arc<SourcesState>>,
    req: Request,
    next: Next,
) -> Response {
    if let Err(resp) = verify_console_session(&state, req.headers()).await {
        return resp;
    }
    next.run(req).await
}

async fn require_sources_enabled_and_session_middleware(
    State(state): State<Arc<SourcesState>>,
    req: Request,
    next: Next,
) -> Response {
    if !state.sources_enabled() {
        return sources_disabled_response();
    }
    if let Err(resp) = verify_console_session(&state, req.headers()).await {
        return resp;
    }
    next.run(req).await
}

#[derive(Debug, Serialize)]
struct ApiErrorEnvelope {
    error: ApiErrorBody,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'static str>,
}

#[derive(Debug, Serialize)]
struct ApiErrorBody {
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reauth_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<serde_json::Value>,
}

// ============================================================================
// Response helpers
// ============================================================================

pub fn api_json<T: Serialize>(status: StatusCode, body: &T) -> Response {
    let mut resp = (status, Json(body)).into_response();
    apply_json_security_headers(resp.headers_mut());
    resp
}

pub fn api_error(status: StatusCode, message: impl Into<String>) -> Response {
    api_json(
        status,
        &ApiErrorEnvelope {
            error: ApiErrorBody {
                message: message.into(),
                code: None,
                reauth_url: None,
                details: None,
            },
            code: None,
        },
    )
}

pub fn api_error_with_code(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
) -> Response {
    api_json(
        status,
        &ApiErrorEnvelope {
            error: ApiErrorBody {
                message: message.into(),
                code: Some(code),
                reauth_url: None,
                details: None,
            },
            code: Some(code),
        },
    )
}

fn api_reauth_error(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
    reauth_url: &str,
) -> Response {
    api_json(
        status,
        &ApiErrorEnvelope {
            error: ApiErrorBody {
                message: message.into(),
                code: Some(code),
                reauth_url: Some(reauth_url.to_string()),
                details: None,
            },
            code: Some(code),
        },
    )
}

/// Request timeout wrapper for single-shot Console attachment uploads returning a Console
/// JSON error envelope (`408 Request Timeout`). Note that `post_api_content_document_file_upload`
/// spawns its PostgreSQL commit together with the `.maintenance.lock` shared write guard onto
/// an independent task so timeout-driven cancellation mid-`COMMIT` cannot release the write
/// lock while the database commit outcome is unresolved.
pub async fn single_shot_timeout_middleware(
    State(timeout): State<Duration>,
    req: Request,
    next: Next,
) -> Response {
    match tokio::time::timeout(timeout, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => api_error_with_code(
            StatusCode::REQUEST_TIMEOUT,
            "request_timeout",
            "Upload request timed out before completion.",
        ),
    }
}

fn mcp_error_code_slug(code: McpErrorCode) -> &'static str {
    match code {
        McpErrorCode::NotFound => "not_found",
        McpErrorCode::SpaceAccessDenied => "space_access_denied",
        McpErrorCode::VaultAccessDenied => "vault_access_denied",
        McpErrorCode::WriteAccessDenied => "write_access_denied",
        McpErrorCode::OwnerAccessRequired => "owner_access_required",
        McpErrorCode::CannotModifyCoOwner => "cannot_modify_co_owner",
        McpErrorCode::LastOwnerProtected => "last_owner_protected",
        McpErrorCode::UserDisabled => "user_disabled",
        McpErrorCode::InsufficientScope => "insufficient_scope",
        McpErrorCode::FreshAuthRequired => "fresh_auth_required",
        McpErrorCode::EligibilityRecheckRequired => "eligibility_recheck_required",
        McpErrorCode::InviteInvalidOrExpired => "invite_invalid_or_expired",
        McpErrorCode::InviteIssuerMismatch => "invite_issuer_mismatch",
        McpErrorCode::InviteEmailMismatch => "invite_email_mismatch",
        McpErrorCode::InviteLimitExceeded => "invite_limit_exceeded",
        McpErrorCode::IdentityAlreadyLinked => "identity_already_linked",
        McpErrorCode::VerifiedEmailExists => "verified_email_exists",
        McpErrorCode::LastIdentityProtected => "last_identity_protected",
        McpErrorCode::VersionConflict => "version_conflict",
        McpErrorCode::DocumentArchived => "document_archived",
        McpErrorCode::ExternalKeyConflict => "external_key_conflict",
        McpErrorCode::SecretShareConfirmationRequired => "secret_share_confirmation_required",
        McpErrorCode::InvalidInput => "invalid_input",
        McpErrorCode::QueryTimeout => "query_timeout",
        McpErrorCode::LockTimeout => "lock_timeout",
        McpErrorCode::QuotaExceeded => "quota_exceeded",
        McpErrorCode::InternalError => "internal_error",
    }
}

pub fn app_error_response(err: AppError) -> Response {
    let status = err.status_code();
    let code = match &err {
        AppError::Tool { code, .. } => Some(mcp_error_code_slug(*code)),
        AppError::Validation(_) => Some(mcp_error_code_slug(McpErrorCode::InvalidInput)),
        _ => None,
    };
    let payload = err.mcp_error_payload();
    if status.is_server_error() {
        tracing::error!(error = %err, "sources API internal error");
    }
    api_json(
        status,
        &ApiErrorEnvelope {
            error: ApiErrorBody {
                message: payload.error.message,
                code,
                reauth_url: None,
                details: payload.error.details,
            },
            code,
        },
    )
}

fn redirect_found(location: &str) -> Response {
    redirect_with_status(StatusCode::FOUND, location)
}

fn redirect_see_other(location: &str) -> Response {
    redirect_with_status(StatusCode::SEE_OTHER, location)
}

fn redirect_with_err(err: &str) -> Response {
    let encoded = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("err", err)
        .finish();
    redirect_see_other(&format!("/?{encoded}"))
}

#[cfg(test)]
pub fn assert_no_store_headers(headers: &axum::http::HeaderMap) {
    assert_eq!(
        headers
            .get(axum::http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        headers
            .get(axum::http::header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers
            .get(axum::http::header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
}
