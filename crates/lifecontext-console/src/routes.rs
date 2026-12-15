use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post, put};
use axum::{Json, Router};
use chrono::{NaiveDate, SecondsFormat};
use lifecontext_core::audit::list_user_auth_audit_log;
use lifecontext_core::config::{Config, ProviderRegistrationMode};
use lifecontext_core::db::DbPools;
use lifecontext_core::error::{AppError, McpErrorCode};
use lifecontext_core::types::{AuthAuditRow, AuthUser, OidcIdentityRecord, WebSessionRecord};
use lifecontext_core::validated::{
    EffectiveScopes, ImapFolder, LinkRelation, McpAuditReason, ShortDescription, SpaceName, Tag,
    UserId,
};
use lifecontext_files::BlobStore;
use lifecontext_files::multipart::MultipartUploadService;
use lifecontext_files::security::{extract_cookie, verify_same_origin};
use lifecontext_oauth::{ConsoleSessionError, OAuthState, WebSessionUser, encode_identity_id};
use lifecontext_sources::crypto::{
    EndpointBinding, ImapCredentials, PaperlessCredentials, PaperlessEndpointBinding,
};
use lifecontext_sources::draft::{SourceDraft, SourceDraftStore};
use lifecontext_sources::imap::ImapSearchRequest;
use lifecontext_sources::store::{
    AUDIT_ACTOR_UI, AuditEvent, CredentialUpdate, ImapSourceConfig, ImapTlsMode,
    PaperlessSourceConfig, SourceAuditAction, SourceAuditActor, SourceAuditMeta, SourceConfig,
    SourceKind, SourceRecord, SyncMode, create_source_with_limit, delete_source_with_audit,
    dismiss_email_with_audit, get_user_source, insert_audit_event, list_user_sources,
    parse_sender_rules_lines, toggle_source_enabled_with_audit, undismiss_email_with_audit,
    update_source_tx_with_options, validate_email_external_key, validate_paperless_doc_id,
    validate_source_name,
};
use lifecontext_sources::sync::{
    EmailFeedRequest, EmailImportStatus, ImportEmailRequest, ImportEmailThreadRequest,
    ImportPaperlessRequest, ImportThreadMessageRef, MAX_THREAD_IMPORT_MESSAGES, SourceSyncEngine,
    SyncAuditContext, SyncOutcome,
};
use serde::{Deserialize, Deserializer, Serialize};
use tokio::sync::Semaphore;
use tower::limit::ConcurrencyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::circles;
use crate::content;

const UI_INDEX_HTML: &str = include_str!("../ui/dist/index.html");
const UI_APP_JS: &str = include_str!("../ui/dist/assets/app.js");
const UI_APP_CSS: &str = include_str!("../ui/dist/assets/app.css");

pub(crate) const UI_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; frame-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
const HEADER_CSRF_TOKEN: &str = "x-csrf-token";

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
            "/api/content/items/{id}/files/multipart/init",
            post(content::post_api_content_item_file_multipart_init),
        )
        .route(
            "/api/content/items/{id}/files/multipart/{upload_id}/status",
            get(content::get_api_content_item_file_multipart_status),
        )
        .route(
            "/api/content/items/{id}/files/multipart/{upload_id}/complete",
            post(content::post_api_content_item_file_multipart_complete),
        )
        .route(
            "/api/content/items/{id}/files/multipart/{upload_id}",
            delete(content::delete_api_content_item_file_multipart_abort),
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
            "/api/content/items/{id}/files/multipart/{upload_id}/parts/{part_number}",
            put(content::put_api_content_item_file_multipart_part),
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
        .route(
            "/api/content/items/{id}/files",
            post(content::post_api_content_item_file_upload),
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
        .route("/api/content/items", get(content::get_api_content_items))
        .route(
            "/api/content/items/bulk-archive",
            post(content::post_api_content_bulk_archive),
        )
        .route(
            "/api/content/items/{id}",
            get(content::get_api_content_item),
        )
        .route(
            "/api/content/items/{id}/archive",
            post(content::post_api_content_item_archive),
        )
        .route(
            "/api/content/items/{id}/restore",
            post(content::post_api_content_item_restore),
        )
        .route(
            "/api/content/items/{id}/secret",
            put(content::put_api_content_item_secret).layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/api/content/items/{id}/secret/versions",
            get(content::get_api_content_item_secret_versions),
        )
        .route(
            "/api/content/items/{id}/secret/reveal",
            post(content::post_api_content_item_secret_reveal),
        )
        .route(
            "/api/content/items/{id}/space",
            put(circles::put_api_move_item_space),
        )
        .route(
            "/api/content/items/{id}/members",
            post(circles::post_api_add_item_member),
        )
        .route(
            "/api/content/items/{id}/members/{member}",
            put(circles::put_api_set_item_member_role)
                .delete(circles::delete_api_remove_item_member),
        )
        .route(
            "/api/content/items/{id}/circles",
            post(circles::post_api_link_item_circle),
        )
        .route(
            "/api/content/items/{id}/circles/{circle}",
            put(circles::put_api_set_item_circle_access)
                .delete(circles::delete_api_unlink_item_circle),
        )
        .route(
            "/api/content/items/{id}/versions",
            get(content::get_api_content_item_versions),
        )
        .route(
            "/api/content/items/{id}/versions/{version}",
            get(content::get_api_content_item_version),
        )
        .route(
            "/api/content/items/{id}/relations",
            get(content::get_api_content_item_relations),
        )
        .route(
            "/api/content/items/{id}/links",
            post(content::post_api_content_item_link).delete(content::delete_api_content_item_link),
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

#[derive(Debug, Deserialize, Default)]
struct LegacySourcesQuery {
    #[serde(default)]
    draft: Option<String>,
}

// ============================================================================
// JSON API request & response schemas
// ============================================================================

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct SourcePayload {
    #[serde(default)]
    kind: Option<String>,
    name: String,
    #[serde(default)]
    host: String,
    #[serde(default = "default_imap_port")]
    port: u16,
    #[serde(default)]
    tls_mode: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    folders: Vec<String>,
    #[serde(default)]
    default_tags: Vec<String>,
    #[serde(default)]
    sender_rules_text: String,
    #[serde(default)]
    only_matching_rules: bool,
    #[serde(default = "default_true")]
    save_attachments: bool,
    #[serde(default)]
    max_initial_messages: Option<u32>,
    #[serde(default)]
    poll_interval_secs: Option<u64>,
    #[serde(default)]
    sync_mode: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    base_url: String,
    #[serde(default)]
    api_token: String,
    #[serde(default)]
    include_tags: Vec<String>,
    #[serde(default)]
    save_pdf: bool,
}

impl fmt::Debug for SourcePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourcePayload")
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls_mode", &self.tls_mode)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("base_url", &self.base_url)
            .field("api_token", &"[REDACTED]")
            .field("include_tags", &self.include_tags)
            .field("save_pdf", &self.save_pdf)
            .field("folders", &self.folders)
            .field("default_tags", &self.default_tags)
            .field("sender_rules_text", &self.sender_rules_text)
            .field("only_matching_rules", &self.only_matching_rules)
            .field("save_attachments", &self.save_attachments)
            .field("max_initial_messages", &self.max_initial_messages)
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("sync_mode", &self.sync_mode)
            .field("enabled", &self.enabled)
            .finish()
    }
}

fn default_imap_port() -> u16 {
    993
}

fn default_true() -> bool {
    true
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

const MAX_EMAIL_SEARCH_TERM_CHARS: usize = 200;
const DEFAULT_EMAIL_SEARCH_LIMIT: usize = 20;
const MAX_EMAIL_SEARCH_LIMIT: usize = 50;
const DEFAULT_EMAIL_FEED_LIMIT: usize = 30;
const MAX_EMAIL_FEED_LIMIT: usize = 100;
const DEFAULT_EMAIL_PREVIEW_BODY_CHARS: usize = 20_000;
const MIN_EMAIL_PREVIEW_BODY_CHARS: usize = 100;
const MAX_EMAIL_PREVIEW_BODY_CHARS: usize = 50_000;
const MAX_EMAIL_IMPORT_TITLE_CHARS: usize = 300;
const MAX_EMAIL_IMPORT_TAGS_COUNT: usize = 50;
const MAX_EMAIL_IMPORT_ATTACHMENT_INDICES: usize = 64;
const DEFAULT_EMAIL_IMPORT_REASON: &str = "Selective email import via web console";
const DEFAULT_EMAIL_THREAD_IMPORT_REASON: &str = "Email thread import via web console";

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct EmailSearchPayload {
    #[serde(default)]
    folder: Option<String>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    since: Option<String>,
    #[serde(default)]
    before: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    unseen_only: bool,
    #[serde(default)]
    limit: Option<usize>,
}

impl fmt::Debug for EmailSearchPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailSearchPayload")
            .field("folder", &self.folder)
            .field("query", &self.query.as_ref().map(|_| "[REDACTED]"))
            .field("from", &self.from.as_ref().map(|_| "[REDACTED]"))
            .field("subject", &self.subject.as_ref().map(|_| "[REDACTED]"))
            .field("since", &self.since)
            .field("before", &self.before)
            .field("unseen_only", &self.unseen_only)
            .field("limit", &self.limit)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmailPreviewPayload {
    folder: String,
    uid: u32,
    uidvalidity: u32,
    #[serde(default)]
    max_body_chars: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmailImportPayload {
    folder: String,
    uid: u32,
    uidvalidity: u32,
    #[serde(default)]
    space: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tags: Vec<String>,
    #[serde(default)]
    save_attachments: Option<bool>,
    #[serde(default)]
    attachment_indices: Option<Vec<usize>>,
    #[serde(default)]
    link_to_id: Option<Uuid>,
    #[serde(default)]
    link_relation: Option<String>,
    #[serde(default)]
    link_note: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmailThreadMessageRefPayload {
    folder: String,
    uid: u32,
    uidvalidity: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmailThreadImportPayload {
    messages: Vec<EmailThreadMessageRefPayload>,
    #[serde(default)]
    space: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tags: Vec<String>,
    #[serde(default)]
    save_attachments: Option<bool>,
    #[serde(default)]
    link_to_id: Option<Uuid>,
    #[serde(default)]
    link_relation: Option<String>,
    #[serde(default)]
    link_note: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct EmailFeedPayload {
    #[serde(default)]
    source_id: Option<Uuid>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    folder: Option<String>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    before: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    refresh: bool,
}

impl fmt::Debug for EmailFeedPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailFeedPayload")
            .field("source_id", &self.source_id)
            .field("kind", &self.kind)
            .field("folder", &self.folder)
            .field("query", &self.query.as_ref().map(|_| "[REDACTED]"))
            .field("before", &self.before)
            .field("limit", &self.limit)
            .field("refresh", &self.refresh)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PaperlessPreviewPayload {
    doc_id: u64,
    #[serde(default)]
    max_body_chars: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PaperlessImportPayload {
    doc_id: u64,
    #[serde(default)]
    space: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tags: Vec<String>,
    #[serde(default)]
    save_pdf: Option<bool>,
    #[serde(default)]
    link_to_id: Option<Uuid>,
    #[serde(default)]
    link_relation: Option<String>,
    #[serde(default)]
    link_note: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PaperlessTriagePayload {
    doc_id: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmailTriagePayload {
    external_key: String,
}

#[derive(Debug, Serialize)]
struct EmailTriageResponse {
    source_id: Uuid,
    external_key: String,
    import_status: EmailImportStatus,
}

#[derive(Debug, Serialize)]
struct SourceDefaultsView {
    max_initial_messages: u32,
    poll_interval_secs: u64,
}

#[derive(Debug, Serialize)]
struct SourceView {
    id: Uuid,
    kind: String,
    name: String,
    host: String,
    port: u16,
    tls_mode: ImapTlsMode,
    username: String,
    folders: Vec<String>,
    default_tags: Vec<String>,
    sender_rules_text: String,
    only_matching_rules: bool,
    save_attachments: bool,
    max_initial_messages: u32,
    poll_interval_secs: u64,
    sync_mode: SyncMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    base_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    include_tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    save_pdf: Option<bool>,
    enabled: bool,
    last_sync_at: Option<String>,
    last_success_at: Option<String>,
    next_sync_at: Option<String>,
    last_sync_count: i32,
    consecutive_errors: i16,
    last_error: Option<String>,
}

impl SourceView {
    fn from_record(src: &SourceRecord, username: String) -> Self {
        let last_sync_at = src
            .last_sync_at
            .map(|ts| ts.to_rfc3339_opts(SecondsFormat::Secs, true));
        let last_success_at = src
            .last_success_at
            .map(|ts| ts.to_rfc3339_opts(SecondsFormat::Secs, true));
        let next_sync_at = src
            .next_sync_at
            .map(|ts| ts.to_rfc3339_opts(SecondsFormat::Secs, true));

        match &src.config {
            SourceConfig::Imap(cfg) => Self {
                id: src.id,
                kind: src.kind.as_str().to_string(),
                name: src.name.clone(),
                host: cfg.host.clone(),
                port: cfg.port,
                tls_mode: cfg.tls_mode,
                username,
                folders: cfg.folders.clone(),
                default_tags: cfg.default_tags.clone(),
                sender_rules_text: cfg.format_rules_lines(),
                only_matching_rules: cfg.only_matching_rules,
                save_attachments: cfg.save_attachments,
                max_initial_messages: cfg.max_initial_messages,
                poll_interval_secs: cfg.poll_interval_secs,
                sync_mode: cfg.sync_mode,
                base_url: None,
                include_tags: None,
                save_pdf: None,
                enabled: src.enabled,
                last_sync_at,
                last_success_at,
                next_sync_at,
                last_sync_count: src.last_sync_count,
                consecutive_errors: src.consecutive_errors,
                last_error: src.last_error.clone(),
            },
            SourceConfig::Paperless(cfg) => Self {
                id: src.id,
                kind: src.kind.as_str().to_string(),
                name: src.name.clone(),
                host: String::new(),
                port: 0,
                tls_mode: ImapTlsMode::Implicit,
                username: String::new(),
                folders: Vec::new(),
                default_tags: cfg.default_tags.clone(),
                sender_rules_text: String::new(),
                only_matching_rules: false,
                save_attachments: cfg.save_pdf,
                max_initial_messages: 0,
                poll_interval_secs: 0,
                sync_mode: cfg.sync_mode,
                base_url: Some(cfg.base_url.clone()),
                include_tags: Some(cfg.include_tags.clone()),
                save_pdf: Some(cfg.save_pdf),
                enabled: src.enabled,
                last_sync_at,
                last_success_at,
                next_sync_at,
                last_sync_count: src.last_sync_count,
                consecutive_errors: src.consecutive_errors,
                last_error: src.last_error.clone(),
            },
        }
    }
}

#[derive(Debug, Serialize)]
struct SourcesListEnvelope {
    sources: Vec<SourceView>,
}

#[derive(Debug, Serialize)]
struct DraftEnvelope {
    draft: SourceDraft,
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
    fn from(r: AuthAuditRow) -> Self {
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

fn build_upload_capabilities(state: &SourcesState) -> UploadCapabilitiesView {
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

#[derive(Debug, Serialize)]
struct SourceEnvelope {
    source: SourceView,
}

#[derive(Debug, Serialize)]
struct SyncOutcomeView {
    source_name: String,
    owner_role: String,
    fetched_messages: u32,
    imported_items: u32,
    attached_files: u32,
    skipped_filtered: u32,
    skipped_oversized: u32,
}

impl From<&SyncOutcome> for SyncOutcomeView {
    fn from(o: &SyncOutcome) -> Self {
        Self {
            source_name: o.source_name.clone(),
            owner_role: o.owner_role.clone(),
            fetched_messages: o.fetched_messages,
            imported_items: o.imported_items,
            attached_files: o.attached_files,
            skipped_filtered: o.skipped_filtered,
            skipped_oversized: o.skipped_oversized,
        }
    }
}

#[derive(Debug, Serialize)]
struct SyncResponse {
    outcome: SyncOutcomeView,
    source: SourceView,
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
// Authentication, CSRF & TxContext helpers
// ============================================================================

async fn verify_console_session(
    state: &SourcesState,
    headers: &HeaderMap,
) -> Result<WebSessionUser, Response> {
    let Some(raw) = extract_cookie(headers, state.oauth.web_session_cookie_name()) else {
        return Err(api_error(StatusCode::UNAUTHORIZED, "Sign in required."));
    };
    match state.oauth.verify_web_session(raw).await {
        Ok(session) => Ok(session),
        Err(ConsoleSessionError::Unauthorized) => {
            Err(api_error(StatusCode::UNAUTHORIZED, "Sign in required."))
        }
        Err(ConsoleSessionError::EligibilityRecheckRequired { reauth_url, .. }) => {
            Err(api_reauth_error(
                StatusCode::UNAUTHORIZED,
                "eligibility_recheck_required",
                "Please re-verify your identity provider group membership to continue.",
                &reauth_url,
            ))
        }
    }
}

pub(crate) async fn current_session(
    state: &SourcesState,
    headers: &HeaderMap,
) -> Option<WebSessionUser> {
    let raw = extract_cookie(headers, state.oauth.web_session_cookie_name())?;
    state.oauth.verify_web_session(raw).await.ok()
}

fn verify_csrf(session: &WebSessionUser, submitted: &str) -> bool {
    session.verify_csrf(submitted)
}

fn submitted_csrf_header(headers: &HeaderMap) -> &str {
    headers
        .get(HEADER_CSRF_TOKEN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("")
}

pub(crate) fn check_api_guards(
    state: &SourcesState,
    headers: &HeaderMap,
    session: &WebSessionUser,
) -> Result<(), Response> {
    if !verify_same_origin(headers, state.config.server.public_base_url_trimmed()) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "Cross-origin request rejected.",
        ));
    }
    if !verify_csrf(session, submitted_csrf_header(headers)) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "Session security token expired or invalid. Please reload and retry.",
        ));
    }
    Ok(())
}

fn require_fresh_auth(state: &SourcesState, session: &WebSessionUser) -> Result<(), Response> {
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

fn decrypt_source_username(sync: &SourceSyncEngine, src: &SourceRecord) -> String {
    let Some(binding) = src.endpoint_binding() else {
        return String::new();
    };
    sync.cipher()
        .decrypt_for_endpoint(
            &binding,
            src.key_version,
            &src.credentials_enc,
            &src.credentials_nonce,
        )
        .map(|c| c.username.clone())
        .unwrap_or_else(|_| "(unable to decrypt username)".to_string())
}

fn sources_disabled_response() -> Response {
    api_error(
        StatusCode::NOT_FOUND,
        "Sources are not enabled on this server.",
    )
}

// ============================================================================
// Embedded Svelte UI & static asset routes
// ============================================================================

async fn get_console_index() -> Response {
    let mut resp = (StatusCode::OK, UI_INDEX_HTML).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(UI_CSP),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    resp
}

async fn get_console_app_js() -> Response {
    static_asset_response("text/javascript; charset=utf-8", UI_APP_JS)
}

async fn get_console_app_css() -> Response {
    static_asset_response("text/css; charset=utf-8", UI_APP_CSS)
}

async fn get_sources_legacy_redirect(Query(query): Query<LegacySourcesQuery>) -> Response {
    if let Some(draft) = query
        .draft
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
    {
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("draft", draft)
            .finish();
        return redirect_see_other(&format!("/?{encoded}"));
    }
    redirect_see_other("/?tab=sources")
}

fn static_asset_response(content_type: &'static str, body: &'static str) -> Response {
    let mut resp = (StatusCode::OK, body).into_response();
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

// ============================================================================
// Browser login & JSON API routes
// ============================================================================

async fn get_console_login(
    State(state): State<Arc<SourcesState>>,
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

async fn get_api_auth_providers(State(state): State<Arc<SourcesState>>) -> Response {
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

async fn get_api_draft(
    State(state): State<Arc<SourcesState>>,
    Path(tok): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(drafts) = state.drafts.as_ref() else {
        return sources_disabled_response();
    };
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };

    match drafts.consume(session.user_id, &tok) {
        Some(draft) => api_json(StatusCode::OK, &DraftEnvelope { draft }),
        None => api_error(
            StatusCode::NOT_FOUND,
            "Setup link expired, already used, or belongs to a different account.",
        ),
    }
}

async fn get_api_auth(State(state): State<Arc<SourcesState>>, headers: HeaderMap) -> Response {
    let session = match verify_console_session(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let raw_sessions = match state.pools.list_user_web_sessions(session.user_id).await {
        Ok(list) => list,
        Err(err) => {
            tracing::error!(error = %err, db_role = %session.db_role, "failed listing user web sessions");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading active browser sessions.",
            );
        }
    };

    let raw_identities = match state.pools.list_user_identities(session.user_id).await {
        Ok(list) => list,
        Err(err) => {
            tracing::error!(error = %err, db_role = %session.db_role, "failed listing user OIDC identities");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading linked sign-in identities.",
            );
        }
    };

    let audit_rows = match list_user_auth_audit_log(state.pools.main_pool(), session.user_id, 50)
        .await
    {
        Ok(list) => list,
        Err(err) => {
            tracing::error!(error = %err, db_role = %session.db_role, "failed listing user auth audit log");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading recent security activity.",
            );
        }
    };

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

    api_json(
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
    )
}

async fn get_api_auth_sessions(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
) -> Response {
    let session = match verify_console_session(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    match state.pools.list_user_web_sessions(session.user_id).await {
        Ok(raw_sessions) => {
            let sessions = raw_sessions
                .into_iter()
                .map(|rec| WebSessionView::from_record(rec, session.session_id, &state.config))
                .collect();
            api_json(
                StatusCode::OK,
                &AuthSessionsResponse {
                    current_session_id: session.session_id,
                    sessions,
                },
            )
        }
        Err(err) => {
            tracing::error!(error = %err, db_role = %session.db_role, "failed listing user web sessions");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading active browser sessions.",
            )
        }
    }
}

async fn delete_api_auth_session(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let session = match verify_console_session(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let Ok(target_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid session ID.");
    };

    match state.oauth.revoke_single_session(&session, target_id).await {
        Ok(false) => api_error(StatusCode::NOT_FOUND, "Session not found."),
        Ok(true) => {
            let mut resp = api_json(StatusCode::OK, &serde_json::json!({ "ok": true }));
            if target_id == session.session_id {
                if let Some(sync) = state.sync.as_ref() {
                    sync.invalidate_feed_cache(session.user_id);
                }
                let clear_cookie = state.oauth.build_clear_web_session_cookie();
                if let Ok(val) = HeaderValue::from_str(&clear_cookie) {
                    resp.headers_mut().append(header::SET_COOKIE, val);
                }
                resp.headers_mut().insert(
                    header::HeaderName::from_static("clear-site-data"),
                    HeaderValue::from_static("\"cache\""),
                );
            }
            resp
        }
        Err(err) => app_error_response(AppError::Internal(err)),
    }
}

async fn post_api_auth_logout_all(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
) -> Response {
    let session = match verify_console_session(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    if let Err(resp) = require_fresh_auth(&state, &session) {
        return resp;
    }

    let revoked_count = match state.oauth.logout_all_sessions(&session).await {
        Ok(n) => n,
        Err(err) => return app_error_response(AppError::Internal(err)),
    };

    if let Some(sync) = state.sync.as_ref() {
        sync.invalidate_feed_cache(session.user_id);
    }

    let mut resp = api_json(
        StatusCode::OK,
        &serde_json::json!({ "ok": true, "revoked_count": revoked_count }),
    );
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

async fn get_api_auth_identities(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
) -> Response {
    let session = match verify_console_session(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    match state.pools.list_user_identities(session.user_id).await {
        Ok(raw_identities) => {
            let identities = raw_identities
                .into_iter()
                .map(|rec| UserIdentityView::from_record(rec, &state.config))
                .collect();
            api_json(StatusCode::OK, &AuthIdentitiesResponse { identities })
        }
        Err(err) => {
            tracing::error!(error = %err, db_role = %session.db_role, "failed listing user OIDC identities");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading linked sign-in identities.",
            )
        }
    }
}

async fn post_api_auth_link_identity(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
    payload: Result<Json<LinkIdentityPayload>, JsonRejection>,
) -> Response {
    let session = match verify_console_session(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    if let Err(resp) = require_fresh_auth(&state, &session) {
        return resp;
    }

    let Json(payload) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };
    let provider_id = payload.provider_id.trim();
    if provider_id.is_empty() || !state.oauth.has_provider(provider_id) {
        return api_error(StatusCode::BAD_REQUEST, "Unknown identity provider.");
    }

    match state
        .oauth
        .begin_identity_link(session.user_id, provider_id, "/?tab=auth")
        .await
    {
        Ok((authorize_url, set_tx_cookie)) => {
            let mut resp = api_json(
                StatusCode::OK,
                &serde_json::json!({ "authorize_url": authorize_url }),
            );
            if let Ok(val) = HeaderValue::from_str(&set_tx_cookie) {
                resp.headers_mut().append(header::SET_COOKIE, val);
            }
            resp
        }
        Err(err) => {
            tracing::error!(error = %err, provider_id, "failed starting OIDC identity link flow");
            api_error(
                StatusCode::BAD_GATEWAY,
                "Unable to start provider link flow. Please retry.",
            )
        }
    }
}

async fn delete_api_auth_identity(
    State(state): State<Arc<SourcesState>>,
    Path(identity_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let session = match verify_console_session(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    if let Err(resp) = require_fresh_auth(&state, &session) {
        return resp;
    }

    match state.oauth.unlink_identity(&session, &identity_id).await {
        Ok(()) => api_json(StatusCode::OK, &serde_json::json!({ "ok": true })),
        Err(err) => app_error_response(err),
    }
}

async fn get_api_auth_activity(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
) -> Response {
    let session = match verify_console_session(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    match list_user_auth_audit_log(state.pools.main_pool(), session.user_id, 50).await {
        Ok(rows) => {
            let entries = rows.into_iter().map(Into::into).collect();
            api_json(StatusCode::OK, &AuthActivityResponse { entries })
        }
        Err(err) => {
            tracing::error!(error = %err, db_role = %session.db_role, "failed listing user auth activity");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading recent security activity.",
            )
        }
    }
}

async fn get_api_me(State(state): State<Arc<SourcesState>>, headers: HeaderMap) -> Response {
    let sources_enabled = state.sources_enabled();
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

    let (defaults, sources) = if let Some(sync) = state.sync.as_ref() {
        let records = match list_user_sources(state.pools.main_pool(), session.user_id).await {
            Ok(list) => list,
            Err(err) => {
                tracing::error!(error = %err, user_id = %session.user_id, db_role = %session.db_role, "failed listing user sources");
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Failed loading your sources from the database.",
                );
            }
        };

        let views: Vec<SourceView> = records
            .iter()
            .map(|src| {
                let username = decrypt_source_username(sync, src);
                SourceView::from_record(src, username)
            })
            .collect();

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

async fn post_api_logout(State(state): State<Arc<SourcesState>>, headers: HeaderMap) -> Response {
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
        if let Some(sync) = state.sync.as_ref() {
            sync.invalidate_feed_cache(session.user_id);
        }
    }

    let mut resp = api_json(
        StatusCode::OK,
        &serde_json::json!({ "ok": true, "logout_url": logout_url }),
    );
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

async fn get_api_sources(State(state): State<Arc<SourcesState>>, headers: HeaderMap) -> Response {
    let Some(sync) = state.sync.as_ref() else {
        return sources_disabled_response();
    };
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };

    let records = match list_user_sources(state.pools.main_pool(), session.user_id).await {
        Ok(list) => list,
        Err(err) => {
            tracing::error!(error = %err, db_role = %session.db_role, "failed listing user sources");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading your sources from the database.",
            );
        }
    };

    let sources: Vec<SourceView> = records
        .iter()
        .map(|src| {
            let username = decrypt_source_username(sync, src);
            SourceView::from_record(src, username)
        })
        .collect();

    api_json(StatusCode::OK, &SourcesListEnvelope { sources })
}

async fn post_api_create_source(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
    payload: Result<Json<SourcePayload>, JsonRejection>,
) -> Response {
    let Some(sync) = state.sync.as_ref() else {
        return sources_disabled_response();
    };
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let Json(payload) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };

    let parsed = match parse_source_payload(&payload, &state.config, true, SyncMode::Manual) {
        Ok(parsed) => parsed,
        Err(err) => return app_error_response(err),
    };

    let source_id = Uuid::now_v7();
    let aad_owner = session.user_id.to_string();
    let (enc, username_for_view) = match (&parsed.config, &parsed.credentials) {
        (SourceConfig::Imap(imap_cfg), Some(ParsedSourceCredentials::Imap(creds))) => {
            let binding = EndpointBinding {
                owner_role: &aad_owner,
                source_id,
                host: &imap_cfg.host,
                port: imap_cfg.port,
                tls_mode: imap_cfg.tls_mode,
            };
            match sync.cipher().encrypt_for_endpoint(&binding, creds) {
                Ok(e) => (e, creds.username.clone()),
                Err(err) => {
                    tracing::error!(error = %err, "failed encrypting new source credentials");
                    return api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Failed encrypting source credentials.",
                    );
                }
            }
        }
        (SourceConfig::Paperless(pl_cfg), Some(ParsedSourceCredentials::Paperless(creds))) => {
            let binding = PaperlessEndpointBinding {
                owner_role: &aad_owner,
                source_id,
                base_url: &pl_cfg.base_url,
            };
            match sync
                .cipher()
                .encrypt_paperless_for_endpoint(&binding, creds)
            {
                Ok(e) => (e, String::new()),
                Err(err) => {
                    tracing::error!(error = %err, "failed encrypting new Paperless credentials");
                    return api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Failed encrypting source credentials.",
                    );
                }
            }
        }
        (SourceConfig::Imap(_), None) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "Password is required when creating a new source.",
            );
        }
        (SourceConfig::Paperless(_), None) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "API token is required when creating a new Paperless-ngx connector.",
            );
        }
        _ => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "Credentials do not match connector kind.",
            );
        }
    };

    let session_id_str = session.session_id.to_string();
    let audit_meta = SourceAuditMeta {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: Some(session_id_str.as_str()),
        enc_key_id: Some(sync.cipher().key_id()),
    };

    match create_source_with_limit(
        state.pools.main_pool(),
        source_id,
        session.user_id,
        session.db_role.as_str(),
        state.config.sources.max_sources_per_user,
        &parsed.name,
        &parsed.config,
        &enc,
        parsed.enabled,
        audit_meta,
    )
    .await
    {
        Ok(created) => {
            sync.invalidate_feed_cache(session.user_id);
            if created.kind == SourceKind::Imap && created.config.sync_mode() == SyncMode::Auto {
                sync.wake_scheduler();
            }
            let view = SourceView::from_record(&created, username_for_view);
            api_json(StatusCode::CREATED, &SourceEnvelope { source: view })
        }
        Err(err) => app_error_response(err),
    }
}

async fn put_api_update_source(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SourcePayload>, JsonRejection>,
) -> Response {
    let Some(sync) = state.sync.as_ref() else {
        return sources_disabled_response();
    };
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let Json(payload) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };

    let Ok(source_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid source ID.");
    };

    let preserve_existing_sync_mode = payload.sync_mode.is_none();
    let parsed = match parse_source_payload(&payload, &state.config, false, SyncMode::Manual) {
        Ok(parsed) => parsed,
        Err(err) => return app_error_response(err),
    };

    let cred_update = match (&parsed.config, parsed.credentials) {
        (SourceConfig::Imap(_), Some(ParsedSourceCredentials::Imap(creds))) => {
            CredentialUpdate::Replace(creds)
        }
        (SourceConfig::Imap(_), None) => CredentialUpdate::KeepExisting {
            username: payload.username.clone(),
        },
        (SourceConfig::Paperless(_), Some(ParsedSourceCredentials::Paperless(creds))) => {
            CredentialUpdate::ReplacePaperless(creds)
        }
        (SourceConfig::Paperless(_), None) => CredentialUpdate::KeepExistingPaperless,
        _ => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "Credentials do not match connector kind.",
            );
        }
    };

    let session_id_str = session.session_id.to_string();
    let audit_meta = SourceAuditMeta {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: Some(session_id_str.as_str()),
        enc_key_id: Some(sync.cipher().key_id()),
    };

    match update_source_tx_with_options(
        state.pools.main_pool(),
        sync.cipher(),
        session.user_id,
        session.db_role.as_str(),
        source_id,
        &parsed.name,
        &parsed.config,
        cred_update,
        parsed.enabled,
        audit_meta,
        preserve_existing_sync_mode,
    )
    .await
    {
        Ok(Some((updated, final_username))) => {
            sync.invalidate_feed_cache(session.user_id);
            if updated.kind == SourceKind::Imap && updated.config.sync_mode() == SyncMode::Auto {
                sync.wake_scheduler();
            }
            let view = SourceView::from_record(&updated, final_username);
            api_json(StatusCode::OK, &SourceEnvelope { source: view })
        }
        Ok(None) => api_error(StatusCode::NOT_FOUND, "Source not found."),
        Err(err) => app_error_response(err),
    }
}

async fn post_api_toggle_source(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(sync) = state.sync.as_ref() else {
        return sources_disabled_response();
    };
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let Ok(source_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid source ID.");
    };

    let session_id_str = session.session_id.to_string();
    let audit_meta = SourceAuditMeta {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: Some(session_id_str.as_str()),
        enc_key_id: None,
    };

    match toggle_source_enabled_with_audit(
        state.pools.main_pool(),
        session.user_id,
        session.db_role.as_str(),
        source_id,
        audit_meta,
    )
    .await
    {
        Ok(Some(enabled)) => {
            sync.invalidate_feed_cache(session.user_id);
            if enabled {
                sync.wake_scheduler();
            }
            api_json(StatusCode::OK, &serde_json::json!({ "enabled": enabled }))
        }
        Ok(None) => api_error(StatusCode::NOT_FOUND, "Source not found."),
        Err(err) => app_error_response(err),
    }
}

async fn post_api_test_source(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(sync) = state.sync.as_ref() else {
        return sources_disabled_response();
    };
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let Ok(source_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid source ID.");
    };

    let src = match get_user_source(state.pools.main_pool(), session.user_id, source_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "Source not found."),
        Err(err) => return app_error_response(err),
    };

    match &src.config {
        SourceConfig::Imap(imap_cfg) => {
            let Some(binding) = src.endpoint_binding() else {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Credential decryption failed.",
                );
            };
            let creds = match sync.cipher().decrypt_for_endpoint(
                &binding,
                src.key_version,
                &src.credentials_enc,
                &src.credentials_nonce,
            ) {
                Ok(c) => c,
                Err(err) => {
                    tracing::error!(error = %err, source_id = %src.id, "failed decrypting source credentials for test");
                    return api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Credential decryption failed.",
                    );
                }
            };

            let session_id_str = session.session_id.to_string();
            match sync.test_connection(imap_cfg, &creds).await {
                Ok(folders) => {
                    insert_audit_event(
                        state.pools.main_pool(),
                        &AuditEvent {
                            owner_user_id: Some(session.user_id),
                            owner_role: session.db_role.as_str(),
                            source_id: Some(src.id),
                            action: SourceAuditAction::SourceTested,
                            actor: SourceAuditActor::Ui,
                            auth_key_id: None,
                            session_jti: Some(session_id_str.as_str()),
                            enc_key_id: Some(sync.cipher().key_id()),
                            details: serde_json::json!({
                                "ok": true,
                                "kind": "imap",
                                "folder_count": folders.len(),
                            }),
                        },
                    )
                    .await;
                    api_json(StatusCode::OK, &serde_json::json!({ "folders": folders }))
                }
                Err(err) => {
                    insert_audit_event(
                        state.pools.main_pool(),
                        &AuditEvent {
                            owner_user_id: Some(session.user_id),
                            owner_role: session.db_role.as_str(),
                            source_id: Some(src.id),
                            action: SourceAuditAction::SourceTested,
                            actor: SourceAuditActor::Ui,
                            auth_key_id: None,
                            session_jti: Some(session_id_str.as_str()),
                            enc_key_id: Some(sync.cipher().key_id()),
                            details: serde_json::json!({ "ok": false, "kind": "imap" }),
                        },
                    )
                    .await;
                    api_error(
                        StatusCode::BAD_GATEWAY,
                        format!("IMAP test failed for {:?}: {err}", src.name),
                    )
                }
            }
        }
        SourceConfig::Paperless(pl_cfg) => {
            let Some(binding) = src.paperless_endpoint_binding() else {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Credential decryption failed.",
                );
            };
            let creds = match sync.cipher().decrypt_paperless_for_endpoint(
                &binding,
                src.key_version,
                &src.credentials_enc,
                &src.credentials_nonce,
            ) {
                Ok(c) => c,
                Err(err) => {
                    tracing::error!(error = %err, source_id = %src.id, "failed decrypting Paperless credentials for test");
                    return api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Credential decryption failed.",
                    );
                }
            };

            let session_id_str = session.session_id.to_string();
            match sync.test_paperless_connection(pl_cfg, &creds).await {
                Ok(res) => {
                    insert_audit_event(
                        state.pools.main_pool(),
                        &AuditEvent {
                            owner_user_id: Some(session.user_id),
                            owner_role: session.db_role.as_str(),
                            source_id: Some(src.id),
                            action: SourceAuditAction::SourceTested,
                            actor: SourceAuditActor::Ui,
                            auth_key_id: None,
                            session_jti: Some(session_id_str.as_str()),
                            enc_key_id: Some(sync.cipher().key_id()),
                            details: serde_json::json!({
                                "ok": true,
                                "kind": "paperless",
                                "document_count": res.document_count,
                                "tag_count": res.tags.len(),
                            }),
                        },
                    )
                    .await;
                    api_json(
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "document_count": res.document_count,
                            "tags": res.tags,
                        }),
                    )
                }
                Err(err) => {
                    insert_audit_event(
                        state.pools.main_pool(),
                        &AuditEvent {
                            owner_user_id: Some(session.user_id),
                            owner_role: session.db_role.as_str(),
                            source_id: Some(src.id),
                            action: SourceAuditAction::SourceTested,
                            actor: SourceAuditActor::Ui,
                            auth_key_id: None,
                            session_jti: Some(session_id_str.as_str()),
                            enc_key_id: Some(sync.cipher().key_id()),
                            details: serde_json::json!({ "ok": false, "kind": "paperless" }),
                        },
                    )
                    .await;
                    email_api_error_response(err)
                }
            }
        }
    }
}

async fn post_api_sync_source(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(sync) = state.sync.as_ref() else {
        return sources_disabled_response();
    };
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let Ok(source_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid source ID.");
    };

    let src = match get_user_source(state.pools.main_pool(), session.user_id, source_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "Source not found."),
        Err(err) => return app_error_response(err),
    };

    let session_id_str = session.session_id.to_string();
    match sync
        .sync_source_record_with_audit(
            &src,
            SyncAuditContext {
                actor: SourceAuditActor::Ui,
                auth_key_id: None,
                session_jti: Some(session_id_str.as_str()),
            },
        )
        .await
    {
        Ok(outcome) => {
            sync.invalidate_feed_cache(session.user_id);
            let refreshed = get_user_source(state.pools.main_pool(), session.user_id, source_id)
                .await
                .ok()
                .flatten()
                .unwrap_or(src);
            let username = decrypt_source_username(sync, &refreshed);
            let view = SourceView::from_record(&refreshed, username);
            api_json(
                StatusCode::OK,
                &SyncResponse {
                    outcome: SyncOutcomeView::from(&outcome),
                    source: view,
                },
            )
        }
        Err(err) => api_error(
            StatusCode::BAD_GATEWAY,
            format!("Sync failed for {:?}: {err}", src.name),
        ),
    }
}

async fn post_api_search_source_emails(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EmailSearchPayload>, JsonRejection>,
) -> Response {
    let Some(sync) = state.sync.as_ref() else {
        return sources_disabled_response();
    };
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let Ok(source_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid source ID.");
    };
    let Json(payload) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };

    let criteria = match parse_email_search_payload(&payload) {
        Ok(req) => req,
        Err(err) => return app_error_response(err),
    };

    let auth = web_session_auth_user(&session);
    match sync.search_source_emails(&auth, source_id, &criteria).await {
        Ok(outcome) => api_json(StatusCode::OK, &outcome),
        Err(err) => email_api_error_response(err),
    }
}

async fn post_api_preview_source_email(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EmailPreviewPayload>, JsonRejection>,
) -> Response {
    let Some(sync) = state.sync.as_ref() else {
        return sources_disabled_response();
    };
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let Ok(source_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid source ID.");
    };
    let Json(payload) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };

    let (folder, uid, uidvalidity, max_body_chars) = match parse_email_preview_payload(&payload) {
        Ok(parsed) => parsed,
        Err(err) => return app_error_response(err),
    };

    let auth = web_session_auth_user(&session);
    match sync
        .get_source_email(&auth, source_id, &folder, uid, uidvalidity, max_body_chars)
        .await
    {
        Ok(outcome) => api_json(StatusCode::OK, &outcome),
        Err(err) => email_api_error_response(err),
    }
}

async fn post_api_import_source_email(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EmailImportPayload>, JsonRejection>,
) -> Response {
    let Some(sync) = state.sync.as_ref() else {
        return sources_disabled_response();
    };
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let Ok(source_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid source ID.");
    };
    let Json(payload) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };

    let req = match parse_email_import_payload(source_id, &payload) {
        Ok(req) => req,
        Err(err) => return app_error_response(err),
    };

    let auth = web_session_auth_user(&session);
    let session_id_str = session.session_id.to_string();
    let audit_ctx = SyncAuditContext {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: Some(session_id_str.as_str()),
    };

    match sync
        .import_source_email_with_audit(&auth, req, audit_ctx)
        .await
    {
        Ok(outcome) => api_json(StatusCode::OK, &outcome),
        Err(err) => email_api_error_response(err),
    }
}

async fn post_api_import_source_email_thread(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EmailThreadImportPayload>, JsonRejection>,
) -> Response {
    let Some(sync) = state.sync.as_ref() else {
        return sources_disabled_response();
    };
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let Ok(source_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid source ID.");
    };
    let Json(payload) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };

    let req = match parse_email_thread_import_payload(source_id, &payload) {
        Ok(req) => req,
        Err(err) => return app_error_response(err),
    };

    let auth = web_session_auth_user(&session);
    let session_id_str = session.session_id.to_string();
    let audit_ctx = SyncAuditContext {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: Some(session_id_str.as_str()),
    };

    match sync
        .import_source_email_thread_with_audit(&auth, req, audit_ctx)
        .await
    {
        Ok(outcome) => api_json(StatusCode::OK, &outcome),
        Err(err) => email_api_error_response(err),
    }
}

async fn post_api_sources_feed(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
    payload: Result<Json<EmailFeedPayload>, JsonRejection>,
) -> Response {
    let Some(sync) = state.sync.as_ref() else {
        return sources_disabled_response();
    };
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let Json(payload) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };

    let req = match parse_email_feed_payload(&payload) {
        Ok(req) => req,
        Err(err) => return app_error_response(err),
    };

    let auth = web_session_auth_user(&session);
    match sync.fetch_sources_feed(&auth, &req).await {
        Ok(outcome) => api_json(StatusCode::OK, &outcome),
        Err(err) => email_api_error_response(err),
    }
}

async fn post_api_preview_paperless(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<PaperlessPreviewPayload>, JsonRejection>,
) -> Response {
    let Some(sync) = state.sync.as_ref() else {
        return sources_disabled_response();
    };
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let Ok(source_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid source ID.");
    };
    let Json(payload) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };

    if let Err(err) = validate_paperless_doc_id(payload.doc_id) {
        return app_error_response(err);
    }
    let max_body_chars = payload
        .max_body_chars
        .unwrap_or(DEFAULT_EMAIL_PREVIEW_BODY_CHARS)
        .clamp(MIN_EMAIL_PREVIEW_BODY_CHARS, MAX_EMAIL_PREVIEW_BODY_CHARS);

    let auth = web_session_auth_user(&session);
    match sync
        .preview_paperless_document(&auth, source_id, payload.doc_id, max_body_chars)
        .await
    {
        Ok(outcome) => api_json(StatusCode::OK, &outcome),
        Err(err) => email_api_error_response(err),
    }
}

async fn post_api_import_paperless(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<PaperlessImportPayload>, JsonRejection>,
) -> Response {
    let Some(sync) = state.sync.as_ref() else {
        return sources_disabled_response();
    };
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let Ok(source_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid source ID.");
    };
    let Json(payload) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };

    let req = match parse_paperless_import_payload(source_id, &payload) {
        Ok(req) => req,
        Err(err) => return app_error_response(err),
    };

    let auth = web_session_auth_user(&session);
    let session_id_str = session.session_id.to_string();
    let audit_ctx = SyncAuditContext {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: Some(session_id_str.as_str()),
    };

    match sync.import_paperless_document(&auth, req, audit_ctx).await {
        Ok(outcome) => api_json(StatusCode::OK, &outcome),
        Err(err) => email_api_error_response(err),
    }
}

async fn post_api_dismiss_paperless(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<PaperlessTriagePayload>, JsonRejection>,
) -> Response {
    handle_paperless_triage_mutation(state, raw_id, headers, payload, true).await
}

async fn post_api_undismiss_paperless(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<PaperlessTriagePayload>, JsonRejection>,
) -> Response {
    handle_paperless_triage_mutation(state, raw_id, headers, payload, false).await
}

async fn handle_paperless_triage_mutation(
    state: Arc<SourcesState>,
    raw_id: String,
    headers: HeaderMap,
    payload: Result<Json<PaperlessTriagePayload>, JsonRejection>,
    dismiss: bool,
) -> Response {
    let Some(sync) = state.sync.as_ref() else {
        return sources_disabled_response();
    };
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let Ok(source_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid source ID.");
    };
    let Json(payload) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };

    let auth = web_session_auth_user(&session);
    let session_id_str = session.session_id.to_string();
    let audit_meta = SourceAuditMeta {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: Some(session_id_str.as_str()),
        enc_key_id: None,
    };

    let res = if dismiss {
        sync.dismiss_paperless_document(&auth, source_id, payload.doc_id, audit_meta)
            .await
    } else {
        sync.undismiss_paperless_document(&auth, source_id, payload.doc_id, audit_meta)
            .await
    };

    match res {
        Ok(outcome) => api_json(StatusCode::OK, &outcome),
        Err(err) => app_error_response(err),
    }
}

async fn post_api_dismiss_source_email(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EmailTriagePayload>, JsonRejection>,
) -> Response {
    handle_email_triage_mutation(state, raw_id, headers, payload, true).await
}

async fn post_api_undismiss_source_email(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EmailTriagePayload>, JsonRejection>,
) -> Response {
    handle_email_triage_mutation(state, raw_id, headers, payload, false).await
}

async fn handle_email_triage_mutation(
    state: Arc<SourcesState>,
    raw_id: String,
    headers: HeaderMap,
    payload: Result<Json<EmailTriagePayload>, JsonRejection>,
    dismiss: bool,
) -> Response {
    let Some(sync) = state.sync.as_ref() else {
        return sources_disabled_response();
    };
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let Ok(source_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid source ID.");
    };
    let Json(payload) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };

    // Verify source ownership BEFORE key validation so cross-user probes always return uniform 404.
    match get_user_source(state.pools.main_pool(), session.user_id, source_id).await {
        Ok(Some(_)) => {}
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "Email source not found."),
        Err(err) => return app_error_response(err),
    }

    if let Err(err) = validate_email_external_key(source_id, &payload.external_key) {
        return app_error_response(err);
    }

    let session_id_str = session.session_id.to_string();
    let audit_meta = SourceAuditMeta {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: Some(session_id_str.as_str()),
        enc_key_id: None,
    };

    let mutation_res = if dismiss {
        dismiss_email_with_audit(
            state.pools.main_pool(),
            session.user_id,
            session.db_role.as_str(),
            source_id,
            &payload.external_key,
            audit_meta,
        )
        .await
    } else {
        undismiss_email_with_audit(
            state.pools.main_pool(),
            session.user_id,
            session.db_role.as_str(),
            source_id,
            &payload.external_key,
            audit_meta,
        )
        .await
        .map(|_| ())
    };
    if let Err(err) = mutation_res {
        return app_error_response(err);
    }

    let auth = web_session_auth_user(&session);
    let import_status = match sync
        .resolve_single_email_status(&auth, &payload.external_key)
        .await
    {
        Ok(status) => status,
        Err(err) => return app_error_response(err),
    };

    api_json(
        StatusCode::OK,
        &EmailTriageResponse {
            source_id,
            external_key: payload.external_key,
            import_status,
        },
    )
}

async fn delete_api_source(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !state.sources_enabled() {
        return sources_disabled_response();
    }
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let Ok(source_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid source ID.");
    };

    let session_id_str = session.session_id.to_string();
    let audit_meta = SourceAuditMeta {
        actor: SourceAuditActor::Ui,
        auth_key_id: None,
        session_jti: Some(session_id_str.as_str()),
        enc_key_id: None,
    };

    match delete_source_with_audit(
        state.pools.main_pool(),
        session.user_id,
        session.db_role.as_str(),
        source_id,
        audit_meta,
    )
    .await
    {
        Ok(true) => {
            if let Some(sync) = state.sync.as_ref() {
                sync.invalidate_feed_cache(session.user_id);
            }
            api_json(StatusCode::OK, &serde_json::json!({ "deleted": true }))
        }
        Ok(false) => api_error(StatusCode::NOT_FOUND, "Source not found."),
        Err(err) => app_error_response(err),
    }
}

fn web_session_auth_user(session: &WebSessionUser) -> AuthUser {
    AuthUser {
        user_id: session.user_id,
        subject: session.subject.clone(),
        issuer: session.oidc_issuer.clone(),
        db_role: session.db_role.clone(),
        client_id: AUDIT_ACTOR_UI.to_string(),
        actor: AUDIT_ACTOR_UI.to_string(),
        scopes: EffectiveScopes::console_full(),
        credential_id: Some(session.session_id.to_string()),
    }
}

fn validate_email_folder(raw: &str) -> Result<String, AppError> {
    ImapFolder::try_new(raw)
        .map(ImapFolder::into_inner)
        .map_err(AppError::from)
}

fn validate_email_search_term(
    raw: Option<&str>,
    field_name: &str,
) -> Result<Option<String>, AppError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(AppError::BadRequest(format!(
            "Invalid `{field_name}`: control characters (including CR/LF) are not allowed."
        )));
    }
    if trimmed.chars().count() > MAX_EMAIL_SEARCH_TERM_CHARS {
        return Err(AppError::BadRequest(format!(
            "`{field_name}` exceeds maximum length of {MAX_EMAIL_SEARCH_TERM_CHARS} characters."
        )));
    }
    Ok(Some(trimmed.to_string()))
}

fn parse_opt_iso_date(raw: Option<&str>, field_name: &str) -> Result<Option<NaiveDate>, AppError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    NaiveDate::parse_from_str(trimmed, "%Y-%m-%d")
        .map(Some)
        .map_err(|_| {
            AppError::BadRequest(format!(
                "Invalid `{field_name}`: expected ISO date `YYYY-MM-DD`."
            ))
        })
}

fn parse_email_search_payload(payload: &EmailSearchPayload) -> Result<ImapSearchRequest, AppError> {
    let folder = match payload.folder.as_deref() {
        Some(raw) if !raw.trim().is_empty() => validate_email_folder(raw)?,
        _ => String::new(),
    };
    let query = validate_email_search_term(payload.query.as_deref(), "query")?;
    let from = validate_email_search_term(payload.from.as_deref(), "from")?;
    let subject = validate_email_search_term(payload.subject.as_deref(), "subject")?;
    let since = parse_opt_iso_date(payload.since.as_deref(), "since")?;
    let before = parse_opt_iso_date(payload.before.as_deref(), "before")?;
    if let (Some(s), Some(b)) = (since, before)
        && s >= b
    {
        return Err(AppError::BadRequest(
            "`since` must be earlier than `before`.".to_string(),
        ));
    }
    let limit = payload
        .limit
        .unwrap_or(DEFAULT_EMAIL_SEARCH_LIMIT)
        .clamp(1, MAX_EMAIL_SEARCH_LIMIT);

    Ok(ImapSearchRequest {
        folder,
        query,
        from,
        subject,
        since,
        before,
        unseen_only: payload.unseen_only,
        limit,
    })
}

fn parse_email_feed_payload(payload: &EmailFeedPayload) -> Result<EmailFeedRequest, AppError> {
    let kind = match payload
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(SourceKind::parse_user_input(raw)?),
        None => None,
    };
    let folder = match payload.folder.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_email_folder(raw)?),
        _ => None,
    };
    let query = validate_email_search_term(payload.query.as_deref(), "query")?;
    let before = parse_opt_iso_date(payload.before.as_deref(), "before")?;
    let limit = payload
        .limit
        .unwrap_or(DEFAULT_EMAIL_FEED_LIMIT)
        .clamp(1, MAX_EMAIL_FEED_LIMIT);

    Ok(EmailFeedRequest {
        source_id: payload.source_id,
        kind,
        folder,
        query,
        from: None,
        subject: None,
        since: None,
        before,
        unseen_only: false,
        limit,
        refresh: payload.refresh,
    })
}

fn parse_email_preview_payload(
    payload: &EmailPreviewPayload,
) -> Result<(String, u32, u32, usize), AppError> {
    let folder = validate_email_folder(&payload.folder)?;
    if payload.uid == 0 {
        return Err(AppError::BadRequest("`uid` must be >= 1.".to_string()));
    }
    if payload.uidvalidity == 0 {
        return Err(AppError::BadRequest(
            "`uidvalidity` must be >= 1.".to_string(),
        ));
    }
    let max_body_chars = payload
        .max_body_chars
        .unwrap_or(DEFAULT_EMAIL_PREVIEW_BODY_CHARS)
        .clamp(MIN_EMAIL_PREVIEW_BODY_CHARS, MAX_EMAIL_PREVIEW_BODY_CHARS);
    Ok((folder, payload.uid, payload.uidvalidity, max_body_chars))
}

fn validate_email_import_space(raw: &str) -> Result<String, AppError> {
    SpaceName::try_new(raw)
        .map(SpaceName::into_inner)
        .map_err(AppError::from)
}

fn validate_email_import_link_relation(raw: &str) -> Result<String, AppError> {
    LinkRelation::try_new(raw)
        .map(LinkRelation::into_inner)
        .map_err(AppError::from)
}

fn normalize_email_import_tags(tags: &[String]) -> Result<Vec<String>, AppError> {
    if tags.len() > MAX_EMAIL_IMPORT_TAGS_COUNT {
        return Err(AppError::BadRequest(format!(
            "Too many tags: maximum is {MAX_EMAIL_IMPORT_TAGS_COUNT}."
        )));
    }
    let mut out = Vec::with_capacity(tags.len());
    for raw in tags {
        if raw.trim().is_empty() {
            continue;
        }
        out.push(Tag::try_new(raw)?.into_inner());
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn normalize_email_import_attachment_indices(indices: &[usize]) -> Result<Vec<usize>, AppError> {
    if indices.len() > MAX_EMAIL_IMPORT_ATTACHMENT_INDICES {
        return Err(AppError::BadRequest(format!(
            "Too many `attachment_indices`: maximum is {MAX_EMAIL_IMPORT_ATTACHMENT_INDICES}."
        )));
    }
    let mut out = indices.to_vec();
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

fn parse_email_import_payload(
    source_id: Uuid,
    payload: &EmailImportPayload,
) -> Result<ImportEmailRequest, AppError> {
    let folder = validate_email_folder(&payload.folder)?;
    if payload.uid == 0 {
        return Err(AppError::BadRequest("`uid` must be >= 1.".to_string()));
    }
    if payload.uidvalidity == 0 {
        return Err(AppError::BadRequest(
            "`uidvalidity` must be >= 1.".to_string(),
        ));
    }
    let space = match payload.space.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_email_import_space(raw)?),
        _ => None,
    };
    let title = match payload.title.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.chars().any(char::is_control) {
                return Err(AppError::BadRequest(
                    "Invalid `title`: control characters are not allowed.".to_string(),
                ));
            } else if trimmed.chars().count() > MAX_EMAIL_IMPORT_TITLE_CHARS {
                return Err(AppError::BadRequest(format!(
                    "`title` exceeds maximum length of {MAX_EMAIL_IMPORT_TITLE_CHARS} characters."
                )));
            } else {
                Some(trimmed.to_string())
            }
        }
        None => None,
    };
    let tags = normalize_email_import_tags(&payload.tags)?;
    let attachment_indices = payload
        .attachment_indices
        .as_deref()
        .map(normalize_email_import_attachment_indices)
        .transpose()?;

    let raw_rel = payload
        .link_relation
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_note = payload
        .link_note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (link_relation, link_note) = if payload.link_to_id.is_some() {
        let rel = match raw_rel {
            Some(r) => Some(validate_email_import_link_relation(r)?),
            None => None,
        };
        let note = match raw_note {
            Some(n) => Some(ShortDescription::try_new(n)?.into_inner()),
            None => None,
        };
        (rel, note)
    } else {
        if raw_rel.is_some() || raw_note.is_some() {
            return Err(AppError::BadRequest(
                "`link_relation` and `link_note` are only valid when `link_to_id` is provided."
                    .to_string(),
            ));
        }
        (None, None)
    };

    let reason = match payload
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => DEFAULT_EMAIL_IMPORT_REASON.to_string(),
        Some(r) => McpAuditReason::try_new(r)?.into_inner(),
    };

    Ok(ImportEmailRequest {
        source_id,
        folder,
        uid: payload.uid,
        uidvalidity: payload.uidvalidity,
        space,
        title,
        tags,
        save_attachments: payload.save_attachments,
        attachment_indices,
        link_to_id: payload.link_to_id,
        link_relation,
        link_note,
        reason,
    })
}

fn parse_email_thread_import_payload(
    source_id: Uuid,
    payload: &EmailThreadImportPayload,
) -> Result<ImportEmailThreadRequest, AppError> {
    if payload.messages.is_empty() || payload.messages.len() > MAX_THREAD_IMPORT_MESSAGES {
        return Err(AppError::BadRequest(format!(
            "`messages` must contain between 1 and {MAX_THREAD_IMPORT_MESSAGES} email references."
        )));
    }

    let mut seen_pair: std::collections::HashMap<(String, u32), u32> =
        std::collections::HashMap::with_capacity(payload.messages.len());
    let mut messages = Vec::with_capacity(payload.messages.len());
    for item in &payload.messages {
        let folder = validate_email_folder(&item.folder)?;
        let folder = if folder.eq_ignore_ascii_case("INBOX") {
            "INBOX".to_string()
        } else {
            folder
        };
        if item.uid == 0 {
            return Err(AppError::BadRequest(
                "Each message `uid` must be >= 1.".to_string(),
            ));
        }
        if item.uidvalidity == 0 {
            return Err(AppError::BadRequest(
                "Each message `uidvalidity` must be >= 1.".to_string(),
            ));
        }
        let key = (folder.clone(), item.uid);
        if let Some(&prev_uv) = seen_pair.get(&key) {
            if prev_uv != item.uidvalidity {
                return Err(AppError::BadRequest(format!(
                    "Conflicting `uidvalidity` for folder {folder:?} UID {}.",
                    item.uid
                )));
            }
            continue;
        }
        seen_pair.insert(key, item.uidvalidity);
        messages.push(ImportThreadMessageRef {
            folder,
            uid: item.uid,
            uidvalidity: item.uidvalidity,
        });
    }

    let space = match payload.space.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_email_import_space(raw)?),
        _ => None,
    };
    let title = match payload.title.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.chars().any(char::is_control) {
                return Err(AppError::BadRequest(
                    "Invalid `title`: control characters are not allowed.".to_string(),
                ));
            } else if trimmed.chars().count() > MAX_EMAIL_IMPORT_TITLE_CHARS {
                return Err(AppError::BadRequest(format!(
                    "`title` exceeds maximum length of {MAX_EMAIL_IMPORT_TITLE_CHARS} characters."
                )));
            } else {
                Some(trimmed.to_string())
            }
        }
        None => None,
    };
    let tags = normalize_email_import_tags(&payload.tags)?;

    let raw_rel = payload
        .link_relation
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_note = payload
        .link_note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (link_relation, link_note) = if payload.link_to_id.is_some() {
        let rel = match raw_rel {
            Some(r) => Some(validate_email_import_link_relation(r)?),
            None => None,
        };
        let note = match raw_note {
            Some(n) => Some(ShortDescription::try_new(n)?.into_inner()),
            None => None,
        };
        (rel, note)
    } else {
        if raw_rel.is_some() || raw_note.is_some() {
            return Err(AppError::BadRequest(
                "`link_relation` and `link_note` are only valid when `link_to_id` is provided."
                    .to_string(),
            ));
        }
        (None, None)
    };

    let reason = match payload
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => DEFAULT_EMAIL_THREAD_IMPORT_REASON.to_string(),
        Some(r) => McpAuditReason::try_new(r)?.into_inner(),
    };

    Ok(ImportEmailThreadRequest {
        source_id,
        messages,
        space,
        title,
        tags,
        save_attachments: payload.save_attachments,
        link_to_id: payload.link_to_id,
        link_relation,
        link_note,
        reason,
    })
}

fn parse_paperless_import_payload(
    source_id: Uuid,
    payload: &PaperlessImportPayload,
) -> Result<ImportPaperlessRequest, AppError> {
    validate_paperless_doc_id(payload.doc_id)?;
    let space = match payload.space.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_email_import_space(raw)?),
        _ => None,
    };
    let title = match payload.title.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.chars().any(char::is_control) {
                return Err(AppError::BadRequest(
                    "Invalid `title`: control characters are not allowed.".to_string(),
                ));
            } else if trimmed.chars().count() > MAX_EMAIL_IMPORT_TITLE_CHARS {
                return Err(AppError::BadRequest(format!(
                    "`title` exceeds maximum length of {MAX_EMAIL_IMPORT_TITLE_CHARS} characters."
                )));
            } else {
                Some(trimmed.to_string())
            }
        }
        None => None,
    };
    let tags = normalize_email_import_tags(&payload.tags)?;

    let raw_rel = payload
        .link_relation
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_note = payload
        .link_note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (link_relation, link_note) = if payload.link_to_id.is_some() {
        let rel = match raw_rel {
            Some(r) => Some(validate_email_import_link_relation(r)?),
            None => None,
        };
        let note = match raw_note {
            Some(n) => Some(ShortDescription::try_new(n)?.into_inner()),
            None => None,
        };
        (rel, note)
    } else {
        if raw_rel.is_some() || raw_note.is_some() {
            return Err(AppError::BadRequest(
                "`link_relation` and `link_note` are only valid when `link_to_id` is provided."
                    .to_string(),
            ));
        }
        (None, None)
    };

    let reason = match payload
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => "Selective Paperless import via web console".to_string(),
        Some(r) => McpAuditReason::try_new(r)?.into_inner(),
    };

    Ok(ImportPaperlessRequest {
        source_id,
        doc_id: payload.doc_id,
        space,
        title,
        tags,
        save_pdf: payload.save_pdf,
        link_to_id: payload.link_to_id,
        link_relation,
        link_note,
        reason,
    })
}

fn email_api_error_response(err: AppError) -> Response {
    match err {
        AppError::ServiceUnavailable(msg)
            if msg.starts_with("IMAP ") || msg.starts_with("Paperless") =>
        {
            tracing::warn!(error = %msg, "upstream connector request failed");
            api_error(StatusCode::BAD_GATEWAY, msg)
        }
        other => app_error_response(other),
    }
}

// ============================================================================
// Payload parsing & validation
// ============================================================================

enum ParsedSourceCredentials {
    Imap(ImapCredentials),
    Paperless(PaperlessCredentials),
}

struct ParsedSourcePayload {
    name: String,
    config: SourceConfig,
    credentials: Option<ParsedSourceCredentials>,
    enabled: bool,
}

fn parse_source_payload(
    payload: &SourcePayload,
    config: &Config,
    require_secret: bool,
    default_sync_mode: SyncMode,
) -> Result<ParsedSourcePayload, AppError> {
    let name = validate_source_name(&payload.name)?;
    let kind = match payload.kind.as_deref() {
        Some(raw) => SourceKind::parse_user_input(raw)?,
        None => SourceKind::Imap,
    };

    let sync_mode = match payload.sync_mode.as_deref() {
        Some(raw) => SyncMode::parse(raw)?,
        None => default_sync_mode,
    };

    match kind {
        SourceKind::Imap => {
            let tls_mode = ImapTlsMode::parse(&payload.tls_mode)?;
            let sender_rules = parse_sender_rules_lines(&payload.sender_rules_text)?;

            let max_initial_messages = payload
                .max_initial_messages
                .unwrap_or(config.sources.max_initial_messages);
            let poll_interval_secs = payload
                .poll_interval_secs
                .unwrap_or(config.sources.default_poll_interval_secs);

            let mut cfg = ImapSourceConfig {
                host: payload.host.clone(),
                port: payload.port,
                tls_mode,
                folders: payload.folders.clone(),
                default_tags: payload.default_tags.clone(),
                sender_rules,
                only_matching_rules: payload.only_matching_rules,
                save_attachments: payload.save_attachments,
                max_initial_messages,
                poll_interval_secs,
                sync_mode,
            };
            cfg.validate_and_normalize(config.sources.max_initial_messages)?;

            let creds = if !payload.password.is_empty() || require_secret {
                let c = ImapCredentials {
                    username: payload.username.trim().to_string(),
                    password: payload.password.clone(),
                };
                c.validate()
                    .map_err(|e| AppError::BadRequest(e.to_string()))?;
                Some(ParsedSourceCredentials::Imap(c))
            } else {
                None
            };

            Ok(ParsedSourcePayload {
                name,
                config: SourceConfig::Imap(cfg),
                credentials: creds,
                enabled: payload.enabled,
            })
        }
        SourceKind::Paperless => {
            let mut cfg = PaperlessSourceConfig {
                base_url: payload.base_url.clone(),
                default_tags: payload.default_tags.clone(),
                include_tags: payload.include_tags.clone(),
                save_pdf: payload.save_pdf,
                sync_mode,
            };
            cfg.validate_and_normalize()?;

            let creds = if !payload.api_token.trim().is_empty() || require_secret {
                let c = PaperlessCredentials {
                    api_token: payload.api_token.trim().to_string(),
                };
                c.validate()
                    .map_err(|e| AppError::BadRequest(e.to_string()))?;
                Some(ParsedSourceCredentials::Paperless(c))
            } else {
                None
            };

            Ok(ParsedSourcePayload {
                name,
                config: SourceConfig::Paperless(cfg),
                credentials: creds,
                enabled: payload.enabled,
            })
        }
    }
}

// ============================================================================
// Response helpers
// ============================================================================

pub(crate) fn api_json<T: Serialize>(status: StatusCode, body: &T) -> Response {
    let mut resp = (status, Json(body)).into_response();
    let headers = resp.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

pub(crate) fn api_error(status: StatusCode, message: impl Into<String>) -> Response {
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

pub(crate) fn api_error_with_code(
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
/// JSON error envelope (`408 Request Timeout`). Note that `post_api_content_item_file_upload`
/// spawns its PostgreSQL commit together with the `.maintenance.lock` shared write guard onto
/// an independent task so timeout-driven cancellation mid-`COMMIT` cannot release the write
/// lock while the database commit outcome is unresolved.
pub(crate) async fn single_shot_timeout_middleware(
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
        McpErrorCode::ItemArchived => "item_archived",
        McpErrorCode::ExternalKeyConflict => "external_key_conflict",
        McpErrorCode::SecretShareConfirmationRequired => "secret_share_confirmation_required",
        McpErrorCode::InvalidInput => "invalid_input",
        McpErrorCode::QueryTimeout => "query_timeout",
        McpErrorCode::LockTimeout => "lock_timeout",
        McpErrorCode::InternalError => "internal_error",
    }
}

pub(crate) fn app_error_response(err: AppError) -> Response {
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
    let mut resp = StatusCode::FOUND.into_response();
    if let Ok(val) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(header::LOCATION, val);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

fn redirect_see_other(location: &str) -> Response {
    let mut resp = StatusCode::SEE_OTHER.into_response();
    if let Ok(val) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(header::LOCATION, val);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

fn redirect_with_err(err: &str) -> Response {
    let encoded = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("err", err)
        .finish();
    redirect_see_other(&format!("/?{encoded}"))
}

#[cfg(test)]
pub(crate) fn assert_no_store_headers(headers: &HeaderMap) {
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        headers
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers
            .get(header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;
    use chrono::Utc;
    use lifecontext_core::config::{DbRole, RuntimeSecrets};
    use secrecy::SecretString;

    use super::*;

    fn test_config() -> anyhow::Result<Config> {
        let toml = r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
internal_url = "http://127.0.0.1:8085"
client_id = "lifecontext-console"
registration = "group"
allowed_groups = ["lifecontext"]

[files]
blob_dir = "/tmp/lifecontext-routes-test-blobs"

[sources]
enabled = true
"#;
        let mut secrets =
            RuntimeSecrets::empty_for_db_url("postgres://lifecontext_mcp:pw@127.0.0.1/context");
        secrets.sources_key = Some(SecretString::from("0123456789abcdef".repeat(4)));
        Config::from_toml_and_secrets(toml, secrets)
    }

    fn sample_payload() -> SourcePayload {
        SourcePayload {
            kind: None,
            name: "Alice Private Inbox".to_string(),
            host: "IMAP.GMAIL.COM".to_string(),
            port: 993,
            tls_mode: "implicit".to_string(),
            username: "alice@gmail.com".to_string(),
            password: "super-secret-password".to_string(),
            folders: vec!["INBOX".to_string(), "receipts".to_string()],
            default_tags: vec!["email".to_string(), "personal".to_string()],
            sender_rules_text: "school-portal.example=school\n@school.edu|trip=kids,trip"
                .to_string(),
            only_matching_rules: false,
            save_attachments: true,
            max_initial_messages: Some(25),
            poll_interval_secs: Some(600),
            sync_mode: None,
            enabled: true,
            base_url: String::new(),
            api_token: String::new(),
            include_tags: Vec::new(),
            save_pdf: false,
        }
    }

    #[test]
    fn source_payload_debug_redacts_password_and_api_token() {
        let mut payload = sample_payload();
        payload.api_token = "plx-super-secret-token".to_string();
        let dbg = format!("{payload:?}");
        assert!(!dbg.contains("super-secret-password"));
        assert!(!dbg.contains("plx-super-secret-token"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains("Alice Private Inbox"));
    }

    #[test]
    fn parse_source_payload_validates_fields_and_password_requirement() -> anyhow::Result<()> {
        let cfg = test_config()?;

        // Valid create payload (omitted sync_mode uses supplied default, e.g. SyncMode::Manual)
        let payload = sample_payload();
        let parsed = parse_source_payload(&payload, &cfg, true, SyncMode::Manual)?;
        assert_eq!(parsed.name, "Alice Private Inbox");
        let parsed_cfg = parsed.config.as_imap().context("expected IMAP config")?;
        assert_eq!(parsed_cfg.host, "imap.gmail.com");
        assert_eq!(parsed_cfg.port, 993);
        assert_eq!(parsed_cfg.tls_mode, ImapTlsMode::Implicit);
        assert_eq!(parsed_cfg.folders, vec!["INBOX", "receipts"]);
        assert_eq!(parsed_cfg.sender_rules.len(), 2);
        assert_eq!(parsed_cfg.max_initial_messages, 25);
        assert_eq!(parsed_cfg.poll_interval_secs, 600);
        assert_eq!(parsed_cfg.sync_mode, SyncMode::Manual);
        assert!(parsed_cfg.save_attachments);
        assert!(!parsed_cfg.only_matching_rules);
        assert!(parsed.enabled);
        let Some(ParsedSourceCredentials::Imap(creds)) = parsed.credentials else {
            anyhow::bail!("expected IMAP credentials");
        };
        assert_eq!(creds.username, "alice@gmail.com");
        assert_eq!(creds.password, "super-secret-password");

        // Explicit sync_mode overrides default; invalid value is rejected
        let mut auto_payload = sample_payload();
        auto_payload.sync_mode = Some("auto".to_string());
        let auto_parsed = parse_source_payload(&auto_payload, &cfg, true, SyncMode::Manual)?;
        assert_eq!(auto_parsed.config.sync_mode(), SyncMode::Auto);

        let mut bad_mode = sample_payload();
        bad_mode.sync_mode = Some("realtime".to_string());
        assert!(parse_source_payload(&bad_mode, &cfg, true, SyncMode::Manual).is_err());

        // Blank password rejected on create (require_secret = true), allowed on edit (require_secret = false)
        let mut blank_pw = sample_payload();
        blank_pw.password.clear();
        assert!(parse_source_payload(&blank_pw, &cfg, true, SyncMode::Manual).is_err());
        let edit_parsed = parse_source_payload(&blank_pw, &cfg, false, SyncMode::Manual)?;
        assert!(edit_parsed.credentials.is_none());

        // Port 0 rejected
        let mut bad_port = sample_payload();
        bad_port.port = 0;
        assert!(parse_source_payload(&bad_port, &cfg, true, SyncMode::Manual).is_err());

        // Invalid TLS mode rejected
        let mut bad_tls = sample_payload();
        bad_tls.tls_mode = "plaintext".to_string();
        assert!(parse_source_payload(&bad_tls, &cfg, true, SyncMode::Manual).is_err());

        // Paperless payload create/edit validation
        let pl_json = serde_json::json!({
            "kind": "paperless",
            "name": "Home Paperless",
            "base_url": "https://paperless.example.com/",
            "api_token": "tok-12345",
            "default_tags": ["Taxes"],
            "include_tags": ["Important"],
            "save_pdf": true
        });
        let pl_payload: SourcePayload = serde_json::from_value(pl_json)?;
        let pl_parsed = parse_source_payload(&pl_payload, &cfg, true, SyncMode::Manual)?;
        let pl_cfg = pl_parsed
            .config
            .as_paperless()
            .context("expected Paperless config")?;
        assert_eq!(pl_cfg.base_url, "https://paperless.example.com");
        assert_eq!(pl_cfg.default_tags, vec!["paperless", "taxes"]);
        assert_eq!(pl_cfg.include_tags, vec!["important"]);
        assert!(pl_cfg.save_pdf);
        let Some(ParsedSourceCredentials::Paperless(pl_creds)) = pl_parsed.credentials else {
            anyhow::bail!("expected Paperless credentials");
        };
        assert_eq!(pl_creds.api_token, "tok-12345");

        let mut pl_no_tok = pl_payload;
        pl_no_tok.api_token.clear();
        assert!(parse_source_payload(&pl_no_tok, &cfg, true, SyncMode::Manual).is_err());
        let pl_edit = parse_source_payload(&pl_no_tok, &cfg, false, SyncMode::Manual)?;
        assert!(pl_edit.credentials.is_none());
        Ok(())
    }

    #[rstest::rstest]
    #[case::identical("imap.gmail.com", 993, ImapTlsMode::Implicit, false)]
    #[case::host_changed("evil.example", 993, ImapTlsMode::Implicit, true)]
    #[case::port_changed("imap.gmail.com", 1993, ImapTlsMode::Implicit, true)]
    #[case::tls_mode_changed("imap.gmail.com", 993, ImapTlsMode::StartTls, true)]
    fn connection_endpoint_changed_cases(
        #[case] next_host: &str,
        #[case] next_port: u16,
        #[case] next_tls: ImapTlsMode,
        #[case] expected: bool,
    ) {
        let base = ImapSourceConfig {
            host: "imap.gmail.com".to_string(),
            port: 993,
            tls_mode: ImapTlsMode::Implicit,
            folders: vec!["INBOX".to_string()],
            default_tags: vec!["email".to_string()],
            sender_rules: vec![],
            only_matching_rules: false,
            save_attachments: true,
            max_initial_messages: 50,
            poll_interval_secs: 300,
            sync_mode: SyncMode::Auto,
        };
        let mut next = base.clone();
        next.host = next_host.to_string();
        next.port = next_port;
        next.tls_mode = next_tls;
        next.folders.push("Archive".to_string());
        next.poll_interval_secs = 600;
        assert_eq!(base.endpoint_changed(&next), expected);
    }

    #[rstest::rstest]
    #[case::exact_match("token-abc-123", true)]
    #[case::rejects_empty("", false)]
    #[case::rejects_last_char_diff("token-abc-124", false)]
    #[case::rejects_short("short", false)]
    fn verify_csrf_cases(#[case] candidate: &str, #[case] expected: bool) -> anyhow::Result<()> {
        let now = Utc::now();
        let session = WebSessionUser {
            session_id: Uuid::now_v7(),
            user_id: UserId::from_non_nil(Uuid::now_v7())?,
            db_role: DbRole::parse("alice")?,
            display_name: "Alice".to_string(),
            provider_id: Some("rauthy".to_string()),
            oidc_issuer: "https://id.ts.example.com/auth/v1".to_string(),
            subject: "sub-alice".to_string(),
            csrf_token: "token-abc-123".to_string(),
            authenticated_at: now,
            eligibility_checked_at: now,
            last_seen_at: now,
            idle_expires_at: now + chrono::Duration::days(7),
            absolute_expires_at: now + chrono::Duration::days(30),
        };
        assert_eq!(verify_csrf(&session, candidate), expected);
        Ok(())
    }

    #[tokio::test]
    async fn require_fresh_auth_returns_403_reauth_json_when_stale() -> anyhow::Result<()> {
        use axum::body::to_bytes;
        use sqlx::postgres::PgPoolOptions;

        lifecontext_sources::imap::install_default_crypto_provider();
        let cfg = Arc::new(test_config()?);
        let lazy_pool =
            PgPoolOptions::new().connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1/context")?;
        let pools = DbPools::from_pools(lazy_pool.clone(), lazy_pool, 5_000, 30_000);
        let oauth = Arc::new(OAuthState::new(cfg.clone(), pools.clone())?);
        let sem = Arc::new(Semaphore::new(4));
        let state = SourcesState {
            config: cfg.clone(),
            pools: pools.clone(),
            oauth,
            sync: None,
            drafts: None,
            blobs: Arc::new(NoopBlobStore),
            transfer_semaphore: sem.clone(),
            multipart: Arc::new(MultipartUploadService::new(cfg, pools, None, sem)),
        };

        let now = Utc::now();
        let fresh_session = WebSessionUser {
            session_id: Uuid::now_v7(),
            user_id: UserId::from_non_nil(Uuid::now_v7())?,
            db_role: DbRole::parse("alice")?,
            display_name: "Alice".to_string(),
            provider_id: Some("rauthy".to_string()),
            oidc_issuer: "https://id.ts.example.com/auth/v1".to_string(),
            subject: "sub-alice".to_string(),
            csrf_token: "tok".to_string(),
            authenticated_at: now,
            eligibility_checked_at: now,
            last_seen_at: now,
            idle_expires_at: now + chrono::Duration::days(7),
            absolute_expires_at: now + chrono::Duration::days(30),
        };
        assert!(require_fresh_auth(&state, &fresh_session).is_ok());

        let mut stale_session = fresh_session;
        stale_session.authenticated_at = now - chrono::Duration::hours(2);
        let Err(resp) = require_fresh_auth(&state, &stale_session) else {
            anyhow::bail!("expected 403 fresh_auth_required");
        };
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = to_bytes(resp.into_body(), 4096).await?;
        let json: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(json["error"]["code"], "fresh_auth_required");
        assert_eq!(
            json["error"]["reauth_url"],
            "/login?provider=rauthy&fresh=1"
        );
        assert!(parse_fresh_flag(Some("1")));
        assert!(parse_fresh_flag(Some("true")));
        assert!(!parse_fresh_flag(Some("0")));
        assert!(!parse_fresh_flag(None));
        Ok(())
    }

    #[test]
    fn embedded_svelte_ui_assets_are_non_empty_and_strict_csp_compliant() {
        assert!(UI_INDEX_HTML.contains("/assets/app.js"));
        assert!(UI_INDEX_HTML.contains("/assets/app.css"));
        assert!(!UI_INDEX_HTML.contains("<style"));
        assert!(!UI_CSP.contains("unsafe-inline"));
        assert!(UI_CSP.contains("frame-src 'self'"));
        assert!(!UI_CSP.contains("blob:"));
        assert!(!UI_CSP.contains("data:"));
        assert!(!UI_APP_JS.is_empty());
        assert!(!UI_APP_CSS.is_empty());
    }

    #[test]
    fn source_view_serializes_expected_fields_without_credentials() -> anyhow::Result<()> {
        let owner_user_id = UserId::from_non_nil(Uuid::now_v7())?;
        let src = SourceRecord {
            id: Uuid::now_v7(),
            owner_user_id,
            aad_owner: owner_user_id.to_string(),
            kind: SourceKind::Imap,
            name: "Personal Gmail".to_string(),
            config: SourceConfig::Imap(ImapSourceConfig {
                host: "imap.gmail.com".to_string(),
                port: 993,
                tls_mode: ImapTlsMode::Implicit,
                folders: vec!["INBOX".to_string()],
                default_tags: vec!["email".to_string(), "personal".to_string()],
                sender_rules: parse_sender_rules_lines("school-portal.example=school")?,
                only_matching_rules: false,
                save_attachments: true,
                max_initial_messages: 50,
                poll_interval_secs: 300,
                sync_mode: SyncMode::Manual,
            }),
            credentials_enc: b"ciphertext".to_vec(),
            credentials_nonce: b"123456789012".to_vec(),
            key_version: lifecontext_sources::crypto::CredentialKeyVersion::V1Legacy,
            enabled: true,
            last_sync_at: Some(Utc::now()),
            last_success_at: Some(Utc::now()),
            next_sync_at: Some(Utc::now()),
            last_sync_count: 3,
            consecutive_errors: 0,
            last_error: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let view = SourceView::from_record(&src, "alice@gmail.com".to_string());
        let json = serde_json::to_value(&view)?;
        assert_eq!(json["name"], "Personal Gmail");
        assert_eq!(json["host"], "imap.gmail.com");
        assert_eq!(json["port"], 993);
        assert_eq!(json["tls_mode"], "implicit");
        assert_eq!(json["username"], "alice@gmail.com");
        assert_eq!(json["folders"], serde_json::json!(["INBOX"]));
        assert_eq!(
            json["default_tags"],
            serde_json::json!(["email", "personal"])
        );
        assert_eq!(json["sender_rules_text"], "school-portal.example=school");
        assert_eq!(json["only_matching_rules"], false);
        assert_eq!(json["save_attachments"], true);
        assert_eq!(json["max_initial_messages"], 50);
        assert_eq!(json["poll_interval_secs"], 300);
        assert_eq!(json["sync_mode"], "manual");
        assert_eq!(json["enabled"], true);
        assert_eq!(json["last_sync_count"], 3);
        assert_eq!(json["consecutive_errors"], 0);
        assert!(
            json["last_sync_at"]
                .as_str()
                .context("last_sync_at should be string")?
                .ends_with('Z')
        );
        assert!(
            json["last_success_at"]
                .as_str()
                .context("last_success_at should be string")?
                .ends_with('Z')
        );
        assert!(
            json["next_sync_at"]
                .as_str()
                .context("next_sync_at should be string")?
                .ends_with('Z')
        );
        assert!(json.get("password").is_none());
        assert!(json.get("credentials_enc").is_none());
        Ok(())
    }

    #[test]
    fn email_search_payload_debug_redacts_query_from_subject() {
        let payload = EmailSearchPayload {
            folder: Some("INBOX".to_string()),
            query: Some("secret passport number".to_string()),
            from: Some("private-bank@example.com".to_string()),
            subject: Some("Confidential statement".to_string()),
            since: Some("2026-01-01".to_string()),
            before: Some("2026-12-31".to_string()),
            unseen_only: true,
            limit: Some(10),
        };
        let dbg = format!("{payload:?}");
        assert!(!dbg.contains("secret passport number"));
        assert!(!dbg.contains("private-bank@example.com"));
        assert!(!dbg.contains("Confidential statement"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains("INBOX"));
    }

    #[test]
    fn parse_email_search_payload_validates_clamps_and_rejects_bad_inputs() -> anyhow::Result<()> {
        // Defaults when empty JSON object is sent
        let empty: EmailSearchPayload = serde_json::from_str("{}")?;
        let req = parse_email_search_payload(&empty)?;
        assert_eq!(req.folder, "");
        assert!(req.query.is_none());
        assert!(req.from.is_none());
        assert!(req.subject.is_none());
        assert!(req.since.is_none());
        assert!(req.before.is_none());
        assert!(!req.unseen_only);
        assert_eq!(req.limit, 20);

        // Explicit valid values + limit clamping (0 -> 1, 999 -> 50)
        let clamped_low: EmailSearchPayload = serde_json::from_str(
            r#"{"folder":"  Receipts  ","query":"  airline ","from":"  ita@example.com ","subject":"  Flight ","since":"2026-05-01","before":"2026-06-01","unseen_only":true,"limit":0}"#,
        )?;
        let req_low = parse_email_search_payload(&clamped_low)?;
        assert_eq!(req_low.folder, "Receipts");
        assert_eq!(req_low.query.as_deref(), Some("airline"));
        assert_eq!(req_low.from.as_deref(), Some("ita@example.com"));
        assert_eq!(req_low.subject.as_deref(), Some("Flight"));
        assert_eq!(req_low.since, NaiveDate::from_ymd_opt(2026, 5, 1));
        assert_eq!(req_low.before, NaiveDate::from_ymd_opt(2026, 6, 1));
        assert!(req_low.unseen_only);
        assert_eq!(req_low.limit, 1);

        let clamped_high: EmailSearchPayload =
            serde_json::from_str(r#"{"limit":999,"unseen_only":null}"#)?;
        let req_high = parse_email_search_payload(&clamped_high)?;
        assert_eq!(req_high.limit, 50);
        assert!(!req_high.unseen_only);

        // Overlong query / from / subject (> 200 chars) -> 400
        let long_term = "a".repeat(201);
        for field in ["query", "from", "subject"] {
            let mut p = EmailSearchPayload::default();
            match field {
                "query" => p.query = Some(long_term.clone()),
                "from" => p.from = Some(long_term.clone()),
                "subject" => p.subject = Some(long_term.clone()),
                _ => unreachable!(),
            }
            let Err(err) = parse_email_search_payload(&p) else {
                anyhow::bail!("expected 400 for overlong {field}");
            };
            assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        }

        // Control chars in query/folder -> 400
        let crlf_query = EmailSearchPayload {
            query: Some("ok\r\nLOGOUT".to_string()),
            ..Default::default()
        };
        let Err(err) = parse_email_search_payload(&crlf_query) else {
            anyhow::bail!("expected 400 for CRLF query");
        };
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

        let crlf_folder = EmailSearchPayload {
            folder: Some("INBOX\nEXAMINE".to_string()),
            ..Default::default()
        };
        let Err(err) = parse_email_search_payload(&crlf_folder) else {
            anyhow::bail!("expected 400 for CRLF folder");
        };
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

        // Invalid date strings & inverted date range -> 400
        for bad_date in ["2026/01/01", "not-a-date", "2026-02-30"] {
            let p = EmailSearchPayload {
                since: Some(bad_date.to_string()),
                ..Default::default()
            };
            let Err(err) = parse_email_search_payload(&p) else {
                anyhow::bail!("expected 400 for invalid date {bad_date}");
            };
            assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        }

        let inverted = EmailSearchPayload {
            since: Some("2026-06-01".to_string()),
            before: Some("2026-06-01".to_string()),
            ..Default::default()
        };
        let Err(err) = parse_email_search_payload(&inverted) else {
            anyhow::bail!("expected 400 for inverted date range");
        };
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

        // Unknown JSON field rejected
        assert!(serde_json::from_str::<EmailSearchPayload>(r#"{"bogus":1}"#).is_err());
        Ok(())
    }

    #[test]
    fn email_feed_and_triage_payloads_validate_redact_and_reject_unknown_fields()
    -> anyhow::Result<()> {
        // Custom Debug redacts `query`
        let feed_dbg = format!(
            "{:?}",
            EmailFeedPayload {
                source_id: None,
                kind: None,
                folder: Some("INBOX".to_string()),
                query: Some("super-secret-tax-id".to_string()),
                before: Some("2026-12-10".to_string()),
                limit: Some(25),
                refresh: true,
            }
        );
        assert!(!feed_dbg.contains("super-secret-tax-id"));
        assert!(feed_dbg.contains("[REDACTED]"));
        assert!(feed_dbg.contains("INBOX"));

        // Empty object defaults: limit = 30, refresh = false
        let empty: EmailFeedPayload = serde_json::from_str("{}")?;
        let parsed = parse_email_feed_payload(&empty)?;
        assert!(parsed.source_id.is_none());
        assert!(parsed.folder.is_none());
        assert!(parsed.query.is_none());
        assert!(parsed.before.is_none());
        assert_eq!(parsed.limit, 30);
        assert!(!parsed.refresh);

        // Limit clamps to 1..=100; null refresh defaults to false
        let low: EmailFeedPayload = serde_json::from_str(r#"{"limit":0,"refresh":null}"#)?;
        assert_eq!(parse_email_feed_payload(&low)?.limit, 1);
        let high: EmailFeedPayload = serde_json::from_str(r#"{"limit":500,"refresh":true}"#)?;
        let parsed_high = parse_email_feed_payload(&high)?;
        assert_eq!(parsed_high.limit, 100);
        assert!(parsed_high.refresh);

        // Reject > 200 char query, control chars, invalid before date, unknown fields
        let overlong = EmailFeedPayload {
            query: Some("x".repeat(201)),
            ..Default::default()
        };
        assert!(matches!(
            parse_email_feed_payload(&overlong),
            Err(err) if err.status_code() == StatusCode::BAD_REQUEST
        ));

        let bad_date = EmailFeedPayload {
            before: Some("2026-13-40".to_string()),
            ..Default::default()
        };
        assert!(matches!(
            parse_email_feed_payload(&bad_date),
            Err(err) if err.status_code() == StatusCode::BAD_REQUEST
        ));

        let crlf_folder = EmailFeedPayload {
            folder: Some("INBOX\r\nNOOP".to_string()),
            ..Default::default()
        };
        assert!(matches!(
            parse_email_feed_payload(&crlf_folder),
            Err(err) if err.status_code() == StatusCode::BAD_REQUEST
        ));

        assert!(serde_json::from_str::<EmailFeedPayload>(r#"{"extra":1}"#).is_err());
        assert!(
            serde_json::from_str::<EmailTriagePayload>(r#"{"external_key":"k","extra":1}"#)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn parse_email_preview_payload_validates_and_clamps() -> anyhow::Result<()> {
        let p = EmailPreviewPayload {
            folder: "  INBOX  ".to_string(),
            uid: 42,
            uidvalidity: 9001,
            max_body_chars: None,
        };
        let (folder, uid, uv, max_chars) = parse_email_preview_payload(&p)?;
        assert_eq!(folder, "INBOX");
        assert_eq!(uid, 42);
        assert_eq!(uv, 9001);
        assert_eq!(max_chars, 20_000);

        // Clamps below 100 and above 50_000
        let low = EmailPreviewPayload {
            folder: "INBOX".to_string(),
            uid: 1,
            uidvalidity: 1,
            max_body_chars: Some(10),
        };
        assert_eq!(parse_email_preview_payload(&low)?.3, 100);

        let high = EmailPreviewPayload {
            folder: "INBOX".to_string(),
            uid: 1,
            uidvalidity: 1,
            max_body_chars: Some(999_999),
        };
        assert_eq!(parse_email_preview_payload(&high)?.3, 50_000);

        // Empty folder, uid == 0, uidvalidity == 0 -> 400
        let empty_folder = EmailPreviewPayload {
            folder: "   ".to_string(),
            uid: 1,
            uidvalidity: 1,
            max_body_chars: None,
        };
        let Err(err) = parse_email_preview_payload(&empty_folder) else {
            anyhow::bail!("expected 400 for empty folder");
        };
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

        let zero_uid = EmailPreviewPayload {
            folder: "INBOX".to_string(),
            uid: 0,
            uidvalidity: 1,
            max_body_chars: None,
        };
        let Err(err) = parse_email_preview_payload(&zero_uid) else {
            anyhow::bail!("expected 400 for zero uid");
        };
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

        let zero_uv = EmailPreviewPayload {
            folder: "INBOX".to_string(),
            uid: 1,
            uidvalidity: 0,
            max_body_chars: None,
        };
        let Err(err) = parse_email_preview_payload(&zero_uv) else {
            anyhow::bail!("expected 400 for zero uidvalidity");
        };
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    #[test]
    fn parse_email_import_payload_validates_defaults_tags_and_links() -> anyhow::Result<()> {
        let source_id = Uuid::now_v7();
        let target_id = Uuid::now_v7();

        let minimal: EmailImportPayload =
            serde_json::from_str(r#"{"folder":"INBOX","uid":7,"uidvalidity":123,"tags":null}"#)?;
        let req = parse_email_import_payload(source_id, &minimal)?;
        assert_eq!(req.source_id, source_id);
        assert_eq!(req.folder, "INBOX");
        assert_eq!(req.uid, 7);
        assert_eq!(req.uidvalidity, 123);
        assert!(req.space.is_none());
        assert!(req.title.is_none());
        assert!(req.tags.is_empty());
        assert!(req.save_attachments.is_none());
        assert!(req.attachment_indices.is_none());
        assert!(req.link_to_id.is_none());
        assert_eq!(req.reason, "Selective email import via web console");

        // Full payload with tag normalization, selective attachment_indices dedup, & link
        let full = EmailImportPayload {
            folder: "Receipts".to_string(),
            uid: 8,
            uidvalidity: 456,
            space: Some("  Family ".to_string()),
            title: Some("  Flight Confirmation ".to_string()),
            tags: vec![
                " Travel ".to_string(),
                "italy".to_string(),
                "travel".to_string(),
                "   ".to_string(),
            ],
            save_attachments: Some(false),
            attachment_indices: Some(vec![2, 0, 2, 1]),
            link_to_id: Some(target_id),
            link_relation: Some("Evidence_For".to_string()),
            link_note: Some("  Ticket PDF ".to_string()),
            reason: Some("  Import flight ticket ".to_string()),
        };
        let req_full = parse_email_import_payload(source_id, &full)?;
        assert_eq!(req_full.space.as_deref(), Some("family"));
        assert_eq!(req_full.title.as_deref(), Some("Flight Confirmation"));
        assert_eq!(req_full.tags, vec!["italy", "travel"]);
        assert_eq!(req_full.save_attachments, Some(false));
        assert_eq!(req_full.attachment_indices, Some(vec![0, 1, 2]));
        assert_eq!(req_full.link_to_id, Some(target_id));
        assert_eq!(req_full.link_relation.as_deref(), Some("evidence_for"));
        assert_eq!(req_full.link_note.as_deref(), Some("Ticket PDF"));
        assert_eq!(req_full.reason, "Import flight ticket");

        // Reject link_relation/link_note when link_to_id is absent
        let orphan_link = EmailImportPayload {
            folder: "INBOX".to_string(),
            uid: 1,
            uidvalidity: 1,
            space: None,
            title: None,
            tags: vec![],
            save_attachments: None,
            attachment_indices: None,
            link_to_id: None,
            link_relation: Some("evidence_for".to_string()),
            link_note: None,
            reason: None,
        };
        let Err(err) = parse_email_import_payload(source_id, &orphan_link) else {
            anyhow::bail!("expected 400 for orphan link_relation");
        };
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

        // Reject invalid space, invalid link_relation, zero uid/uidvalidity, overlong reason
        let bad_space = EmailImportPayload {
            folder: "INBOX".to_string(),
            uid: 1,
            uidvalidity: 1,
            space: Some("bad space!".to_string()),
            title: None,
            tags: vec![],
            save_attachments: None,
            attachment_indices: None,
            link_to_id: None,
            link_relation: None,
            link_note: None,
            reason: None,
        };
        let Err(err) = parse_email_import_payload(source_id, &bad_space) else {
            anyhow::bail!("expected 400 for invalid space");
        };
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

        let bad_rel = EmailImportPayload {
            folder: "INBOX".to_string(),
            uid: 1,
            uidvalidity: 1,
            space: None,
            title: None,
            tags: vec![],
            save_attachments: None,
            attachment_indices: None,
            link_to_id: Some(target_id),
            link_relation: Some("bad-dash".to_string()),
            link_note: None,
            reason: None,
        };
        let Err(err) = parse_email_import_payload(source_id, &bad_rel) else {
            anyhow::bail!("expected 400 for invalid link_relation");
        };
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

        let long_reason = EmailImportPayload {
            folder: "INBOX".to_string(),
            uid: 1,
            uidvalidity: 1,
            space: None,
            title: None,
            tags: vec![],
            save_attachments: None,
            attachment_indices: None,
            link_to_id: None,
            link_relation: None,
            link_note: None,
            reason: Some("r".repeat(201)),
        };
        let Err(err) = parse_email_import_payload(source_id, &long_reason) else {
            anyhow::bail!("expected 400 for overlong reason");
        };
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    #[test]
    fn parse_email_import_payload_validates_attachment_indices_and_limit() -> anyhow::Result<()> {
        let source_id = Uuid::now_v7();

        // Explicit null deserializes to None (preserves save_attachments behavior)
        let null_indices: EmailImportPayload = serde_json::from_str(
            r#"{"folder":"INBOX","uid":7,"uidvalidity":123,"attachment_indices":null}"#,
        )?;
        let req_null = parse_email_import_payload(source_id, &null_indices)?;
        assert!(req_null.attachment_indices.is_none());

        // Explicit empty array deserializes to Some(vec![])
        let empty_indices: EmailImportPayload = serde_json::from_str(
            r#"{"folder":"INBOX","uid":7,"uidvalidity":123,"attachment_indices":[]}"#,
        )?;
        let req_empty = parse_email_import_payload(source_id, &empty_indices)?;
        assert_eq!(req_empty.attachment_indices, Some(vec![]));

        // Deduplicates indices in deterministic ascending order
        let dup_indices: EmailImportPayload = serde_json::from_str(
            r#"{"folder":"INBOX","uid":7,"uidvalidity":123,"attachment_indices":[3,1,3,0,1]}"#,
        )?;
        let req_dup = parse_email_import_payload(source_id, &dup_indices)?;
        assert_eq!(req_dup.attachment_indices, Some(vec![0, 1, 3]));

        // Exactly 64 entries is accepted
        let at_limit = EmailImportPayload {
            folder: "INBOX".to_string(),
            uid: 1,
            uidvalidity: 1,
            space: None,
            title: None,
            tags: vec![],
            save_attachments: None,
            attachment_indices: Some((0..64).collect()),
            link_to_id: None,
            link_relation: None,
            link_note: None,
            reason: None,
        };
        let req_limit = parse_email_import_payload(source_id, &at_limit)?;
        assert_eq!(
            req_limit.attachment_indices.as_ref().map(Vec::len),
            Some(64)
        );

        // > 64 entries is rejected with 400 Bad Request even if entries are duplicates
        let over_limit = EmailImportPayload {
            folder: "INBOX".to_string(),
            uid: 1,
            uidvalidity: 1,
            space: None,
            title: None,
            tags: vec![],
            save_attachments: None,
            attachment_indices: Some(vec![0; 65]),
            link_to_id: None,
            link_relation: None,
            link_note: None,
            reason: None,
        };
        let Err(err) = parse_email_import_payload(source_id, &over_limit) else {
            anyhow::bail!("expected 400 for > 64 attachment_indices");
        };
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    #[tokio::test]
    async fn email_api_error_response_maps_statuses_without_leaking_internals() -> anyhow::Result<()>
    {
        use axum::body::to_bytes;
        use lifecontext_core::error::McpErrorCode;

        let cases = [
            (
                AppError::BadRequest("bad input".into()),
                StatusCode::BAD_REQUEST,
                "bad input",
            ),
            (
                AppError::tool(McpErrorCode::NotFound, "Email source not found."),
                StatusCode::NOT_FOUND,
                "Email source not found.",
            ),
            (
                AppError::Conflict("Mailbox UIDVALIDITY changed".into()),
                StatusCode::CONFLICT,
                "Mailbox UIDVALIDITY changed",
            ),
            (
                AppError::tool(McpErrorCode::SpaceAccessDenied, "Space denied"),
                StatusCode::FORBIDDEN,
                "Space denied",
            ),
            (
                AppError::ServiceUnavailable("IMAP connection failed: timed out".into()),
                StatusCode::BAD_GATEWAY,
                "IMAP connection failed: timed out",
            ),
            (
                AppError::Io(std::io::Error::other("secret internal stack detail")),
                StatusCode::INTERNAL_SERVER_ERROR,
                "An internal server error occurred.",
            ),
        ];

        for (err, expected_status, expected_msg) in cases {
            let resp = email_api_error_response(err);
            assert_eq!(resp.status(), expected_status);
            let bytes = to_bytes(resp.into_body(), 4096).await?;
            let json: serde_json::Value = serde_json::from_slice(&bytes)?;
            assert_eq!(json["error"]["message"], expected_msg);
            let msg = json["error"]["message"]
                .as_str()
                .context("expected error message string")?;
            assert!(!msg.contains("secret internal stack detail"));
        }
        Ok(())
    }

    struct NoopBlobStore;

    impl BlobStore for NoopBlobStore {
        fn put(
            &self,
            _reader: std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send>>,
            _max_bytes: u64,
        ) -> lifecontext_core::types::BoxFuture<
            '_,
            Result<lifecontext_core::types::BlobPutResult, lifecontext_core::types::BlobError>,
        > {
            Box::pin(async {
                Err(lifecontext_core::types::BlobError::Io(
                    std::io::Error::other("noop"),
                ))
            })
        }

        fn open_range(
            &self,
            _blob_ref: &lifecontext_core::types::BlobRef,
            _start: u64,
            _end_inclusive: Option<u64>,
            _expected_external_size: Option<u64>,
            _expected_sha256: Option<&str>,
        ) -> lifecontext_core::types::BoxFuture<
            '_,
            Result<lifecontext_files::BlobRangeStream, lifecontext_core::types::BlobError>,
        > {
            Box::pin(async {
                Err(lifecontext_core::types::BlobError::Io(
                    std::io::Error::other("noop"),
                ))
            })
        }

        fn stat(
            &self,
            _blob_ref: &lifecontext_core::types::BlobRef,
        ) -> lifecontext_core::types::BoxFuture<
            '_,
            Result<Option<lifecontext_core::types::BlobMeta>, lifecontext_core::types::BlobError>,
        > {
            Box::pin(async { Ok(None) })
        }

        fn delete(
            &self,
            _blob_ref: &lifecontext_core::types::BlobRef,
        ) -> lifecontext_core::types::BoxFuture<'_, Result<bool, lifecontext_core::types::BlobError>>
        {
            Box::pin(async { Ok(false) })
        }
    }

    #[tokio::test]
    async fn email_routes_return_404_when_sources_disabled_and_401_when_signed_out()
    -> anyhow::Result<()> {
        use axum::body::Body;
        use lifecontext_sources::crypto::SourceCipher;
        use sqlx::postgres::PgPoolOptions;
        use tower::ServiceExt as _;

        lifecontext_sources::imap::install_default_crypto_provider();

        let cfg = Arc::new(test_config()?);
        let lazy_pool =
            PgPoolOptions::new().connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1/context")?;
        let pools = DbPools::from_pools(lazy_pool.clone(), lazy_pool, 5_000, 30_000);
        let oauth = Arc::new(OAuthState::new(cfg.clone(), pools.clone())?);
        let blobs: Arc<dyn BlobStore> = Arc::new(NoopBlobStore);

        let source_id = Uuid::now_v7();
        let paths = [
            "/api/sources/feed".to_string(),
            format!("/api/sources/{source_id}/emails/search"),
            format!("/api/sources/{source_id}/emails/preview"),
            format!("/api/sources/{source_id}/emails/import"),
            format!("/api/sources/{source_id}/emails/import-thread"),
            format!("/api/sources/{source_id}/emails/dismiss"),
            format!("/api/sources/{source_id}/emails/undismiss"),
            format!("/api/sources/{source_id}/paperless/preview"),
            format!("/api/sources/{source_id}/paperless/import"),
            format!("/api/sources/{source_id}/paperless/dismiss"),
            format!("/api/sources/{source_id}/paperless/undismiss"),
        ];

        // 1. Disabled sources -> fail-fast 404 before auth or body parsing
        let disabled_sem = Arc::new(Semaphore::new(4));
        let disabled_state = Arc::new(SourcesState {
            config: cfg.clone(),
            pools: pools.clone(),
            oauth: oauth.clone(),
            sync: None,
            drafts: None,
            blobs: blobs.clone(),
            transfer_semaphore: disabled_sem.clone(),
            multipart: Arc::new(MultipartUploadService::new(
                cfg.clone(),
                pools.clone(),
                None,
                disabled_sem,
            )),
        });
        let disabled_app = router(disabled_state);
        for path in &paths {
            let resp = disabled_app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method(axum::http::Method::POST)
                        .uri(path)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from("{}"))?,
                )
                .await?;
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "disabled sources must return 404 for {path}"
            );
        }

        // 2. Enabled sources, unauthenticated -> fail-fast 401 before body parsing
        let cipher = Arc::new(SourceCipher::new(&[0x42u8; 32])?);
        let sync = Arc::new(SourceSyncEngine::new(
            cfg.clone(),
            pools.clone(),
            blobs.clone(),
            cipher,
        ));
        let enabled_sem = Arc::new(Semaphore::new(4));
        let enabled_state = Arc::new(SourcesState {
            config: cfg.clone(),
            pools: pools.clone(),
            oauth,
            sync: Some(sync),
            drafts: Some(Arc::new(SourceDraftStore::new())),
            blobs,
            transfer_semaphore: enabled_sem.clone(),
            multipart: Arc::new(MultipartUploadService::new(cfg, pools, None, enabled_sem)),
        });
        let enabled_app = router(enabled_state);
        for path in &paths {
            let resp = enabled_app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method(axum::http::Method::POST)
                        .uri(path)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from("{}"))?,
                )
                .await?;
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "unauthenticated request must return 401 for {path}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn secret_and_space_routes_require_auth_and_error_details_serialize() -> anyhow::Result<()>
    {
        use axum::body::{Body, to_bytes};
        use sqlx::postgres::PgPoolOptions;
        use tower::ServiceExt as _;

        lifecontext_sources::imap::install_default_crypto_provider();

        let cfg = Arc::new(test_config()?);
        let lazy_pool =
            PgPoolOptions::new().connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1/context")?;
        let pools = DbPools::from_pools(lazy_pool.clone(), lazy_pool, 5_000, 30_000);
        let oauth = Arc::new(OAuthState::new(cfg.clone(), pools.clone())?);
        let blobs: Arc<dyn BlobStore> = Arc::new(NoopBlobStore);

        let sem = Arc::new(Semaphore::new(4));
        let state = Arc::new(SourcesState {
            config: cfg.clone(),
            pools: pools.clone(),
            oauth,
            sync: None,
            drafts: None,
            blobs,
            transfer_semaphore: sem.clone(),
            multipart: Arc::new(MultipartUploadService::new(cfg, pools, None, sem)),
        });
        let app = router(state);
        let item_id = Uuid::now_v7();
        let upload_id = Uuid::now_v7();

        for (method, path) in [
            (
                axum::http::Method::POST,
                format!("/api/content/items/{item_id}/files/multipart/init"),
            ),
            (
                axum::http::Method::PUT,
                format!("/api/content/items/{item_id}/files/multipart/{upload_id}/parts/1"),
            ),
            (
                axum::http::Method::GET,
                format!("/api/content/items/{item_id}/files/multipart/{upload_id}/status"),
            ),
            (
                axum::http::Method::POST,
                format!("/api/content/items/{item_id}/files/multipart/{upload_id}/complete"),
            ),
            (
                axum::http::Method::DELETE,
                format!("/api/content/items/{item_id}/files/multipart/{upload_id}"),
            ),
            (
                axum::http::Method::GET,
                format!("/api/content/items/{item_id}/secret/versions"),
            ),
            (
                axum::http::Method::PUT,
                format!("/api/content/items/{item_id}/secret"),
            ),
            (
                axum::http::Method::PUT,
                format!("/api/content/items/{item_id}/space"),
            ),
            (
                axum::http::Method::POST,
                format!("/api/content/items/{item_id}/links"),
            ),
            (
                axum::http::Method::DELETE,
                format!("/api/content/items/{item_id}/links"),
            ),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method(method.clone())
                        .uri(&path)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from("{}"))?,
                )
                .await?;
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "unauthenticated {method} {path} must return 401"
            );
        }

        // Verify `app_error_response` preserves `details` (e.g. `has_secret: true`) on 409 confirmation errors.
        let confirm_resp = app_error_response(AppError::tool_with_details(
            McpErrorCode::SecretShareConfirmationRequired,
            "Confirm sharing secret.",
            serde_json::json!({
                "item_id": item_id,
                "space": "family",
                "has_secret": true,
            }),
        ));
        assert_eq!(confirm_resp.status(), StatusCode::CONFLICT);
        assert_eq!(
            confirm_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let bytes = to_bytes(confirm_resp.into_body(), 4096).await?;
        let json: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(json["code"], "secret_share_confirmation_required");
        assert_eq!(json["error"]["code"], "secret_share_confirmation_required");
        assert_eq!(json["error"]["details"]["has_secret"], true);

        // Verify `VersionConflict` maps to 409 `version_conflict` without stray `details`.
        let conflict_resp = app_error_response(AppError::tool(
            McpErrorCode::VersionConflict,
            "Secret was modified concurrently; refresh and try again.",
        ));
        assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);
        let c_bytes = to_bytes(conflict_resp.into_body(), 4096).await?;
        let c_json: serde_json::Value = serde_json::from_slice(&c_bytes)?;
        assert_eq!(c_json["code"], "version_conflict");
        assert!(c_json["error"].get("details").is_none());

        Ok(())
    }

    #[test]
    fn paperless_source_view_feed_kind_and_import_payload_validation() -> anyhow::Result<()> {
        let src_id = Uuid::now_v7();
        let target_id = Uuid::now_v7();
        let owner_user_id = UserId::from_non_nil(Uuid::now_v7())?;
        let pl_src = SourceRecord {
            id: src_id,
            owner_user_id,
            aad_owner: owner_user_id.to_string(),
            kind: SourceKind::Paperless,
            name: "Home Paperless".to_string(),
            config: SourceConfig::Paperless(PaperlessSourceConfig {
                base_url: "https://paperless.example.com".to_string(),
                default_tags: vec!["paperless".to_string(), "docs".to_string()],
                include_tags: vec!["taxes".to_string()],
                save_pdf: true,
                sync_mode: SyncMode::Manual,
            }),
            credentials_enc: b"ciphertext".to_vec(),
            credentials_nonce: b"123456789012".to_vec(),
            key_version: lifecontext_sources::crypto::CredentialKeyVersion::V2EndpointBound,
            enabled: true,
            last_sync_at: None,
            last_success_at: None,
            next_sync_at: None,
            last_sync_count: 0,
            consecutive_errors: 0,
            last_error: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let view = SourceView::from_record(&pl_src, String::new());
        let view_json = serde_json::to_value(&view)?;
        assert_eq!(view_json["kind"], "paperless");
        assert_eq!(view_json["base_url"], "https://paperless.example.com");
        assert_eq!(view_json["include_tags"], serde_json::json!(["taxes"]));
        assert_eq!(view_json["save_pdf"], true);
        assert!(view_json.get("api_token").is_none());

        // Feed payload accepts optional `kind` ("imap", "paperless", omitted) and rejects unknown kinds
        let pl_feed: EmailFeedPayload = serde_json::from_str(r#"{"kind":"paperless","limit":15}"#)?;
        let req = parse_email_feed_payload(&pl_feed)?;
        assert_eq!(req.kind, Some(SourceKind::Paperless));
        assert_eq!(req.limit, 15);

        let bad_feed: EmailFeedPayload = serde_json::from_str(r#"{"kind":"dropbox"}"#)?;
        assert!(parse_email_feed_payload(&bad_feed).is_err());

        // Paperless import payload validation
        let imp: PaperlessImportPayload = serde_json::from_value(serde_json::json!({
            "doc_id": 418,
            "space": "family",
            "title": " 2025 Tax Return ",
            "tags": ["Taxes", "2025"],
            "save_pdf": true,
            "link_to_id": target_id,
            "link_relation": "evidence_for",
            "link_note": "Primary return"
        }))?;
        let parsed = parse_paperless_import_payload(src_id, &imp)?;
        assert_eq!(parsed.doc_id, 418);
        assert_eq!(parsed.space.as_deref(), Some("family"));
        assert_eq!(parsed.title.as_deref(), Some("2025 Tax Return"));
        assert_eq!(parsed.tags, vec!["2025", "taxes"]);
        assert_eq!(parsed.save_pdf, Some(true));
        assert_eq!(parsed.link_to_id, Some(target_id));
        assert_eq!(parsed.link_relation.as_deref(), Some("evidence_for"));

        let bad_imp: PaperlessImportPayload = serde_json::from_str(r#"{"doc_id":0}"#)?;
        assert!(parse_paperless_import_payload(src_id, &bad_imp).is_err());

        // Upstream Paperless errors map to 502 Bad Gateway
        let resp = email_api_error_response(AppError::ServiceUnavailable(
            "Paperless-ngx rejected the API token (HTTP 401).".to_string(),
        ));
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

        Ok(())
    }

    #[tokio::test]
    async fn removed_admin_and_broker_routes_return_404_and_auth_routes_require_session()
    -> anyhow::Result<()> {
        use axum::body::{Body, to_bytes};
        use sqlx::postgres::PgPoolOptions;
        use tower::ServiceExt as _;

        lifecontext_sources::imap::install_default_crypto_provider();

        let mut cfg = test_config()?;
        cfg.auth.providers[0].display_name = "Pocket ID".to_string();
        let cfg = Arc::new(cfg);
        let lazy_pool =
            PgPoolOptions::new().connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1/context")?;
        let pools = DbPools::from_pools(lazy_pool.clone(), lazy_pool, 5_000, 30_000);
        let blobs: Arc<dyn BlobStore> = Arc::new(NoopBlobStore);
        let oauth = Arc::new(OAuthState::new(cfg.clone(), pools.clone())?);
        let sem = Arc::new(Semaphore::new(4));
        let app = router(Arc::new(SourcesState {
            config: cfg.clone(),
            pools: pools.clone(),
            oauth,
            sync: None,
            drafts: None,
            blobs,
            transfer_semaphore: sem.clone(),
            multipart: Arc::new(MultipartUploadService::new(cfg, pools, None, sem)),
        }));

        let sample_id = Uuid::now_v7();
        let removed_endpoints = [
            (axum::http::Method::GET, "/api/admin/users".to_string()),
            (axum::http::Method::POST, "/api/admin/users".to_string()),
            (
                axum::http::Method::PATCH,
                "/api/admin/users/bob".to_string(),
            ),
            (
                axum::http::Method::POST,
                "/api/admin/users/bob/revoke-sessions".to_string(),
            ),
            (
                axum::http::Method::POST,
                "/api/admin/users/bob/invites".to_string(),
            ),
            (axum::http::Method::POST, "/api/admin/invites".to_string()),
            (
                axum::http::Method::DELETE,
                format!("/api/admin/invites/{sample_id}"),
            ),
            (
                axum::http::Method::DELETE,
                "/api/admin/users/bob/identities".to_string(),
            ),
            (
                axum::http::Method::POST,
                "/api/auth/sessions/revoke-all".to_string(),
            ),
            (
                axum::http::Method::POST,
                format!("/api/auth/sessions/{sample_id}/revoke"),
            ),
        ];

        for (method, path) in &removed_endpoints {
            let resp = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method(method.clone())
                        .uri(path)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from("{}"))?,
                )
                .await?;
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "removed route must return 404 for {method} {path}"
            );
        }

        let protected_auth_endpoints = [
            (axum::http::Method::GET, "/api/auth".to_string()),
            (axum::http::Method::POST, "/api/auth/logout-all".to_string()),
            (axum::http::Method::GET, "/api/auth/sessions".to_string()),
            (
                axum::http::Method::DELETE,
                format!("/api/auth/sessions/{sample_id}"),
            ),
            (axum::http::Method::GET, "/api/auth/identities".to_string()),
            (
                axum::http::Method::POST,
                "/api/auth/identities/link".to_string(),
            ),
            (
                axum::http::Method::DELETE,
                "/api/auth/identities/abc".to_string(),
            ),
            (axum::http::Method::GET, "/api/auth/activity".to_string()),
        ];

        for (method, path) in &protected_auth_endpoints {
            let resp = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method(method.clone())
                        .uri(path)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from("{}"))?,
                )
                .await?;
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "unauthenticated {method} {path} must return 401"
            );
        }

        // Signed-out /api/me exposes oidc_display_name and allow_secrets without removed admin/vault fields.
        let me_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/me")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(me_resp.status(), StatusCode::OK);
        let me_bytes = to_bytes(me_resp.into_body(), 4096).await?;
        let me_json: serde_json::Value = serde_json::from_slice(&me_bytes)?;
        assert_eq!(me_json["authenticated"], false);
        assert_eq!(me_json["allow_secrets"], false);
        assert_eq!(me_json["oidc_display_name"], "Pocket ID");
        assert!(me_json.get("is_admin").is_none());
        assert!(me_json.get("can_access_vault").is_none());
        assert!(me_json.get("admin_ui_enabled").is_none());

        // POST /api/auth/logout and /api/logout work cleanly when signed out (same-origin) and return logout_url: null.
        for path in ["/api/auth/logout", "/api/logout"] {
            let logout_resp = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method(axum::http::Method::POST)
                        .uri(path)
                        .header(header::ORIGIN, "https://ctx.example.com")
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(logout_resp.status(), StatusCode::OK);
            let body = to_bytes(logout_resp.into_body(), 4096).await?;
            let json: serde_json::Value = serde_json::from_slice(&body)?;
            assert_eq!(json, serde_json::json!({ "ok": true, "logout_url": null }));
        }

        Ok(())
    }

    #[test]
    fn parse_email_thread_import_payload_validates_bounds_dedup_and_fields() -> anyhow::Result<()> {
        let source_id = Uuid::now_v7();
        let target_id = Uuid::now_v7();

        // 0 messages rejected with 400
        let empty: EmailThreadImportPayload = serde_json::from_str(r#"{"messages":[]}"#)?;
        let Err(err) = parse_email_thread_import_payload(source_id, &empty) else {
            anyhow::bail!("expected 400 for empty messages");
        };
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

        // > 25 messages rejected with 400
        let over = EmailThreadImportPayload {
            messages: (1..=26)
                .map(|uid| EmailThreadMessageRefPayload {
                    folder: "INBOX".to_string(),
                    uid,
                    uidvalidity: 9001,
                })
                .collect(),
            space: None,
            title: None,
            tags: vec![],
            save_attachments: None,
            link_to_id: None,
            link_relation: None,
            link_note: None,
            reason: None,
        };
        let Err(err) = parse_email_thread_import_payload(source_id, &over) else {
            anyhow::bail!("expected 400 for > 25 messages");
        };
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

        // Unknown fields rejected by deny_unknown_fields
        assert!(
            serde_json::from_str::<EmailThreadImportPayload>(
                r#"{"messages":[{"folder":"INBOX","uid":1,"uidvalidity":9}],"extra":true}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<EmailThreadImportPayload>(
                r#"{"messages":[{"folder":"INBOX","uid":1,"uidvalidity":9,"bad":1}]}"#
            )
            .is_err()
        );

        // Valid payload with deduplication, space/tag normalization, and link
        let valid: EmailThreadImportPayload = serde_json::from_value(serde_json::json!({
            "messages": [
                {"folder": "inbox", "uid": 10, "uidvalidity": 9001},
                {"folder": "INBOX", "uid": 10, "uidvalidity": 9001},
                {"folder": "INBOX", "uid": 11, "uidvalidity": 9001}
            ],
            "space": " Family ",
            "title": " Pediatric Well-Visit ",
            "tags": ["Medical", "kids", "medical"],
            "save_attachments": true,
            "link_to_id": target_id,
            "link_relation": "Evidence_For",
            "link_note": "Clinic chain",
            "reason": "Import doctor thread"
        }))?;
        let parsed = parse_email_thread_import_payload(source_id, &valid)?;
        assert_eq!(parsed.source_id, source_id);
        assert_eq!(parsed.messages.len(), 2);
        assert_eq!(parsed.messages[0].folder, "INBOX");
        assert_eq!(parsed.messages[0].uid, 10);
        assert_eq!(parsed.messages[1].uid, 11);
        assert_eq!(parsed.space.as_deref(), Some("family"));
        assert_eq!(parsed.title.as_deref(), Some("Pediatric Well-Visit"));
        assert_eq!(parsed.tags, vec!["kids", "medical"]);
        assert_eq!(parsed.save_attachments, Some(true));
        assert_eq!(parsed.link_to_id, Some(target_id));
        assert_eq!(parsed.link_relation.as_deref(), Some("evidence_for"));
        assert_eq!(parsed.link_note.as_deref(), Some("Clinic chain"));
        assert_eq!(parsed.reason, "Import doctor thread");

        // Conflicting uidvalidity for same (folder, uid) rejected with 400
        let conflict: EmailThreadImportPayload = serde_json::from_value(serde_json::json!({
            "messages": [
                {"folder": "INBOX", "uid": 10, "uidvalidity": 9001},
                {"folder": "INBOX", "uid": 10, "uidvalidity": 9002}
            ]
        }))?;
        let Err(err) = parse_email_thread_import_payload(source_id, &conflict) else {
            anyhow::bail!("expected 400 for conflicting uidvalidity");
        };
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    #[tokio::test]
    async fn api_auth_providers_and_login_multi_provider_chooser_and_validation()
    -> anyhow::Result<()> {
        use axum::body::{Body, to_bytes};
        use sqlx::postgres::PgPoolOptions;
        use tower::ServiceExt as _;

        lifecontext_sources::imap::install_default_crypto_provider();

        let toml = r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[[auth.providers]]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "rauthy-client"
registration = "group"
allowed_groups = ["lifecontext"]

[[auth.providers]]
id = "pocketid"
display_name = "Pocket ID"
issuer = "https://id.example.com"
client_id = "pocket-client"
registration = "invite_only"

[auth.external_as]
provider = "rauthy"

[files]
blob_dir = "/tmp/lifecontext-console-multi-test"
"#;
        let secrets = lifecontext_core::config::RuntimeSecrets::empty_for_db_url(
            "postgres://lifecontext_mcp:pw@127.0.0.1/context",
        );
        let cfg = Arc::new(Config::from_toml_and_secrets(toml, secrets)?);
        let lazy_pool =
            PgPoolOptions::new().connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1/context")?;
        let pools = DbPools::from_pools(lazy_pool.clone(), lazy_pool, 5_000, 30_000);
        let oauth = Arc::new(OAuthState::new(cfg.clone(), pools.clone())?);
        let blobs: Arc<dyn BlobStore> = Arc::new(NoopBlobStore);
        let sem = Arc::new(Semaphore::new(4));
        let app = router(Arc::new(SourcesState {
            config: cfg.clone(),
            pools: pools.clone(),
            oauth,
            sync: None,
            drafts: None,
            blobs,
            transfer_semaphore: sem.clone(),
            multipart: Arc::new(MultipartUploadService::new(cfg, pools, None, sem)),
        }));

        // 1. Unauthenticated GET /api/auth/providers returns ordered providers without leaking issuer/client_id/allowlists.
        let prov_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/auth/providers")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(prov_resp.status(), StatusCode::OK);
        assert_eq!(
            prov_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let prov_bytes = to_bytes(prov_resp.into_body(), 16_384).await?;
        let prov_json: serde_json::Value = serde_json::from_slice(&prov_bytes)?;
        assert_eq!(
            prov_json,
            serde_json::json!({
                "providers": [
                    { "id": "rauthy", "display_name": "Rauthy", "registration": "group" },
                    { "id": "pocketid", "display_name": "Pocket ID", "registration": "invite_only" }
                ]
            })
        );

        // 2. GET /login without ?provider= renders HTML chooser preserving ?return_to= and strict headers.
        let chooser_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/login?return_to=%2F%3Ftab%3Dsources")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(chooser_resp.status(), StatusCode::OK);
        assert_eq!(
            chooser_resp
                .headers()
                .get(header::X_FRAME_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        let chooser_html =
            String::from_utf8(to_bytes(chooser_resp.into_body(), 32_768).await?.to_vec())?;
        assert!(chooser_html.contains("Continue with Rauthy"));
        assert!(chooser_html.contains("Continue with Pocket ID"));
        assert!(chooser_html.contains("/login?provider=rauthy&amp;return_to=%2F%3Ftab%3Dsources"));
        assert!(
            chooser_html.contains("/login?provider=pocketid&amp;return_to=%2F%3Ftab%3Dsources")
        );

        // 3. GET /login?provider=nonexistent returns HTTP 400.
        let bad_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/login?provider=nonexistent")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

        // 4. GET /api/me remains compatible when signed out.
        let me_resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/me")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(me_resp.status(), StatusCode::OK);
        let me_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(me_resp.into_body(), 16_384).await?)?;
        assert_eq!(me_json["authenticated"], false);
        assert_eq!(me_json["allow_secrets"], false);
        assert_eq!(me_json["oidc_display_name"], "Rauthy");

        Ok(())
    }

    #[tokio::test]
    async fn single_shot_upload_route_auth_csrf_same_origin_and_capabilities() -> anyhow::Result<()>
    {
        use axum::body::{Body, to_bytes};
        use lifecontext_core::config::{
            EncryptionMode, LocalEncryptedConfig, RecipientPolicy, StoreConfig,
            StoreEncryptionConfig,
        };
        use lifecontext_core::validated::{StoreId, StoreName, Username};
        use sqlx::postgres::PgPoolOptions;
        use tower::ServiceExt as _;

        lifecontext_sources::imap::install_default_crypto_provider();

        let cfg = Arc::new(test_config()?);
        let lazy_pool =
            PgPoolOptions::new().connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1/context")?;
        let pools = DbPools::from_pools(lazy_pool.clone(), lazy_pool, 5_000, 30_000);
        let oauth = Arc::new(OAuthState::new(cfg.clone(), pools.clone())?);
        let blobs: Arc<dyn BlobStore> = Arc::new(NoopBlobStore);
        let sem = Arc::new(Semaphore::new(4));
        let state = Arc::new(SourcesState {
            config: cfg.clone(),
            pools: pools.clone(),
            oauth: oauth.clone(),
            sync: None,
            drafts: None,
            blobs: blobs.clone(),
            transfer_semaphore: sem.clone(),
            multipart: Arc::new(MultipartUploadService::new(
                cfg.clone(),
                pools.clone(),
                None,
                sem.clone(),
            )),
        });

        // 1. UploadCapabilitiesView reports single_shot_enabled = true on writable local store.
        let caps = build_upload_capabilities(&state);
        assert!(!caps.multipart_enabled);
        assert!(caps.single_shot_enabled);
        let caps_json = serde_json::to_value(&caps)?;
        assert_eq!(caps_json["multipart_enabled"], false);
        assert_eq!(caps_json["single_shot_enabled"], true);
        assert_eq!(caps_json["max_blob_bytes"], cfg.files.max_blob_bytes);

        // Read-only default store disables single_shot_enabled.
        let mut ro_cfg = (*cfg).clone();
        let ro_name = StoreName::try_new("local_ro")?;
        ro_cfg.files.default_store = ro_name.clone();
        ro_cfg.files.stores.insert(
            ro_name,
            StoreConfig::LocalEncrypted(Box::new(LocalEncryptedConfig {
                blob_dir: std::path::PathBuf::from("/tmp/lc-ro-store"),
                encryption: StoreEncryptionConfig {
                    mode: EncryptionMode::Encrypted,
                    recipient_policy: RecipientPolicy::LegacyReadOnly,
                    recipients: vec![],
                    store_id: Some(StoreId::now_v7()),
                    active_gen: Some(1),
                    min_next_gen: Some(2),
                    generations: vec![],
                },
            })),
        );
        let ro_cfg = Arc::new(ro_cfg);
        let ro_state = Arc::new(SourcesState {
            config: ro_cfg.clone(),
            pools: pools.clone(),
            oauth,
            sync: None,
            drafts: None,
            blobs,
            transfer_semaphore: sem.clone(),
            multipart: Arc::new(MultipartUploadService::new(ro_cfg, pools, None, sem)),
        });
        let ro_caps = build_upload_capabilities(&ro_state);
        assert!(!ro_caps.multipart_enabled);
        assert!(!ro_caps.single_shot_enabled);

        // 2. Unauthenticated POST /api/content/items/{id}/files (with and without ?replace_file_id)
        //    fails fast with 401 + security headers + JSON error envelope.
        let app = router(state.clone());
        let item_id = Uuid::now_v7();
        let replace_id = Uuid::now_v7();
        for uri in [
            format!("/api/content/items/{item_id}/files"),
            format!("/api/content/items/{item_id}/files?replace_file_id={replace_id}"),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method(axum::http::Method::POST)
                        .uri(&uri)
                        .header(
                            header::CONTENT_TYPE,
                            "multipart/form-data; boundary=----unauth",
                        )
                        .body(Body::from("------unauth--\r\n"))?,
                )
                .await?;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            assert_no_store_headers(resp.headers());
            let json: serde_json::Value =
                serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await?)?;
            assert!(json["error"]["message"].as_str().is_some());
        }

        // 3. Same-origin & CSRF write guards used by POST /api/content/items/{id}/files.
        let now = chrono::Utc::now();
        let fake_session = WebSessionUser {
            session_id: Uuid::now_v7(),
            user_id: UserId::from_non_nil(Uuid::now_v7())?,
            db_role: Username::try_new("alice")?,
            display_name: "Alice".to_string(),
            provider_id: Some("rauthy".to_string()),
            oidc_issuer: "https://id.example.com".to_string(),
            subject: "sub-alice".to_string(),
            csrf_token: "csrf-secret-token-123".to_string(),
            authenticated_at: now,
            eligibility_checked_at: now,
            last_seen_at: now,
            idle_expires_at: now + chrono::Duration::days(7),
            absolute_expires_at: now + chrono::Duration::days(30),
        };

        // Cross-origin rejected with 403.
        let mut cross_headers = HeaderMap::new();
        cross_headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        cross_headers.insert(
            HEADER_CSRF_TOKEN,
            HeaderValue::from_static("csrf-secret-token-123"),
        );
        let Err(err_resp) = check_api_guards(&state, &cross_headers, &fake_session) else {
            anyhow::bail!("cross-origin request must be rejected");
        };
        assert_eq!(err_resp.status(), StatusCode::FORBIDDEN);

        // Same-origin with missing CSRF rejected with 403.
        let mut no_csrf_headers = HeaderMap::new();
        no_csrf_headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://ctx.example.com"),
        );
        let Err(err_resp) = check_api_guards(&state, &no_csrf_headers, &fake_session) else {
            anyhow::bail!("missing CSRF token must be rejected");
        };
        assert_eq!(err_resp.status(), StatusCode::FORBIDDEN);

        // Same-origin with valid CSRF accepted.
        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://ctx.example.com"),
        );
        ok_headers.insert(
            HEADER_CSRF_TOKEN,
            HeaderValue::from_static("csrf-secret-token-123"),
        );
        assert!(check_api_guards(&state, &ok_headers, &fake_session).is_ok());

        Ok(())
    }

    #[tokio::test]
    async fn single_shot_upload_timeout_returns_console_json_error_envelope() -> anyhow::Result<()>
    {
        use axum::body::{Body, to_bytes};
        use tower::ServiceExt as _;

        async fn slow_upload_handler() -> Response {
            tokio::time::sleep(Duration::from_secs(5)).await;
            StatusCode::CREATED.into_response()
        }

        async fn fast_upload_handler() -> Response {
            api_json(StatusCode::CREATED, &serde_json::json!({ "ok": true }))
        }

        let app = Router::new()
            .route("/slow", post(slow_upload_handler))
            .route("/fast", post(fast_upload_handler))
            .layer(middleware::from_fn_with_state(
                Duration::from_millis(25),
                single_shot_timeout_middleware,
            ));

        let timeout_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::POST)
                    .uri("/slow")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(timeout_resp.status(), StatusCode::REQUEST_TIMEOUT);
        assert_no_store_headers(timeout_resp.headers());
        assert!(
            timeout_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.starts_with("application/json"))
        );

        let body_bytes = to_bytes(timeout_resp.into_body(), 4096).await?;
        let json: serde_json::Value = serde_json::from_slice(&body_bytes)?;
        assert_eq!(json["code"], "request_timeout");
        assert_eq!(json["error"]["code"], "request_timeout");
        assert!(
            json["error"]["message"]
                .as_str()
                .is_some_and(|m| !m.is_empty()),
            "408 JSON envelope must include non-empty error.message"
        );

        let fast_resp = app
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::POST)
                    .uri("/fast")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(fast_resp.status(), StatusCode::CREATED);

        Ok(())
    }
}
