use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{
    ACCEPT, ACCESS_CONTROL_ALLOW_ORIGIN, AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY,
    CONTENT_TYPE, FORWARDED, HeaderName, HeaderValue, REFERRER_POLICY, WWW_AUTHENTICATE,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use tower::limit::ConcurrencyLimitLayer;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::request_id::{
    MakeRequestId, PropagateRequestIdLayer, RequestId, SetRequestIdLayer,
};
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

use crate::config::Config;
use crate::db::DbPools;
use crate::files::routes::{self as file_routes, FilesState};
use crate::mcp;
use crate::oauth::{self, OAuthState};
use crate::sources::{self, SourcesState};
use crate::types::{BlobStore, CapabilityStore};

const HEADER_REQUEST_ID: &str = "x-request-id";
const HEADER_MCP_PROTOCOL_VERSION: HeaderName = HeaderName::from_static("mcp-protocol-version");
const HEADER_MCP_SESSION_ID: HeaderName = HeaderName::from_static("mcp-session-id");
const HEADER_MCP_METHOD: HeaderName = HeaderName::from_static("mcp-method");
const HEADER_MCP_NAME: HeaderName = HeaderName::from_static("mcp-name");
const HEADER_LAST_EVENT_ID: HeaderName = HeaderName::from_static("last-event-id");

const ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");
const ICON_SVG: &[u8] = include_bytes!("../assets/icon.svg");
const FAVICON_ICO: &[u8] = include_bytes!("../assets/favicon.ico");

/// All wired runtime components needed to assemble the HTTP application router.
pub struct ServerComponents {
    pub config: Arc<Config>,
    pub pools: DbPools,
    pub oauth: Arc<OAuthState>,
    pub files: Arc<FilesState>,
    pub caps: Arc<dyn CapabilityStore>,
    pub blobs: Arc<dyn BlobStore>,
    pub sources: Option<Arc<SourcesState>>,
}

#[derive(Clone)]
struct HealthState {
    config: Arc<Config>,
    pools: DbPools,
}

#[derive(Clone, Default)]
struct UuidV7RequestId;

impl MakeRequestId for UuidV7RequestId {
    fn make_request_id<B>(&mut self, _request: &http::Request<B>) -> Option<RequestId> {
        let id = Uuid::now_v7().to_string();
        HeaderValue::from_str(&id).ok().map(RequestId::new)
    }
}

/// Assemble the complete Axum router for `lifecontext`:
/// - `/.well-known/*` (permissive CORS) & `/oauth/*` (30s timeout)
/// - `/mcp` (`rmcp 3.13` stateless Streamable HTTP + Bearer Ed25519 JWT + strict CORS + 30s timeout + concurrency limit)
/// - `/f/{tok}`, `/f/{tok}/raw`, `/u/{tok}`, `/u/{tok}/raw` (120s timeout; route-scoped streaming body limit)
/// - `/healthz` (unauthenticated liveness) & `/readyz` (rejects proxied requests via `X-Forwarded-*`)
/// - Safe `TraceLayer` + `UUIDv7` `x-request-id` logging ONLY redacted `uri.path()` (never query strings or secrets).
pub fn build_app(components: ServerComponents) -> Result<Router> {
    let ServerComponents {
        config,
        pools,
        oauth,
        files,
        caps,
        blobs,
        sources,
    } = components;

    let mcp_timeout = Duration::from_secs(config.server.mcp_request_timeout_secs);
    let file_timeout = Duration::from_secs(config.server.file_request_timeout_secs);

    // 1. OAuth 2.1 discovery & broker routes (16 KiB body cap + concurrency limit + 30s timeout + permissive CORS on /.well-known/* only).
    let oauth_routes = oauth::router(oauth.clone())
        .layer(middleware::from_fn(well_known_cors_middleware))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(ConcurrencyLimitLayer::new(8))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ));

    // 1b. Self-service invite confirmation & double-CSRF acceptance routes (`/invite/{token}`, `POST /invite/accept`).
    let invite_routes = oauth::invite_router(oauth.clone())
        .layer(DefaultBodyLimit::max(4 * 1024))
        .layer(ConcurrencyLimitLayer::new(8))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ));

    // 2. /mcp Streamable HTTP service (Bearer auth -> concurrency/timeout -> security headers -> strict CORS).
    let mcp_service = mcp::streamable_http_service(
        config.clone(),
        pools.clone(),
        caps,
        blobs.clone(),
        sources.clone(),
    )?;
    let mcp_cors = build_mcp_cors(&config)?;

    let mcp_routes = Router::new()
        .route_service("/mcp", mcp_service)
        .layer(middleware::from_fn_with_state(
            oauth.clone(),
            oauth::bearer_auth_middleware,
        ))
        .layer(ConcurrencyLimitLayer::new(config.server.mcp_max_concurrent))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            mcp_timeout,
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(mcp_cors);

    // 3. Mobile file gateway routes (concurrency limit + route-scoped timeouts: standard routes keep
    // `file_request_timeout_secs`, while `PUT /u/{tok}/multipart/{upload_id}/parts/{part_number}`
    // receives at least 360s so slow uplinks can stream 16-64 MiB parts cleanly).
    let transfer_semaphore = files.transfer_semaphore.clone();
    let multipart = files.multipart.clone();
    let part_timeout = Duration::from_secs(config.server.file_request_timeout_secs.max(360));
    let (file_standard, file_multipart_part) = file_routes::split_routers(files);
    let file_router = file_standard
        .layer(ConcurrencyLimitLayer::new(16))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            file_timeout,
        ))
        .merge(
            file_multipart_part
                .layer(ConcurrencyLimitLayer::new(16))
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::REQUEST_TIMEOUT,
                    part_timeout,
                )),
        );

    // 4. Health & readiness endpoints.
    let health_state = HealthState {
        config: config.clone(),
        pools: pools.clone(),
    };
    let health_routes = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(health_state);

    let icon_routes = Router::new()
        .route("/icon.png", get(serve_icon_png))
        .route("/icon.svg", get(serve_icon_svg))
        .route("/favicon.ico", get(serve_favicon_ico))
        .route("/apple-touch-icon.png", get(serve_icon_png));

    // 5. Root Web Console (`/` + `/api/*`), always mounted even when `[sources] enabled = false`.
    let console_state = sources.unwrap_or_else(|| {
        Arc::new(SourcesState {
            config,
            pools,
            oauth,
            sync: None,
            drafts: None,
            blobs,
            transfer_semaphore,
            multipart,
        })
    });
    let console_routes = sources::router(console_state);

    let req_id_header = HeaderName::from_static(HEADER_REQUEST_ID);

    let app = Router::new()
        .merge(oauth_routes)
        .merge(invite_routes)
        .merge(mcp_routes)
        .merge(file_router)
        .merge(health_routes)
        .merge(icon_routes)
        .merge(console_routes)
        .layer(
            TraceLayer::new_for_http().make_span_with(|req: &http::Request<_>| {
                let req_id = req
                    .headers()
                    .get(HEADER_REQUEST_ID)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("-");
                let path = redact_log_path(req.uri().path());
                tracing::info_span!(
                    "http_request",
                    request_id = %req_id,
                    method = %req.method(),
                    path = %path,
                )
            }),
        )
        .layer(PropagateRequestIdLayer::new(req_id_header.clone()))
        .layer(SetRequestIdLayer::new(req_id_header, UuidV7RequestId));

    Ok(app)
}

/// Redact capability, draft, and invite token path segments (`/f/<tok>`, `/f/<tok>/raw`, `/u/<tok>`,
/// `/u/<tok>/raw`, `/u/<tok>/multipart/...`, `/api/draft/<tok>`, `/sources/api/draft/<tok>`,
/// `/invite/<tok>`) before writing structured logs. Query strings are never passed to this function
/// or logged anywhere.
pub fn redact_log_path(path: &str) -> Cow<'_, str> {
    if let Some(rest) = path.strip_prefix("/f/") {
        if rest.ends_with("/raw") {
            return Cow::Borrowed("/f/[REDACTED]/raw");
        }
        return Cow::Borrowed("/f/[REDACTED]");
    }
    if let Some(rest) = path.strip_prefix("/u/") {
        if let Some((_, tail)) = rest.split_once('/')
            && (tail == "multipart" || tail.starts_with("multipart/"))
        {
            return Cow::Owned(format!("/u/[REDACTED]/{tail}"));
        }
        if rest.ends_with("/raw") {
            return Cow::Borrowed("/u/[REDACTED]/raw");
        }
        return Cow::Borrowed("/u/[REDACTED]");
    }
    if path.starts_with("/api/draft/") {
        return Cow::Borrowed("/api/draft/[REDACTED]");
    }
    if path.starts_with("/sources/api/draft/") {
        return Cow::Borrowed("/sources/api/draft/[REDACTED]");
    }
    if path.starts_with("/invite/") {
        return Cow::Borrowed("/invite/[REDACTED]");
    }
    Cow::Borrowed(path)
}

fn build_mcp_cors(config: &Config) -> Result<CorsLayer> {
    let mut origins = Vec::with_capacity(config.auth.canonical_allowed_origins().len());
    for raw in config.auth.canonical_allowed_origins() {
        let hv = HeaderValue::from_str(raw)
            .with_context(|| format!("invalid CORS allowed origin header value: {raw:?}"))?;
        origins.push(hv);
    }

    Ok(CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
        .allow_headers([
            AUTHORIZATION,
            CONTENT_TYPE,
            ACCEPT,
            HEADER_LAST_EVENT_ID,
            HEADER_MCP_PROTOCOL_VERSION,
            HEADER_MCP_SESSION_ID,
            HEADER_MCP_METHOD,
            HEADER_MCP_NAME,
        ])
        .expose_headers([WWW_AUTHENTICATE, HEADER_MCP_SESSION_ID])
        .allow_credentials(false))
}

async fn well_known_cors_middleware(req: Request, next: Next) -> Response {
    let is_well_known = req.uri().path().starts_with("/.well-known/");
    if !is_well_known {
        return next.run(req).await;
    }

    let mut resp = if req.method() == Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };

    let headers = resp.headers_mut();
    headers.insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, OPTIONS"),
    );
    headers.insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "Authorization, Content-Type, MCP-Protocol-Version, Mcp-Method, Mcp-Name",
        ),
    );
    resp
}

async fn serve_icon_png() -> Response {
    icon_response(ICON_PNG, "image/png", false)
}

async fn serve_icon_svg() -> Response {
    icon_response(ICON_SVG, "image/svg+xml; charset=utf-8", true)
}

async fn serve_favicon_ico() -> Response {
    icon_response(FAVICON_ICO, "image/x-icon", false)
}

fn icon_response(bytes: &'static [u8], content_type: &'static str, sandbox_svg: bool) -> Response {
    let mut resp = (StatusCode::OK, bytes).into_response();
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=86400"),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    if sandbox_svg {
        headers.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; sandbox"),
        );
    }
    resp
}

async fn healthz() -> Response {
    let mut resp = (StatusCode::OK, Json(serde_json::json!({ "status": "ok" }))).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp
}

async fn readyz(State(state): State<HealthState>, headers: HeaderMap) -> Response {
    // Reject any request arriving via a reverse proxy (prevents Public VPS Caddy from exposing /readyz).
    if headers.contains_key("x-forwarded-for")
        || headers.contains_key("x-forwarded-proto")
        || headers.contains_key(FORWARDED)
    {
        let mut resp = StatusCode::NOT_FOUND.into_response();
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return resp;
    }

    let db_ok = tokio::time::timeout(
        Duration::from_secs(2),
        sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(state.pools.main_pool()),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false);

    let blob_ok = if let Some((_store_name, local_cfg)) = state.config.files.local_store() {
        let blob_dir = local_cfg.blob_dir.clone();
        tokio::time::timeout(Duration::from_secs(2), async move {
            let tmp_dir = blob_dir.join(".tmp");
            let probe = tmp_dir.join(format!(".readyz-{}", Uuid::now_v7()));
            tokio::fs::write(&probe, b"").await?;
            let _ = tokio::fs::read(&probe).await?;
            let _ = tokio::fs::remove_file(&probe).await;
            Ok::<(), std::io::Error>(())
        })
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
    } else {
        // Remote-only S3 stores are eagerly validated into `StoreRegistry` at startup;
        // avoid issuing S3 Class A requests on every `/readyz` poll.
        !state.config.files.stores.is_empty()
    };

    let (status, overall) = if db_ok && blob_ok {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not_ready")
    };

    let body = serde_json::json!({
        "status": overall,
        "db": if db_ok { "ok" } else { "error" },
        "blob_store": if blob_ok { "ok" } else { "error" },
    });
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request, StatusCode, header};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use secrecy::SecretString;
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt as _;

    use super::*;
    use crate::config::{Config, RuntimeSecrets};
    use crate::db::DbPools;
    use crate::files::{InMemoryCapabilityStore, LocalFsBlobStore};
    use crate::oauth::{OAuthState, www_authenticate_header};

    fn test_app() -> anyhow::Result<(Router, Arc<Config>)> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let mut der = [0u8; 48];
        der[..16].copy_from_slice(&[
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ]);
        der[16..].copy_from_slice(&key.to_bytes());
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        );

        let blob_dir =
            std::env::temp_dir().join(format!("lifecontext-srv-test-{}", Uuid::now_v7()));
        let toml = format!(
            r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
rauthy_internal_url = "http://127.0.0.1:8085"
rauthy_client_id = "lifecontext-mcp"
allowed_origins = ["https://claude.ai", "https://grok.com"]

[[auth.clients]]
client_id = "claude-lifecontext"
actor = "claude-mcp"
redirect_uris = ["https://claude.ai/api/mcp/auth_callback"]

[files]
blob_dir = "{}"
"#,
            blob_dir.display()
        );

        let secrets = RuntimeSecrets {
            db_url: SecretString::from(
                "postgres://lifecontext_mcp:pw@127.0.0.1:5432/context".to_string(),
            ),
            oauth_signing_key_pem: SecretString::from(pem),
            oauth_signing_key_path: None,
            oidc_client_secret: None,
            oidc_client_secret_path: None,
            oidc_client_secrets: Default::default(),
            oidc_client_secret_paths: Default::default(),
            sources_key: None,
            sources_key_path: None,
            store_secrets: Default::default(),
        };
        let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
        let main_pool = PgPoolOptions::new()
            .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
        let file_pool = PgPoolOptions::new()
            .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
        let pools = DbPools::from_pools(main_pool, file_pool, 10_000, 30_000);
        let blobs: Arc<dyn BlobStore> = Arc::new(LocalFsBlobStore::open(blob_dir)?);
        let caps: Arc<dyn CapabilityStore> =
            Arc::new(InMemoryCapabilityStore::from_config(&config.files));
        let oauth = Arc::new(OAuthState::new(config.clone(), pools.clone(), key)?);
        let files = Arc::new(FilesState::new(
            config.clone(),
            pools.clone(),
            caps.clone(),
            blobs.clone(),
        ));

        let app = build_app(ServerComponents {
            config: config.clone(),
            pools,
            oauth,
            files,
            caps,
            blobs,
            sources: None,
        })?;
        Ok((app, config))
    }

    #[rstest::rstest]
    #[case::file_token("/f/secret-tok", "/f/[REDACTED]")]
    #[case::file_raw_token("/f/secret-tok/raw", "/f/[REDACTED]/raw")]
    #[case::upload_token("/u/secret-tok", "/u/[REDACTED]")]
    #[case::upload_raw_token("/u/secret-tok/raw", "/u/[REDACTED]/raw")]
    #[case::upload_multipart_init("/u/secret-tok/multipart/init", "/u/[REDACTED]/multipart/init")]
    #[case::upload_multipart_part(
        "/u/secret-tok/multipart/01950a1b-0000-7000-8000-000000000001/parts/3",
        "/u/[REDACTED]/multipart/01950a1b-0000-7000-8000-000000000001/parts/3"
    )]
    #[case::upload_multipart_status(
        "/u/secret-tok/multipart/01950a1b-0000-7000-8000-000000000001/status",
        "/u/[REDACTED]/multipart/01950a1b-0000-7000-8000-000000000001/status"
    )]
    #[case::upload_multipart_complete(
        "/u/secret-tok/multipart/01950a1b-0000-7000-8000-000000000001/complete",
        "/u/[REDACTED]/multipart/01950a1b-0000-7000-8000-000000000001/complete"
    )]
    #[case::upload_multipart_abort(
        "/u/secret-tok/multipart/01950a1b-0000-7000-8000-000000000001",
        "/u/[REDACTED]/multipart/01950a1b-0000-7000-8000-000000000001"
    )]
    #[case::api_draft_token("/api/draft/secret-draft-tok", "/api/draft/[REDACTED]")]
    #[case::legacy_draft_token(
        "/sources/api/draft/secret-draft-tok",
        "/sources/api/draft/[REDACTED]"
    )]
    #[case::invite_token("/invite/secret-invite-tok", "/invite/[REDACTED]")]
    #[case::invite_accept("/invite/accept", "/invite/[REDACTED]")]
    #[case::mcp_unchanged("/mcp", "/mcp")]
    #[case::healthz_unchanged("/healthz", "/healthz")]
    fn log_path_redaction_cases(#[case] raw: &str, #[case] expected: &str) {
        assert_eq!(redact_log_path(raw), expected);
    }

    #[tokio::test]
    async fn raw_upload_route_rejects_origin_and_emits_no_cors_headers() -> anyhow::Result<()> {
        let (app, _config) = test_app()?;

        // Cross-origin PUT /u/<tok>/raw -> 403 Forbidden with zero CORS headers
        let resp_put = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/u/test-tok/raw")
                    .header(header::ORIGIN, "https://claude.ai")
                    .header("x-filename", "scan.pdf")
                    .body(Body::from("%PDF-1.7\nhello"))?,
            )
            .await?;
        assert_eq!(resp_put.status(), StatusCode::FORBIDDEN);
        assert!(
            !resp_put
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );

        // OPTIONS preflight on /u/<tok>/raw -> 405 Method Not Allowed with zero CORS headers
        let resp_opt = app
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/u/test-tok/raw")
                    .header(header::ORIGIN, "https://claude.ai")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(resp_opt.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert!(
            !resp_opt
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );
        Ok(())
    }

    #[tokio::test]
    async fn healthz_readyz_proxy_guard_and_mcp_401_work() -> anyhow::Result<()> {
        let (app, config) = test_app()?;

        // 1. /healthz -> 200 OK + x-request-id
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/healthz").body(Body::empty())?)
            .await?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().contains_key(HEADER_REQUEST_ID));
        let bytes = to_bytes(resp.into_body(), 1024).await?;
        let v: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(v["status"], "ok");

        // 2. /readyz rejects proxied requests (X-Forwarded-For, X-Forwarded-Proto, or Forwarded -> 404)
        let resp_xff = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .header("X-Forwarded-For", "203.0.113.10")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(resp_xff.status(), StatusCode::NOT_FOUND);

        let resp_xfp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .header("X-Forwarded-Proto", "https")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(resp_xfp.status(), StatusCode::NOT_FOUND);

        let resp_fwd = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .header(header::FORWARDED, "for=203.0.113.10;proto=https")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(resp_fwd.status(), StatusCode::NOT_FOUND);

        // 3. /mcp without Bearer -> 401 with WWW-Authenticate + Cache-Control: no-store
        let resp_mcp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))?,
            )
            .await?;
        assert_eq!(resp_mcp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp_mcp
                .headers()
                .get(header::WWW_AUTHENTICATE)
                .context("WWW-Authenticate header")?,
            www_authenticate_header(&config).as_str()
        );
        assert_eq!(
            resp_mcp
                .headers()
                .get(header::CACHE_CONTROL)
                .context("Cache-Control header")?,
            "no-store"
        );

        // 4. /.well-known/oauth-protected-resource GET + OPTIONS preflight include Access-Control-Allow-Origin: *
        let resp_wk = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-protected-resource")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(resp_wk.status(), StatusCode::OK);
        assert_eq!(
            resp_wk
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .context("Access-Control-Allow-Origin header")?,
            "*"
        );

        let resp_wk_opt = app
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/.well-known/oauth-protected-resource")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(resp_wk_opt.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            resp_wk_opt
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .context("Access-Control-Allow-Origin header")?,
            "*"
        );
        Ok(())
    }

    #[tokio::test]
    async fn brand_icon_and_favicon_routes_serve_embedded_assets() -> anyhow::Result<()> {
        let (app, _config) = test_app()?;

        for (path, expected_ct, expected_prefix) in [
            ("/icon.png", "image/png", b"\x89PNG\r\n\x1a\n".as_slice()),
            (
                "/apple-touch-icon.png",
                "image/png",
                b"\x89PNG\r\n\x1a\n".as_slice(),
            ),
            (
                "/icon.svg",
                "image/svg+xml; charset=utf-8",
                b"<svg ".as_slice(),
            ),
            (
                "/favicon.ico",
                "image/x-icon",
                b"\x00\x00\x01\x00".as_slice(),
            ),
        ] {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty())?)
                .await?;
            assert_eq!(resp.status(), StatusCode::OK, "path={path}");
            assert_eq!(
                resp.headers()
                    .get(header::CONTENT_TYPE)
                    .context("Content-Type header")?,
                expected_ct
            );
            assert_eq!(
                resp.headers()
                    .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .context("Access-Control-Allow-Origin header")?,
                "*"
            );
            assert_eq!(
                resp.headers()
                    .get(header::X_CONTENT_TYPE_OPTIONS)
                    .context("X-Content-Type-Options header")?,
                "nosniff"
            );
            if path == "/icon.svg" {
                assert!(resp.headers().contains_key(header::CONTENT_SECURITY_POLICY));
            }
            let body = to_bytes(resp.into_body(), 64 * 1024).await?;
            assert!(
                body.starts_with(expected_prefix),
                "unexpected magic bytes for {path}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn console_mounts_at_root_and_source_endpoints_404_when_sources_disabled()
    -> anyhow::Result<()> {
        let (app, _config) = test_app()?;

        // Root Console UI & assets are always mounted even when `[sources] enabled = false`.
        let root_resp = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty())?)
            .await?;
        assert_eq!(root_resp.status(), StatusCode::OK);
        assert_eq!(
            root_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .context("Cache-Control header")?,
            "no-store"
        );

        for asset in ["/assets/app.js", "/assets/app.css"] {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(asset).body(Body::empty())?)
                .await?;
            assert_eq!(resp.status(), StatusCode::OK, "expected 200 for {asset}");
        }

        // Legacy `/sources` redirects cleanly to `/?tab=sources` (and preserves `?draft=`).
        let legacy = app
            .clone()
            .oneshot(Request::builder().uri("/sources").body(Body::empty())?)
            .await?;
        assert_eq!(legacy.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            legacy
                .headers()
                .get(header::LOCATION)
                .context("Location header")?,
            "/?tab=sources"
        );

        let legacy_draft = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sources?draft=tok-123")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(legacy_draft.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            legacy_draft
                .headers()
                .get(header::LOCATION)
                .context("Location header")?,
            "/?draft=tok-123"
        );

        // `/api/me` responds cleanly with `authenticated: false, sources_enabled: false`.
        let me_resp = app
            .clone()
            .oneshot(Request::builder().uri("/api/me").body(Body::empty())?)
            .await?;
        assert_eq!(me_resp.status(), StatusCode::OK);
        let me_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(me_resp.into_body(), 4096).await?)?;
        assert_eq!(me_body["authenticated"], false);
        assert_eq!(me_body["sources_enabled"], false);

        // Content & auth API endpoints are mounted (401 when signed out).
        for path in ["/api/auth", "/api/content/overview", "/api/content/items"] {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty())?)
                .await?;
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "expected 401 for {path}"
            );
        }

        // Source-specific endpoints return 404 JSON when sources are disabled.
        let draft_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/draft/test-tok")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(draft_resp.status(), StatusCode::NOT_FOUND);
        let draft_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(draft_resp.into_body(), 4096).await?)?;
        assert_eq!(
            draft_json["error"]["message"],
            "Sources are not enabled on this server."
        );

        let create_src = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/sources")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))?,
            )
            .await?;
        assert_eq!(create_src.status(), StatusCode::NOT_FOUND);
        Ok(())
    }

    #[tokio::test]
    async fn mcp_cors_preflight_allows_streamable_http_methods_and_last_event_id()
    -> anyhow::Result<()> {
        let (app, _config) = test_app()?;

        for requested_method in ["GET", "POST", "DELETE"] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::OPTIONS)
                        .uri("/mcp")
                        .header(header::ORIGIN, "https://claude.ai")
                        .header(header::ACCESS_CONTROL_REQUEST_METHOD, requested_method)
                        .header(
                            header::ACCESS_CONTROL_REQUEST_HEADERS,
                            "authorization, last-event-id, mcp-session-id",
                        )
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(resp.status(), StatusCode::OK, "method={requested_method}");
            assert_eq!(
                resp.headers()
                    .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .context("Access-Control-Allow-Origin")?,
                "https://claude.ai"
            );
            let allow_methods = resp
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_METHODS)
                .context("Access-Control-Allow-Methods")?
                .to_str()?
                .to_ascii_uppercase();
            for m in ["GET", "POST", "DELETE", "OPTIONS"] {
                assert!(
                    allow_methods.contains(m),
                    "expected {m} in Access-Control-Allow-Methods: {allow_methods}"
                );
            }
            let allow_headers = resp
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
                .context("Access-Control-Allow-Headers")?
                .to_str()?
                .to_ascii_lowercase();
            assert!(
                allow_headers.contains("last-event-id"),
                "expected last-event-id in Access-Control-Allow-Headers: {allow_headers}"
            );
            assert!(
                !resp
                    .headers()
                    .contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
            );
        }

        // Untrusted origin receives no Access-Control-Allow-Origin header.
        let evil = app
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/mcp")
                    .header(header::ORIGIN, "https://evil.example")
                    .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                    .body(Body::empty())?,
            )
            .await?;
        assert!(
            !evil
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );
        Ok(())
    }
}
