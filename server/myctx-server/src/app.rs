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
use myctx_access::Access;
use myctx_auth::{OAuthState, SignIns};
use myctx_blobs::BlobStore;
use myctx_config::Config;
use myctx_db::db::DbPools;
use myctx_mcp::ToolDeps;
use myctx_options::search::search_options;
use myctx_plugins::{Connections, PluginsHandle};
use myctx_records::Records;
use myctx_requests::Requests;
use myctx_routes::ConsoleState;
use myctx_routes::file_links;
use myctx_routes::oauth;
use myctx_search::Search;
use myctx_transfers::{FileTransfers, FilesState};
use tower::limit::ConcurrencyLimitLayer;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::request_id::{
    MakeRequestId, PropagateRequestIdLayer, RequestId, SetRequestIdLayer,
};
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

use crate::options::{http_options, mcp_options};

const HEADER_REQUEST_ID: &str = "x-request-id";
const HEADER_MCP_PROTOCOL_VERSION: HeaderName = HeaderName::from_static("mcp-protocol-version");
const HEADER_MCP_SESSION_ID: HeaderName = HeaderName::from_static("mcp-session-id");
const HEADER_MCP_METHOD: HeaderName = HeaderName::from_static("mcp-method");
const HEADER_MCP_NAME: HeaderName = HeaderName::from_static("mcp-name");
const HEADER_LAST_EVENT_ID: HeaderName = HeaderName::from_static("last-event-id");

// They stay with the program, because the MCP Registry links to them there.
const ICON_PNG: &[u8] = include_bytes!("../../myctx/assets/icon.png");
const ICON_SVG: &[u8] = include_bytes!("../../myctx/assets/icon.svg");
const FAVICON_ICO: &[u8] = include_bytes!("../../myctx/assets/favicon.ico");

/// All wired runtime components needed to assemble the HTTP application router.
pub struct ServerComponents {
    pub config: Arc<Config>,
    pub pools: DbPools,
    pub oauth: Arc<OAuthState>,
    pub files: Arc<FilesState>,
    pub blobs: Arc<dyn BlobStore>,
    pub plugins: Option<PluginsHandle>,
}

#[derive(Clone)]
struct HealthState {
    config: Arc<Config>,
    pools: DbPools,
    transfers: Arc<FileTransfers>,
}

#[derive(Clone, Default)]
struct UuidV7RequestId;

impl MakeRequestId for UuidV7RequestId {
    fn make_request_id<B>(&mut self, _request: &http::Request<B>) -> Option<RequestId> {
        let id = Uuid::now_v7().to_string();
        HeaderValue::from_str(&id).ok().map(RequestId::new)
    }
}

/// Assemble the complete Axum router for `myctx`:
/// - `/.well-known/oauth-protected-resource{,/mcp}` (permissive CORS), `/oauth/callback`, and `/oauth/backchannel-logout/{provider_id}` (30s timeout)
/// - `/invite/{token}` and `POST /invite/accept` (30s timeout, 4 KiB body cap)
/// - `/mcp` (`rmcp 3.13` stateless Streamable HTTP + external-AS Bearer JWT + strict CORS + 30s timeout + concurrency limit)
/// - `/f/raw`, `/u/{tok}`, `/u/{tok}/raw` (120s timeout; route-scoped streaming body limit)
/// - `/healthz` (unauthenticated liveness) & `/readyz` (rejects proxied requests via `X-Forwarded-*`)
/// - Safe `TraceLayer` + `UUIDv7` `x-request-id` logging ONLY redacted `uri.path()` (never query strings or secrets).
pub fn build_app(components: ServerComponents) -> Result<Router> {
    let ServerComponents {
        config,
        pools,
        oauth,
        files,
        blobs,
        plugins,
    } = components;

    let access = Access::new(pools.clone());
    let records = Records::new(pools.clone());
    let requests = Requests::new(pools.clone(), config.server.trash_days);
    let search = Search::new(Arc::new(search_options(&config)), pools.clone());
    let sign_ins = SignIns::new(pools.clone());
    let connections = Connections::new(pools.clone(), crate::plugins::plugins());
    let mcp_timeout = config.server.mcp_request_timeout;
    let file_timeout = config.server.file_request_timeout;

    let http = Arc::new(http_options(&config));

    // 1. External-AS RFC 9728 PRM, OIDC callback, and Back-Channel Logout routes.
    let sign_in = oauth::SignInState {
        options: http.clone(),
        oauth: oauth.clone(),
    };
    let oauth_routes = oauth::router(sign_in.clone())
        .layer(middleware::from_fn(well_known_cors_middleware))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(ConcurrencyLimitLayer::new(8))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ));

    // 1b. Self-service invite confirmation & double-CSRF acceptance routes (`/invite/{token}`, `POST /invite/accept`).
    let invite_routes = oauth::invite_router(sign_in.clone())
        .layer(DefaultBodyLimit::max(4 * 1024))
        .layer(ConcurrencyLimitLayer::new(8))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ));

    // 2. /mcp Streamable HTTP service (Bearer auth -> concurrency/timeout -> security headers -> strict CORS).
    let mcp_service = myctx_mcp::streamable_http_service(ToolDeps {
        options: Arc::new(mcp_options(&config)?),
        access: access.clone(),
        records: records.clone(),
        requests: requests.clone(),
        search: search.clone(),
        connections: connections.clone(),
        transfers: files.transfers.clone(),
        blobs: blobs.clone(),
        plugins: plugins.clone(),
    })?;
    let mcp_cors = build_mcp_cors(&config)?;

    let mcp_routes = Router::new()
        .route_service("/mcp", mcp_service)
        .route_layer(middleware::from_fn_with_state(
            sign_in,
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
    // `file_request_timeout`, while `PUT /u/{tok}/multipart/{upload_id}/parts/{part_number}`
    // receives at least 360s so slow uplinks can stream 16-64 MiB parts cleanly).
    let transfers = files.transfers.clone();
    let part_timeout = config
        .server
        .file_request_timeout
        .max(Duration::from_secs(360));
    let (file_standard, file_multipart_part) =
        file_links::split_routers(files, config.server.public_base_url_trimmed());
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
        config,
        pools,
        transfers: transfers.clone(),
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

    // 5. Root Web Console (`/` + `/login` + `/api/*`), always mounted even when `[plugins] enabled = false`.
    let console_state = Arc::new(ConsoleState {
        options: http,
        access,
        records,
        requests,
        search,
        sign_ins,
        connections,
        oauth,
        plugins,
        blobs,
        transfers,
    });
    let console_routes = myctx_routes::router(console_state);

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
/// `/u/<tok>/raw`, `/u/<tok>/multipart/...`, `/api/plugins/draft/<tok>`, and its old addresses
/// `/api/draft/<tok>` and `/sources/api/draft/<tok>`, `/invite/<tok>`) before writing structured logs. Query strings are never passed to this function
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
    if path.starts_with("/api/plugins/draft/") {
        return Cow::Borrowed("/api/plugins/draft/[REDACTED]");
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
    let origins = config
        .server
        .canonical_allowed_origins()
        .iter()
        .map(|raw| {
            let hv = HeaderValue::from_str(raw)
                .with_context(|| format!("invalid CORS allowed origin header value: {raw:?}"))?;
            Ok(hv)
        })
        .collect::<Result<Vec<_>>>()?;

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

/// The response only says "error", so the reason goes to the log.
fn ready_or_warn<T>(component: &str, check: anyhow::Result<T>) -> bool {
    if let Err(err) = &check {
        tracing::warn!(component, error = %format!("{err:#}"), "readiness check failed");
    }
    check.is_ok()
}

#[expect(
    clippy::disallowed_methods,
    reason = "the readiness probe reads no tables"
)]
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

    let db_check = tokio::time::timeout(
        Duration::from_secs(2),
        sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(state.pools.main_pool()),
    )
    .await
    .map_err(anyhow::Error::from)
    .and_then(|res| Ok(res?));
    let db_ok = ready_or_warn("database", db_check);

    let blob_ok = !state.config.files.stores.is_empty() && {
        let blob_check = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::task::spawn_blocking(move || state.transfers.check_local_stores()),
        )
        .await
        .map_err(anyhow::Error::from)
        .and_then(|joined| Ok(joined??));
        ready_or_warn("blob_store", blob_check)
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
    use myctx_auth::OAuthState;
    use myctx_blobs::LocalPlaintextBlobStore;
    use myctx_config::{Config, RuntimeSecrets};
    use myctx_db::db::DbPools;
    use myctx_routes::oauth::www_authenticate_header;
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt as _;

    use super::*;
    use crate::options::{file_options, oauth_options};

    fn test_app() -> anyhow::Result<(Router, Arc<Config>, myctx_blobs::test_helpers::TestTempDir)> {
        test_app_with_provider("127.0.0.1:8085")
    }

    fn test_app_with_provider(
        addr: &str,
    ) -> anyhow::Result<(Router, Arc<Config>, myctx_blobs::test_helpers::TestTempDir)> {
        test_app_with(addr, false)
    }

    fn test_app_with(
        addr: &str,
        public_tool_list: bool,
    ) -> anyhow::Result<(Router, Arc<Config>, myctx_blobs::test_helpers::TestTempDir)> {
        let blob_dir = myctx_blobs::test_helpers::TestTempDir::uncreated("srv-test");
        let toml = format!(
            r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"
public_tool_list = {public_tool_list}

[server.origins]
base = "bundled"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
internal_url = "http://{addr}"
forward_public_host = true
client_id = "myctx-console"
registration = "group"
groups_claim = "groups"
allowed_groups = ["myctx"]

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "vault:read", "vault:write", "sharing:write"]
required_scopes = ["context:read"]

[files]
blob_dir = "{}"
"#,
            blob_dir.path().display()
        );

        let secrets =
            RuntimeSecrets::empty_for_db_url("postgres://myctx_mcp:pw@127.0.0.1:5432/context");
        let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
        let main_pool =
            PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:5432/context")?;
        let file_pool =
            PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:5432/context")?;
        let pools = DbPools::from_pools(
            main_pool,
            file_pool,
            std::time::Duration::from_secs(10),
            std::time::Duration::from_secs(30),
        );
        let blobs: Arc<dyn BlobStore> = Arc::new(LocalPlaintextBlobStore::open(
            blob_dir.path().to_path_buf(),
        )?);
        let oauth = Arc::new(OAuthState::new(oauth_options(&config), pools.clone())?);
        let files = Arc::new(FilesState::new(
            Arc::new(file_options(&config)),
            pools.clone(),
            blobs.clone(),
        ));

        let app = build_app(ServerComponents {
            config: config.clone(),
            pools,
            oauth,
            files,
            blobs,
            plugins: None,
        })?;
        Ok((app, config, blob_dir))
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
    #[case::api_draft_token("/api/plugins/draft/secret-draft-tok", "/api/plugins/draft/[REDACTED]")]
    #[case::old_draft_token("/api/draft/secret-draft-tok", "/api/draft/[REDACTED]")]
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
    async fn raw_routes_reject_origins_and_emit_no_cors_headers() -> anyhow::Result<()> {
        let (app, _config, _blob_dir) = test_app()?;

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

        // OPTIONS preflight -> 405 Method Not Allowed with zero CORS headers
        for uri in ["/u/test-tok/raw", "/f/raw"] {
            let resp_opt = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::OPTIONS)
                        .uri(uri)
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
        }
        Ok(())
    }

    #[tokio::test]
    async fn public_tool_list_is_opt_in_and_keeps_tool_calls_protected() -> anyhow::Result<()> {
        let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"probe","version":"1"}}}"#;
        let initialized = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let list = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
        let call = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"orient","arguments":{}}}"#;
        let batch = format!("[{list},{call}]");
        let duplicate = r#"{"jsonrpc":"2.0","id":4,"method":"tools/list","method":"tools/call"}"#;
        let oversized = format!("{list}{}", " ".repeat(16 * 1024));
        let post = |body: &str, auth: Option<&str>| {
            let mut req = Request::post("/mcp")
                .header(header::HOST, "ctx.example.com")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header(header::CONTENT_TYPE, "application/json")
                .header("mcp-protocol-version", "2025-03-26");
            if let Some(auth) = auth {
                req = req.header(header::AUTHORIZATION, auth);
            }
            req.body(Body::from(body.to_owned()))
        };

        let (app, _config, _blob_dir) = test_app_with("127.0.0.1:8085", true)?;
        let resp = app.clone().oneshot(post(initialize, None)?).await?;
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = app.clone().oneshot(post(initialized, None)?).await?;
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let resp = app.clone().oneshot(post(list, None)?).await?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 64 * 1024).await?)?;
        assert!(
            body["result"]["tools"]
                .as_array()
                .is_some_and(|tools| tools.iter().any(|tool| tool["name"] == "orient")),
            "{body}"
        );

        for (body, auth) in [
            (call, None),
            (batch.as_str(), None),
            (duplicate, None),
            (oversized.as_str(), None),
            ("not json", None),
            (r#"["tools/list"]"#, None),
            (list, Some("Bearer ")),
            (list, Some("Basic abc")),
        ] {
            let resp = app.clone().oneshot(post(body, auth)?).await?;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            assert!(resp.headers().contains_key(header::WWW_AUTHENTICATE));
        }

        let (app, _config, _blob_dir) = test_app()?;
        for body in [initialize, initialized, list] {
            let resp = app.clone().oneshot(post(body, None)?).await?;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        Ok(())
    }

    // axum::serve offers cleartext HTTP/2 as soon as any dependency enables hyper-util's
    // `http2` feature; this fails if a dependency change brings it back.
    #[tokio::test]
    async fn listener_does_not_answer_cleartext_http2() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, Router::new()).await });

        let mut sock = tokio::net::TcpStream::connect(addr).await?;
        sock.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await?;
        let mut reply = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut reply))
            .await?
            .unwrap_or(0);
        // An HTTP/2 server answers with a SETTINGS frame (frame type byte 0x04 at offset 3).
        assert!(
            n < 9 || reply[3] != 0x04,
            "listener answered an HTTP/2 preface"
        );
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn healthz_readyz_proxy_guard_and_mcp_401_work() -> anyhow::Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let (app, config, _blob_dir) = test_app_with_provider(&listener.local_addr()?.to_string())?;
        let idp = Router::new().route(
            "/auth/v1/.well-known/openid-configuration",
            get(|| async {
                Json(serde_json::json!({
                    "issuer": "https://id.ts.example.com/auth/v1/",
                    "authorization_endpoint": "https://id.ts.example.com/auth/v1/authorize",
                    "token_endpoint": "https://id.ts.example.com/auth/v1/token",
                    "jwks_uri": "https://id.ts.example.com/auth/v1/certs"
                }))
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, idp).await });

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
        for (hdr, val) in [
            ("X-Forwarded-For", "203.0.113.10"),
            ("X-Forwarded-Proto", "https"),
            ("Forwarded", "for=203.0.113.10;proto=https"),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/readyz")
                        .header(hdr, val)
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "header={hdr}");
        }

        // 3. /mcp without Bearer -> 401 with initial-scope WWW-Authenticate + Cache-Control: no-store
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
        let www = resp_mcp
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .context("WWW-Authenticate header")?
            .to_str()?;
        assert_eq!(
            www,
            www_authenticate_header(&http_options(&config)).as_str()
        );
        assert!(www.contains(
            r#"resource_metadata="https://ctx.example.com/.well-known/oauth-protected-resource/mcp""#
        ));
        assert!(www.contains(r#"scope="context:read""#));
        assert!(!www.contains("vault:read"));
        assert_eq!(
            resp_mcp
                .headers()
                .get(header::CACHE_CONTROL)
                .context("Cache-Control header")?,
            "no-store"
        );

        // 4. /.well-known/oauth-protected-resource{,/mcp} GET + OPTIONS include Access-Control-Allow-Origin: *
        for path in [
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
        ] {
            let resp_wk = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty())?)
                .await?;
            assert_eq!(resp_wk.status(), StatusCode::OK, "path={path}");
            assert_eq!(
                resp_wk
                    .headers()
                    .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .context("Access-Control-Allow-Origin header")?,
                "*"
            );
            let v: serde_json::Value =
                serde_json::from_slice(&to_bytes(resp_wk.into_body(), 16_384).await?)?;
            assert_eq!(v["resource"], "https://ctx.example.com/mcp");
            assert_eq!(
                v["authorization_servers"],
                serde_json::json!(["https://id.ts.example.com/auth/v1/"])
            );
            assert_eq!(
                v["scopes_supported"],
                serde_json::json!([
                    "context:read",
                    "context:write",
                    "vault:read",
                    "vault:write",
                    "sharing:write"
                ])
            );
        }

        server.abort();
        let resp_wk_opt = app
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/.well-known/oauth-protected-resource/mcp")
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
        let (app, _config, _blob_dir) = test_app()?;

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
    async fn console_mounts_at_root_and_removed_broker_and_admin_routes_404() -> anyhow::Result<()>
    {
        let (app, _config, _blob_dir) = test_app()?;

        // 1. Root Console UI & assets are always mounted even when `[plugins] enabled = false`.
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

        let root_html =
            String::from_utf8(to_bytes(root_resp.into_body(), 64 * 1024).await?.to_vec())?;
        let html = root_html.as_str();
        let mut asset_paths: Vec<String> = ["href=\"/assets/", "src=\"/assets/"]
            .into_iter()
            .flat_map(|attr| {
                html.match_indices(attr).filter_map(move |(idx, _)| {
                    let start = idx + attr.len() - "/assets/".len();
                    let end = html[start..].find('"')?;
                    Some(html[start..start + end].to_string())
                })
            })
            .collect();
        assert_eq!(
            asset_paths.len(),
            2,
            "expected css and app js links in root HTML"
        );
        let app_js_path = asset_paths
            .iter()
            .find(|p| p.starts_with("/assets/app.") && p.ends_with(".js"))
            .context("versioned app.js link")?
            .clone();
        let app_js_resp = app
            .clone()
            .oneshot(Request::builder().uri(&app_js_path).body(Body::empty())?)
            .await?;
        assert_eq!(app_js_resp.status(), StatusCode::OK);
        let app_js_body = String::from_utf8(
            to_bytes(app_js_resp.into_body(), 512 * 1024)
                .await?
                .to_vec(),
        )?;
        let wasm_start = app_js_body
            .find("/assets/myctx-console_bg.")
            .context("versioned wasm path in app.js")?;
        let wasm_end = app_js_body[wasm_start..]
            .find('"')
            .context("closing quote for wasm path")?;
        asset_paths.push(app_js_body[wasm_start..wasm_start + wasm_end].to_string());

        for asset in &asset_paths {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(asset).body(Body::empty())?)
                .await?;
            assert_eq!(resp.status(), StatusCode::OK, "expected 200 for {asset}");
            assert!(resp.headers().contains_key(header::ETAG));
        }

        // 2. Public `/api/auth/providers` and `/api/me` return exact contract payloads.
        let prov_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/auth/providers")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(prov_resp.status(), StatusCode::OK);
        let prov_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(prov_resp.into_body(), 4096).await?)?;
        assert_eq!(
            prov_body,
            serde_json::json!({
                "providers": [{
                    "id": "rauthy",
                    "display_name": "Rauthy",
                    "registration": "group"
                }]
            })
        );

        let me_resp = app
            .clone()
            .oneshot(Request::builder().uri("/api/me").body(Body::empty())?)
            .await?;
        assert_eq!(me_resp.status(), StatusCode::OK);
        let me_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(me_resp.into_body(), 4096).await?)?;
        assert_eq!(me_body["authenticated"], false);
        assert_eq!(me_body["plugins_enabled"], false);
        assert!(me_body.get("is_admin").is_none());
        assert!(me_body.get("can_access_vault").is_none());
        assert!(me_body.get("admin_ui_enabled").is_none());

        // 3. Content & auth API endpoints are mounted (401 when signed out).
        for path in [
            "/api/auth",
            "/api/auth/sessions",
            "/api/auth/identities",
            "/api/auth/activity",
            "/api/content/overview",
            "/api/content/documents",
        ] {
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

        // 4. All removed broker, runtime-admin, and legacy MCP session routes MUST return 404.
        for (method, path) in [
            (Method::GET, "/.well-known/oauth-authorization-server"),
            (Method::GET, "/oauth/authorize"),
            (Method::POST, "/oauth/token"),
            (Method::POST, "/oauth/register"),
            (Method::POST, "/oauth/consent"),
            (Method::POST, "/oauth/revoke"),
            (Method::POST, "/oauth/backchannel-logout/rauthy"),
            (Method::GET, "/api/admin/users"),
            (Method::POST, "/api/admin/users"),
            (Method::GET, "/api/admin/invites"),
            (Method::POST, "/api/auth/sessions/revoke-all"),
            (
                Method::POST,
                "/api/auth/sessions/01950000-0000-7000-8000-000000000001/revoke",
            ),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(path)
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{method} {path}");
        }

        // 5. Plugin-specific endpoints return 404 JSON when plugins are disabled.
        let draft_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/plugins/draft/test-tok")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(draft_resp.status(), StatusCode::NOT_FOUND);
        let draft_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(draft_resp.into_body(), 4096).await?)?;
        assert_eq!(
            draft_json["error"]["message"],
            "Plugins are not enabled on this server."
        );

        // 6. /oauth/callback, /invite/*, and /f/* remain wired.
        let cb_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/oauth/callback")
                    .body(Body::empty())?,
            )
            .await?;
        assert_ne!(cb_resp.status(), StatusCode::NOT_FOUND);

        let file_resp = app
            .oneshot(
                Request::builder()
                    .uri("/f/nonexistent")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(file_resp.status(), StatusCode::NOT_FOUND);
        Ok(())
    }

    #[tokio::test]
    async fn mcp_cors_preflight_allows_streamable_http_methods_and_last_event_id()
    -> anyhow::Result<()> {
        let (app, _config, _blob_dir) = test_app()?;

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
            ["GET", "POST", "DELETE", "OPTIONS"]
                .into_iter()
                .for_each(|m| {
                    assert!(
                        allow_methods.contains(m),
                        "expected {m} in Access-Control-Allow-Methods: {allow_methods}"
                    );
                });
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

    #[cfg(unix)]
    #[tokio::test]
    async fn readyz_checks_mount_identity_and_marker_across_all_local_stores() -> anyhow::Result<()>
    {
        use std::collections::HashMap;
        use std::os::unix::fs::PermissionsExt as _;

        use age::secrecy::ExposeSecret as _;
        use myctx_blobs::{
            GenKekEnvelope, RecipientPolicy, encrypt_gen_kek_envelope, init_local_encrypted_store,
        };
        use myctx_config::StoreSecrets;
        use myctx_keyfiles::AgeRecipient;
        use myctx_types::{StoreId, StoreName};

        let base = myctx_blobs::test_helpers::TestTempDir::new("readyz-multi")?;
        let cas_dir = base.join("cas");
        let enc_dir = base.join("enc");

        // Pre-initialize local encrypted store.
        let id = age::pq::Identity::generate();
        let rec = AgeRecipient::try_new(id.to_public().to_string())?;
        let store_id = StoreId::now_v7();
        let enc_name = StoreName::parse_strict("local_enc")?;
        let (env, _kek, commitment) = GenKekEnvelope::generate(store_id, 1)?;
        let env_ct = encrypt_gen_kek_envelope(
            &env,
            std::slice::from_ref(&rec),
            RecipientPolicy::PqRequired,
        )?;
        let _marker =
            init_local_encrypted_store(&enc_dir, &enc_name, store_id, &env_ct, &[]).await?;

        let toml = format!(
            r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "vault:read", "vault:write"]
required_scopes = ["context:read"]

[files]
default_store = "local_enc"

[files.stores.local]
type = "local"
blob_dir = "{cas}"

[files.stores.local_enc]
type = "local"
blob_dir = "{enc}"

[files.stores.local_enc.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commit}" }}]
recipients = ["{pub_rec}"]
"#,
            cas = cas_dir.display(),
            enc = enc_dir.display(),
            sid = store_id,
            commit = commitment,
            pub_rec = rec.as_str(),
        );

        let mut store_secrets = HashMap::new();
        store_secrets.insert(
            enc_name.clone(),
            StoreSecrets {
                s3: None,
                identities: Some(secrecy::SecretString::from(
                    id.to_string().expose_secret().to_string(),
                )),
                identities_path: None,
            },
        );
        let mut secrets =
            RuntimeSecrets::empty_for_db_url("postgres://myctx_mcp:pw@127.0.0.1:1/context");
        secrets.store_secrets = store_secrets;
        let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
        let registry = Arc::new(myctx_options::stores::open_registry(&config).await?);
        let blobs: Arc<dyn BlobStore> = registry.clone();

        // Lazy pool pointing to unreachable port 1 so DB is deterministically "error",
        // isolating `blob_store` health field in `/readyz` response JSON.
        let main_pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(200))
            .connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:1/context")?;
        let file_pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(200))
            .connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:1/context")?;
        let pools = DbPools::from_pools(
            main_pool,
            file_pool,
            std::time::Duration::from_secs(10),
            std::time::Duration::from_secs(30),
        );
        let oauth = Arc::new(OAuthState::new(oauth_options(&config), pools.clone())?);
        let files = Arc::new(FilesState::with_registry(
            Arc::new(file_options(&config)),
            pools.clone(),
            registry.clone(),
        ));

        let app = build_app(ServerComponents {
            config,
            pools,
            oauth,
            files,
            blobs,
            plugins: None,
        })?;

        // 1. Both local stores healthy -> blob_store == "ok"
        let r1 = app
            .clone()
            .oneshot(Request::builder().uri("/readyz").body(Body::empty())?)
            .await?;
        let v1: serde_json::Value = serde_json::from_slice(&to_bytes(r1.into_body(), 4096).await?)?;
        assert_eq!(v1["blob_store"], "ok", "expected healthy blob_store: {v1}");

        // 2. Tamper/remove `.myctx-store` -> blob_store == "error"
        let marker_path = enc_dir.join(".myctx-store");
        let marker_backup = std::fs::read(&marker_path)?;
        std::fs::remove_file(&marker_path)?;
        let r2 = app
            .clone()
            .oneshot(Request::builder().uri("/readyz").body(Body::empty())?)
            .await?;
        assert_eq!(r2.status(), StatusCode::SERVICE_UNAVAILABLE);
        let v2: serde_json::Value = serde_json::from_slice(&to_bytes(r2.into_body(), 4096).await?)?;
        assert_eq!(
            v2["blob_store"], "error",
            "missing marker must fail /readyz: {v2}"
        );

        // Restore marker -> back to "ok"
        std::fs::write(&marker_path, &marker_backup)?;
        std::fs::set_permissions(&marker_path, std::fs::Permissions::from_mode(0o600))?;
        let r3 = app
            .clone()
            .oneshot(Request::builder().uri("/readyz").body(Body::empty())?)
            .await?;
        let v3: serde_json::Value = serde_json::from_slice(&to_bytes(r3.into_body(), 4096).await?)?;
        assert_eq!(v3["blob_store"], "ok", "restored marker should pass: {v3}");

        // 3. Replace `cas_dir` with a brand-new directory (different st_ino -> simulated mount swap)
        let cas_moved = base.join("cas-moved");
        std::fs::rename(&cas_dir, &cas_moved)?;
        std::fs::create_dir(&cas_dir)?;
        std::fs::set_permissions(&cas_dir, std::fs::Permissions::from_mode(0o700))?;
        let r4 = app
            .oneshot(Request::builder().uri("/readyz").body(Body::empty())?)
            .await?;
        assert_eq!(r4.status(), StatusCode::SERVICE_UNAVAILABLE);
        let v4: serde_json::Value = serde_json::from_slice(&to_bytes(r4.into_body(), 4096).await?)?;
        assert_eq!(
            v4["blob_store"], "error",
            "replaced local root inode must fail /readyz: {v4}"
        );

        Ok(())
    }
}
