use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::Router;
use myctx_access::Access;
use myctx_config::Config;
use myctx_config::search::search_options;
use myctx_connector_host::{ConnectedAccountsHandle, Connections};
use myctx_identity::{OAuthState, SignIns};
use myctx_mcp::ToolDeps;
use myctx_records::Records;
use myctx_records::changes::Changes;
use myctx_records::signals::Signals;
use myctx_search::Search;
use myctx_transactions::Keys;
use myctx_transactions::db::DbPools;
use myctx_transfers::{FileTransfers, FilesState};
use myctx_web_server::{Readiness, WebServer};

use crate::options::{http_options, mcp_options};

/// All wired runtime components needed to assemble the HTTP application router.
pub struct ServerComponents {
    pub config: Arc<Config>,
    pub pools: DbPools,
    pub keys: Keys,
    pub signals: Signals,
    pub oauth: Arc<OAuthState>,
    pub files: Arc<FilesState>,
    pub connected_accounts: Option<ConnectedAccountsHandle>,
}

/// Create the services, and give them to the web server and to the tools of assistants.
pub fn build_app(components: ServerComponents) -> Result<Router> {
    let ServerComponents {
        config,
        pools,
        keys,
        signals,
        oauth,
        files,
        connected_accounts,
    } = components;

    let access = Access::new(pools.clone());
    let records = Records::new(pools.clone(), keys.clone(), signals.clone());
    let changes = Changes::new(
        pools.clone(),
        keys.clone(),
        signals,
        config.server.trash_days,
    );
    let search = Search::new(
        Arc::new(search_options(&config)),
        pools.clone(),
        keys.clone(),
    );
    let sign_ins = SignIns::new(pools.clone());
    let connections = Connections::new(pools.clone(), keys, crate::connectors::connectors());
    let mcp = myctx_mcp::streamable_http_service(ToolDeps {
        options: Arc::new(mcp_options(&config)?),
        access: access.clone(),
        records: records.clone(),
        changes: changes.clone(),
        search: search.clone(),
        connections: connections.clone(),
        transfers: files.transfers.clone(),
        connected_accounts: connected_accounts.clone(),
    })?;
    let transfers = files.transfers.clone();
    let has_stores = !config.files.stores.is_empty();
    myctx_web_server::router(WebServer {
        options: Arc::new(http_options(&config)),
        access,
        records,
        changes,
        search,
        sign_ins,
        connections,
        oauth,
        files,
        connected_accounts,
        mcp,
        ready: Arc::new(move || Box::pin(readiness(pools.clone(), transfers.clone(), has_stores))),
    })
}

/// The response only says "error", so the reason goes to the log.
fn ready_or_warn<T>(component: &str, check: anyhow::Result<T>) -> bool {
    if let Err(err) = &check {
        tracing::warn!(component, error = %format!("{err:#}"), "readiness check failed");
    }
    check.is_ok()
}

async fn readiness(pools: DbPools, transfers: Arc<FileTransfers>, has_stores: bool) -> Readiness {
    let db_check = tokio::time::timeout(
        Duration::from_secs(2),
        sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(pools.system()),
    )
    .await
    .map_err(anyhow::Error::from)
    .and_then(|res| Ok(res?));
    let db_ok = ready_or_warn("database", db_check);

    let blob_ok = has_stores && {
        let blob_check = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::task::spawn_blocking(move || transfers.check_local_stores()),
        )
        .await
        .map_err(anyhow::Error::from)
        .and_then(|joined| Ok(joined??));
        ready_or_warn("blob_store", blob_check)
    };

    Readiness {
        database: db_ok,
        blob_store: blob_ok,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use anyhow::Context as _;
    use axum::Json;
    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request, StatusCode, header};
    use axum::routing::get;
    use myctx_blobs::LocalPlaintextBlobStore;
    use myctx_config::{Config, RuntimeSecrets};
    use myctx_identity::OAuthState;
    use myctx_transactions::db::DbPools;
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt as _;

    use super::*;
    use crate::options::{file_options, oauth_options};

    fn test_app() -> anyhow::Result<(Router, Arc<Config>, myctx_test_basics::TestTempDir)> {
        test_app_with_provider("127.0.0.1:8085")
    }

    fn test_app_with_provider(
        addr: &str,
    ) -> anyhow::Result<(Router, Arc<Config>, myctx_test_basics::TestTempDir)> {
        test_app_with(addr, false)
    }

    fn test_app_with(
        addr: &str,
        public_tool_list: bool,
    ) -> anyhow::Result<(Router, Arc<Config>, myctx_test_basics::TestTempDir)> {
        let blob_dir = myctx_test_basics::TestTempDir::uncreated("srv-test");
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

        let secrets = RuntimeSecrets::empty_for_db_url(
            "postgres://myctx_mcp:pw@127.0.0.1:5432/context".into(),
        );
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
        let blobs = Arc::new(LocalPlaintextBlobStore::open(
            blob_dir.path().to_path_buf(),
        )?);
        let oauth = Arc::new(OAuthState::new(oauth_options(&config), pools.clone())?);
        let signals = Signals::default();
        let files = Arc::new(FilesState::new(
            Arc::new(file_options(&config)),
            pools.clone(),
            Keys::default(),
            signals.clone(),
            blobs,
        ));

        let app = build_app(ServerComponents {
            config: config.clone(),
            pools,
            keys: Keys::default(),
            signals,
            oauth,
            files,
            connected_accounts: None,
        })?;
        Ok((app, config, blob_dir))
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
        let (app, _config, _blob_dir) =
            test_app_with_provider(&listener.local_addr()?.to_string())?;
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
        assert!(resp.headers().contains_key("x-request-id"));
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
            r#"Bearer realm="myctx", resource_metadata="https://ctx.example.com/.well-known/oauth-protected-resource/mcp", scope="context:read""#
        );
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

        // 1. Root Console UI & assets are always mounted even when `[connectors] enabled = false`.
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
        assert_eq!(me_body["connectors_enabled"], false);
        assert!(me_body.get("is_admin").is_none());
        assert!(me_body.get("can_access_vault").is_none());
        assert!(me_body.get("admin_ui_enabled").is_none());

        // 3. Content & auth API endpoints are mounted (401 when signed out).
        for path in ["/api/auth", "/api/content/overview", "/api/content/records"] {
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
            (Method::GET, "/api/auth/sessions"),
            (Method::GET, "/api/auth/identities"),
            (Method::GET, "/api/auth/activity"),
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

        // 5. Connected account-specific endpoints return 404 JSON when connected accounts are disabled.
        let draft_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/connected-accounts/draft/test-tok")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(draft_resp.status(), StatusCode::NOT_FOUND);
        let draft_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(draft_resp.into_body(), 4096).await?)?;
        assert_eq!(
            draft_json["error"]["message"],
            "Connected accounts are not enabled on this server."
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
        use myctx_age_keys::{AgeIdentities, AgeRecipient, ClassicalKeys};
        use myctx_blobs::maintenance::NewGeneration;
        use myctx_blobs::options::KeyLocation;
        use myctx_config::StoreSecrets;
        use myctx_test_stores::init_test_keys;
        use myctx_types::StoreName;

        let base = myctx_test_basics::TestTempDir::new("readyz-multi")?;
        let cas_dir = base.join("cas");
        let enc_dir = base.join("enc");

        // Pre-initialize local encrypted store.
        let id = age::pq::Identity::generate();
        let rec = AgeRecipient::try_new(id.to_public().to_string())?;
        let enc_name = StoreName::parse_strict("local_enc")?;
        let location = KeyLocation::Local {
            blob_dir: enc_dir.clone(),
        };
        let NewGeneration {
            store_id,
            commitment,
            ..
        } = init_test_keys(&enc_name, location, &rec).await?;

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
                identities: Some(AgeIdentities::parse(
                    &id.to_string().expose_secret().into(),
                    ClassicalKeys::Refused,
                )?),
            },
        );
        let mut secrets =
            RuntimeSecrets::empty_for_db_url("postgres://myctx_mcp:pw@127.0.0.1:1/context".into());
        secrets.store_secrets = store_secrets;
        let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
        let registry = Arc::new(myctx_config::stores::open_registry(&config).await?);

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
        let signals = Signals::default();
        let files = Arc::new(FilesState::with_registry(
            Arc::new(file_options(&config)),
            pools.clone(),
            Keys::default(),
            signals.clone(),
            registry.clone(),
        ));

        let app = build_app(ServerComponents {
            config,
            pools,
            keys: Keys::default(),
            signals,
            oauth,
            files,
            connected_accounts: None,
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
