use std::collections::{BTreeMap, HashMap};
use std::io::Cursor;
use std::ops::AsyncFnOnce;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::{Router, body};
use cookie::Cookie;
use futures_util::FutureExt as _;
use http::{StatusCode, header};
use myctx_age_keys::AgeIdentities;
use myctx_blobs::BlobStore;
use myctx_caller::Caller;
use myctx_config::stores::open_registry;
use myctx_config::{Config, EmbeddingBackend, RuntimeSecrets, StoreSecrets};
use myctx_connector_host::{ConnectedAccountSyncEngine, ConnectedAccountsHandle};
use myctx_identity::db::{NewWebSession, create_web_session};
use myctx_identity::{CsrfSecret, OAuthState, SessionToken};
use myctx_records::signals::Signals;
use myctx_schema_tests::{
    TestDatabase, begin_role_tx, enroll_embeddings, isolated, new_data_key, store_blob,
};
use myctx_sealing::Keys;
use myctx_server::options::{file_options, oauth_options, pool_options, sync_options};
use myctx_server::{ServerComponents, build_app};
use myctx_test_basics::TestTempDir;
use myctx_transactions::db::DbPools;
use myctx_transactions::options::DatabaseUrl;
use myctx_transactions::tx::UserTx;
use myctx_transfers::FilesState;
use myctx_types::{
    BlobPutResult, BlobRef, EffectiveScopes, EmbeddingProfile, FILE_EXTRACTOR_VERSION, RecordUuid,
    Sha256Hex, StoreId, StoreName, UserId,
};
use reqwest::redirect::Policy;
use reqwest::{Client, Method, Response};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sqlx::{Executor, PgConnection, PgPool};
use tokio::io::AsyncReadExt as _;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::ServiceExt as _;
use url::Url;
use uuid::Uuid;

pub use crate::client::{RECORD_ACCESS, WebClient, named, shown};
use crate::mocks::{MockRauthy, mock_connectors, start_paperless};

pub const FULL_MCP_SCOPES: &str = "context:read context:write sharing:write vault:read vault:write";
pub const NO_VAULT_MCP_SCOPES: &str = "context:read context:write sharing:write";

pub const TEST_OIDC_ISSUER: &str = "https://id.ts.example.com/auth/v1";

pub async fn with_fixture(
    config: &str,
    profiles: BTreeMap<EmbeddingProfile, EmbeddingBackend>,
    router: Option<fn(&TestServer) -> Result<Router>>,
    run: impl AsyncFnOnce(&TestServer) -> Result<()>,
) -> Result<()> {
    isolated(async |db| {
        let (env, listener) = Box::pin(TestServer::setup(db, config, profiles)).await?;
        let server = if let Some(build) = router {
            let app = build(&env)?;
            Some(tokio::spawn(
                async move { axum::serve(listener, app).await },
            ))
        } else {
            drop(listener);
            None
        };
        let outcome = AssertUnwindSafe(Box::pin(run(&env))).catch_unwind().await;
        if let Some(task) = server {
            task.abort();
        }
        env.rauthy.task.abort();
        env.pools.close().await;
        outcome.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
    .await
}

pub fn build_multipart_body(
    boundary: &str,
    fields: &[(&str, &str)],
    file_part: Option<(&str, &str, &str, &[u8])>,
) -> Vec<u8> {
    let mut body = Vec::new();
    fields.iter().for_each(|(name, val)| {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
        );
        body.extend_from_slice(val.as_bytes());
        body.extend_from_slice(b"\r\n");
    });
    if let Some((field_name, filename, content_type, data)) = file_part {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!(
                "Content-Disposition: form-data; name=\"{field_name}\"; filename=\"{filename}\"\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(format!("Content-Type: {content_type}\r\n\r\n").as_bytes());
        body.extend_from_slice(data);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    body
}

pub fn header_str<'a>(resp: &'a Response, name: &header::HeaderName) -> Result<&'a str> {
    resp.headers()
        .get(name)
        .with_context(|| format!("missing {name} header"))?
        .to_str()
        .with_context(|| format!("non-ASCII {name} header"))
}

pub fn assert_no_store_headers(resp: &Response) -> Result<()> {
    assert_eq!(header_str(resp, &header::CACHE_CONTROL)?, "no-store");
    assert_eq!(
        header_str(resp, &header::X_CONTENT_TYPE_OPTIONS)?,
        "nosniff"
    );
    assert_eq!(header_str(resp, &header::REFERRER_POLICY)?, "no-referrer");
    Ok(())
}

pub fn extract_set_cookie_pair(resp: &Response, cookie_name: &str) -> Result<String> {
    let parsed = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|raw| Cookie::parse(raw).ok())
        .find(|c| c.name() == cookie_name && c.max_age() != Some(cookie::time::Duration::ZERO))
        .with_context(|| format!("missing active {cookie_name} Set-Cookie header"))?;
    Ok(parsed.stripped().to_string())
}

pub fn extract_location_url(resp: &Response) -> Result<Url> {
    Ok(Url::parse(header_str(resp, &header::LOCATION)?)?)
}

pub fn extract_query_params(url: &Url) -> HashMap<String, String> {
    url.query_pairs().into_owned().collect()
}

pub fn extract_html_input_value(html: &str, field_name: &str) -> Result<String> {
    let marker = format!(r#"name="{field_name}" value=""#);
    let start = html
        .find(&marker)
        .with_context(|| format!("missing {field_name} marker in HTML"))?
        + marker.len();
    let end = html[start..]
        .find('"')
        .with_context(|| format!("unterminated {field_name} attribute in HTML"))?
        + start;
    Ok(html[start..end].to_string())
}

pub fn json_str<'a>(val: &'a Value, field: &str) -> Result<&'a str> {
    val[field]
        .as_str()
        .with_context(|| format!("missing string field `{field}` in {val}"))
}

pub fn json_uuid(val: &Value, field: &str) -> Result<Uuid> {
    Ok(Uuid::parse_str(json_str(val, field)?)?)
}

pub fn json_arr<'a>(val: &'a Value, field: &str) -> Result<&'a Vec<Value>> {
    val[field]
        .as_array()
        .with_context(|| format!("missing array field `{field}` in {val}"))
}

pub fn count_disk_blobs(blob_dir: &Path) -> usize {
    fn walk(dir: &Path) -> usize {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return 0;
        };
        let mut total = 0;
        rd.flatten().for_each(|entry| {
            let p = entry.path();
            if p.is_dir() {
                total += walk(&p);
            } else if p.is_file() {
                total += 1;
            }
        });
        total
    }
    walk(&blob_dir.join("sha256"))
}

/// Insert a real DB-backed Console web session in `mcp.web_sessions` and return `"lc_session=<raw>"`.
pub async fn mint_web_cookie(
    pools: &DbPools,
    user_id: UserId,
    issuer: &str,
    sub: &str,
) -> Result<String> {
    let token = SessionToken::generate();
    let now = jiff::Timestamp::now();
    create_web_session(
        pools,
        &NewWebSession {
            id: myctx_types::SessionUuid::now_v7(),
            token_hash: token.hash(),
            user_id,
            identity_issuer: myctx_types::StoredOidcIssuer::try_new(issuer)?,
            identity_subject: myctx_types::OidcSubject::try_new(sub)?,
            upstream_sid: None,
            csrf_secret: CsrfSecret::generate(),
            authenticated_at: now,
            eligibility_checked_at: now,
            last_seen_at: now,
            idle_expires_at: now + jiff::SignedDuration::from_hours(24),
            absolute_expires_at: now + jiff::SignedDuration::from_hours(7 * 24),
            user_agent: "e2e-test".to_string(),
        },
    )
    .await
    .map_err(|e| anyhow::anyhow!("failed creating e2e web session: {e:?}"))?;
    Ok(format!("lc_session={}", token.as_ref().expose()))
}

pub struct TestServer {
    pub ephemeral_admin_pool: PgPool,
    pub alice_id: UserId,
    pub bob_id: UserId,
    pub kid_id: UserId,
    pub alice_role: String,
    pub bob_role: String,
    pub kid_role: String,
    pub alice_space: String,
    pub proxy_url: String,
    pub context_url: DatabaseUrl,
    pub blob_dir: PathBuf,
    _blob_dir_guard: TestTempDir,
    pub base_url: String,
    pub config: Arc<Config>,
    pub pools: DbPools,
    pub keys: Keys,
    pub signals: Signals,
    pub sync_engine: Arc<ConnectedAccountSyncEngine>,
    embedding_work: Mutex<tokio::sync::watch::Receiver<()>>,
    pub oauth: Arc<OAuthState>,
    pub rauthy: MockRauthy,
    pub paperless_url: String,
    pub files: Arc<FilesState>,
    pub blobs: Arc<dyn BlobStore>,
    pub http: Client,
}

impl TestServer {
    async fn setup(
        db: &TestDatabase,
        extra_config: &str,
        profiles: BTreeMap<EmbeddingProfile, EmbeddingBackend>,
    ) -> Result<(Self, TcpListener)> {
        let db_name = &db.name;
        let suffix = &db_name[db_name.len() - 12..];
        let alice_role = format!("e2e_alice_{suffix}");
        let bob_role = format!("e2e_bob_{suffix}");
        let kid_role = format!("e2e_kid_{suffix}");
        let alice_space = alice_role.clone();

        let ephemeral_admin_pool = db.admin.clone();
        let proxy_url = db.prepare().await?;
        let alice_id = UserId::from_non_nil(Uuid::now_v7())?;
        let bob_id = UserId::from_non_nil(Uuid::now_v7())?;
        let kid_id = UserId::from_non_nil(Uuid::now_v7())?;
        let seed_users_sql = format!(
            r#"
            INSERT INTO context.users (id, username, display_name, enabled) VALUES
              ('{alice_id}', '{alice_role}', 'Alice', TRUE),
              ('{bob_id}',   '{bob_role}',   'Bob',   TRUE),
              ('{kid_id}',   '{kid_role}',   'Kid',   TRUE);

            INSERT INTO mcp.user_identities (issuer, subject, user_id, email) VALUES
              ('{TEST_OIDC_ISSUER}', 'rauthy-sub-alice', '{alice_id}', 'alice@example.com'),
              ('{TEST_OIDC_ISSUER}', 'rauthy-sub-bob',   '{bob_id}',   'bob@example.com'),
              ('{TEST_OIDC_ISSUER}', 'rauthy-sub-kid',   '{kid_id}',   'kid@example.com');
            "#
        );
        ephemeral_admin_pool
            .execute(sqlx::AssertSqlSafe(seed_users_sql))
            .await
            .context("failed seeding context.users and mcp.user_identities")?;

        {
            let mut tx = begin_role_tx(&ephemeral_admin_pool, "myctx_user", alice_id).await?;
            sqlx::query(
                "INSERT INTO context.circles (name, description, auto_co_own)
                 VALUES ('family', 'Shared family circle', FALSE)",
            )
            .execute(&mut *tx)
            .await
            .context("failed creating starter family circle")?;
            sqlx::query(
                "INSERT INTO context.circle_members (circle, user_id, role)
                 VALUES ('family', $1, 'owner'), ('family', $2, 'write')",
            )
            .bind(bob_id.as_uuid())
            .bind(kid_id.as_uuid())
            .execute(&mut *tx)
            .await
            .context("failed adding starter family circle members")?;
            tx.commit().await?;
        }

        let context_url = DatabaseUrl::try_new(db.owner_url.as_str().into())?;

        let rauthy = MockRauthy::start().await?;
        let paperless_url = start_paperless().await?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let bind_addr = listener.local_addr()?;
        let base_url = format!("http://{bind_addr}");

        let blob_dir_guard = TestTempDir::uncreated("e2e-blobs");
        let blob_dir = blob_dir_guard.path().to_path_buf();

        let toml = format!(
            r#"
[server]
bind_addr = "{bind_addr}"
public_base_url = "{base_url}"
db_max_connections = 6
db_file_pool_connections = 2

[server.origins]
base = "bundled"
additional = ["{base_url}"]

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
internal_url = "http://{rauthy_addr}"
forward_public_host = true
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "sharing:write", "vault:read", "vault:write"]
required_scopes = ["context:read"]

[files]
blob_dir = "{blob_dir}"
max_blob_bytes = 10485760
download_ttl = "15m"
upload_ttl = "10m"
max_inline_image_bytes = 1572864
max_concurrent_transfers = 2
allow_inline_images = true

[connectors]
enabled = true
poll_tick = "1m"
default_poll_interval = "5m"
max_initial_messages = 25
allowed_private_hosts = ["127.0.0.1"]

{extra_config}
"#,
            rauthy_addr = rauthy.addr,
            blob_dir = blob_dir.display(),
        );

        let mut secrets = default_test_runtime_secrets(proxy_url.clone(), HashMap::new());
        secrets.main_key = Some(add_data_key(&ephemeral_admin_pool).await?);
        secrets.embedding_profiles = profiles;
        let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
        config.verify_runtime_prereqs()?;
        let pools = DbPools::connect(&pool_options(&config)?).await?;
        let keys =
            myctx_schema::load_keys(pools.system(), config.secrets.main_key.as_ref()).await?;
        let registry = Arc::new(open_registry(&config).await?);
        let blobs: Arc<dyn BlobStore> = registry.clone();
        let oauth = Arc::new(OAuthState::new(oauth_options(&config), pools.clone())?);
        let signals = Signals::default();
        let files = Arc::new(FilesState::with_registry(
            Arc::new(file_options(&config)),
            pools.clone(),
            keys.clone(),
            signals.clone(),
            registry,
        ));
        let sync_engine = Arc::new(ConnectedAccountSyncEngine::new(
            sync_options(&config),
            pools.clone(),
            keys.clone(),
            signals.clone(),
            files.transfers.store().clone(),
            mock_connectors(),
        ));
        let http = Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(15))
            .build()?;

        Ok((
            Self {
                ephemeral_admin_pool,
                alice_id,
                bob_id,
                kid_id,
                alice_role,
                bob_role,
                kid_role,
                alice_space,
                proxy_url,
                context_url,
                blob_dir,
                _blob_dir_guard: blob_dir_guard,
                base_url,
                config,
                sync_engine,
                embedding_work: Mutex::new(signals.subscribe_embedding_work()),
                pools,
                keys,
                signals,
                oauth,
                rauthy,
                paperless_url,
                files,
                blobs,
                http,
            },
            listener,
        ))
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    pub fn mint_jwt_with_scopes(&self, sub: &str, scope: &str) -> Result<String> {
        let aud = format!("{}/mcp", self.base_url);
        self.rauthy.sign_access_token(&aud, sub, scope)
    }

    // No workers running here. A committed burst leaves one pending wake-up
    // per affected worker, observable without sleeping or polling the database.
    #[track_caller]
    pub fn check_indexing_wakeups(&self, embeddings: bool, extraction: bool) -> Result<()> {
        let mut work = self
            .embedding_work
            .try_lock()
            .context("concurrent indexing checks")?;
        anyhow::ensure!(
            work.changed().now_or_never().transpose()?.is_some() == embeddings,
            "expected embedding wakeup: {embeddings}"
        );
        anyhow::ensure!(
            self.signals
                .wait_for_extraction_work()
                .now_or_never()
                .is_some()
                == extraction,
            "expected extraction wakeup: {extraction}"
        );
        Ok(())
    }

    pub fn alice_jwt(&self) -> Result<String> {
        self.mint_jwt_with_scopes("rauthy-sub-alice", FULL_MCP_SCOPES)
    }

    pub fn bob_jwt(&self) -> Result<String> {
        self.mint_jwt_with_scopes("rauthy-sub-bob", FULL_MCP_SCOPES)
    }

    pub fn kid_jwt(&self) -> Result<String> {
        self.mint_jwt_with_scopes("rauthy-sub-kid", NO_VAULT_MCP_SCOPES)
    }

    pub async fn web_cookie(&self, user_id: UserId, sub: &str) -> Result<String> {
        mint_web_cookie(&self.pools, user_id, TEST_OIDC_ISSUER, sub).await
    }

    pub fn web_client(&self, cookie: impl Into<String>, csrf: impl Into<String>) -> WebClient<'_> {
        WebClient {
            env: self,
            cookie: cookie.into(),
            csrf: csrf.into(),
        }
    }

    pub async fn web_session(&self, user_id: UserId, sub: &str) -> Result<(WebClient<'_>, Value)> {
        let cookie = self.web_cookie(user_id, sub).await?;
        let resp = self
            .http
            .get(self.url("/api/me"))
            .header(header::COOKIE, &cookie)
            .send()
            .await?;
        assert_eq!(resp.status(), StatusCode::OK);
        let me: Value = resp.json().await?;
        assert_eq!(me["authenticated"], true);
        let csrf = json_str(&me, "csrf_token")?.to_string();
        Ok((self.web_client(cookie, csrf), me))
    }

    pub async fn alice_web(&self) -> Result<WebClient<'_>> {
        Ok(self.web_session(self.alice_id, "rauthy-sub-alice").await?.0)
    }

    pub async fn bob_web(&self) -> Result<WebClient<'_>> {
        Ok(self.web_session(self.bob_id, "rauthy-sub-bob").await?.0)
    }

    pub async fn kid_web(&self) -> Result<WebClient<'_>> {
        Ok(self.web_session(self.kid_id, "rauthy-sub-kid").await?.0)
    }

    /// Work for a person on a connection of the administrator, so that a test can go back to it with `RESET ROLE`.
    pub async fn begin_user_tx(&self, user_id: UserId) -> Result<UserTx> {
        let timeout = Duration::from_secs(30);
        let admin = &self.ephemeral_admin_pool;
        let pools = DbPools::from_pools(admin.clone(), admin.clone(), timeout, timeout);
        let scopes = EffectiveScopes::console_full().for_background();
        #[expect(clippy::disallowed_methods, reason = "a caller of the tests")]
        let caller = Caller::new(user_id, scopes, "console-ui");
        Ok(pools.begin_write_tx(&caller).await?)
    }

    /// Add a document through the function of the database, as the console does.
    pub async fn add_document(
        &self,
        user: UserId,
        space: &str,
        title: &str,
        sensitive: bool,
    ) -> Result<RecordUuid> {
        let mut tx = self.begin_user_tx(user).await?;
        let id = RecordUuid::now_v7();
        let (body, sealed) = protect(&self.keys, id, title, sensitive)?;
        sqlx::query(
            "SELECT context.add_record('document', $1, $2, p_body => $3, p_sensitive => $4, p_id => $5, p_sealed => $6)",
        )
        .bind(space)
        .bind(title)
        .bind(body)
        .bind(sensitive)
        .bind(id.as_uuid())
        .bind(sealed)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Store `bytes` and add them as a file.
    pub async fn add_file(
        &self,
        user: UserId,
        file: NewFile<'_>,
        bytes: &[u8],
    ) -> Result<RecordUuid> {
        let max = u64::try_from(bytes.len())?;
        let reader = Box::pin(Cursor::new(bytes.to_vec()));
        let put = self.blobs.put(reader, max).await?;
        let mut tx = self.begin_user_tx(user).await?;
        let id = add_file(
            &mut tx,
            Uuid::now_v7(),
            file,
            StoredBlob::from(&put),
            &self.keys,
        )
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    pub async fn get(&self, path: &str) -> Result<Response> {
        Ok(self.http.get(self.url(path)).send().await?)
    }

    pub async fn get_json(&self, path: &str) -> Result<Value> {
        let resp = self.get(path).await?;
        assert_eq!(resp.status(), StatusCode::OK, "GET {path} failed");
        Ok(resp.json().await?)
    }

    pub async fn post_multipart(
        &self,
        url: &str,
        boundary: &str,
        body: Vec<u8>,
    ) -> Result<Response> {
        Ok(self
            .http
            .post(url)
            .header(header::ORIGIN, &self.base_url)
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body)
            .send()
            .await?)
    }

    pub async fn connected_accounts_api(
        &self,
        method: Method,
        path: &str,
        cookie: Option<&str>,
        csrf: Option<&str>,
        body: Option<Value>,
    ) -> Result<Response> {
        let mut req = self
            .http
            .request(method, self.url(path))
            .header(header::ORIGIN, &self.base_url);
        if let Some(c) = cookie {
            req = req.header(header::COOKIE, c);
        }
        if let Some(tok) = csrf {
            req = req.header("x-csrf-token", tok);
        }
        if let Some(b) = body {
            req = req
                .header(header::CONTENT_TYPE, "application/json")
                .json(&b);
        }
        Ok(req.send().await?)
    }

    pub async fn mcp_raw(&self, jwt: &str, method: &str, params: Value) -> Result<Response> {
        Ok(self
            .http
            .post(self.url("/mcp"))
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(header::CONTENT_TYPE, "application/json")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params
            }))
            .send()
            .await?)
    }

    pub async fn mcp_call(&self, jwt: &str, method: &str, params: Value) -> Result<Value> {
        let resp = self.mcp_raw(jwt, method, params).await?;
        let status = resp.status();
        let body = resp.text().await?;
        anyhow::ensure!(
            status == StatusCode::OK,
            "MCP {method} failed with HTTP {status}: {body}"
        );
        let parsed: Value = serde_json::from_str(&body)
            .with_context(|| format!("invalid JSON-RPC response for {method}: {body}"))?;
        Ok(parsed)
    }

    pub async fn call_tool(
        &self,
        jwt: &str,
        name: &str,
        arguments: Value,
    ) -> Result<(bool, Value, Value)> {
        let rpc = self
            .mcp_call(
                jwt,
                "tools/call",
                json!({
                    "name": name,
                    "arguments": arguments
                }),
            )
            .await?;
        anyhow::ensure!(
            rpc.get("error").is_none(),
            "unexpected JSON-RPC protocol error calling {name}: {rpc}"
        );
        let result = rpc["result"].clone();
        let is_error = result["isError"].as_bool().unwrap_or(false);
        let text = result["content"][0]["text"]
            .as_str()
            .with_context(|| format!("tool {name} returned no text block: {result}"))?;
        let payload: Value = serde_json::from_str(text)
            .with_context(|| format!("tool {name} text was not JSON: {text}"))?;
        Ok((is_error, payload, result))
    }

    pub fn mcp_router(&self) -> Result<Router> {
        self.mcp_router_with(self.config.clone(), None)
    }

    fn mcp_router_with(
        &self,
        config: Arc<Config>,
        connected_accounts: Option<ConnectedAccountsHandle>,
    ) -> Result<Router> {
        let oauth = Arc::new(OAuthState::new(oauth_options(&config), self.pools.clone())?);
        build_app(ServerComponents {
            files: Arc::new(FilesState::new(
                Arc::new(file_options(&config)),
                self.pools.clone(),
                self.keys.clone(),
                self.signals.clone(),
                self.blobs.clone(),
            )),
            config,
            pools: self.pools.clone(),
            keys: self.keys.clone(),
            signals: self.signals.clone(),
            oauth,
            connected_accounts,
        })
    }

    pub async fn retry_on_replica(&self, jwt: &str, arguments: Value) -> Result<Value> {
        self.tool_on_replica(self.config.clone(), jwt, "create_approval_link", arguments)
            .await
    }

    // Independent auth cache and MCP service backed by the same deployment, without connected accounts.
    pub async fn tool_on_replica(
        &self,
        config: Arc<Config>,
        jwt: &str,
        name: &str,
        arguments: Value,
    ) -> Result<Value> {
        let app = self.mcp_router_with(config, None)?;
        self.tool_on(app, jwt, name, arguments).await
    }

    /// The same with connected accounts.
    pub async fn tool_with_accounts(
        &self,
        config: Arc<Config>,
        jwt: &str,
        name: &str,
        arguments: Value,
    ) -> Result<Value> {
        let sync = self.sync_engine.clone();
        let app = self.mcp_router_with(config, Some(ConnectedAccountsHandle { sync }))?;
        self.tool_on(app, jwt, name, arguments).await
    }

    async fn tool_on(&self, app: Router, jwt: &str, name: &str, arguments: Value) -> Result<Value> {
        let request = http::Request::post("/mcp")
            .header(header::HOST, self.config.server.public_host()?)
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(header::CONTENT_TYPE, "application/json")
            .body(body::Body::from(
                json!({
                    "jsonrpc":"2.0","id":1,"method":"tools/call",
                    "params":{"name":name,"arguments":arguments}
                })
                .to_string(),
            ))?;
        let response = app.oneshot(request).await?;
        assert_eq!(response.status(), StatusCode::OK);
        let rpc: Value =
            serde_json::from_slice(&body::to_bytes(response.into_body(), 65536).await?)?;
        Ok(serde_json::from_str(json_str(
            &rpc["result"]["content"][0],
            "text",
        )?)?)
    }

    pub async fn tool_ok(&self, jwt: &str, name: &str, arguments: Value) -> Result<Value> {
        let (is_err, payload, _) = self.call_tool(jwt, name, arguments).await?;
        assert!(!is_err, "tool {name} failed unexpectedly: {payload}");
        Ok(payload)
    }

    /// The group of myctx in the answer of `search`, with its hits as `records`, like in the answer of the console.
    pub async fn search_records(&self, jwt: &str, arguments: Value) -> Result<Value> {
        let mut found = self.tool_ok(jwt, "search", arguments).await?;
        let mut group = found["groups"][0].take();
        assert_eq!(group["in"], "myctx", "{group}");
        group["records"] = group["hits"].take();
        Ok(group)
    }

    pub async fn tool_err(
        &self,
        jwt: &str,
        name: &str,
        arguments: Value,
        expected_code: &str,
    ) -> Result<Value> {
        let (is_err, payload, _) = self.call_tool(jwt, name, arguments).await?;
        assert!(
            is_err,
            "expected tool {name} to fail with {expected_code}, got ok: {payload}"
        );
        assert_eq!(
            payload["error"]["code"], expected_code,
            "tool {name} returned unexpected error code: {payload}"
        );
        Ok(payload)
    }

    pub async fn download_raw(&self, jwt: &str, file_id: Uuid) -> Result<Response> {
        self.download_version(jwt, file_id, None).await
    }

    /// Without `version`, the current one.
    pub async fn download_version(
        &self,
        jwt: &str,
        file_id: Uuid,
        version: Option<i32>,
    ) -> Result<Response> {
        let gf = self
            .tool_ok(
                jwt,
                "get_record",
                json!({ "id": file_id, "version": version, "file_as": "download" }),
            )
            .await?;
        let (name, value) = json_str(&gf, "raw_download_header")?
            .split_once(": ")
            .context("download header")?;
        Ok(self
            .http
            .get(json_str(&gf, "raw_download_url")?)
            .header(name, value)
            .send()
            .await?)
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn default_test_runtime_secrets(
    db_url: String,
    store_secrets: HashMap<StoreName, StoreSecrets>,
) -> RuntimeSecrets {
    let mut secrets = RuntimeSecrets::empty_for_db_url(db_url.into());
    secrets.store_secrets = store_secrets;
    secrets
}

pub fn encryption_toml_block(
    store_name: &str,
    store_id: StoreId,
    active_gen: u32,
    min_next_gen: u32,
    gens: &[(u32, &str)],
    recipients: &[&str],
) -> String {
    let gens_toml: Vec<String> = gens
        .iter()
        .map(|(id, c)| format!("  {{ id = {id}, commitment = \"{c}\" }},"))
        .collect();
    let recs_toml: Vec<String> = recipients.iter().map(|r| format!("  \"{r}\",")).collect();
    format!(
        "[files.stores.{store_name}.encryption]\n\
         mode = \"encrypted\"\n\
         store_id = \"{store_id}\"\n\
         recipient_policy = \"pq-required\"\n\
         active_gen = {active_gen}\n\
         min_next_gen = {min_next_gen}\n\
         generations = [\n\
         {gens}\n\
         ]\n\
         recipients = [\n\
         {recs}\n\
         ]\n",
        gens = gens_toml.join("\n"),
        recs = recs_toml.join("\n"),
    )
}

/// Contents of a file that are in a store already.
pub struct StoredBlob<'a> {
    pub uri: String,
    pub size_bytes: u64,
    pub checksum: &'a str,
}

impl<'a> From<&'a BlobPutResult> for StoredBlob<'a> {
    fn from(put: &'a BlobPutResult) -> Self {
        Self {
            uri: put.blob_ref.to_uri(),
            size_bytes: put.size_bytes,
            checksum: &put.sha256_hex,
        }
    }
}

pub struct NewFile<'a> {
    pub space: &'a str,
    pub filename: &'a str,
    pub mime_type: &'a str,
    pub sensitive: bool,
    /// The document that it belongs to, or none for a file alone.
    pub attach_to: Option<Uuid>,
}

/// Give the database a key, and return the main key that opens it.
pub async fn add_data_key(admin: &PgPool) -> Result<AgeIdentities> {
    let (key, _, main_key) = new_data_key()?;
    sqlx::query("INSERT INTO mcp.database_key (sealed, proof) VALUES ($1, $2)")
        .bind(key.sealed)
        .bind(key.proof)
        .execute(admin)
        .await?;
    Ok(main_key)
}

/// What the database gets as the text and the encrypted text of a record.
pub fn protect<'a>(
    keys: &Keys,
    record: RecordUuid,
    text: &'a str,
    sensitive: bool,
) -> Result<(&'a str, Option<Vec<u8>>)> {
    if !sensitive {
        return Ok((text, None));
    }
    let sealed = keys
        .seal_text(record, &text.parse()?)
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    Ok(("", Some(sealed.into_inner())))
}

/// Add a file through the functions of the database. `version` is the ID of its first version.
pub async fn add_file(
    conn: &mut PgConnection,
    version: Uuid,
    file: NewFile<'_>,
    blob: StoredBlob<'_>,
    keys: &Keys,
) -> Result<RecordUuid> {
    sqlx::query("SELECT context.add_blob($1, $2, $3)")
        .bind(blob.checksum)
        .bind(i64::try_from(blob.size_bytes)?)
        .bind(blob.uri)
        .execute(&mut *conn)
        .await?;
    let id = RecordUuid::now_v7();
    let (_, sealed) = protect(keys, id, "", file.sensitive)?;
    sqlx::query(
        "SELECT context.add_record('file', $1, $2, p_sensitive => $3, p_mime => $4, p_checksum => $5,
                                   p_version => $6, p_attach_to => $7, p_id => $8, p_sealed => $9)",
    )
    .bind(file.space)
    .bind(file.filename)
    .bind(file.sensitive)
    .bind(file.mime_type)
    .bind(blob.checksum)
    .bind(version)
    .bind(file.attach_to)
    .bind(id.as_uuid())
    .bind(sealed)
    .execute(conn)
    .await?;
    Ok(id)
}

/// Attach a file to a document as the person who saved it last, and perhaps archive the file.
pub async fn attach_stored_file(
    pool: &PgPool,
    version: Uuid,
    document_id: Uuid,
    filename: &str,
    mime_type: &str,
    blob: StoredBlob<'_>,
    archived: bool,
) -> Result<()> {
    let (space, user): (String, Uuid) =
        sqlx::query_as("SELECT space, updated_by FROM context.records WHERE id = $1")
            .bind(document_id)
            .fetch_one(pool)
            .await?;
    // The pool can belong to the owner of the database, who cannot take another role.
    let mut tx = pool.begin().await?;
    sqlx::query(
        "SELECT set_config('myctx.user_id', $1, true), set_config('myctx.scopes', 'console:full', true),
                set_config('myctx.caller', 'background', true)",
    )
    .bind(user.to_string())
    .execute(&mut *tx)
    .await?;
    let file = NewFile {
        space: &space,
        filename,
        mime_type,
        sensitive: false,
        attach_to: Some(document_id),
    };
    let id = add_file(&mut tx, version, file, blob, &Keys::default()).await?;
    if archived {
        archive_file(&mut tx, id).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Check that a document has this file, and that its contents in the store are the expected ones.
pub async fn check_attachment(
    pool: &PgPool,
    store: &dyn BlobStore,
    document: Uuid,
    file: Uuid,
    expected: &[u8],
) -> Result<()> {
    let uri: String = sqlx::query_scalar(
        "SELECT b.uri FROM context.record_versions f JOIN context.blobs b ON b.sha256 = f.checksum
         JOIN context.record_links l ON l.to_id = f.record_id AND l.relation = 'attachment'
         WHERE f.id = $1 AND l.from_id = $2",
    )
    .bind(file)
    .bind(document)
    .fetch_one(pool)
    .await?;
    let mut opened = store
        .open_range(
            &BlobRef::parse_uri(&uri).context("invalid attachment URI")?,
            0,
            None,
            Some(expected.len() as u64),
            &Sha256Hex::try_new(sha256_hex(expected))?,
        )
        .await?;
    let mut data = Vec::new();
    opened.reader.read_to_end(&mut data).await?;
    assert_eq!(data, expected);
    Ok(())
}

pub async fn archive_file(conn: &mut PgConnection, file: RecordUuid) -> Result<()> {
    sqlx::query("UPDATE context.records SET archived_at = now() WHERE id = $1")
        .bind(file.into_uuid())
        .execute(conn)
        .await?;
    Ok(())
}

/// Turn on semantic search for `mom` and add an ordinary document and file, and a sensitive one of each.
/// A model may have three pieces: the document, the name of the file and its page.
pub async fn add_embedding_sources(admin: &PgPool, mom: Uuid) -> Result<()> {
    enroll_embeddings(admin, mom).await?;
    let contents = store_blob(admin, "contents").await?;
    let mut tx = begin_role_tx(admin, "myctx_user", mom).await?;
    sqlx::query(
        "SELECT context.add_record('document', 'mom', 'Note', p_sensitive => s, p_sealed => CASE WHEN s THEN $2 END),
                context.add_record('file', 'mom', 'scan.pdf', p_sensitive => s, p_mime => 'application/pdf',
                                   p_checksum => $1, p_sealed => CASE WHEN s THEN $2 END)
         FROM unnest(ARRAY[false, true]) s",
    )
    .bind(contents)
    // Nobody opens it here.
    .bind([&[2_u8][..], &[0; 48]].concat())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
         SELECT id, record_id, $1, 1, 'text' FROM context.record_versions WHERE kind = 'file' AND sealed IS NULL",
    )
    .bind(FILE_EXTRACTOR_VERSION)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Save vectors of all models for these pieces. The page has four letters and gets vectors for three of them.
pub async fn add_vectors_without_the_last_letter(admin: &PgPool) -> Result<()> {
    sqlx::query(
        "INSERT INTO context.record_chunks
           (version_id, record_id, model, extractor, page_no, chunk_no, start_char, end_char, embedding)
         SELECT v.id, v.record_id, m.model, p, p, 0, 0, 3 * p, ARRAY[1, 0, 0]::real[]
         FROM context.embedding_models m, context.record_versions v, generate_series(0, 1) p
         WHERE p = 0 OR v.kind = 'file'",
    )
    .execute(admin)
    .await?;
    Ok(())
}

/// Add the vectors for the last letter.
pub async fn complete_vectors(admin: &PgPool) -> Result<()> {
    sqlx::query("UPDATE context.record_chunks SET end_char = 4 * page_no")
        .execute(admin)
        .await?;
    Ok(())
}
