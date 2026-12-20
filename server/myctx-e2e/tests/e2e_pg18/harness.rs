use std::collections::{BTreeMap, HashMap};
use std::ops::AsyncFnOnce;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use anyhow::{Context, Result};
use axum::{Router, body, middleware};
use cookie::Cookie;
use futures_util::FutureExt as _;
use http::{StatusCode, header};
use myctx::config::{
    Config, EmbeddingBackend, RuntimeSecrets, StoreSecrets, normalize_database_url,
};
use myctx::db::{DbPools, NewWebSession};
use myctx::files::{FilesState, InMemoryCapabilityStore};
use myctx::oauth::{OAuthState, generate_random_token, hash_token};
use myctx::server::{ServerComponents, build_app};
use myctx::sources::{SourceCipher, SourceDraftStore, SourceSyncEngine, SourcesHandle};
use myctx::types::CapabilityStore;
use myctx::validated::{StoreId, StoreName, UserId};
use myctx_blobs::test_helpers::TestTempDir;
use myctx_blobs::{BlobStore, LocalFsBlobStore, encode_hex_lower};
use reqwest::redirect::Policy;
use reqwest::{Client, Method, Response};
use secrecy::SecretString;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Executor, PgPool, Postgres, Transaction};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::ServiceExt as _;
use url::Url;
use uuid::Uuid;

use super::mocks::{MockImapTransport, MockPaperlessTransport, MockRauthy};

pub const FULL_MCP_SCOPES: &str =
    "context:read context:write sharing:write vault:read vault:write sources:read sources:write";
pub const NO_VAULT_MCP_SCOPES: &str =
    "context:read context:write sharing:write sources:read sources:write";

pub const ROLES_SQL: &str = myctx::ROLES_SQL;
pub const TEST_OIDC_ISSUER: &str = "https://id.ts.example.com/auth/v1";
pub const TEST_PROXY_PW: &str = "myctx_mcp_e2e_pw";

pub static ROLE_BOOTSTRAP_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

fn check_prerequisite(available: bool, required: bool, name: &str, setting: &str) -> Result<bool> {
    anyhow::ensure!(available || !required, "{name} requires {setting}");
    Ok(available)
}

fn live_prerequisite(available: bool, name: &str, setting: &str) -> Result<bool> {
    let required = std::env::var_os("GITHUB_ACTIONS").is_some();
    if !check_prerequisite(available, required, name, setting)? {
        eprintln!("SKIPPED {name}: set {setting} to run this test.");
    }
    Ok(available)
}

fn test_admin_url(name: &str) -> Result<Option<String>> {
    let url = std::env::var("MYCTX_TEST_ADMIN_URL")
        .ok()
        .filter(|v| !v.trim().is_empty());
    live_prerequisite(url.is_some(), name, "MYCTX_TEST_ADMIN_URL")?;
    Ok(url)
}

pub fn pgvector_enabled(name: &str) -> Result<bool> {
    live_prerequisite(
        std::env::var("MYCTX_TEST_PGVECTOR").as_deref() == Ok("1"),
        name,
        "MYCTX_TEST_PGVECTOR=1",
    )
}

#[test]
fn missing_live_prerequisites_are_errors_in_ci() -> Result<()> {
    for setting in ["MYCTX_TEST_ADMIN_URL", "MYCTX_TEST_PGVECTOR=1"] {
        let result = check_prerequisite(false, true, "test", setting);
        assert!(result.is_err_and(|err| err.to_string().contains(setting)));
        assert!(!check_prerequisite(false, false, "test", setting)?);
        assert!(check_prerequisite(true, true, "test", setting)?);
    }
    Ok(())
}

pub async fn run_e2e_test<F>(test_name: &str, run: F) -> Result<()>
where
    F: AsyncFnOnce(&E2eEnv) -> Result<()>,
{
    run_configured_test(test_name, "", Default::default(), run).await
}

pub async fn run_configured_test<F>(
    test_name: &str,
    config: &str,
    profiles: BTreeMap<String, EmbeddingBackend>,
    run: F,
) -> Result<()>
where
    F: AsyncFnOnce(&E2eEnv) -> Result<()>,
{
    with_test_database(test_name, async |db| {
        let env = Box::pin(E2eEnv::setup(db, config, profiles)).await?;
        let outcome = AssertUnwindSafe(Box::pin(run(&env))).catch_unwind().await;
        env.teardown().await;
        outcome.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
    .await
}

#[tokio::test]
async fn panic_drops_test_database() -> Result<()> {
    let Some(url) = test_admin_url("panic_drops_test_database")? else {
        return Ok(());
    };
    let mut name = String::new();
    let outcome = AssertUnwindSafe(with_test_database(
        "panic_drops_test_database",
        async |db| {
            name.clone_from(&db.name);
            std::panic::resume_unwind(Box::new("exercise cleanup"));
        },
    ))
    .catch_unwind()
    .await;
    assert!(outcome.is_err() && !name.is_empty());
    let maintenance = replace_db_and_creds(&url, None, None, "postgres")?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&maintenance)
        .await?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_database WHERE datname = $1)")
            .bind(name)
            .fetch_one(&pool)
            .await?;
    assert!(!exists);
    Ok(())
}

pub struct TestDatabase {
    pub name: String,
    pub admin: PgPool,
    pub owner_url: String,
}

// Start with the same extensions for migrations, restores and application tests.
// Keep cleanup outside the unwind boundary, including failures during setup.
pub async fn with_test_database(
    test_name: &str,
    run: impl AsyncFnOnce(&TestDatabase) -> Result<()>,
) -> Result<()> {
    let Some(url) = test_admin_url(test_name)? else {
        return Ok(());
    };
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let name = format!("lc_e2e_{}", Uuid::now_v7().simple());
    let maintenance = replace_db_and_creds(&url, None, None, "postgres")?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&maintenance)
        .await?;
    ensure_context_role(&pool).await?;
    pool.execute(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE {name} OWNER context"
    )))
    .await?;

    let outcome = AssertUnwindSafe(async {
        let admin_url = replace_db_and_creds(&url, None, None, &name)?;
        let admin = PgPoolOptions::new()
            .max_connections(4)
            .connect(&admin_url)
            .await?;
        admin
            .execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
            .await?;
        admin
            .execute("CREATE EXTENSION IF NOT EXISTS unaccent")
            .await?;
        let owner_url = replace_db_and_creds(&url, Some("context"), Some("context"), &name)?;
        let db = TestDatabase {
            name: name.clone(),
            admin,
            owner_url,
        };
        let result = Box::pin(run(&db)).await;
        db.admin.close().await;
        result
    })
    .catch_unwind()
    .await;
    let cleanup = pool
        .execute(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE {name} WITH (FORCE)"
        )))
        .await;
    pool.close().await;
    outcome.unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
    cleanup?;
    Ok(())
}

fn replace_db_and_creds(
    base_url: &str,
    user: Option<&str>,
    password: Option<&str>,
    database: &str,
) -> Result<String> {
    let normalized = normalize_database_url(base_url);
    let mut url = Url::parse(&normalized).context("invalid MYCTX_TEST_ADMIN_URL")?;
    if let Some(u) = user {
        url.set_username(u)
            .map_err(|_| anyhow::anyhow!("failed to set username on DB URL"))?;
    }
    if let Some(pw) = password {
        url.set_password(Some(pw))
            .map_err(|_| anyhow::anyhow!("failed to set password on DB URL"))?;
    }
    url.set_path(&format!("/{database}"));
    Ok(url.to_string())
}

async fn ensure_context_role(admin_pool: &PgPool) -> Result<()> {
    let _guard = ROLE_BOOTSTRAP_LOCK.lock().await;
    let context_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'context')")
            .fetch_one(admin_pool)
            .await?;
    if !context_exists {
        admin_pool
            .execute("CREATE ROLE context LOGIN PASSWORD 'context'")
            .await?;
    }
    Ok(())
}

pub fn build_multipart_body(
    boundary: &str,
    fields: &[(&str, &str)],
    file_part: Option<(&str, &str, &str, &[u8])>,
) -> Vec<u8> {
    let mut body = Vec::new();
    for (name, val) in fields {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
        );
        body.extend_from_slice(val.as_bytes());
        body.extend_from_slice(b"\r\n");
    }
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
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                total += walk(&p);
            } else if p.is_file() {
                total += 1;
            }
        }
        total
    }
    walk(&blob_dir.join("sha256"))
}

pub async fn begin_role_tx<'a>(
    pool: &'a PgPool,
    role: &str,
    user_id: UserId,
) -> Result<Transaction<'a, Postgres>> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "SELECT
           pg_catalog.set_config('role', $1, true),
           pg_catalog.set_config('myctx.user_id', $2, true),
           pg_catalog.set_config('myctx.scopes', 'console:full', true),
           pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
    )
    .bind(role)
    .bind(user_id.to_string())
    .execute(&mut *tx)
    .await?;
    Ok(tx)
}

/// Insert a real DB-backed Console web session in `mcp.web_sessions` and return `"lc_session=<raw>"`.
pub async fn mint_web_cookie(
    pools: &DbPools,
    user_id: UserId,
    issuer: &str,
    sub: &str,
) -> Result<String> {
    let raw_tok = format!("lc_ws_{}", generate_random_token());
    let token_hash = hash_token(&raw_tok);
    let now = chrono::Utc::now();
    pools
        .create_web_session(&NewWebSession {
            id: Uuid::now_v7(),
            token_hash,
            user_id,
            identity_issuer: issuer.to_string(),
            identity_subject: sub.to_string(),
            upstream_sid: None,
            csrf_secret: hash_token(&generate_random_token()),
            authenticated_at: now,
            eligibility_checked_at: now,
            last_seen_at: now,
            idle_expires_at: now + chrono::Duration::hours(24),
            absolute_expires_at: now + chrono::Duration::days(7),
            user_agent: "e2e-test".to_string(),
        })
        .await
        .map_err(|e| anyhow::anyhow!("failed creating e2e web session: {e:?}"))?;
    Ok(format!("lc_session={raw_tok}"))
}

pub struct E2eEnv {
    pub ephemeral_admin_pool: PgPool,
    pub db_name: String,
    pub alice_id: UserId,
    pub bob_id: UserId,
    pub kid_id: UserId,
    pub alice_role: String,
    pub bob_role: String,
    pub kid_role: String,
    pub alice_space: String,
    pub proxy_url: String,
    pub context_url: String,
    pub blob_dir: PathBuf,
    _blob_dir_guard: TestTempDir,
    pub base_url: String,
    pub config: Arc<Config>,
    pub pools: DbPools,
    embedding_work: Mutex<tokio::sync::watch::Receiver<()>>,
    pub oauth: Arc<OAuthState>,
    pub rauthy: MockRauthy,
    pub server_task: tokio::task::JoinHandle<()>,
    pub http: Client,
}

impl E2eEnv {
    async fn setup(
        db: &TestDatabase,
        extra_config: &str,
        profiles: BTreeMap<String, EmbeddingBackend>,
    ) -> Result<Self> {
        let db_name = db.name.clone();
        let suffix = &db_name[db_name.len() - 12..];
        let alice_role = format!("e2e_alice_{suffix}");
        let bob_role = format!("e2e_bob_{suffix}");
        let kid_role = format!("e2e_kid_{suffix}");
        let alice_space = alice_role.clone();
        let proxy_pw = TEST_PROXY_PW;

        let ephemeral_admin_pool = db.admin.clone();
        {
            let mut conn = ephemeral_admin_pool.acquire().await?;
            conn.execute("SET ROLE context").await?;
            for m in myctx::up_migrations() {
                conn.execute(sqlx::AssertSqlSafe(m.sql.as_ref()))
                    .await
                    .with_context(|| {
                        format!("failed applying {} ({})", m.version, m.description)
                    })?;
            }
            conn.execute("RESET ROLE").await?;
        }

        {
            let _guard = ROLE_BOOTSTRAP_LOCK.lock().await;
            ephemeral_admin_pool
                .execute(ROLES_SQL)
                .await
                .context("failed applying myctx::ROLES_SQL")?;
            ephemeral_admin_pool
                .execute(sqlx::AssertSqlSafe(format!(
                    "ALTER ROLE myctx_mcp PASSWORD '{proxy_pw}' CONNECTION LIMIT 100"
                )))
                .await?;
        }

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
            let mut tx = begin_role_tx(&ephemeral_admin_pool, "myctx_vault", alice_id).await?;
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

        let context_url = db.owner_url.clone();
        let proxy_url =
            replace_db_and_creds(&context_url, Some("myctx_mcp"), Some(proxy_pw), &db_name)?;

        let rauthy = MockRauthy::start().await?;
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
allow_secrets = true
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
scopes_supported = ["context:read", "context:write", "sharing:write", "vault:read", "vault:write", "sources:read", "sources:write"]
required_scopes = ["context:read"]

[files]
blob_dir = "{blob_dir}"
inline_threshold_bytes = 0
max_blob_bytes = 10485760
download_ttl_secs = 900
upload_ttl_secs = 600
max_inline_image_bytes = 1572864
max_concurrent_transfers = 2
allow_inline_images = true

[sources]
enabled = true
poll_tick_secs = 60
default_poll_interval_secs = 300
max_initial_messages = 25

{extra_config}
"#,
            rauthy_addr = rauthy.addr,
            blob_dir = blob_dir.display(),
        );

        let sources_key_hex = "a5".repeat(32);
        let mut secrets = RuntimeSecrets::empty_for_db_url(proxy_url.clone());
        secrets.sources_key = Some(SecretString::from(sources_key_hex));
        secrets.embedding_profiles = profiles;
        let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
        config.verify_runtime_prereqs()?;
        let pools = DbPools::connect(&config).await?;
        let blobs: Arc<dyn BlobStore> = Arc::new(LocalFsBlobStore::open(blob_dir.clone())?);
        let caps: Arc<dyn CapabilityStore> =
            Arc::new(InMemoryCapabilityStore::from_config(&config.files));
        let oauth = Arc::new(OAuthState::new(config.clone(), pools.clone())?);
        let files = Arc::new(FilesState::new(
            config.clone(),
            pools.clone(),
            caps.clone(),
            blobs.clone(),
        ));
        let cipher = Arc::new(SourceCipher::new(
            &*config
                .secrets
                .parse_sources_key()?
                .context("expected sources encryption key")?,
        )?);
        let sync_engine = Arc::new(SourceSyncEngine::with_transports(
            config.clone(),
            pools.clone(),
            blobs.clone(),
            cipher,
            Arc::new(MockImapTransport),
            Arc::new(MockPaperlessTransport),
        ));
        let app = build_app(ServerComponents {
            config: config.clone(),
            pools: pools.clone(),
            oauth: oauth.clone(),
            files,
            caps,
            blobs,
            sources: Some(SourcesHandle {
                sync: sync_engine,
                drafts: Arc::new(SourceDraftStore::new()),
            }),
        })?;

        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let http = Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(15))
            .build()?;

        Ok(Self {
            ephemeral_admin_pool,
            db_name,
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
            embedding_work: Mutex::new(pools.subscribe_embedding_work()),
            pools,
            oauth,
            rauthy,
            server_task,
            http,
        })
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
    pub fn check_indexing_wakeups(&self, embeddings: bool, extraction: bool) {
        let Ok(mut work) = self.embedding_work.try_lock() else {
            panic!("concurrent indexing checks");
        };
        assert_eq!(work.changed().now_or_never().is_some(), embeddings);
        assert_eq!(
            self.pools
                .wait_for_extraction_work()
                .now_or_never()
                .is_some(),
            extraction
        );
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

    pub async fn begin_vault_tx(&self, user_id: UserId) -> Result<Transaction<'_, Postgres>> {
        begin_role_tx(&self.ephemeral_admin_pool, "myctx_vault", user_id).await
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

    pub async fn sources_api(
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

    // Independent auth cache and MCP service backed by the same deployment.
    pub async fn retry_on_replica(&self, jwt: &str, arguments: Value) -> Result<Value> {
        let oauth = Arc::new(OAuthState::new(self.config.clone(), self.pools.clone())?);
        let mcp = myctx::mcp::streamable_http_service(
            self.config.clone(),
            self.pools.clone(),
            Arc::new(InMemoryCapabilityStore::from_config(&self.config.files)),
            Arc::new(LocalFsBlobStore::open(self.blob_dir.clone())?),
            None,
        )?;
        let app =
            Router::new()
                .route_service("/mcp", mcp)
                .route_layer(middleware::from_fn_with_state(
                    oauth,
                    myctx::http::oauth::bearer_auth_middleware,
                ));
        let request = http::Request::post("/mcp")
            .header(header::HOST, self.config.server.public_host()?)
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(header::CONTENT_TYPE, "application/json")
            .body(body::Body::from(
                json!({
                    "jsonrpc":"2.0","id":1,"method":"tools/call",
                    "params":{"name":"get_secret","arguments":arguments}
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
        let gf = self
            .tool_ok(jwt, "get_file", json!({ "file_id": file_id.to_string() }))
            .await?;
        let dl_url = json_str(&gf, "download_url")?;
        let p = self
            .http
            .post(dl_url)
            .header(header::ORIGIN, &self.base_url)
            .send()
            .await?;
        assert_eq!(p.status(), StatusCode::SEE_OTHER);
        let loc = header_str(&p, &header::LOCATION)?.to_string();
        let ck = extract_set_cookie_pair(&p, "lc_dl")?;
        Ok(self
            .http
            .get(self.url(&loc))
            .header(header::COOKIE, ck)
            .send()
            .await?)
    }

    pub async fn teardown(self) {
        self.server_task.abort();
        self.rauthy.task.abort();
        self.pools.close().await;
    }
}

#[derive(Clone)]
pub struct WebClient<'a> {
    pub env: &'a E2eEnv,
    pub cookie: String,
    pub csrf: String,
}

impl<'a> WebClient<'a> {
    pub async fn put_secret(&self, document: &str, version: i32, data: Value) -> Result<Value> {
        self.put_json(
            &format!("/api/content/documents/{document}/secret"),
            json!({"data":data, "expected_version":version}),
            StatusCode::OK,
        )
        .await
    }

    pub async fn decide_secret(&self, pending: &Value, action: &str) -> Result<()> {
        assert_eq!(pending["status"], "pending");
        let id = json_str(pending, "approval_url")?
            .split_once("#approval-")
            .context("approval URL")?
            .1;
        let path = format!("/api/secret-approvals/{id}");
        self.post_json(&path, json!({"action":action}), StatusCode::OK)
            .await?;
        Ok(())
    }

    pub async fn get(&self, path: &str) -> Result<Response> {
        Ok(self
            .env
            .http
            .get(self.env.url(path))
            .header(header::COOKIE, &self.cookie)
            .send()
            .await?)
    }

    pub async fn get_status(&self, path: &str, expected: StatusCode) -> Result<Response> {
        let resp = self.get(path).await?;
        assert_eq!(resp.status(), expected, "unexpected status for GET {path}");
        Ok(resp)
    }

    pub async fn get_json(&self, path: &str) -> Result<Value> {
        let resp = self.get_status(path, StatusCode::OK).await?;
        Ok(resp.json().await?)
    }

    pub async fn api(&self, method: Method, path: &str, body: Option<Value>) -> Result<Response> {
        self.env
            .sources_api(method, path, Some(&self.cookie), Some(&self.csrf), body)
            .await
    }

    pub async fn req_status(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        expected: StatusCode,
    ) -> Result<Response> {
        let resp = self.api(method.clone(), path, body).await?;
        assert_eq!(
            resp.status(),
            expected,
            "unexpected status for {method} {path}"
        );
        Ok(resp)
    }

    pub async fn req_json(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        expected: StatusCode,
    ) -> Result<Value> {
        let resp = self.req_status(method, path, body, expected).await?;
        Ok(resp.json().await?)
    }

    pub async fn post_json(&self, path: &str, body: Value, expected: StatusCode) -> Result<Value> {
        self.req_json(Method::POST, path, Some(body), expected)
            .await
    }

    pub async fn put_json(&self, path: &str, body: Value, expected: StatusCode) -> Result<Value> {
        self.req_json(Method::PUT, path, Some(body), expected).await
    }

    pub async fn delete_json(
        &self,
        path: &str,
        body: Option<Value>,
        expected: StatusCode,
    ) -> Result<Value> {
        self.req_json(Method::DELETE, path, body, expected).await
    }

    pub async fn post_status(
        &self,
        path: &str,
        body: Value,
        expected: StatusCode,
    ) -> Result<Response> {
        self.req_status(Method::POST, path, Some(body), expected)
            .await
    }

    pub async fn put_status(
        &self,
        path: &str,
        body: Value,
        expected: StatusCode,
    ) -> Result<Response> {
        self.req_status(Method::PUT, path, Some(body), expected)
            .await
    }

    pub async fn expect_err(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        expected_status: StatusCode,
        expected_code: &str,
    ) -> Result<Value> {
        let json = self
            .req_json(method.clone(), path, body, expected_status)
            .await?;
        assert_eq!(
            json["code"], expected_code,
            "unexpected error code for {method} {path}: {json}"
        );
        Ok(json)
    }

    pub async fn post_bad_origin(&self, path: &str, body: Value) -> Result<Response> {
        Ok(self
            .env
            .http
            .post(self.env.url(path))
            .header(header::ORIGIN, "https://evil.example")
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .json(&body)
            .send()
            .await?)
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    encode_hex_lower(&Sha256::digest(data))
}

pub fn default_test_runtime_secrets(
    db_url: String,
    store_secrets: HashMap<StoreName, StoreSecrets>,
) -> RuntimeSecrets {
    let mut secrets = RuntimeSecrets::empty_for_db_url(db_url);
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

#[allow(clippy::too_many_arguments)]
pub async fn insert_vault_file_owner(
    pool: &PgPool,
    file_id: Uuid,
    document_id: Uuid,
    filename: &str,
    mime_type: &str,
    external_uri: &str,
    size_bytes: u64,
    checksum: &str,
    archived: bool,
) -> Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('myctx.actor', 'e2e-owner-seed', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('myctx.reason', 'e2e test seed', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO vault.files (
           id, document_id, filename, description, mime_type,
           data, external_uri, external_size_bytes, checksum, archived_at
         ) VALUES (
           $1, $2, $3, 'e2e seeded file', $4,
           NULL, $5, $6, $7, CASE WHEN $8 THEN now() ELSE NULL END
         )",
    )
    .bind(file_id)
    .bind(document_id)
    .bind(filename)
    .bind(mime_type)
    .bind(external_uri)
    .bind(i64::try_from(size_bytes)?)
    .bind(checksum)
    .bind(archived)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}
