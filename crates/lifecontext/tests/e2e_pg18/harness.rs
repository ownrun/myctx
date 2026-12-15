use std::collections::HashMap;
use std::ops::AsyncFnOnce;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use anyhow::{Context, Result};
use futures_util::FutureExt as _;
use http::{StatusCode, header};
use lifecontext::config::{
    Config, RuntimeSecrets, S3Credentials, StoreSecrets, normalize_database_url,
};
use lifecontext::db::{DbPools, NewWebSession};
use lifecontext::files::{
    BlobStore, FilesState, InMemoryCapabilityStore, LocalFsBlobStore, encode_hex_lower,
};
use lifecontext::oauth::{OAuthState, generate_random_token, hash_token};
use lifecontext::server::{ServerComponents, build_app};
use lifecontext::sources::{SourceCipher, SourceDraftStore, SourceSyncEngine, SourcesState};
use lifecontext::types::CapabilityStore;
use lifecontext::validated::{StoreId, StoreName, UserId};
use reqwest::redirect::Policy;
use reqwest::{Client, Method, Response};
use secrecy::SecretString;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Executor, PgPool, Postgres, Transaction};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use url::Url;
use uuid::Uuid;

use super::mocks::{MockImapTransport, MockPaperlessTransport, MockRauthy};

pub(crate) const FULL_MCP_SCOPES: &str =
    "context:read context:write sharing:write vault:read vault:write sources:read sources:write";
pub(crate) const NO_VAULT_MCP_SCOPES: &str =
    "context:read context:write sharing:write sources:read sources:write";

pub(crate) const ROLES_SQL: &str = lifecontext::ROLES_SQL;
pub(crate) const TEST_OIDC_ISSUER: &str = "https://id.ts.example.com/auth/v1";
pub(crate) const TEST_PROXY_PW: &str = "lifecontext_mcp_e2e_pw";

pub(crate) static ROLE_BOOTSTRAP_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

const MIGRATIONS: &[(&str, &str)] = &[
    (
        "20261213000001_init.sql",
        include_str!("../../../../migrations/20261213000001_init.up.sql"),
    ),
    (
        "20261213000002_mcp_oauth.sql",
        include_str!("../../../../migrations/20261213000002_mcp_oauth.up.sql"),
    ),
    (
        "20261213000003_mcp_users.sql",
        include_str!("../../../../migrations/20261213000003_mcp_users.up.sql"),
    ),
    (
        "20261213000004_mcp_oauth_clients.sql",
        include_str!("../../../../migrations/20261213000004_mcp_oauth_clients.up.sql"),
    ),
    (
        "20261213000005_vault_secret_versions.sql",
        include_str!("../../../../migrations/20261213000005_vault_secret_versions.up.sql"),
    ),
    (
        "20261213000006_ingest_sources.sql",
        include_str!("../../../../migrations/20261213000006_ingest_sources.up.sql"),
    ),
    (
        "20261213000007_circles_and_item_acl.sql",
        include_str!("../../../../migrations/20261213000007_circles_and_item_acl.up.sql"),
    ),
    (
        "20261213000008_security_hardening.sql",
        include_str!("../../../../migrations/20261213000008_security_hardening.up.sql"),
    ),
    (
        "20261213000009_item_links.sql",
        include_str!("../../../../migrations/20261213000009_item_links.up.sql"),
    ),
    (
        "20261214000001_email_triage.sql",
        include_str!("../../../../migrations/20261214000001_email_triage.up.sql"),
    ),
    (
        "20261214000002_paperless_triage.sql",
        include_str!("../../../../migrations/20261214000002_paperless_triage.up.sql"),
    ),
    (
        "20261214000003_sql_users_and_admin.sql",
        include_str!("../../../../migrations/20261214000003_sql_users_and_admin.up.sql"),
    ),
    (
        "20261215000001_s3_blob_store_phase1.sql",
        include_str!("../../../../migrations/20261215000001_s3_blob_store_phase1.up.sql"),
    ),
    (
        "20261215000002_blob_uploads.sql",
        include_str!("../../../../migrations/20261215000002_blob_uploads.up.sql"),
    ),
    (
        "20261215000003_external_as_scoped_auth.sql",
        include_str!("../../../../migrations/20261215000003_external_as_scoped_auth.up.sql"),
    ),
    (
        "20261215000004_search_ranking_rework.sql",
        include_str!("../../../../migrations/20261215000004_search_ranking_rework.up.sql"),
    ),
    (
        "20261215000005_item_search_aliases.sql",
        include_str!("../../../../migrations/20261215000005_item_search_aliases.up.sql"),
    ),
];

pub(crate) fn test_admin_url(test_name: &str) -> Option<String> {
    let Ok(admin_url) = std::env::var("LIFECONTEXT_TEST_ADMIN_URL") else {
        eprintln!(
            "SKIPPED {test_name}: set LIFECONTEXT_TEST_ADMIN_URL to run live PostgreSQL 18 tests."
        );
        return None;
    };
    if admin_url.trim().is_empty() {
        eprintln!("SKIPPED {test_name}: LIFECONTEXT_TEST_ADMIN_URL is empty.");
        return None;
    }
    Some(admin_url)
}

pub(crate) async fn run_e2e_test<F>(test_name: &str, run: F) -> Result<()>
where
    F: AsyncFnOnce(&E2eEnv) -> Result<()>,
{
    let Some(admin_url) = test_admin_url(test_name) else {
        return Ok(());
    };
    let env = E2eEnv::setup(&admin_url).await?;
    let outcome = AssertUnwindSafe(Box::pin(run(&env))).catch_unwind().await;
    env.teardown().await;
    match outcome {
        Ok(res) => res,
        Err(panic_payload) => std::panic::resume_unwind(panic_payload),
    }
}

pub(crate) fn replace_db_and_creds(
    base_url: &str,
    user: Option<&str>,
    password: Option<&str>,
    database: &str,
) -> Result<String> {
    let normalized = normalize_database_url(base_url);
    let mut url = Url::parse(&normalized).context("invalid LIFECONTEXT_TEST_ADMIN_URL")?;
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

pub(crate) async fn ensure_context_role(admin_pool: &PgPool) -> Result<()> {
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

pub(crate) async fn drop_ephemeral_db(admin_pool: &PgPool, db_name: &str) {
    let _ = sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
    )
    .bind(db_name)
    .execute(admin_pool)
    .await;

    let _ = admin_pool
        .execute(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {db_name}"
        )))
        .await;
}

pub(crate) fn build_multipart_body(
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

pub(crate) fn header_str<'a>(resp: &'a Response, name: &header::HeaderName) -> Result<&'a str> {
    resp.headers()
        .get(name)
        .with_context(|| format!("missing {name} header"))?
        .to_str()
        .with_context(|| format!("non-ASCII {name} header"))
}

pub(crate) fn assert_no_store_headers(resp: &Response) -> Result<()> {
    assert_eq!(header_str(resp, &header::CACHE_CONTROL)?, "no-store");
    assert_eq!(
        header_str(resp, &header::X_CONTENT_TYPE_OPTIONS)?,
        "nosniff"
    );
    assert_eq!(header_str(resp, &header::REFERRER_POLICY)?, "no-referrer");
    Ok(())
}

pub(crate) fn extract_set_cookie_pair(resp: &Response, cookie_name: &str) -> Result<String> {
    let prefix = format!("{cookie_name}=");
    let raw = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with(&prefix) && !c.contains("Max-Age=0"))
        .with_context(|| format!("missing active {cookie_name} Set-Cookie header"))?;
    Ok(raw
        .split(';')
        .next()
        .with_context(|| format!("empty {cookie_name} Set-Cookie header"))?
        .to_string())
}

pub(crate) fn extract_location_url(resp: &Response) -> Result<Url> {
    Ok(Url::parse(header_str(resp, &header::LOCATION)?)?)
}

pub(crate) fn extract_query_params(url: &Url) -> HashMap<String, String> {
    url.query_pairs().into_owned().collect()
}

pub(crate) fn extract_html_input_value(html: &str, field_name: &str) -> Result<String> {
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

pub(crate) fn json_str<'a>(val: &'a Value, field: &str) -> Result<&'a str> {
    val[field]
        .as_str()
        .with_context(|| format!("missing string field `{field}` in {val}"))
}

pub(crate) fn json_uuid(val: &Value, field: &str) -> Result<Uuid> {
    Ok(Uuid::parse_str(json_str(val, field)?)?)
}

pub(crate) fn json_arr<'a>(val: &'a Value, field: &str) -> Result<&'a Vec<Value>> {
    val[field]
        .as_array()
        .with_context(|| format!("missing array field `{field}` in {val}"))
}

pub(crate) fn count_disk_blobs(blob_dir: &Path) -> usize {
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

pub(crate) async fn begin_role_tx<'a>(
    pool: &'a PgPool,
    role: &str,
    user_id: UserId,
) -> Result<Transaction<'a, Postgres>> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "SELECT
           pg_catalog.set_config('role', $1, true),
           pg_catalog.set_config('lifecontext.user_id', $2, true),
           pg_catalog.set_config('lifecontext.scopes', 'console:full', true),
           pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
    )
    .bind(role)
    .bind(user_id.to_string())
    .execute(&mut *tx)
    .await?;
    Ok(tx)
}

/// Insert a real DB-backed Console web session in `mcp.web_sessions` and return `"lc_session=<raw>"`.
pub(crate) async fn mint_web_cookie(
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

pub(crate) struct E2eEnv {
    pub(crate) admin_pool: PgPool,
    pub(crate) ephemeral_admin_pool: PgPool,
    pub(crate) db_name: String,
    pub(crate) alice_id: UserId,
    pub(crate) bob_id: UserId,
    pub(crate) kid_id: UserId,
    pub(crate) alice_role: String,
    pub(crate) bob_role: String,
    pub(crate) kid_role: String,
    pub(crate) alice_space: String,
    pub(crate) proxy_url: String,
    pub(crate) context_url: String,
    pub(crate) blob_dir: PathBuf,
    pub(crate) base_url: String,
    pub(crate) config: Arc<Config>,
    pub(crate) pools: DbPools,
    pub(crate) oauth: Arc<OAuthState>,
    pub(crate) rauthy: MockRauthy,
    pub(crate) server_task: tokio::task::JoinHandle<()>,
    pub(crate) http: Client,
}

impl E2eEnv {
    pub(crate) async fn setup(admin_url: &str) -> Result<Self> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let full_uuid = Uuid::now_v7().simple().to_string();
        let suffix = &full_uuid[20..];
        let db_name = format!("lc_e2e_{full_uuid}");
        let alice_role = format!("e2e_alice_{suffix}");
        let bob_role = format!("e2e_bob_{suffix}");
        let kid_role = format!("e2e_kid_{suffix}");
        let alice_space = alice_role.clone();
        let proxy_pw = TEST_PROXY_PW;

        let admin_maint_url = replace_db_and_creds(admin_url, None, None, "postgres")?;
        let admin_pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&admin_maint_url)
            .await
            .context("failed to connect to LIFECONTEXT_TEST_ADMIN_URL")?;

        ensure_context_role(&admin_pool).await?;

        admin_pool
            .execute(sqlx::AssertSqlSafe(format!(
                "CREATE DATABASE {db_name} OWNER context"
            )))
            .await
            .with_context(|| format!("failed to create ephemeral database {db_name}"))?;

        let ephemeral_admin_url = replace_db_and_creds(admin_url, None, None, &db_name)?;
        let ephemeral_admin_pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&ephemeral_admin_url)
            .await?;

        ephemeral_admin_pool
            .execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
            .await?;
        ephemeral_admin_pool
            .execute("CREATE EXTENSION IF NOT EXISTS unaccent")
            .await?;

        {
            let mut conn = ephemeral_admin_pool.acquire().await?;
            conn.execute("SET ROLE context").await?;
            for (name, sql) in MIGRATIONS {
                conn.execute(*sql)
                    .await
                    .with_context(|| format!("failed applying {name}"))?;
            }
            conn.execute("RESET ROLE").await?;
        }

        {
            let _guard = ROLE_BOOTSTRAP_LOCK.lock().await;
            ephemeral_admin_pool
                .execute(ROLES_SQL)
                .await
                .context("failed applying lifecontext::ROLES_SQL")?;
            ephemeral_admin_pool
                .execute(sqlx::AssertSqlSafe(format!(
                    "ALTER ROLE lifecontext_mcp PASSWORD '{proxy_pw}' CONNECTION LIMIT 100"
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
            let mut tx =
                begin_role_tx(&ephemeral_admin_pool, "lifecontext_vault", alice_id).await?;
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

        let proxy_url =
            replace_db_and_creds(admin_url, Some("lifecontext_mcp"), Some(proxy_pw), &db_name)?;
        let context_url =
            replace_db_and_creds(admin_url, Some("context"), Some("context"), &db_name)?;

        let rauthy = MockRauthy::start().await?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let bind_addr = listener.local_addr()?;
        let base_url = format!("http://{bind_addr}");

        let blob_dir = std::env::temp_dir().join(format!("lifecontext-e2e-blobs-{full_uuid}"));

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
client_id = "lifecontext-console"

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
"#,
            rauthy_addr = rauthy.addr,
            blob_dir = blob_dir.display(),
        );

        let sources_key_hex = "a5".repeat(32);
        let mut secrets = RuntimeSecrets::empty_for_db_url(proxy_url.clone());
        secrets.sources_key = Some(SecretString::from(sources_key_hex));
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
        let sources_state = Arc::new(SourcesState {
            config: config.clone(),
            pools: pools.clone(),
            oauth: oauth.clone(),
            sync: Some(sync_engine),
            drafts: Some(Arc::new(SourceDraftStore::new())),
            blobs: blobs.clone(),
            transfer_semaphore: files.transfer_semaphore.clone(),
            multipart: files.multipart.clone(),
        });

        let app = build_app(ServerComponents {
            config: config.clone(),
            pools: pools.clone(),
            oauth: oauth.clone(),
            files,
            caps,
            blobs,
            sources: Some(sources_state),
        })?;

        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let http = Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(15))
            .build()?;

        Ok(Self {
            admin_pool,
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
            base_url,
            config,
            pools,
            oauth,
            rauthy,
            server_task,
            http,
        })
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    pub(crate) fn mint_jwt_with_scopes(&self, sub: &str, scope: &str) -> Result<String> {
        let aud = format!("{}/mcp", self.base_url);
        self.rauthy.sign_access_token(&aud, sub, scope)
    }

    pub(crate) fn alice_jwt(&self) -> Result<String> {
        self.mint_jwt_with_scopes("rauthy-sub-alice", FULL_MCP_SCOPES)
    }

    pub(crate) fn bob_jwt(&self) -> Result<String> {
        self.mint_jwt_with_scopes("rauthy-sub-bob", FULL_MCP_SCOPES)
    }

    pub(crate) fn kid_jwt(&self) -> Result<String> {
        self.mint_jwt_with_scopes("rauthy-sub-kid", NO_VAULT_MCP_SCOPES)
    }

    pub(crate) async fn web_cookie(&self, user_id: UserId, sub: &str) -> Result<String> {
        mint_web_cookie(&self.pools, user_id, TEST_OIDC_ISSUER, sub).await
    }

    pub(crate) fn web_client(
        &self,
        cookie: impl Into<String>,
        csrf: impl Into<String>,
    ) -> WebClient<'_> {
        WebClient {
            env: self,
            cookie: cookie.into(),
            csrf: csrf.into(),
        }
    }

    pub(crate) async fn web_session(
        &self,
        user_id: UserId,
        sub: &str,
    ) -> Result<(WebClient<'_>, Value)> {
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

    pub(crate) async fn alice_web(&self) -> Result<WebClient<'_>> {
        Ok(self.web_session(self.alice_id, "rauthy-sub-alice").await?.0)
    }

    pub(crate) async fn bob_web(&self) -> Result<WebClient<'_>> {
        Ok(self.web_session(self.bob_id, "rauthy-sub-bob").await?.0)
    }

    pub(crate) async fn kid_web(&self) -> Result<WebClient<'_>> {
        Ok(self.web_session(self.kid_id, "rauthy-sub-kid").await?.0)
    }

    pub(crate) async fn begin_vault_tx(
        &self,
        user_id: UserId,
    ) -> Result<Transaction<'_, Postgres>> {
        begin_role_tx(&self.ephemeral_admin_pool, "lifecontext_vault", user_id).await
    }

    pub(crate) async fn get(&self, path: &str) -> Result<Response> {
        Ok(self.http.get(self.url(path)).send().await?)
    }

    pub(crate) async fn get_json(&self, path: &str) -> Result<Value> {
        let resp = self.get(path).await?;
        assert_eq!(resp.status(), StatusCode::OK, "GET {path} failed");
        Ok(resp.json().await?)
    }

    pub(crate) async fn post_multipart(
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

    pub(crate) async fn sources_api(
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

    pub(crate) async fn mcp_raw(&self, jwt: &str, method: &str, params: Value) -> Result<Response> {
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

    pub(crate) async fn mcp_call(&self, jwt: &str, method: &str, params: Value) -> Result<Value> {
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

    pub(crate) async fn call_tool(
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

    pub(crate) async fn tool_ok(&self, jwt: &str, name: &str, arguments: Value) -> Result<Value> {
        let (is_err, payload, _) = self.call_tool(jwt, name, arguments).await?;
        assert!(!is_err, "tool {name} failed unexpectedly: {payload}");
        Ok(payload)
    }

    pub(crate) async fn tool_err(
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

    pub(crate) async fn download_raw(&self, jwt: &str, file_id: Uuid) -> Result<Response> {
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

    pub(crate) async fn teardown(self) {
        self.server_task.abort();
        self.rauthy.task.abort();
        self.pools.close().await;
        self.ephemeral_admin_pool.close().await;
        drop_ephemeral_db(&self.admin_pool, &self.db_name).await;
        self.admin_pool.close().await;
        let _ = std::fs::remove_dir_all(&self.blob_dir);
    }
}

#[derive(Clone)]
pub(crate) struct WebClient<'a> {
    pub(crate) env: &'a E2eEnv,
    pub(crate) cookie: String,
    pub(crate) csrf: String,
}

impl<'a> WebClient<'a> {
    pub(crate) async fn get(&self, path: &str) -> Result<Response> {
        Ok(self
            .env
            .http
            .get(self.env.url(path))
            .header(header::COOKIE, &self.cookie)
            .send()
            .await?)
    }

    pub(crate) async fn get_status(&self, path: &str, expected: StatusCode) -> Result<Response> {
        let resp = self.get(path).await?;
        assert_eq!(resp.status(), expected, "unexpected status for GET {path}");
        Ok(resp)
    }

    pub(crate) async fn get_json(&self, path: &str) -> Result<Value> {
        let resp = self.get_status(path, StatusCode::OK).await?;
        Ok(resp.json().await?)
    }

    pub(crate) async fn api(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Response> {
        self.env
            .sources_api(method, path, Some(&self.cookie), Some(&self.csrf), body)
            .await
    }

    pub(crate) async fn req_status(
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

    pub(crate) async fn req_json(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        expected: StatusCode,
    ) -> Result<Value> {
        let resp = self.req_status(method, path, body, expected).await?;
        Ok(resp.json().await?)
    }

    pub(crate) async fn post_json(
        &self,
        path: &str,
        body: Value,
        expected: StatusCode,
    ) -> Result<Value> {
        self.req_json(Method::POST, path, Some(body), expected)
            .await
    }

    pub(crate) async fn put_json(
        &self,
        path: &str,
        body: Value,
        expected: StatusCode,
    ) -> Result<Value> {
        self.req_json(Method::PUT, path, Some(body), expected).await
    }

    pub(crate) async fn delete_json(
        &self,
        path: &str,
        body: Option<Value>,
        expected: StatusCode,
    ) -> Result<Value> {
        self.req_json(Method::DELETE, path, body, expected).await
    }

    pub(crate) async fn post_status(
        &self,
        path: &str,
        body: Value,
        expected: StatusCode,
    ) -> Result<Response> {
        self.req_status(Method::POST, path, Some(body), expected)
            .await
    }

    pub(crate) async fn put_status(
        &self,
        path: &str,
        body: Value,
        expected: StatusCode,
    ) -> Result<Response> {
        self.req_status(Method::PUT, path, Some(body), expected)
            .await
    }

    pub(crate) async fn expect_err(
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

    pub(crate) async fn post_bad_origin(&self, path: &str, body: Value) -> Result<Response> {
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

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    encode_hex_lower(&Sha256::digest(data))
}

pub(crate) fn test_s3_creds(access: &str, secret: &str) -> S3Credentials {
    S3Credentials {
        access_key_id: SecretString::from(access.to_string()),
        access_key_id_path: None,
        secret_access_key: SecretString::from(secret.to_string()),
        secret_access_key_path: None,
        session_token: None,
        session_token_path: None,
    }
}

pub(crate) fn default_test_runtime_secrets(
    db_url: String,
    store_secrets: HashMap<StoreName, StoreSecrets>,
) -> RuntimeSecrets {
    let mut secrets = RuntimeSecrets::empty_for_db_url(db_url);
    secrets.store_secrets = store_secrets;
    secrets
}

pub(crate) fn encryption_toml_block(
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
pub(crate) async fn insert_vault_file_owner(
    pool: &PgPool,
    file_id: Uuid,
    item_id: Uuid,
    filename: &str,
    mime_type: &str,
    external_uri: &str,
    size_bytes: u64,
    checksum: &str,
    archived: bool,
) -> Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'e2e-owner-seed', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.reason', 'e2e test seed', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO vault.files (
           id, item_id, filename, description, mime_type,
           data, external_uri, external_size_bytes, checksum, archived_at
         ) VALUES (
           $1, $2, $3, 'e2e seeded file', $4,
           NULL, $5, $6, $7, CASE WHEN $8 THEN now() ELSE NULL END
         )",
    )
    .bind(file_id)
    .bind(item_id)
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
