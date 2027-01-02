mod access_tokens;
mod sign_in;

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use http::{StatusCode, header};
use jiff::Timestamp;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use myctx_admin::auth::revoke_user_sessions;
use myctx_admin::blobs::run_gc_blobs;
use myctx_admin::database::connect;
use myctx_admin::users::{
    MergePersonalDocumentsPolicy, UsersAddArgs, UsersMergeArgs, add_user, merge_users,
};
use myctx_blobs::LocalPlaintextBlobStore;
use myctx_config::{Config, RuntimeSecrets};
use myctx_database::{Database, RowTimestamp, TokenHash};
use myctx_identity::{OAuthState, encode_identity_id};
use myctx_server::options::{file_options, oauth_options};
use myctx_server::{ServerComponents, build_app};
use myctx_test_server::fixtures::{
    TestServer, extract_html_input_value, extract_location_url, extract_query_params,
    extract_set_cookie_pair, header_str, with_fixture,
};
use myctx_test_server::mocks::{ed25519_test_key, mock_connectors};
use myctx_transfers::{FileStore, FileTransfers};
use myctx_types::UserId;
use reqwest::Client;
use reqwest::redirect::Policy;
use serde_json::{Value, json};
use sqlx::{Executor, Row};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use url::Url;
use uuid::Uuid;

fn sign_jwt(kid: &str, typ: Option<&str>, enc: &EncodingKey, claims: &Value) -> Result<String> {
    let mut hdr = Header::new(Algorithm::EdDSA);
    hdr.kid = Some(kid.to_string());
    hdr.typ = typ.map(str::to_string);
    Ok(encode(&hdr, claims, enc)?)
}

/// Runs a test that starts a server of its own.
async fn with_database(run: impl AsyncFnOnce(&TestServer) -> Result<()>) -> Result<()> {
    with_fixture("", Default::default(), None, run).await
}

/// `claims` with the changes of `patch`. A null removes a claim.
fn patched(mut claims: Value, patch: &Value) -> Result<Value> {
    let all = claims.as_object_mut().context("claims object")?;
    let changes = patch.as_object().context("patch object")?;
    all.extend(changes.clone());
    all.retain(|_, value| !value.is_null());
    Ok(claims)
}

struct IdTokenParams<'a> {
    issuer: &'a str,
    client_id: &'a str,
    sub: &'a str,
    email: &'a str,
    nonce: &'a str,
    groups: &'a [&'a str],
    sid: Option<&'a str>,
    auth_time: Option<i64>,
}

struct WebLoginParams<'a> {
    provider_id: &'a str,
    sub: &'a str,
    email: &'a str,
    groups: &'a [&'a str],
    sid: Option<&'a str>,
    fresh: bool,
    auth_time: Option<i64>,
}

struct MockMultiIdp {
    issuer1: String,
    issuer2: String,
    enc: EncodingKey,
    kid: String,
    next_id_token: Arc<Mutex<String>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockMultiIdp {
    async fn start() -> Result<Self> {
        let (enc, jwk) = ed25519_test_key([42; 32], "e2e-ed-1")?;
        let jwks = JwkSet { keys: vec![jwk] };
        let next_id_token = Arc::new(Mutex::new(String::new()));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let base_url = format!("http://{addr}");
        let issuer1 = format!("{base_url}/p1");
        let issuer2 = format!("{base_url}/p2");

        let iss1_c = issuer1.clone();
        let iss2_c = issuer2.clone();
        let jwks1 = jwks.clone();
        let jwks2 = jwks;
        let tok1 = next_id_token.clone();
        let tok2 = next_id_token.clone();

        let app = Router::new()
            .route(
                "/p1/.well-known/openid-configuration",
                get(move || {
                    let iss = iss1_c.clone();
                    async move {
                        Json(json!({
                            "issuer": iss,
                            "authorization_endpoint": format!("{iss}/authorize"),
                            "token_endpoint": format!("{iss}/token"),
                            "jwks_uri": format!("{iss}/jwks"),
                            "end_session_endpoint": format!("{iss}/logout")
                        }))
                    }
                }),
            )
            .route(
                "/p1/jwks",
                get(move || {
                    let jwks = jwks1.clone();
                    async move { Json(jwks) }
                }),
            )
            .route(
                "/p1/token",
                post(move |Form(_f): Form<HashMap<String, String>>| {
                    let tok = tok1.clone();
                    async move {
                        let id_token = tok.lock().await.clone();
                        // An ID token is all that a sign-in needs.
                        Json(json!({ "id_token": id_token }))
                    }
                }),
            )
            .route(
                "/p2/.well-known/openid-configuration",
                get(move || {
                    let iss = iss2_c.clone();
                    async move {
                        Json(json!({
                            "issuer": iss,
                            "authorization_endpoint": format!("{iss}/authorize"),
                            "token_endpoint": format!("{iss}/token"),
                            "jwks_uri": format!("{iss}/jwks")
                        }))
                    }
                }),
            )
            .route(
                "/p2/jwks",
                get(move || {
                    let jwks = jwks2.clone();
                    async move { Json(jwks) }
                }),
            )
            .route(
                "/p2/token",
                post(move |Form(_f): Form<HashMap<String, String>>| {
                    let tok = tok2.clone();
                    async move {
                        let id_token = tok.lock().await.clone();
                        Json(json!({ "access_token": "idp-at-2", "id_token": id_token }))
                    }
                }),
            );

        let task = tokio::spawn(async move {
            if let Err(err) = axum::serve(listener, app).await {
                tracing::error!("mock server failed: {err}");
            }
        });

        Ok(Self {
            issuer1,
            issuer2,
            enc,
            kid: "e2e-ed-1".to_string(),
            next_id_token,
            task,
        })
    }

    fn sign_access_token(
        &self,
        resource_mcp_url: &str,
        sub: &str,
        email: &str,
        scope: &str,
        groups: &[&str],
    ) -> Result<String> {
        let now = Timestamp::now().as_second();
        self.sign_access_token_at(now, resource_mcp_url, sub, email, scope, groups)
    }

    fn sign_access_token_at(
        &self,
        now: i64,
        resource_mcp_url: &str,
        sub: &str,
        email: &str,
        scope: &str,
        groups: &[&str],
    ) -> Result<String> {
        sign_jwt(
            &self.kid,
            Some("at+jwt"),
            &self.enc,
            &json!({
                "iss": self.issuer1,
                "sub": sub,
                "aud": resource_mcp_url,
                "exp": now + 300,
                "iat": now,
                "jti": Uuid::now_v7().to_string(),
                "scope": scope,
                "azp": "pi-e2e-client",
                "email": email,
                "email_verified": true,
                "preferred_username": sub.split('-').next_back().unwrap_or("user"),
                "groups": groups,
            }),
        )
    }

    fn sign_id_token(&self, p: &IdTokenParams<'_>) -> Result<String> {
        let now = Timestamp::now().as_second();
        let mut claims = json!({
            "iss": p.issuer,
            "sub": p.sub,
            "aud": p.client_id,
            "exp": now + 300,
            "iat": now,
            "nonce": p.nonce,
            "email": p.email,
            "email_verified": true,
            "preferred_username": p.sub.split('-').next_back().unwrap_or("user"),
            "name": format!("User {}", p.sub),
            "groups": p.groups,
        });
        if let Some(s) = p.sid {
            claims["sid"] = json!(s);
        }
        if let Some(at) = p.auth_time {
            claims["auth_time"] = json!(at);
        }
        sign_jwt(&self.kid, Some("JWT"), &self.enc, &claims)
    }
}

impl Drop for MockMultiIdp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct MultiIdpServer {
    idp: MockMultiIdp,
    server_url: String,
    config: Arc<Config>,
    oauth: Arc<OAuthState>,
    http: Client,
    task: tokio::task::JoinHandle<()>,
}

impl MultiIdpServer {
    async fn start(env: &TestServer) -> Result<Self> {
        let idp = MockMultiIdp::start().await?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server_url = format!("http://{addr}");

        let toml = format!(
            r#"
[server]
bind_addr = "{addr}"
public_base_url = "{server_url}"

[server.origins]
base = "bundled"

[[auth.providers]]
id = "rauthy"
display_name = "Rauthy"
issuer = "{iss1}"
client_id = "lc-p1"
client_auth = "none"
scopes = ["openid", "profile", "email", "groups"]
registration = "group"
groups_claim = "groups"
allowed_groups = ["myctx"]
backchannel_logout = true
rp_initiated_logout = true

[[auth.providers]]
id = "second"
display_name = "Second IdP"
issuer = "{iss2}"
client_id = "lc-p2"
client_auth = "none"
scopes = ["openid", "profile", "email"]
registration = "invite_only"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "context:read", "context:write", "vault:read", "vault:write", "sharing:write"]
required_scopes = ["context:read"]

[auth.sessions]
idle_ttl = "1h"
absolute_ttl = "24h"
eligibility_recheck_ttl = "10m"
fresh_auth_ttl = "5m"

[files]
blob_dir = "{blob_dir}"
"#,
            iss1 = idp.issuer1,
            iss2 = idp.issuer2,
            blob_dir = env.blob_dir.display(),
        );
        let secrets = RuntimeSecrets::default();
        let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);

        let oauth = Arc::new(OAuthState::new(oauth_options(&config), env.pools.clone())?);
        let blobs = Arc::new(LocalPlaintextBlobStore::open(env.blob_dir.clone())?);
        let database = Database::new(
            env.pools.clone(),
            env.keys.clone(),
            config.server.trash_days,
        );
        let transfers = Arc::new(FileTransfers::new(
            Arc::new(file_options(&config)),
            database.clone(),
            env.pools.clone(),
            env.keys.clone(),
            FileStore::new(blobs),
        ));
        let app = build_app(ServerComponents {
            config: config.clone(),
            database,
            pools: env.pools.clone(),
            keys: env.keys.clone(),
            oauth: oauth.clone(),
            transfers,
            connected_accounts: None,
        })?;

        let task = tokio::spawn(async move {
            if let Err(err) = axum::serve(listener, app).await {
                tracing::error!("mock server failed: {err}");
            }
        });

        let http = Client::builder().redirect(Policy::none()).build()?;
        Ok(Self {
            idp,
            server_url,
            config,
            oauth,
            http,
            task,
        })
    }

    fn mcp_url(&self) -> String {
        format!("{}/mcp", self.server_url)
    }

    async fn call_tool(&self, jwt: &str, name: &str, arguments: Value) -> Result<Value> {
        let resp = self
            .http
            .post(self.mcp_url())
            .bearer_auth(jwt)
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(header::CONTENT_TYPE, "application/json")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            }))
            .send()
            .await?;
        let status = resp.status();
        let body: Value = resp.json().await?;
        anyhow::ensure!(status == StatusCode::OK, "MCP status {status}: {body}");
        let is_error = body["result"]["isError"].as_bool().unwrap_or(false);
        let text = body["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("{}");
        let parsed: Value = serde_json::from_str(text)?;
        Ok(json!({ "is_error": is_error, "payload": parsed }))
    }

    async fn complete_web_login(&self, p: &WebLoginParams<'_>) -> Result<String> {
        let login_url = if p.fresh {
            format!(
                "{}/login?provider={}&fresh=1",
                self.server_url, p.provider_id
            )
        } else {
            format!("{}/login?provider={}", self.server_url, p.provider_id)
        };
        let r1 = self.http.get(&login_url).send().await?;
        assert_eq!(r1.status(), StatusCode::FOUND);
        let tx_cookie = extract_set_cookie_pair(&r1, "lc_tx")?;
        let loc = extract_location_url(&r1)?;
        let params = extract_query_params(&loc);
        let state = params.get("state").context("missing state")?;
        let nonce = params.get("nonce").context("missing nonce")?;

        let (issuer, client_id) = if p.provider_id == "rauthy" {
            (self.idp.issuer1.as_str(), "lc-p1")
        } else {
            (self.idp.issuer2.as_str(), "lc-p2")
        };
        *self.idp.next_id_token.lock().await = self.idp.sign_id_token(&IdTokenParams {
            issuer,
            client_id,
            sub: p.sub,
            email: p.email,
            nonce,
            groups: p.groups,
            sid: p.sid,
            auth_time: p.auth_time,
        })?;

        let r2 = self
            .http
            .get(format!(
                "{}/oauth/callback?code=auth-code-1&state={state}",
                self.server_url
            ))
            .header(header::COOKIE, &tx_cookie)
            .send()
            .await?;
        assert_eq!(r2.status(), StatusCode::SEE_OTHER);
        extract_set_cookie_pair(&r2, "lc_session")
    }
}

impl Drop for MultiIdpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn external_as(env: &TestServer) -> Result<()> {
    let srv = MultiIdpServer::start(env).await?;

    // 1. PRM advertises external AS and removed broker/admin routes return 404.
    let prm: Value = srv
        .http
        .get(format!(
            "{}/.well-known/oauth-protected-resource/mcp",
            srv.server_url
        ))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(prm["resource"], srv.mcp_url());
    assert_eq!(prm["authorization_servers"], json!([srv.idp.issuer1]));

    for path in [
        "/.well-known/oauth-authorization-server",
        "/oauth/authorize",
        "/api/admin/users",
    ] {
        let r = srv
            .http
            .get(format!("{}{}", srv.server_url, path))
            .send()
            .await?;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "expected 404 on {path}");
    }

    // 2. Unauthenticated /mcp returns 401 with initial required_scopes only.
    let unauth = srv.http.post(srv.mcp_url()).json(&json!({})).send().await?;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    let www = header_str(&unauth, &header::WWW_AUTHENTICATE)?;
    assert!(www.contains(r#"scope="context:read""#));
    assert!(!www.contains("vault:read"));

    // 3. Outsider (not in group `myctx`) gets 403 access_denied.
    let outsider_jwt = srv.idp.sign_access_token(
        &srv.mcp_url(),
        "sub-outsider",
        "outsider@example.com",
        "context:read",
        &[],
    )?;
    let outsider_resp = srv
        .http
        .post(srv.mcp_url())
        .bearer_auth(&outsider_jwt)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
        .send()
        .await?;
    assert_eq!(outsider_resp.status(), StatusCode::FORBIDDEN);

    // 4. JIT user (`context:read` only) auto-provisions via group gate and sees read-only scopes.
    let jit_sub = "sub-jit-member";
    let jit_read = srv.idp.sign_access_token(
        &srv.mcp_url(),
        jit_sub,
        "jit@example.com",
        "context:read",
        &["myctx"],
    )?;
    let orient = srv.call_tool(&jit_read, "orient", json!({})).await?;
    assert!(!orient["is_error"].as_bool().unwrap_or(true));
    assert_eq!(orient["payload"]["level"], "edit");
    assert_eq!(
        orient["payload"]["effective_scopes"],
        json!(["context:read"])
    );
    let jit_username = orient["payload"]["username"]
        .as_str()
        .context("missing username on JIT orient")?
        .to_string();

    // `save_record` requires `context:write` -> INSUFFICIENT_SCOPE.
    let save_denied = srv
        .call_tool(
            &jit_read,
            "save_record",
            json!({ "title": "Denied", "text": "x", "reason": "test" }),
        )
        .await?;
    assert!(save_denied["is_error"].as_bool().unwrap_or(false));
    assert_eq!(
        save_denied["payload"]["error"]["code"],
        "INSUFFICIENT_SCOPE"
    );

    // 5. A notes-only assistant finds files by name, but does not get their contents.
    let jit_rw = srv.idp.sign_access_token(
        &srv.mcp_url(),
        jit_sub,
        "jit@example.com",
        "context:read context:write",
        &["myctx"],
    )?;
    let saved = srv
        .call_tool(
            &jit_rw,
            "save_record",
            json!({ "title": "Passport Record", "text": "Main doc", "reason": "create" }),
        )
        .await?;
    assert!(!saved["is_error"].as_bool().unwrap_or(true));
    let document_id = saved["payload"]["id"]
        .as_str()
        .context("saved document id")?
        .to_string();

    // 6. Uploads a file through an upload link. Attaching it also changes the document, so it needs `context:write`.
    let jit_vault = srv.idp.sign_access_token(
        &srv.mcp_url(),
        jit_sub,
        "jit@example.com",
        "context:read context:write vault:read vault:write",
        &["myctx"],
    )?;
    // Upload a PDF via `/u/{tok}/raw` and download via `/f/raw`.
    let up_link = srv
        .call_tool(
            &jit_vault,
            "create_upload_link",
            json!({ "reason": "test", "document_id": document_id }),
        )
        .await?;
    let upload_url = up_link["payload"]["upload_url"]
        .as_str()
        .context("upload_url")?
        .to_string();
    let put_resp = srv
        .http
        .put(format!("{upload_url}/raw"))
        .header("x-filename", "passport.pdf")
        .header("x-reason", "e2e upload")
        .body(b"%PDF-1.7\nhello e2e\n".to_vec())
        .send()
        .await?;
    assert_eq!(put_resp.status(), StatusCode::CREATED);
    let uploaded: Value = put_resp.json().await?;
    let file_id = uploaded["file_id"].as_str().context("file_id")?.to_string();

    let found = srv
        .call_tool(&jit_read, "search", json!({"kind": "file"}))
        .await?;
    let found = &found["payload"]["groups"][0]["hits"][0];
    assert_eq!(found["id"], file_id);
    assert_eq!(found["title"], "passport.pdf");
    assert_eq!(found["needs_approval"], true);
    assert!(found.get("mime_type").is_none() && found.get("size_bytes").is_none());
    let visible = srv
        .call_tool(&jit_vault, "search", json!({"query":"passport"}))
        .await?;
    assert_eq!(visible["payload"]["groups"][0]["hits"][0]["id"], file_id);

    let dl_link = srv
        .call_tool(
            &jit_vault,
            "get_record",
            json!({ "id": file_id, "file_as": "download" }),
        )
        .await?;
    let program_auth = dl_link["payload"]["raw_download_header"]
        .as_str()
        .and_then(|header| header.strip_prefix("Authorization: "))
        .context("raw_download_header")?
        .to_string();
    let program = || {
        srv.http
            .get(format!("{}/f/raw", srv.server_url))
            .header(header::AUTHORIZATION, &program_auth)
            .send()
    };
    let raw_resp = program().await?;
    assert_eq!(raw_resp.status(), StatusCode::OK);
    let raw_bytes = raw_resp.bytes().await?;
    assert!(raw_bytes.starts_with(b"%PDF-1.7"));

    // 7. Revoking user sessions advances `tokens_valid_after` and invalidates both prior JWTs and links.
    let owner = connect(&env.context_url).await?;
    let revoked = revoke_user_sessions(&owner, Some(&jit_username)).await?;
    assert_eq!(revoked.users_updated, 1);

    let after_revoke_link = program().await?;
    assert_eq!(after_revoke_link.status(), StatusCode::NOT_FOUND);

    let list_tools = async |token: &str| {
        srv.http
            .post(srv.mcp_url())
            .bearer_auth(token)
            .json(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
            .send()
            .await
            .map(|response| response.status())
    };
    assert_eq!(list_tools(&jit_read).await?, StatusCode::UNAUTHORIZED);

    // Merging the account must not bring the revoked token back. A token from after the revocation keeps working.
    let after_revocation = srv.idp.sign_access_token_at(
        Timestamp::now().as_second() + 5,
        &srv.mcp_url(),
        jit_sub,
        "jit@example.com",
        "context:read",
        &["myctx"],
    )?;
    add_user(
        &owner,
        &UsersAddArgs {
            username: "merged_owner".to_string(),
            display_name: String::new(),
            oidc_issuer: None,
            oidc_sub: None,
        },
    )
    .await?;
    // The sign-in has an earlier date of its own.
    sqlx::query(
        "UPDATE mcp.user_identities SET tokens_valid_after = '2000-01-01Z' WHERE subject = $1",
    )
    .bind(jit_sub)
    .execute(&owner)
    .await?;
    // A token from before the merge must not get an assistant out of its limits: the level that it has now, and the
    // selection that the other person chose when the sign-in was theirs.
    for limit in [
        "UPDATE context.agents g SET level = 'read' FROM context.users u WHERE u.id = g.user_id AND u.username = $1",
        "INSERT INTO context.agents (user_id, agent_id, issuer, subject, client_id, default_name, selected_only)
         SELECT o.id, context.secret_agent_id(o.id, jsonb_build_object('issuer', issuer, 'subject', subject, 'client_id', client_id)),
           issuer, subject, client_id, default_name, true
         FROM context.agents g JOIN context.users u ON u.id = g.user_id AND u.username = $1
         JOIN context.users o ON o.username = 'merged_owner'",
    ] {
        let limited = sqlx::query(limit)
            .bind(&jit_username)
            .execute(&owner)
            .await?;
        assert!(limited.rows_affected() > 0);
    }
    merge_users(
        &owner,
        &UsersMergeArgs {
            from: jit_username,
            into: "merged_owner".to_string(),
            personal_documents: MergePersonalDocumentsPolicy::Move,
            dry_run: false,
        },
        None,
        &mock_connectors(),
    )
    .await?;
    owner.close().await;
    assert_eq!(list_tools(&jit_read).await?, StatusCode::UNAUTHORIZED);
    let orient = srv
        .call_tool(&after_revocation, "orient", json!({}))
        .await?;
    assert_eq!(orient["payload"]["username"], "merged_owner");
    assert_eq!(orient["payload"]["selected_only"], true);
    assert_eq!(orient["payload"]["level"], "read");

    // 8. `gc-blobs` preserves the referenced blob.
    let gc = run_gc_blobs(
        &srv.config,
        &myctx_database::options::DatabaseUrl::try_new(env.proxy_url.as_str().into())?,
    )
    .await?;
    assert!(gc.referenced >= 1);
    assert_eq!(gc.deleted, 0);

    Ok(())
}

pub async fn console_providers(env: &TestServer) -> Result<()> {
    let srv = MultiIdpServer::start(env).await?;

    // 1. Browser OIDC login under group gate creates durable `mcp.web_sessions` row.
    let now = Timestamp::now().as_second();
    let session_cookie = srv
        .complete_web_login(&WebLoginParams {
            provider_id: "rauthy",
            sub: "sub-carol",
            email: "carol@example.com",
            groups: &["myctx"],
            sid: Some("sid-carol-1"),
            fresh: false,
            auth_time: Some(now),
        })
        .await?;

    // 2. `/api/me` and `/api/auth` return expected flat-peer payloads.
    let me: Value = srv
        .http
        .get(format!("{}/api/me", srv.server_url))
        .header(header::COOKIE, &session_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(me["authenticated"], true);
    assert!(me.get("is_admin").is_none());
    assert!(me.get("can_access_vault").is_none());
    let csrf = me["csrf_token"].as_str().context("csrf_token")?.to_string();

    let auth_view: Value = srv
        .http
        .get(format!("{}/api/auth", srv.server_url))
        .header(header::COOKIE, &session_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(auth_view["external_as_issuer"], srv.idp.issuer1);
    assert_eq!(auth_view["sessions"].as_array().map(Vec::len), Some(1));
    assert_eq!(auth_view["identities"].as_array().map(Vec::len), Some(1));
    assert!(
        !auth_view["audit_log"]
            .as_array()
            .context("audit_log array")?
            .is_empty()
    );

    // 3. Sliding session debounce: backdate `last_seen_at` by 6m -> extends `idle_expires_at` without touching `authenticated_at`.
    let before_row = sqlx::query(
        "SELECT id, authenticated_at, idle_expires_at FROM mcp.web_sessions WHERE revoked_at IS NULL ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    let sess_id: Uuid = before_row.get("id");
    let orig_auth_at: Timestamp = before_row.timestamp("authenticated_at");
    sqlx::query(
        "UPDATE mcp.web_sessions
         SET last_seen_at = now() - interval '6 minutes',
             idle_expires_at = now() + interval '10 minutes',
             absolute_expires_at = now() + interval '45 minutes'
         WHERE id = $1",
    )
    .bind(sess_id)
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let me2 = srv
        .http
        .get(format!("{}/api/me", srv.server_url))
        .header(header::COOKIE, &session_cookie)
        .send()
        .await?;
    assert_eq!(me2.status(), StatusCode::OK);
    let after_row =
        sqlx::query("SELECT authenticated_at, idle_expires_at, absolute_expires_at FROM mcp.web_sessions WHERE id = $1")
            .bind(sess_id)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    let after_auth_at: Timestamp = after_row.timestamp("authenticated_at");
    let after_idle: Timestamp = after_row.timestamp("idle_expires_at");
    assert_eq!(after_auth_at, orig_auth_at);
    assert!(after_idle > Timestamp::now() + jiff::SignedDuration::from_mins(30));
    // This server renews for an hour, but the session has only 45 minutes left.
    assert_eq!(after_idle, after_row.timestamp("absolute_expires_at"));

    // 4. Stale `eligibility_checked_at` triggers `401 eligibility_recheck_required`.
    sqlx::query(
        "UPDATE mcp.web_sessions SET eligibility_checked_at = now() - interval '700 seconds' WHERE id = $1",
    )
    .bind(sess_id)
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let stale_elig = srv
        .http
        .get(format!("{}/api/auth", srv.server_url))
        .header(header::COOKIE, &session_cookie)
        .send()
        .await?;
    assert_eq!(stale_elig.status(), StatusCode::UNAUTHORIZED);
    let stale_elig_body: Value = stale_elig.json().await?;
    assert_eq!(
        stale_elig_body["error"]["code"],
        "eligibility_recheck_required"
    );

    // Restore eligibility, backdate `authenticated_at` -> `403 fresh_auth_required` on sensitive actions.
    sqlx::query(
        "UPDATE mcp.web_sessions
         SET eligibility_checked_at = now(),
             authenticated_at = now() - interval '10 minutes'
         WHERE id = $1",
    )
    .bind(sess_id)
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let stale_fresh = srv
        .http
        .post(format!("{}/api/auth/logout-all", srv.server_url))
        .header(header::ORIGIN, &srv.server_url)
        .header(header::COOKIE, &session_cookie)
        .header("x-csrf-token", &csrf)
        .send()
        .await?;
    assert_eq!(stale_fresh.status(), StatusCode::FORBIDDEN);
    let stale_fresh_body: Value = stale_fresh.json().await?;
    assert_eq!(stale_fresh_body["error"]["code"], "fresh_auth_required");

    // A sign-out ends the session also if its groups need a new check. The browser has no CSRF token then.
    sqlx::query(
        "UPDATE mcp.web_sessions SET eligibility_checked_at = now() - interval '700 seconds' WHERE id = $1",
    )
    .bind(sess_id)
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let sign_out = |origin: &str| {
        srv.http
            .post(format!("{}/api/auth/logout", srv.server_url))
            .header(header::ORIGIN, origin)
            .header(header::COOKIE, &session_cookie)
            .send()
    };
    let ended = async || -> Result<(bool, i64)> {
        let sql = "SELECT revoked_at IS NOT NULL, (SELECT count(*) FROM mcp.auth_audit_log
                     WHERE session_id = s.id AND action = 'session.logout')
                   FROM mcp.web_sessions s WHERE id = $1";
        let query = sqlx::query_as(sql).bind(sess_id);
        Ok(query.fetch_one(&env.ephemeral_admin_pool).await?)
    };
    let foreign = sign_out("https://elsewhere.example").await?;
    assert_eq!(foreign.status(), StatusCode::FORBIDDEN);
    assert_eq!(ended().await?, (false, 0));
    let signed_out = sign_out(&srv.server_url).await?;
    assert_eq!(signed_out.status(), StatusCode::OK);
    assert!(signed_out.headers().contains_key(header::SET_COOKIE));
    assert_eq!(ended().await?, (true, 1));

    // 5. Fresh re-auth via `/login?fresh=1` enables linking a second IdP identity and unlinking it.
    let fresh_cookie = srv
        .complete_web_login(&WebLoginParams {
            provider_id: "rauthy",
            sub: "sub-carol",
            email: "carol@example.com",
            groups: &["myctx"],
            sid: Some("sid-carol-2"),
            fresh: true,
            auth_time: Some(Timestamp::now().as_second()),
        })
        .await?;
    let fresh_me: Value = srv
        .http
        .get(format!("{}/api/me", srv.server_url))
        .header(header::COOKIE, &fresh_cookie)
        .send()
        .await?
        .json()
        .await?;
    let fresh_csrf = fresh_me["csrf_token"]
        .as_str()
        .context("fresh csrf")?
        .to_string();

    let link_to = |provider: &str| {
        srv.http
            .post(format!("{}/api/auth/identities/link", srv.server_url))
            .header(header::ORIGIN, &srv.server_url)
            .header(header::COOKIE, &fresh_cookie)
            .header("x-csrf-token", &fresh_csrf)
            .json(&json!({ "provider_id": provider }))
            .send()
    };
    let unknown = link_to("nonexistent").await?;
    assert_eq!(unknown.status(), StatusCode::BAD_REQUEST);
    let link_resp = link_to("second").await?;
    assert_eq!(link_resp.status(), StatusCode::OK);
    let link_tx_cookie = extract_set_cookie_pair(&link_resp, "lc_tx")?;
    let link_json: Value = link_resp.json().await?;
    let authz_url = Url::parse(
        link_json["authorize_url"]
            .as_str()
            .context("authorize_url")?,
    )?;
    let link_params: HashMap<String, String> = authz_url.query_pairs().into_owned().collect();

    *srv.idp.next_id_token.lock().await = srv.idp.sign_id_token(&IdTokenParams {
        issuer: &srv.idp.issuer2,
        client_id: "lc-p2",
        sub: "sub-carol-p2",
        email: "carol@example.com",
        nonce: link_params.get("nonce").context("nonce")?,
        groups: &[],
        sid: None,
        auth_time: Some(Timestamp::now().as_second()),
    })?;
    let link_cb = srv
        .http
        .get(format!(
            "{}/oauth/callback?code=link-code&state={}",
            srv.server_url,
            link_params.get("state").context("state")?
        ))
        .header(header::COOKIE, format!("{fresh_cookie}; {link_tx_cookie}"))
        .send()
        .await?;
    assert_eq!(link_cb.status(), StatusCode::SEE_OTHER);

    let ids_resp: Value = srv
        .http
        .get(format!("{}/api/auth", srv.server_url))
        .header(header::COOKIE, &fresh_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(ids_resp["identities"].as_array().map(Vec::len), Some(2));

    // Unlink second identity -> succeeds, and again -> 404; attempting to unlink last identity -> 400!
    let p2_id = encode_identity_id(&srv.idp.issuer2, "sub-carol-p2");
    let unlink = |id: &str| {
        srv.http
            .delete(format!("{}/api/auth/identities/{id}", srv.server_url))
            .header(header::ORIGIN, &srv.server_url)
            .header(header::COOKIE, &fresh_cookie)
            .header("x-csrf-token", &fresh_csrf)
            .send()
    };
    assert_eq!(unlink(&p2_id).await?.status(), StatusCode::OK);
    assert_eq!(unlink(&p2_id).await?.status(), StatusCode::NOT_FOUND);

    let wrong_id = unlink("no-id").await?;
    assert_eq!(wrong_id.status(), StatusCode::BAD_REQUEST);
    let wrong_id: Value = wrong_id.json().await?;
    assert_eq!(
        wrong_id["error"],
        json!({ "code": "invalid_input", "message": "Invalid identity identifier." })
    );

    let p1_id = encode_identity_id(&srv.idp.issuer1, "sub-carol");
    let unlink_last = unlink(&p1_id).await?;
    assert_eq!(unlink_last.status(), StatusCode::BAD_REQUEST);
    let unlink_last: Value = unlink_last.json().await?;
    assert_eq!(unlink_last["error"]["code"], "last_identity_protected");

    // 6. Back-Channel Logout revokes session + advances identity `tokens_valid_after`, and replays return 400.
    //    The clock of the provider is 20 seconds ahead, and it dates the token and the logout.
    let provider_now = Timestamp::now().as_second() + 20;
    let mcp_jwt_before_bcl = srv.idp.sign_access_token_at(
        provider_now,
        &srv.mcp_url(),
        "sub-carol",
        "carol@example.com",
        "context:read",
        &["myctx"],
    )?;
    let list_tools = || {
        srv.http
            .post(srv.mcp_url())
            .bearer_auth(&mcp_jwt_before_bcl)
            .header(header::ACCEPT, "application/json, text/event-stream")
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
            .send()
    };
    assert_eq!(list_tools().await?.status(), StatusCode::OK);
    let bcl_tok = sign_jwt(
        &srv.idp.kid,
        Some("logout+jwt"),
        &srv.idp.enc,
        &json!({
            "iss": srv.idp.issuer1,
            "sub": "sub-carol",
            "sid": "sid-carol-2",
            "aud": "lc-p1",
            "iat": provider_now,
            "jti": "e2e-bcl-jti-1",
            "events": { "http://schemas.openid.net/event/backchannel-logout": {} }
        }),
    )?;
    let bcl_body = format!("logout_token={bcl_tok}");
    let logout = || {
        srv.http
            .post(format!(
                "{}/oauth/backchannel-logout/rauthy",
                srv.server_url
            ))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(bcl_body.clone())
            .send()
    };

    // The provider hears that it failed and nothing about the database, and can send the same notice again.
    sqlx::raw_sql(
        "CREATE FUNCTION mcp.reject_test_cutoff() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN RAISE EXCEPTION 'test cutoff failure'; END;
         $$;
         CREATE TRIGGER reject_test_cutoff BEFORE UPDATE OF tokens_valid_after ON mcp.user_identities
           FOR EACH ROW WHEN (NEW.subject = 'sub-carol')
           EXECUTE FUNCTION mcp.reject_test_cutoff()",
    )
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let failed = logout().await?;
    assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!failed.text().await?.contains("test cutoff failure"));
    sqlx::raw_sql(
        "DROP TRIGGER reject_test_cutoff ON mcp.user_identities;
         DROP FUNCTION mcp.reject_test_cutoff()",
    )
    .execute(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(logout().await?.status(), StatusCode::OK);
    assert_eq!(logout().await?.status(), StatusCode::BAD_REQUEST);

    // Session & prior MCP JWT are both invalidated immediately!
    let me_after_bcl: Value = srv
        .http
        .get(format!("{}/api/me", srv.server_url))
        .header(header::COOKIE, &fresh_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(me_after_bcl["authenticated"], false);

    assert_eq!(list_tools().await?.status(), StatusCode::UNAUTHORIZED);

    // 7. Sign-in after the BCL cutoff with a reused IdP session (auth_time older than the cutoff)
    //    must work; RP-Initiated Logout then returns `logout_url` on `POST /api/auth/logout`.
    //    The cutoff is ahead of our clock, so set it back instead of waiting.
    sqlx::query(
        "UPDATE mcp.user_identities SET tokens_valid_after = now() WHERE subject = 'sub-carol'",
    )
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let logout_cookie = srv
        .complete_web_login(&WebLoginParams {
            provider_id: "rauthy",
            sub: "sub-carol",
            email: "carol@example.com",
            groups: &["myctx"],
            sid: Some("sid-carol-3"),
            fresh: false,
            auth_time: Some(now),
        })
        .await?;
    let lme: Value = srv
        .http
        .get(format!("{}/api/me", srv.server_url))
        .header(header::COOKIE, &logout_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        lme["authenticated"], true,
        "a session created after the cutoff must work when the IdP reuses an older auth_time"
    );
    let lcsrf = lme["csrf_token"].as_str().context("lcsrf")?;
    let logout_resp = srv
        .http
        .post(format!("{}/api/auth/logout", srv.server_url))
        .header(header::ORIGIN, &srv.server_url)
        .header(header::COOKIE, &logout_cookie)
        .header("x-csrf-token", lcsrf)
        .send()
        .await?;
    assert_eq!(logout_resp.status(), StatusCode::OK);
    assert_eq!(
        header_str(
            &logout_resp,
            &header::HeaderName::from_static("clear-site-data")
        )?,
        "\"cache\""
    );
    let logout_json: Value = logout_resp.json().await?;
    assert_eq!(logout_json["ok"], true);
    assert!(
        logout_json["logout_url"]
            .as_str()
            .is_some_and(|u| u.starts_with(&format!("{}/logout", srv.idp.issuer1)))
    );

    // 8. Single-use invite flow with CSRF check + invite_only `second` provider + starter_circles
    let guest_username = format!("e2e_guest_{}", &Uuid::now_v7().simple().to_string()[22..]);
    let raw_invite_token = format!("inv_{}", Uuid::now_v7().simple());
    let token_hash = TokenHash::of(&raw_invite_token);
    let guest_user_id = UserId::from_non_nil(Uuid::now_v7())?;
    {
        let mut conn = env.ephemeral_admin_pool.acquire().await?;
        conn.execute("SET ROLE myctx_owner").await?;
        sqlx::query(
            "INSERT INTO context.users (id, username, display_name, enabled)
             VALUES ($1, $2, 'New Guest', TRUE)",
        )
        .bind(guest_user_id.as_uuid())
        .bind(&guest_username)
        .execute(&mut *conn)
        .await?;
        sqlx::query(
            "INSERT INTO mcp.user_invites (token_hash, user_id, starter_circles, expires_at)
             VALUES ($1, $2, ARRAY['family'], now() + interval '1 hour')",
        )
        .bind(token_hash.to_bytes())
        .bind(guest_user_id.as_uuid())
        .execute(&mut *conn)
        .await?;
        conn.execute("RESET ROLE").await?;
    }

    let get_inv = srv
        .http
        .get(format!("{}/invite/{raw_invite_token}", srv.server_url))
        .send()
        .await?;
    assert_eq!(get_inv.status(), StatusCode::OK);
    assert_eq!(
        header_str(&get_inv, &header::REFERRER_POLICY)?,
        "no-referrer"
    );
    let invite_csrf_pair = extract_set_cookie_pair(&get_inv, "lc_invite_csrf")?;
    let inv_html = get_inv.text().await?;
    assert!(inv_html.contains("New Guest"));
    let csrf_val = extract_html_input_value(&inv_html, "csrf")?;

    let accept_form = |csrf_tok: &str, provider: &str| {
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("token", &raw_invite_token)
            .append_pair("csrf", csrf_tok)
            .append_pair("provider", provider)
            .finish()
    };
    let bad_csrf_resp = srv
        .http
        .post(format!("{}/invite/accept", srv.server_url))
        .header(header::ORIGIN, &srv.server_url)
        .header(header::COOKIE, "lc_invite_csrf=forged-csrf")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(accept_form(&csrf_val, "second"))
        .send()
        .await?;
    assert_eq!(bad_csrf_resp.status(), StatusCode::FORBIDDEN);

    let accept_ok = srv
        .http
        .post(format!("{}/invite/accept", srv.server_url))
        .header(header::ORIGIN, &srv.server_url)
        .header(header::COOKIE, &invite_csrf_pair)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(accept_form(&csrf_val, "second"))
        .send()
        .await?;
    assert_eq!(accept_ok.status(), StatusCode::FOUND);
    let inv_tx_cookie = extract_set_cookie_pair(&accept_ok, "lc_tx")?;
    let inv_qp = extract_query_params(&extract_location_url(&accept_ok)?);
    *srv.idp.next_id_token.lock().await = srv.idp.sign_id_token(&IdTokenParams {
        issuer: &srv.idp.issuer2,
        client_id: "lc-p2",
        sub: "sub-guest-p2",
        email: "guest@example.com",
        nonce: &inv_qp["nonce"],
        groups: &[],
        sid: None,
        auth_time: Some(Timestamp::now().as_second()),
    })?;
    let inv_cb = srv
        .http
        .get(format!(
            "{}/oauth/callback?code=guest-code&state={}",
            srv.server_url, inv_qp["state"]
        ))
        .header(header::COOKIE, &inv_tx_cookie)
        .send()
        .await?;
    assert_eq!(inv_cb.status(), StatusCode::SEE_OTHER);
    let guest_cookie = extract_set_cookie_pair(&inv_cb, "lc_session")?;
    let guest_me: Value = srv
        .http
        .get(format!("{}/api/me", srv.server_url))
        .header(header::COOKIE, &guest_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(guest_me["authenticated"], true);
    assert_eq!(guest_me["user"], guest_username);

    // 9. [H-1] Background auth-row pruner deletes expired rows and preserves active ones.
    sqlx::query(
        "INSERT INTO mcp.auth_transactions (tx_hash, purpose, provider_id, state_hash, nonce, pkce_verifier, expires_at)
         VALUES ($1, 'login', 'rauthy', $2, 'n', 'v', now() - interval '1 hour')",
    )
    .bind(TokenHash::of("expired-tx-cookie").to_bytes())
    .bind(TokenHash::of("expired-tx-state").to_bytes())
    .execute(&env.ephemeral_admin_pool)
    .await?;
    sqlx::query(
        "INSERT INTO mcp.logout_token_jtis (issuer, jti, expires_at)
         VALUES ($1, 'expired-bcl-jti', now() - interval '1 hour')",
    )
    .bind(&srv.idp.issuer1)
    .execute(&env.ephemeral_admin_pool)
    .await?;
    sqlx::query(
        "INSERT INTO mcp.web_sessions (id, token_hash, user_id, identity_issuer, identity_subject, csrf_secret, user_agent, authenticated_at, last_seen_at, idle_expires_at, absolute_expires_at, eligibility_checked_at)
         VALUES ($1, $2, $3, $4, 'sub-guest-p2', $5, 'e2e', now() - interval '2 days', now() - interval '2 days', now() - interval '1 day', now() - interval '1 day', now() - interval '2 days')",
    )
    .bind(Uuid::now_v7())
    .bind(TokenHash::of("expired-web-sess").to_bytes())
    .bind(guest_user_id.as_uuid())
    .bind(&srv.idp.issuer2)
    .bind([7_u8; 32])
    .execute(&env.ephemeral_admin_pool)
    .await?;

    let pruned = srv.oauth.run_prune_expired_auth_rows().await?;
    assert!(pruned.auth_transactions >= 1);
    assert!(pruned.logout_token_jtis >= 1);
    assert!(pruned.web_sessions >= 1);

    // Live guest session survived pruning!
    let guest_still_ok: Value = srv
        .http
        .get(format!("{}/api/me", srv.server_url))
        .header(header::COOKIE, &guest_cookie)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(guest_still_ok["authenticated"], true);

    Ok(())
}

#[tokio::test]
async fn external_as_scoped_rls_and_file_links() -> Result<()> {
    myctx_api_tests::with_server(external_as).await
}

#[tokio::test]
async fn nobody_seems_signed_out_who_is_not() -> Result<()> {
    myctx_api_tests::with_server(sign_in::nobody_seems_signed_out_who_is_not).await
}

#[tokio::test]
async fn a_broken_lookup_ends_no_session() -> Result<()> {
    myctx_api_tests::with_server(sign_in::a_broken_lookup_ends_no_session).await
}

#[tokio::test]
async fn a_broken_lookup_disconnects_no_assistant() -> Result<()> {
    myctx_api_tests::with_server(access_tokens::a_broken_lookup_disconnects_no_assistant).await
}

#[tokio::test]
async fn console_multi_provider_login_and_logout() -> Result<()> {
    myctx_api_tests::with_server(console_providers).await
}
