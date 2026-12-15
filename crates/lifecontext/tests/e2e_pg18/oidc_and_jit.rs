use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use http::{StatusCode, header};
use lifecontext::config::{Config, RuntimeSecrets};
use lifecontext::files::{FilesState, InMemoryCapabilityStore, LocalFsBlobStore};
use lifecontext::oauth::{OAuthState, compute_pkce_s256, hash_token};
use lifecontext::server::{ServerComponents, build_app};
use lifecontext::types::{BlobStore, CapabilityStore};
use lifecontext::validated::UserId;
use reqwest::Client;
use reqwest::redirect::Policy;
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx::Executor;
use tokio::net::TcpListener;
use uuid::Uuid;

use super::harness::{
    E2eEnv, extract_html_input_value, extract_location_url, extract_query_params,
    extract_set_cookie_pair, header_str, json_arr, json_str,
};
use super::mocks::{MockOidcProviderServer, MockProviderIdClaims, ed25519_pkcs8_pem};

pub(crate) async fn run_oidc_and_invite_e2e(env: &E2eEnv) -> Result<()> {
    // 1. Verify OIDC Discovery + ES256 login works for existing user Alice
    env.rauthy
        .set_identity("rauthy-sub-alice", "alice@example.com", true)
        .await;
    let login_resp = env.get("/login").await?;
    assert_eq!(login_resp.status(), StatusCode::FOUND);
    let login_cookie = extract_set_cookie_pair(&login_resp, "lc_web_login")?;
    let qp = extract_query_params(&extract_location_url(&login_resp)?);
    *env.rauthy.captured_nonce.lock().await = qp["nonce"].clone();

    let cb_resp = env
        .http
        .get(env.url(&format!(
            "/oauth/callback?code=es256-alice&state={}",
            qp["state"]
        )))
        .header(header::COOKIE, &login_cookie)
        .send()
        .await?;
    assert_eq!(cb_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(header_str(&cb_resp, &header::LOCATION)?, "/");

    // 2. Create brand-new SQL user + single-use invite with starter circle `family` as `context`
    let guest_username = format!("e2e_guest_{}", &Uuid::now_v7().simple().to_string()[22..]);
    let raw_invite_token = format!("inv_{}", Uuid::now_v7().simple());
    let token_hash = hash_token(&raw_invite_token);
    let guest_user_id = UserId::from_non_nil(Uuid::now_v7())?;
    {
        let mut conn = env.ephemeral_admin_pool.acquire().await?;
        conn.execute("SET ROLE context").await?;
        sqlx::query(
            "INSERT INTO context.users (id, username, display_name, can_access_vault, is_admin, enabled)
             VALUES ($1, $2, 'New Guest', FALSE, FALSE, TRUE)",
        )
        .bind(guest_user_id.as_uuid())
        .bind(&guest_username)
        .execute(&mut *conn)
        .await?;
        sqlx::query(
            "INSERT INTO mcp.user_invites (token_hash, user_id, created_by, starter_circles, expires_at)
             VALUES ($1, $2, 'context', ARRAY['family'], now() + interval '1 hour')",
        )
        .bind(token_hash.as_slice())
        .bind(guest_user_id.as_uuid())
        .execute(&mut *conn)
        .await?;
        conn.execute("RESET ROLE").await?;
    }

    // 3. GET /invite/{token} returns confirmation HTML + lc_invite_csrf cookie (Path=/)
    let get_inv = env.get(&format!("/invite/{raw_invite_token}")).await?;
    assert_eq!(get_inv.status(), StatusCode::OK);
    assert_eq!(
        header_str(&get_inv, &header::REFERRER_POLICY)?,
        "no-referrer"
    );
    let invite_csrf_cookie = get_inv
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_invite_csrf="))
        .context("missing lc_invite_csrf cookie")?
        .to_string();
    assert!(
        invite_csrf_cookie.contains("HttpOnly; SameSite=Lax; Path=/; Max-Age=600"),
        "unexpected invite CSRF cookie: {invite_csrf_cookie}"
    );
    let invite_csrf_pair = extract_set_cookie_pair(&get_inv, "lc_invite_csrf")?;
    let inv_html = get_inv.text().await?;
    assert!(inv_html.contains("New Guest"));
    let csrf_val = extract_html_input_value(&inv_html, "invite_csrf")?;

    // 4. POST /invite/accept with mismatched CSRF cookie -> 403 Forbidden (invite NOT consumed)
    let accept_form = |csrf: &str| {
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("token", &raw_invite_token)
            .append_pair("invite_csrf", csrf)
            .finish()
    };
    let bad_csrf_resp = env
        .http
        .post(env.url("/invite/accept"))
        .header(header::COOKIE, "lc_invite_csrf=forged-csrf")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(accept_form(&csrf_val))
        .send()
        .await?;
    assert_eq!(bad_csrf_resp.status(), StatusCode::FORBIDDEN);

    // 5. Cross-user 23505 conflict rollback: Alice tries to redeem guest's invite
    env.rauthy
        .set_identity("rauthy-sub-alice", "alice@example.com", true)
        .await;
    let accept_conflict = env
        .http
        .post(env.url("/invite/accept"))
        .header(header::COOKIE, &invite_csrf_pair)
        .header(header::ORIGIN, &env.base_url)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(accept_form(&csrf_val))
        .send()
        .await?;
    assert_eq!(accept_conflict.status(), StatusCode::SEE_OTHER);
    let conflict_web_cookie = extract_set_cookie_pair(&accept_conflict, "lc_web_login")?;
    let cqp = extract_query_params(&extract_location_url(&accept_conflict)?);
    *env.rauthy.captured_nonce.lock().await = cqp["nonce"].clone();

    let conflict_cb = env
        .http
        .get(env.url(&format!(
            "/oauth/callback?code=conflict-code&state={}",
            cqp["state"]
        )))
        .header(header::COOKIE, &conflict_web_cookie)
        .send()
        .await?;
    assert_eq!(conflict_cb.status(), StatusCode::SEE_OTHER);
    let conflict_redir = header_str(&conflict_cb, &header::LOCATION)?;
    assert!(
        conflict_redir.starts_with("/?err=") && conflict_redir.contains("already+linked"),
        "expected cross-user conflict error redirect, got: {conflict_redir}"
    );
    let still_pending: bool = sqlx::query_scalar(
        "SELECT redeemed_at IS NULL FROM mcp.user_invites WHERE token_hash = $1",
    )
    .bind(token_hash.as_slice())
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert!(
        still_pending,
        "23505 cross-user conflict MUST roll back without consuming the invite"
    );

    // 6. Happy path: legitimate guest redeems the exact same invite with an ES256 ID token
    let get_inv2 = env.get(&format!("/invite/{raw_invite_token}")).await?;
    assert_eq!(get_inv2.status(), StatusCode::OK);
    let csrf_pair2 = extract_set_cookie_pair(&get_inv2, "lc_invite_csrf")?;
    let csrf_val2 = extract_html_input_value(&get_inv2.text().await?, "invite_csrf")?;

    env.rauthy
        .set_identity("oidc-sub-new-guest", "guest@example.com", true)
        .await;
    let accept_ok = env
        .http
        .post(env.url("/invite/accept"))
        .header(header::COOKIE, &csrf_pair2)
        .header(header::ORIGIN, &env.base_url)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(accept_form(&csrf_val2))
        .send()
        .await?;
    assert_eq!(accept_ok.status(), StatusCode::SEE_OTHER);
    let guest_web_cookie = extract_set_cookie_pair(&accept_ok, "lc_web_login")?;
    let oqp = extract_query_params(&extract_location_url(&accept_ok)?);
    *env.rauthy.captured_nonce.lock().await = oqp["nonce"].clone();

    let ok_cb = env
        .http
        .get(env.url(&format!(
            "/oauth/callback?code=guest-code&state={}",
            oqp["state"]
        )))
        .header(header::COOKIE, &guest_web_cookie)
        .send()
        .await?;
    assert_eq!(ok_cb.status(), StatusCode::SEE_OTHER);
    assert_eq!(header_str(&ok_cb, &header::LOCATION)?, "/");
    let guest_web = env.web_client(extract_set_cookie_pair(&ok_cb, "lc_session")?, "");

    // 7. Verify guest is signed in on /api/me, added to starter circle `family`, and invite is consumed
    let me_json = guest_web.get_json("/api/me").await?;
    assert_eq!(me_json["authenticated"], true);
    assert_eq!(me_json["user"], guest_username);

    let in_family: bool = sqlx::query_scalar(
        "SELECT EXISTS (
           SELECT 1 FROM context.circle_members
           WHERE circle = 'family' AND user_id = $1 AND role = 'write'
         )",
    )
    .bind(guest_user_id.as_uuid())
    .fetch_one(&env.ephemeral_admin_pool)
    .await?;
    assert!(
        in_family,
        "redeem_invite must add invitee to starter circle `family`"
    );

    assert_eq!(
        env.get(&format!("/invite/{raw_invite_token}"))
            .await?
            .status(),
        StatusCode::NOT_FOUND,
        "consumed invite must return 404 on subsequent GET"
    );

    Ok(())
}

async fn run_web_login(
    http: &Client,
    base_url: &str,
    provider_id: &str,
    idp: &MockOidcProviderServer,
    claims: MockProviderIdClaims,
) -> Result<reqwest::Response> {
    *idp.next_claims.lock().await = claims;
    let login_resp = http
        .get(format!("{base_url}/login?provider={provider_id}"))
        .send()
        .await?;
    assert_eq!(login_resp.status(), StatusCode::FOUND);
    let login_cookie = extract_set_cookie_pair(&login_resp, "lc_web_login")?;
    let qp = extract_query_params(&extract_location_url(&login_resp)?);
    *idp.captured_nonce.lock().await = qp["nonce"].clone();
    Ok(http
        .get(format!(
            "{base_url}/oauth/callback?code=code-1&state={}",
            qp["state"]
        ))
        .header(header::COOKIE, &login_cookie)
        .send()
        .await?)
}

async fn run_mcp_pkce_oauth_login(
    http: &Client,
    base_url: &str,
    provider_id: &str,
    idp: &MockOidcProviderServer,
    pkce_verifier: &str,
    state: &str,
) -> Result<String> {
    let pkce_challenge = compute_pkce_s256(pkce_verifier);
    let auth_resp = http
        .get(format!(
            "{base_url}/oauth/authorize?response_type=code&client_id=claude-lifecontext&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&scope=lifecontext&code_challenge={pkce_challenge}&code_challenge_method=S256&state={state}&provider={provider_id}"
        ))
        .send()
        .await?;
    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    let oauth_cookie = extract_set_cookie_pair(&auth_resp, "lc_oauth_login")?;
    let auth_qp = extract_query_params(&extract_location_url(&auth_resp)?);
    *idp.captured_nonce.lock().await = auth_qp["nonce"].clone();

    let consent_page = http
        .get(format!(
            "{base_url}/oauth/callback?code=mcp-code&state={}",
            auth_qp["state"]
        ))
        .header(header::COOKIE, &oauth_cookie)
        .send()
        .await?;
    assert_eq!(consent_page.status(), StatusCode::OK);
    let consent_cookie = extract_set_cookie_pair(&consent_page, "lc_consent")?;
    let consent_token = extract_html_input_value(&consent_page.text().await?, "consent_token")?;

    let approve_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("consent_token", &consent_token)
        .append_pair("decision", "approve")
        .finish();
    let approve_resp = http
        .post(format!("{base_url}/oauth/consent"))
        .header(header::ORIGIN, base_url)
        .header(header::COOKIE, &consent_cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(approve_body)
        .send()
        .await?;
    assert_eq!(approve_resp.status(), StatusCode::FOUND);
    let client_qp = extract_query_params(&extract_location_url(&approve_resp)?);
    let mcp_code = client_qp.get("code").context("missing code")?;

    let token_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", mcp_code)
        .append_pair("redirect_uri", "https://claude.ai/api/mcp/auth_callback")
        .append_pair("client_id", "claude-lifecontext")
        .append_pair("code_verifier", pkce_verifier)
        .finish();
    let token_resp = http
        .post(format!("{base_url}/oauth/token"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(token_body)
        .send()
        .await?;
    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_json: Value = token_resp.json().await?;
    Ok(json_str(&token_json, "access_token")?.to_string())
}

async fn mcp_tool_against(
    http: &Client,
    base_url: &str,
    jwt: &str,
    id: u64,
    tool: &str,
    arguments: Value,
) -> Result<(bool, Value)> {
    let resp = http
        .post(format!("{base_url}/mcp"))
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::CONTENT_TYPE, "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": tool, "arguments": arguments }
        }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.text().await?;
    let json_line = body
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .unwrap_or(body.as_str());
    let envelope: Value = serde_json::from_str(json_line)?;
    let is_error = envelope["result"]["isError"].as_bool().unwrap_or(false);
    let text = envelope["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    let parsed: Value = serde_json::from_str(text).unwrap_or_else(|_| json!({ "raw": text }));
    Ok((is_error, parsed))
}

fn claims(
    sub: &str,
    email: &str,
    email_verified: bool,
    preferred_username: &str,
    name: &str,
) -> MockProviderIdClaims {
    MockProviderIdClaims {
        sub: sub.to_string(),
        email: Some(email.to_string()),
        email_verified: Some(email_verified),
        preferred_username: Some(preferred_username.to_string()),
        name: Some(name.to_string()),
    }
}

pub(crate) async fn run_multi_provider_jit_e2e(env: &E2eEnv) -> Result<()> {
    let provider_a =
        MockOidcProviderServer::start([11u8; 32], "alpha-ed-1", "alpha-client", "alpha-secret-xyz")
            .await?;
    let provider_b =
        MockOidcProviderServer::start([22u8; 32], "beta-ed-1", "beta-client", "beta-secret-999")
            .await?;
    let provider_c =
        MockOidcProviderServer::start([33u8; 32], "gamma-ed-1", "gamma-client", "gamma-secret-777")
            .await?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let bind_addr = listener.local_addr()?;
    let base_url = format!("http://{bind_addr}");

    let broker_key = ed25519_dalek::SigningKey::from_bytes(&[77u8; 32]);
    let broker_pem = ed25519_pkcs8_pem(&broker_key);
    let toml = format!(
        r#"
[server]
bind_addr = "{bind_addr}"
public_base_url = "{base_url}"
db_max_connections = 6
db_file_pool_connections = 2

[auth]
allowed_origins = ["https://claude.ai", "{base_url}"]

[[auth.oidc.providers]]
id = "alpha"
display_name = "Alpha ID"
issuer = "{alpha_iss}"
client_id = "alpha-client"
auto_provision = true
auto_provision_vault = false
auto_provision_circles = ["family"]
allowed_email_domains = ["example.com"]
require_email_verified = true

[[auth.oidc.providers]]
id = "beta"
display_name = "Beta ID"
issuer = "{beta_iss}"
client_id = "beta-client"
auto_provision = false
require_email_verified = true

[[auth.oidc.providers]]
id = "gamma"
display_name = "Gamma Vault ID"
issuer = "{gamma_iss}"
client_id = "gamma-client"
auto_provision = true
auto_provision_vault = true
auto_provision_circles = ["family"]
allowed_emails = ["vip@vault.example"]
require_email_verified = true

[[auth.clients]]
client_id = "claude-lifecontext"
actor = "claude-mcp"
redirect_uris = ["https://claude.ai/api/mcp/auth_callback"]

[files]
blob_dir = "{blob_dir}"

[sources]
enabled = false

[admin]
web_ui_enabled = true
"#,
        alpha_iss = provider_a.issuer,
        beta_iss = provider_b.issuer,
        gamma_iss = provider_c.issuer,
        blob_dir = env.blob_dir.display(),
    );

    let oidc_client_secrets = HashMap::from([
        (
            "alpha".to_string(),
            SecretString::from("alpha-secret-xyz".to_string()),
        ),
        (
            "beta".to_string(),
            SecretString::from("beta-secret-999".to_string()),
        ),
        (
            "gamma".to_string(),
            SecretString::from("gamma-secret-777".to_string()),
        ),
    ]);
    let secrets = RuntimeSecrets {
        db_url: SecretString::from(env.proxy_url.clone()),
        oauth_signing_key_pem: SecretString::from(broker_pem),
        oauth_signing_key_path: None,
        oidc_client_secret: None,
        oidc_client_secret_path: None,
        oidc_client_secrets,
        oidc_client_secret_paths: HashMap::new(),
        sources_key: None,
        sources_key_path: None,
        store_secrets: Default::default(),
    };
    let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
    let oauth = Arc::new(OAuthState::new(
        config.clone(),
        env.pools.clone(),
        broker_key,
    )?);
    let blobs: Arc<dyn BlobStore> = Arc::new(LocalFsBlobStore::open(env.blob_dir.clone())?);
    let caps: Arc<dyn CapabilityStore> =
        Arc::new(InMemoryCapabilityStore::from_config(&config.files));
    let files = Arc::new(FilesState::new(
        config.clone(),
        env.pools.clone(),
        caps.clone(),
        blobs.clone(),
    ));
    let app = build_app(ServerComponents {
        config,
        pools: env.pools.clone(),
        oauth,
        files,
        caps,
        blobs,
        sources: None,
    })?;
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http = Client::builder().redirect(Policy::none()).build()?;

    let get_json_with_cookie = |path: &str, cookie: &str| {
        let http = http.clone();
        let url = format!("{base_url}{path}");
        let cookie = cookie.to_string();
        async move {
            let resp = http.get(url).header(header::COOKIE, cookie).send().await?;
            assert_eq!(resp.status(), StatusCode::OK);
            Ok::<Value, anyhow::Error>(resp.json().await?)
        }
    };

    // 0. Public /api/auth/providers + multi-provider chooser + unknown provider 400
    let prov_resp = http
        .get(format!("{base_url}/api/auth/providers"))
        .send()
        .await?;
    assert_eq!(prov_resp.status(), StatusCode::OK);
    assert_eq!(
        prov_resp.json::<Value>().await?,
        json!({
            "providers": [
                { "id": "alpha", "display_name": "Alpha ID", "auto_provision": true },
                { "id": "beta", "display_name": "Beta ID", "auto_provision": false },
                { "id": "gamma", "display_name": "Gamma Vault ID", "auto_provision": true }
            ]
        })
    );
    let login_chooser = http.get(format!("{base_url}/login")).send().await?;
    assert_eq!(login_chooser.status(), StatusCode::OK);
    let login_chooser_html = login_chooser.text().await?;
    assert!(login_chooser_html.contains("Continue with Alpha ID"));
    assert!(login_chooser_html.contains("Continue with Beta ID"));
    assert_eq!(
        http.get(format!("{base_url}/login?provider=nonexistent"))
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 1. Auto-registration via Provider A with verified @example.com
    let diana_claims = claims(
        "alpha-sub-diana",
        "diana@example.com",
        true,
        "Diana",
        "Diana Prince",
    );
    let diana_cb =
        run_web_login(&http, &base_url, "alpha", &provider_a, diana_claims.clone()).await?;
    assert_eq!(diana_cb.status(), StatusCode::SEE_OTHER);
    let diana_cookie = extract_set_cookie_pair(&diana_cb, "lc_session")?;

    let diana_me = get_json_with_cookie("/api/me", &diana_cookie).await?;
    assert_eq!(diana_me["authenticated"], true);
    let diana_user_id = UserId::parse(json_str(&diana_me, "user_id")?)?;
    assert_eq!(diana_me["user"], "diana");
    assert_eq!(diana_me["display_name"], "Diana Prince");
    assert_eq!(diana_me["is_admin"], false);
    assert_eq!(diana_me["can_access_vault"], false);

    assert_eq!(
        http.get(format!("{base_url}/api/admin/users"))
            .header(header::COOKIE, &diana_cookie)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // OAuth chooser + PKCE MCP flow via Provider A for Diana
    let pkce_verifier = "jit_e2e_pkce_verifier_0123456789abcdef0123456789abcdef";
    let pkce_challenge = compute_pkce_s256(pkce_verifier);
    let auth_chooser = http
        .get(format!(
            "{base_url}/oauth/authorize?response_type=code&client_id=claude-lifecontext&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&scope=lifecontext&code_challenge={pkce_challenge}&code_challenge_method=S256&state=jit-st"
        ))
        .send()
        .await?;
    assert_eq!(auth_chooser.status(), StatusCode::OK);
    let auth_chooser_html = auth_chooser.text().await?;
    assert!(auth_chooser_html.contains("provider=alpha"));
    assert!(auth_chooser_html.contains("provider=beta"));

    let diana_jwt = run_mcp_pkce_oauth_login(
        &http,
        &base_url,
        "alpha",
        &provider_a,
        pkce_verifier,
        "jit-st",
    )
    .await?;

    let (orient_err, orient_json) =
        mcp_tool_against(&http, &base_url, &diana_jwt, 1, "orient", json!({})).await?;
    assert!(!orient_err, "orient failed: {orient_json}");
    assert_eq!(orient_json["can_access_vault"], false);
    let spaces: Vec<&str> = json_arr(&orient_json, "allowed_spaces")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(spaces.contains(&"diana"), "missing own space: {spaces:?}");
    assert!(
        spaces.contains(&"family"),
        "missing starter circle family: {spaces:?}"
    );

    let (own_err, own_saved) = mcp_tool_against(
        &http,
        &base_url,
        &diana_jwt,
        2,
        "save_item",
        json!({
            "space": "diana",
            "title": "Diana Personal Note",
            "body": "Auto-provisioned personal note",
            "reason": "test own space"
        }),
    )
    .await?;
    assert!(!own_err, "own space write failed: {own_saved}");
    let own_item_id = json_str(&own_saved, "id")?.to_string();

    let (fam_err, fam_saved) = mcp_tool_against(
        &http,
        &base_url,
        &diana_jwt,
        3,
        "save_item",
        json!({
            "space": "family",
            "title": "Family Grocery List",
            "body": "Milk and apples",
            "reason": "test starter circle"
        }),
    )
    .await?;
    assert!(!fam_err, "family circle write failed: {fam_saved}");

    let (vault_err, _) = mcp_tool_against(
        &http,
        &base_url,
        &diana_jwt,
        4,
        "set_secret",
        json!({ "item_id": own_item_id, "secret": "should-fail", "reason": "test vault denied" }),
    )
    .await?;
    assert!(
        vault_err,
        "non-vault auto-provisioned user must be denied vault access"
    );

    // 2 & 3. Disallowed domain, unverified email, and auto_provision=false -> 403, 0 users created
    let count_users = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*)::bigint FROM context.users")
            .fetch_one(&env.ephemeral_admin_pool)
            .await
    };
    let count_before_denials = count_users().await?;
    assert_eq!(
        run_web_login(
            &http,
            &base_url,
            "alpha",
            &provider_a,
            claims("alpha-sub-eve", "eve@other.org", true, "eve", "Eve"),
        )
        .await?
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        run_web_login(
            &http,
            &base_url,
            "alpha",
            &provider_a,
            claims(
                "alpha-sub-unverified",
                "unverified@example.com",
                false,
                "unverified",
                "Unverified",
            ),
        )
        .await?
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        run_web_login(
            &http,
            &base_url,
            "beta",
            &provider_b,
            claims(
                "beta-sub-frank",
                "frank@example.com",
                true,
                "frank",
                "Frank"
            ),
        )
        .await?
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        count_users().await?,
        count_before_denials,
        "denied auto-registration attempts must create 0 users"
    );

    // 4. Existing user (diana) links Provider B via /invite/{token}
    let raw_link_token = "relink_diana_beta_token_1234567890abcdef";
    {
        let mut tx = env.begin_vault_tx(env.alice_id).await?;
        sqlx::query("SELECT * FROM context.admin_create_invite($1, $2, '{}'::text[], 3600)")
            .bind(hash_token(raw_link_token).as_slice())
            .bind(diana_user_id.as_uuid())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    let inv_get = http
        .get(format!("{base_url}/invite/{raw_link_token}"))
        .send()
        .await?;
    assert_eq!(inv_get.status(), StatusCode::OK);
    let inv_csrf_cookie = extract_set_cookie_pair(&inv_get, "lc_invite_csrf")?;
    let inv_html = inv_get.text().await?;
    assert!(inv_html.contains(r#"name="provider" value="alpha""#));
    assert!(inv_html.contains(r#"name="provider" value="beta""#));
    let inv_csrf_val = extract_html_input_value(&inv_html, "invite_csrf")?;

    let diana_beta_claims = claims(
        "beta-sub-diana",
        "diana@beta.example",
        true,
        "diana_b",
        "Diana Beta",
    );
    *provider_b.next_claims.lock().await = diana_beta_claims.clone();
    let accept_beta_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", raw_link_token)
        .append_pair("invite_csrf", &inv_csrf_val)
        .append_pair("provider", "beta")
        .finish();
    let accept_beta = http
        .post(format!("{base_url}/invite/accept"))
        .header(header::ORIGIN, &base_url)
        .header(header::COOKIE, &inv_csrf_cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(accept_beta_body)
        .send()
        .await?;
    assert_eq!(accept_beta.status(), StatusCode::SEE_OTHER);
    let inv_web_cookie = extract_set_cookie_pair(&accept_beta, "lc_web_login")?;
    let inv_qp = extract_query_params(&extract_location_url(&accept_beta)?);
    *provider_b.captured_nonce.lock().await = inv_qp["nonce"].clone();

    assert_eq!(
        http.get(format!(
            "{base_url}/oauth/callback?code=inv-beta&state={}",
            inv_qp["state"]
        ))
        .header(header::COOKIE, &inv_web_cookie)
        .send()
        .await?
        .status(),
        StatusCode::SEE_OTHER
    );

    // Direct login via Provider B -> resolves to existing "diana" + reports Provider B's issuer
    let beta_login_cb =
        run_web_login(&http, &base_url, "beta", &provider_b, diana_beta_claims).await?;
    assert_eq!(beta_login_cb.status(), StatusCode::SEE_OTHER);
    let diana_beta_cookie = extract_set_cookie_pair(&beta_login_cb, "lc_session")?;
    let diana_beta_me = get_json_with_cookie("/api/me", &diana_beta_cookie).await?;
    assert_eq!(diana_beta_me["authenticated"], true);
    assert_eq!(diana_beta_me["user_id"], diana_user_id.to_string());
    assert_eq!(diana_beta_me["user"], "diana");

    let diana_beta_auth = get_json_with_cookie("/api/auth", &diana_beta_cookie).await?;
    assert_eq!(diana_beta_auth["oidc_issuer"], provider_b.issuer);
    assert_eq!(diana_beta_auth["oidc_subject"], "beta-sub-diana");

    // Re-login via Provider A -> still resolves to "diana"
    assert_eq!(
        run_web_login(&http, &base_url, "alpha", &provider_a, diana_claims.clone())
            .await?
            .status(),
        StatusCode::SEE_OTHER
    );

    // 5. Disabled user logs in via Provider A (auto_provision = true) -> 403, NO duplicate account!
    {
        let mut tx = env.begin_vault_tx(env.alice_id).await?;
        sqlx::query("SELECT * FROM context.admin_update_user($1, NULL, NULL, NULL, FALSE)")
            .bind(diana_user_id.as_uuid())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    let count_before_disabled = count_users().await?;
    assert_eq!(
        run_web_login(&http, &base_url, "alpha", &provider_a, diana_claims)
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        count_users().await?,
        count_before_disabled,
        "disabled user login via auto_provision=true MUST NOT create a duplicate account"
    );

    // 6. Username slug collision on Provider A -> allocates "diana_2"
    let diana2_cb = run_web_login(
        &http,
        &base_url,
        "alpha",
        &provider_a,
        claims(
            "alpha-sub-diana-two",
            "diana2@example.com",
            true,
            "diana",
            "Second Diana",
        ),
    )
    .await?;
    assert_eq!(diana2_cb.status(), StatusCode::SEE_OTHER);
    let diana2_me = get_json_with_cookie(
        "/api/me",
        &extract_set_cookie_pair(&diana2_cb, "lc_session")?,
    )
    .await?;
    assert_eq!(diana2_me["authenticated"], true);
    assert_eq!(diana2_me["user"], "diana_2");
    assert_eq!(diana2_me["is_admin"], false);
    assert_eq!(diana2_me["can_access_vault"], false);

    // 7. Provider C (gamma): auto_provision_vault = true, allowed_emails = ["vip@vault.example"]
    assert_eq!(
        run_web_login(
            &http,
            &base_url,
            "gamma",
            &provider_c,
            claims(
                "gamma-sub-outsider",
                "outsider@vault.example",
                true,
                "outsider",
                "Outsider",
            ),
        )
        .await?
        .status(),
        StatusCode::FORBIDDEN
    );

    let vip_cb = run_web_login(
        &http,
        &base_url,
        "gamma",
        &provider_c,
        claims(
            "gamma-sub-vip",
            "vip@vault.example",
            true,
            "vip_user",
            "VIP Vault User",
        ),
    )
    .await?;
    assert_eq!(vip_cb.status(), StatusCode::SEE_OTHER);
    let vip_me =
        get_json_with_cookie("/api/me", &extract_set_cookie_pair(&vip_cb, "lc_session")?).await?;
    assert_eq!(vip_me["authenticated"], true);
    let _vip_user_id = UserId::parse(json_str(&vip_me, "user_id")?)?;
    assert_eq!(vip_me["user"], "vip_user");
    assert_eq!(vip_me["is_admin"], false);
    assert_eq!(
        vip_me["can_access_vault"], true,
        "gamma provider with auto_provision_vault=true must grant vault access"
    );

    let vip_jwt = run_mcp_pkce_oauth_login(
        &http,
        &base_url,
        "gamma",
        &provider_c,
        "gamma_vip_pkce_verifier_0123456789abcdef0123456789abcdef",
        "vip-st",
    )
    .await?;
    let (vip_err, vip_orient) =
        mcp_tool_against(&http, &base_url, &vip_jwt, 701, "orient", json!({})).await?;
    assert!(!vip_err, "vip orient failed: {vip_orient}");
    assert_eq!(vip_orient["db_user"], "vip_user");
    assert_eq!(vip_orient["can_access_vault"], true);
    let vip_spaces: Vec<&str> = json_arr(&vip_orient, "allowed_spaces")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(vip_spaces.contains(&"vip_user"));
    assert!(vip_spaces.contains(&"family"));
    assert!(
        json_arr(&vip_orient, "circles")?
            .iter()
            .any(|c| c["name"] == "family" && c["my_role"] == "write"),
        "gamma provider must auto-join starter circle `family` with write role"
    );

    server_task.abort();
    provider_a.task.abort();
    provider_b.task.abort();
    provider_c.task.abort();
    Ok(())
}
