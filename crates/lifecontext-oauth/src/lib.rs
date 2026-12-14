pub mod broker;
pub mod store;

pub use broker::{
    AccessTokenClaims, OAuthState, SCOPE_LIFECONTEXT, SCOPE_OFFLINE_ACCESS, WEB_LOGIN_COOKIE_NAME,
    WEB_SESSION_COOKIE_NAME, WebSessionUser, bearer_auth_middleware, compute_pkce_s256,
    is_valid_pkce_challenge, normalize_scope, probe_rauthy_jwks, router, scope_contains,
    validate_dcr_redirect_uri, verify_pkce_s256, www_authenticate_header,
};
pub use store::{
    DynamicOAuthClient, MAX_DCR_CLIENTS, NewRefreshToken, REFRESH_ROTATION_GRACE_SECS,
    RegisterClientOutcome, RotateOutcome, UserMcpSession, find_dynamic_client,
    generate_dcr_client_id, generate_random_token, hash_token, list_user_active_sessions,
    prune_expired_tokens, register_dynamic_client, revoke_all_tokens,
    revoke_all_user_session_families, revoke_user_session_family, revoke_user_tokens,
    touch_dynamic_client_last_used,
};

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use anyhow::Context as _;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use ed25519_dalek::pkcs8::DecodePrivateKey;
    use secrecy::SecretString;
    use sqlx::postgres::PgPoolOptions;

    use super::*;
    use lifecontext_core::config::{Config, DbRole, RuntimeSecrets};
    use lifecontext_core::db::{DbPools, McpUser};

    fn test_users() -> anyhow::Result<Vec<McpUser>> {
        Ok(vec![McpUser {
            rauthy_sub: "rauthy-sub-alice".to_string(),
            db_role: DbRole::parse("alice")?,
        }])
    }

    fn test_signing_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
    }

    fn test_config(signing_key: &ed25519_dalek::SigningKey) -> anyhow::Result<Arc<Config>> {
        let der = broker::ed25519_pkcs8_der(signing_key);
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        );

        let toml = r#"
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
redirect_uris = [
  "https://claude.ai/api/mcp/auth_callback",
  "https://claude.com/api/mcp/auth_callback",
]

[[auth.clients]]
client_id = "grok-lifecontext"
actor = "grok-mcp"
redirect_uris = [
  "https://grok.com/connectors-oauth-exchange-code/",
  "https://grok.com/connectors-oauth-exchange-code",
]

[files]
blob_dir = "/tmp/lifecontext-test-blobs"
"#;

        let secrets = RuntimeSecrets {
            db_url: SecretString::from(
                "postgres://lifecontext_mcp:pw@127.0.0.1/context".to_string(),
            ),
            oauth_signing_key_pem: SecretString::from(pem),
            oauth_signing_key_path: None,
            sources_key: None,
            sources_key_path: None,
        };
        Ok(Arc::new(Config::from_toml_and_secrets(toml, secrets)?))
    }

    fn lazy_pools() -> anyhow::Result<DbPools> {
        let main = PgPoolOptions::new()
            .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
        let file = PgPoolOptions::new()
            .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
        Ok(DbPools::from_pools(main, file, 10_000, 30_000))
    }

    #[test]
    fn pkce_s256_computes_and_verifies_rfc7636_vector() {
        // RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(compute_pkce_s256(verifier), expected);
        assert!(verify_pkce_s256(verifier, expected));
        assert!(!verify_pkce_s256(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl",
            expected
        ));
        assert!(!verify_pkce_s256("too-short", expected));
        assert!(!verify_pkce_s256(verifier, "not-valid-challenge"));
    }

    #[rstest::rstest]
    #[case::omitted(None, Some("lifecontext offline_access"))]
    #[case::empty(Some(""), Some("lifecontext offline_access"))]
    #[case::whitespace_only(Some("   "), Some("lifecontext offline_access"))]
    #[case::vendor_claudeai(Some("claudeai"), Some("lifecontext offline_access"))]
    #[case::oidc_scopes(Some("openid profile"), Some("lifecontext offline_access"))]
    #[case::mcp_colon_scope(Some("mcp:tools"), Some("lifecontext offline_access"))]
    #[case::single_lifecontext(Some("lifecontext"), Some("lifecontext"))]
    #[case::lifecontext_with_openid(Some("lifecontext openid"), Some("lifecontext"))]
    #[case::offline_only_grants_default(Some("offline_access"), Some("lifecontext offline_access"))]
    #[case::offline_with_vendor(
        Some("claudeai offline_access"),
        Some("lifecontext offline_access")
    )]
    #[case::reversed_and_spaced(
        Some("offline_access   lifecontext"),
        Some("lifecontext offline_access")
    )]
    #[case::rejects_quote_char(Some("lifecontext \"admin\""), None)]
    #[case::rejects_backslash_char(Some("lifecontext a\\b"), None)]
    #[case::rejects_control_newline(Some("lifecontext\nopenid"), None)]
    #[case::rejects_tab_control(Some("lifecontext\topenid"), None)]
    #[case::rejects_non_ascii(Some("lifecontext café"), None)]
    fn scope_normalization_cases(#[case] raw: Option<&str>, #[case] expected: Option<&str>) {
        assert_eq!(normalize_scope(raw).ok().as_deref(), expected);
    }

    #[test]
    fn scope_normalization_rejects_oversized_scope() {
        let huge = "a".repeat(513);
        assert!(normalize_scope(Some(&huge)).is_err());
        let max_ok = "a".repeat(512);
        assert_eq!(
            normalize_scope(Some(&max_ok)).ok().as_deref(),
            Some("lifecontext offline_access")
        );
    }

    #[rstest::rstest]
    #[case::exact_mcp("https://ctx.example.com/mcp", true)]
    #[case::mcp_trailing_slash("https://ctx.example.com/mcp/", true)]
    #[case::base_issuer("https://ctx.example.com", true)]
    #[case::base_issuer_trailing_slash("https://ctx.example.com/", true)]
    #[case::rejects_mcp_double_slash("https://ctx.example.com/mcp//", false)]
    #[case::rejects_base_double_slash("https://ctx.example.com//", false)]
    #[case::rejects_other_path("https://ctx.example.com/other", false)]
    #[case::rejects_subpath("https://ctx.example.com/mcp/foo", false)]
    #[case::rejects_query("https://ctx.example.com/mcp?x=1", false)]
    #[case::rejects_fragment("https://ctx.example.com/mcp#frag", false)]
    #[case::rejects_other_host("https://evil.example/mcp", false)]
    #[case::rejects_http_scheme("http://ctx.example.com/mcp", false)]
    fn mcp_resource_matching_cases(#[case] raw: &str, #[case] expected: bool) {
        assert_eq!(
            broker::is_matching_mcp_resource(
                raw,
                "https://ctx.example.com/mcp",
                "https://ctx.example.com"
            ),
            expected
        );
    }

    #[rstest::rstest]
    #[case::exact_match("https://claude.ai/api/mcp/auth_callback", true)]
    #[case::rejects_trailing_slash("https://claude.ai/api/mcp/auth_callback/", false)]
    #[case::rejects_query("https://claude.ai/api/mcp/auth_callback?x=1", false)]
    #[case::rejects_other_host("https://evil.example/callback", false)]
    fn redirect_uri_matching_cases(#[case] uri: &str, #[case] allowed: bool) -> anyhow::Result<()> {
        let key = test_signing_key();
        let cfg = test_config(&key)?;
        let claude = cfg
            .auth
            .find_client("claude-lifecontext")
            .context("claude-lifecontext client")?;
        assert_eq!(claude.allows_redirect_uri(uri), allowed);
        Ok(())
    }

    #[test]
    fn www_authenticate_header_matches_rfc9728() -> anyhow::Result<()> {
        let key = test_signing_key();
        let cfg = test_config(&key)?;
        assert_eq!(
            www_authenticate_header(&cfg),
            r#"Bearer realm="lifecontext", resource_metadata="https://ctx.example.com/.well-known/oauth-protected-resource", scope="lifecontext offline_access""#
        );
        Ok(())
    }

    #[test]
    fn refresh_token_hashing_and_random_tokens() {
        let tok1 = generate_random_token();
        let tok2 = generate_random_token();
        assert_eq!(tok1.len(), 43);
        assert_eq!(tok2.len(), 43);
        assert_ne!(tok1, tok2);

        let h1 = hash_token(&tok1);
        assert_eq!(h1.len(), 32);
        assert_eq!(h1, hash_token(&tok1));
        assert_ne!(h1, hash_token(&tok2));
    }

    #[test]
    fn ed25519_pkcs8_der_roundtrips_with_ed25519_dalek() -> anyhow::Result<()> {
        let key = test_signing_key();
        let der = broker::ed25519_pkcs8_der(&key);
        let parsed =
            ed25519_dalek::SigningKey::from_pkcs8_der(&der).map_err(|e| anyhow::anyhow!("{e}"))?;
        assert_eq!(parsed.to_bytes(), key.to_bytes());
        Ok(())
    }

    #[tokio::test]
    async fn ed25519_jwt_sign_and_verify_roundtrip() -> anyhow::Result<()> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let key = test_signing_key();
        let cfg = test_config(&key)?;
        let state = OAuthState::with_test_users(cfg.clone(), lazy_pools()?, key, test_users()?)?;

        let jwt = state.mint_access_token(
            "alice",
            "rauthy-sub-alice",
            "claude-lifecontext",
            "lifecontext offline_access",
        )?;

        let user = state.verify_access_token(&jwt).await?;
        assert_eq!(user.db_role.as_str(), "alice");
        assert_eq!(user.rauthy_sub, "rauthy-sub-alice");
        assert_eq!(user.client_id, "claude-lifecontext");
        assert_eq!(user.actor, "claude-mcp");
        assert_eq!(user.scope, "lifecontext offline_access");

        // Wrong signing key must fail verification.
        let other_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let other_state =
            OAuthState::with_test_users(cfg, lazy_pools()?, other_key, test_users()?)?;
        assert!(other_state.verify_access_token(&jwt).await.is_err());

        // Unknown user role must fail verification.
        let bad_user_jwt = state.mint_access_token(
            "bob",
            "rauthy-sub-bob",
            "claude-lifecontext",
            "lifecontext",
        )?;
        assert!(state.verify_access_token(&bad_user_jwt).await.is_err());

        // Missing required lifecontext scope must fail verification.
        let bad_scope_jwt = state.mint_access_token(
            "alice",
            "rauthy-sub-alice",
            "claude-lifecontext",
            "offline_access",
        )?;
        assert!(state.verify_access_token(&bad_scope_jwt).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn discovery_authorize_and_bearer_middleware_work() -> anyhow::Result<()> {
        use axum::body::{Body, to_bytes};
        use axum::extract::Extension;
        use axum::http::{Request, StatusCode, header};
        use axum::routing::get;
        use axum::{Router, middleware};
        use tower::ServiceExt as _;

        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let key = test_signing_key();
        let cfg = test_config(&key)?;
        let state = Arc::new(OAuthState::with_test_users(
            cfg.clone(),
            lazy_pools()?,
            key,
            test_users()?,
        )?);
        let app = router(state.clone());

        // 1. RFC 9728 Protected Resource Metadata (root + /mcp subpath)
        for path in [
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
        ] {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty())?)
                .await?;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.headers()
                    .get(header::CACHE_CONTROL)
                    .context("Cache-Control header")?,
                "no-store"
            );
            let bytes = to_bytes(resp.into_body(), 16_384).await?;
            let v: serde_json::Value = serde_json::from_slice(&bytes)?;
            assert_eq!(v["resource"], "https://ctx.example.com/mcp");
            assert_eq!(v["authorization_servers"][0], "https://ctx.example.com");
            assert_eq!(
                v["scopes_supported"],
                serde_json::json!(["lifecontext", "offline_access"])
            );
        }

        // 2. RFC 8414 Authorization Server Metadata (S256 only, auth_method none)
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-authorization-server")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), 16_384).await?;
        let v: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(
            v["code_challenge_methods_supported"],
            serde_json::json!(["S256"])
        );
        assert_eq!(
            v["token_endpoint_auth_methods_supported"],
            serde_json::json!(["none"])
        );
        assert_eq!(
            v["registration_endpoint"],
            "https://ctx.example.com/oauth/register"
        );
        assert_eq!(v["authorization_response_iss_parameter_supported"], true);

        // 3. /oauth/authorize rejects bad redirect_uri with direct 400 (no open redirect)
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/oauth/authorize?response_type=code&client_id=claude-lifecontext&redirect_uri=https://evil.example/cb")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // 4. /oauth/authorize rejects plain PKCE with 302 Found redirect error
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/oauth/authorize?response_type=code&client_id=claude-lifecontext&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&code_challenge=abc&code_challenge_method=plain&state=s1")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::FOUND);
        let loc = resp
            .headers()
            .get(header::LOCATION)
            .context("Location header")?
            .to_str()?;
        assert!(loc.starts_with("https://claude.ai/api/mcp/auth_callback?"));
        assert!(loc.contains("error=invalid_request"));
        assert!(loc.contains("state=s1"));
        assert!(loc.contains("iss=https%3A%2F%2Fctx.example.com"));

        // 5. /oauth/authorize with omitted scope + valid S256 redirects 302 Found to Rauthy
        let challenge = compute_pkce_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/oauth/authorize?response_type=code&client_id=claude-lifecontext&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&code_challenge={challenge}&code_challenge_method=S256&resource=https%3A%2F%2Fctx.example.com%2Fmcp"
                    ))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::FOUND);
        let loc = resp
            .headers()
            .get(header::LOCATION)
            .context("Location header")?
            .to_str()?;
        assert!(loc.starts_with("https://id.ts.example.com/auth/v1/oidc/authorize?"));
        assert!(loc.contains("client_id=lifecontext-mcp"));
        assert!(loc.contains("code_challenge_method=S256"));
        assert!(loc.contains("nonce="));

        // 6. bearer_auth_middleware returns 401 + WWW-Authenticate without token, passes AuthUser with valid JWT
        let protected = Router::new()
            .route(
                "/mcp",
                get(
                    |Extension(u): Extension<lifecontext_core::types::AuthUser>| async move {
                        format!("{}:{}", u.db_role, u.actor)
                    },
                ),
            )
            .layer(middleware::from_fn_with_state(
                state.clone(),
                bearer_auth_middleware,
            ));

        let unauth = protected
            .clone()
            .oneshot(Request::builder().uri("/mcp").body(Body::empty())?)
            .await?;
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            unauth
                .headers()
                .get(header::WWW_AUTHENTICATE)
                .context("WWW-Authenticate header")?,
            www_authenticate_header(&cfg).as_str()
        );
        assert_eq!(
            unauth
                .headers()
                .get(header::CACHE_CONTROL)
                .context("Cache-Control header")?,
            "no-store"
        );

        let jwt = state.mint_access_token(
            "alice",
            "rauthy-sub-alice",
            "claude-lifecontext",
            "lifecontext",
        )?;
        let authed = protected
            .oneshot(
                Request::builder()
                    .uri("/mcp")
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(authed.status(), StatusCode::OK);
        let body = to_bytes(authed.into_body(), 1024).await?;
        assert_eq!(body.as_ref(), b"alice:claude-mcp");
        Ok(())
    }

    async fn run_mock_rauthy_authorize_callback_and_token_exchange(
        rauthy_id_token_iss: &'static str,
        expect_callback_success: bool,
    ) -> anyhow::Result<()> {
        use axum::body::{Body, to_bytes};
        use axum::http::{HeaderMap, Request, StatusCode, header};
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
        use tokio::net::TcpListener;
        use tower::ServiceExt as _;

        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        // Spawn a mock Rauthy server on loopback asserting Host + X-Forwarded-* headers.
        let rauthy_key = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        let rauthy_pkcs8 = broker::ed25519_pkcs8_der(&rauthy_key);
        let rauthy_enc = Arc::new(EncodingKey::from_ed_der(&rauthy_pkcs8));
        let rauthy_pub_x = URL_SAFE_NO_PAD.encode(rauthy_key.verifying_key().as_bytes());
        let captured_nonce = Arc::new(tokio::sync::Mutex::new(String::new()));
        let nonce_for_token = captured_nonce.clone();
        let enc_for_token = rauthy_enc.clone();

        let mock_rauthy = Router::new()
            .route(
                "/auth/v1/oidc/certs",
                get(move |headers: HeaderMap| {
                    let x = rauthy_pub_x.clone();
                    async move {
                        assert_eq!(
                            headers.get(header::HOST).and_then(|v| v.to_str().ok()),
                            Some("id.ts.example.com")
                        );
                        assert_eq!(
                            headers
                                .get("X-Forwarded-Proto")
                                .and_then(|v| v.to_str().ok()),
                            Some("https")
                        );
                        Json(serde_json::json!({
                            "keys": [{
                                "kty": "OKP",
                                "crv": "Ed25519",
                                "alg": "EdDSA",
                                "use": "sig",
                                "kid": "rauthy-ed-1",
                                "x": x
                            }]
                        }))
                    }
                }),
            )
            .route(
                "/auth/v1/oidc/token",
                post(move |headers: HeaderMap, body: String| {
                    let nonce_lock = nonce_for_token.clone();
                    let enc = enc_for_token.clone();
                    async move {
                        assert_eq!(
                            headers.get(header::HOST).and_then(|v| v.to_str().ok()),
                            Some("id.ts.example.com")
                        );
                        assert_eq!(
                            headers
                                .get("X-Forwarded-Proto")
                                .and_then(|v| v.to_str().ok()),
                            Some("https")
                        );
                        assert!(body.contains("grant_type=authorization_code"));
                        assert!(body.contains("code=rauthy-code-123"));
                        assert!(body.contains("code_verifier="));

                        let nonce = nonce_lock.lock().await.clone();
                        let now = chrono::Utc::now().timestamp();
                        let mut hdr = Header::new(Algorithm::EdDSA);
                        hdr.kid = Some("rauthy-ed-1".to_string());
                        let Ok(id_token) = encode(
                            &hdr,
                            &serde_json::json!({
                                "iss": rauthy_id_token_iss,
                                "sub": "rauthy-sub-alice",
                                "aud": "lifecontext-mcp",
                                "exp": now + 300,
                                "iat": now,
                                "nonce": nonce,
                                "email": "alice@example.com",
                                "email_verified": true
                            }),
                            &enc,
                        ) else {
                            return Err(StatusCode::INTERNAL_SERVER_ERROR);
                        };

                        Ok(Json(serde_json::json!({
                            "access_token": "unused-rauthy-at",
                            "token_type": "Bearer",
                            "id_token": id_token
                        })))
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server_task = tokio::spawn(async move { axum::serve(listener, mock_rauthy).await });

        let broker_key = test_signing_key();
        let der = broker::ed25519_pkcs8_der(&broker_key);
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        );
        let toml = format!(
            r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
rauthy_internal_url = "http://{addr}"
rauthy_client_id = "lifecontext-mcp"
allowed_origins = ["https://claude.ai"]

[[auth.clients]]
client_id = "claude-lifecontext"
actor = "claude-mcp"
redirect_uris = ["https://claude.ai/api/mcp/auth_callback"]

[files]
blob_dir = "/tmp/lifecontext-test-blobs"
"#
        );
        let secrets = RuntimeSecrets {
            db_url: SecretString::from(
                "postgres://lifecontext_mcp:pw@127.0.0.1/context".to_string(),
            ),
            oauth_signing_key_pem: SecretString::from(pem),
            oauth_signing_key_path: None,
            sources_key: None,
            sources_key_path: None,
        };
        let cfg = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
        let state = Arc::new(OAuthState::with_test_users(
            cfg,
            lazy_pools()?,
            broker_key,
            test_users()?,
        )?);
        let app = router(state.clone());

        // Step 1: /oauth/authorize (explicit scope = "lifecontext" only, so no DB insert needed in unit test)
        let client_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let client_challenge = compute_pkce_s256(client_verifier);
        let auth_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/oauth/authorize?response_type=code&client_id=claude-lifecontext&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&scope=lifecontext&code_challenge={client_challenge}&code_challenge_method=S256&state=cli-state-1"
                    ))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(auth_resp.status(), StatusCode::FOUND);
        let oauth_login_cookie = auth_resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|c| c.starts_with("__Host-lc_oauth_login="))
            .context("expected __Host-lc_oauth_login binding cookie")?
            .split(';')
            .next()
            .context("oauth login cookie pair")?
            .to_string();
        let rauthy_loc = url::Url::parse(
            auth_resp
                .headers()
                .get(header::LOCATION)
                .context("Location header")?
                .to_str()?,
        )?;
        let params: std::collections::HashMap<_, _> =
            rauthy_loc.query_pairs().into_owned().collect();
        let upstream_state = params.get("state").context("state param")?.clone();
        *captured_nonce.lock().await = params.get("nonce").context("nonce param")?.clone();

        // Step 2: /oauth/callback with mock Rauthy code + binding cookie
        let cb_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/oauth/callback?code=rauthy-code-123&state={upstream_state}"
                    ))
                    .header(header::COOKIE, &oauth_login_cookie)
                    .body(Body::empty())?,
            )
            .await?;

        if !expect_callback_success {
            assert_eq!(cb_resp.status(), StatusCode::FOUND);
            let client_loc = url::Url::parse(
                cb_resp
                    .headers()
                    .get(header::LOCATION)
                    .context("Location header")?
                    .to_str()?,
            )?;
            let cb_params: std::collections::HashMap<_, _> =
                client_loc.query_pairs().into_owned().collect();
            assert_eq!(
                cb_params.get("error").context("error param")?,
                "access_denied"
            );
            assert!(!cb_params.contains_key("code"));
            server_task.abort();
            return Ok(());
        }

        // Step 2b: /oauth/callback renders 200 OK Consent page + sets __Host-lc_consent cookie
        assert_eq!(cb_resp.status(), StatusCode::OK);
        let consent_cookie = cb_resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|c| c.starts_with("__Host-lc_consent=") && !c.contains("Max-Age=0"))
            .context("expected __Host-lc_consent binding cookie")?
            .split(';')
            .next()
            .context("consent cookie pair")?
            .to_string();
        let consent_html =
            String::from_utf8(to_bytes(cb_resp.into_body(), 32_768).await?.to_vec())?;
        assert!(consent_html.contains("claude-lifecontext"));
        let marker = r#"name="consent_token" value=""#;
        let start = consent_html
            .find(marker)
            .context("missing consent_token input")?
            + marker.len();
        let end = consent_html[start..]
            .find('"')
            .context("missing closing quote for consent_token")?
            + start;
        let consent_token = consent_html[start..end].to_string();

        // Step 2c: POST /oauth/consent with approval -> 302 Found back to client with ?code=
        let consent_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("consent_token", &consent_token)
            .append_pair("decision", "approve")
            .finish();
        let consent_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/consent")
                    .header(header::ORIGIN, "https://ctx.example.com")
                    .header(header::COOKIE, &consent_cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(consent_form))?,
            )
            .await?;
        assert_eq!(consent_resp.status(), StatusCode::FOUND);
        let client_loc = url::Url::parse(
            consent_resp
                .headers()
                .get(header::LOCATION)
                .context("Location header")?
                .to_str()?,
        )?;
        assert_eq!(
            client_loc.origin().ascii_serialization(),
            "https://claude.ai"
        );
        let cb_params: std::collections::HashMap<_, _> =
            client_loc.query_pairs().into_owned().collect();
        assert_eq!(
            cb_params.get("state").context("state param")?,
            "cli-state-1"
        );
        assert_eq!(
            cb_params.get("iss").context("iss param")?,
            "https://ctx.example.com"
        );

        let mcp_code = cb_params.get("code").context("code param")?.clone();

        // Step 3: /oauth/token with valid PKCE verifier -> 200 + verifiable Ed25519 JWT
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", &mcp_code)
            .append_pair("redirect_uri", "https://claude.ai/api/mcp/auth_callback")
            .append_pair("client_id", "claude-lifecontext")
            .append_pair("code_verifier", client_verifier)
            .append_pair("resource", "https://ctx.example.com/mcp")
            .finish();

        let tok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form.clone()))?,
            )
            .await?;
        assert_eq!(tok_resp.status(), StatusCode::OK);
        let bytes = to_bytes(tok_resp.into_body(), 16_384).await?;
        let tok_json: serde_json::Value = serde_json::from_slice(&bytes)?;
        let access_token = tok_json["access_token"]
            .as_str()
            .context("access_token string")?;
        let verified = state.verify_access_token(access_token).await?;
        assert_eq!(verified.db_role.as_str(), "alice");
        assert_eq!(verified.actor, "claude-mcp");

        // Step 4: Replaying the single-use authorization code must fail with 400 invalid_grant
        let replay = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form))?,
            )
            .await?;
        assert_eq!(replay.status(), StatusCode::BAD_REQUEST);

        server_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn full_mock_rauthy_authorize_callback_and_token_exchange() -> anyhow::Result<()> {
        run_mock_rauthy_authorize_callback_and_token_exchange(
            "https://id.ts.example.com/auth/v1",
            true,
        )
        .await
    }

    #[tokio::test]
    async fn rauthy_id_token_accepts_trailing_slash_issuer_and_rejects_mismatch()
    -> anyhow::Result<()> {
        // Rauthy 0.38.3 emits a trailing slash on `iss` ("https://id.ts.example.com/auth/v1/").
        run_mock_rauthy_authorize_callback_and_token_exchange(
            "https://id.ts.example.com/auth/v1/",
            true,
        )
        .await?;

        // Unrelated issuers must still fail closed with access_denied.
        run_mock_rauthy_authorize_callback_and_token_exchange(
            "https://id.ts.example.com/auth/v2/",
            false,
        )
        .await
    }

    #[rstest::rstest]
    // Allowed loopback HTTP URIs for CLI/desktop MCP clients
    #[case::loopback_v4_port("http://127.0.0.1:43210/callback", true)]
    #[case::loopback_v4_default_port("http://127.0.0.1/cb", true)]
    #[case::loopback_localhost("http://localhost:8765/oauth/callback", true)]
    #[case::loopback_v6("http://[::1]:54321/callback", true)]
    // Allowed trusted HTTPS AI client hosts
    #[case::claude_ai("https://claude.ai/api/mcp/auth_callback", true)]
    #[case::claude_com("https://claude.com/api/mcp/auth_callback", true)]
    #[case::grok("https://grok.com/connectors-oauth-exchange-code", true)]
    #[case::www_grok("https://www.grok.com/connectors-oauth-exchange-code/", true)]
    #[case::console_x_ai("https://console.x.ai/connectors-oauth-exchange-code/", true)]
    #[case::chatgpt("https://chatgpt.com/connector_platform_oauth_redirect", true)]
    #[case::chat_openai("https://chat.openai.com/aip/oauth/callback", true)]
    #[case::antigravity("https://antigravity.google/oauth/callback", true)]
    #[case::gemini("https://gemini.google.com/oauth/callback", true)]
    #[case::google_oauth_redirect(
        "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp",
        true
    )]
    #[case::google_oauth_redirect_sandbox(
        "https://oauth-redirect-sandbox.googleusercontent.com/r/user_bound_custom-mcp",
        true
    )]
    #[case::google_oauth_redirect_test(
        "https://oauth-redirect-test.googleusercontent.com/a/user_bound_custom-mcp",
        true
    )]
    #[case::vertexai_oauth_redirect("https://vertexaisearch.cloud.google.com/oauth-redirect", true)]
    // Rejected redirect URIs
    #[case::rejects_evil_host("https://evil.com/cb", false)]
    #[case::rejects_untrusted_googleusercontent("https://attacker.googleusercontent.com/cb", false)]
    #[case::rejects_subdomain_spoof("https://claude.ai.evil.com/cb", false)]
    #[case::rejects_arbitrary_https_path("https://claude.ai/untrusted/open-redirect", false)]
    #[case::rejects_non_default_https_port("https://claude.ai:8443/api/mcp/auth_callback", false)]
    #[case::rejects_https_query(
        "https://claude.ai/api/mcp/auth_callback?next=https://evil.com",
        false
    )]
    #[case::rejects_loopback_query("http://127.0.0.1:43210/callback?x=1", false)]
    #[case::rejects_http_non_loopback("http://claude.ai/cb", false)]
    #[case::rejects_loopback_prefix_spoof("http://127.0.0.1.evil.com/cb", false)]
    #[case::rejects_localhost_prefix_spoof("http://localhost.evil.com/cb", false)]
    #[case::rejects_rfc1918_http("http://192.168.1.5:8080/cb", false)]
    #[case::rejects_loopback_fragment("http://127.0.0.1:43210/cb#frag", false)]
    #[case::rejects_https_fragment("https://claude.ai/cb#frag", false)]
    #[case::rejects_loopback_userinfo("http://user:pass@127.0.0.1:43210/cb", false)]
    #[case::rejects_https_userinfo("https://user@claude.ai/cb", false)]
    #[case::rejects_javascript_scheme("javascript:alert(1)", false)]
    #[case::rejects_custom_scheme("myapp://callback", false)]
    #[case::rejects_empty("", false)]
    #[case::rejects_surrounding_spaces(" http://127.0.0.1/cb ", false)]
    fn dcr_redirect_uri_cases(#[case] uri: &str, #[case] allowed: bool) -> anyhow::Result<()> {
        let key = test_signing_key();
        let cfg = test_config(&key)?;
        assert_eq!(
            validate_dcr_redirect_uri(uri, &cfg).is_ok(),
            allowed,
            "uri={uri:?}"
        );
        Ok(())
    }

    #[test]
    fn dcr_redirect_uri_allows_extra_dcr_hosts_from_config() -> anyhow::Result<()> {
        let key = test_signing_key();
        let mut cfg = (*test_config(&key)?).clone();
        assert!(validate_dcr_redirect_uri("https://oauth.custom-ai.example/cb", &cfg).is_err());
        cfg.auth.extra_dcr_hosts = vec!["oauth.custom-ai.example".to_string()];
        assert!(validate_dcr_redirect_uri("https://oauth.custom-ai.example/cb", &cfg).is_ok());
        assert!(validate_dcr_redirect_uri("https://other.custom-ai.example/cb", &cfg).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn dcr_register_rejects_confidential_and_bad_metadata() -> anyhow::Result<()> {
        use axum::body::{Body, to_bytes};
        use axum::http::{Method, Request, StatusCode, header};
        use tower::ServiceExt as _;

        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let key = test_signing_key();
        let cfg = test_config(&key)?;
        let state = Arc::new(OAuthState::with_test_users(
            cfg,
            lazy_pools()?,
            key,
            test_users()?,
        )?);
        let app = router(state);

        // Confidential client auth method rejected
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/oauth/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "client_name": "Bad Auth",
                            "redirect_uris": ["http://127.0.0.1:43210/cb"],
                            "token_endpoint_auth_method": "client_secret_basic"
                        })
                        .to_string(),
                    ))?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let v: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await?)?;
        assert_eq!(v["error"], "invalid_client_metadata");

        // Untrusted redirect_uri rejected with invalid_redirect_uri
        let resp2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/oauth/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "client_name": "Evil Client",
                            "redirect_uris": ["https://evil.example/cb"]
                        })
                        .to_string(),
                    ))?,
            )
            .await?;
        assert_eq!(resp2.status(), StatusCode::BAD_REQUEST);
        let v2: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp2.into_body(), 4096).await?)?;
        assert_eq!(v2["error"], "invalid_redirect_uri");

        // Unsupported grant_type rejected
        let resp3 = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/oauth/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "redirect_uris": ["http://127.0.0.1:43210/cb"],
                            "grant_types": ["client_credentials"]
                        })
                        .to_string(),
                    ))?,
            )
            .await?;
        assert_eq!(resp3.status(), StatusCode::BAD_REQUEST);
        let v3: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp3.into_body(), 4096).await?)?;
        assert_eq!(v3["error"], "invalid_client_metadata");
        Ok(())
    }

    #[tokio::test]
    async fn dcr_auth_user_actor_includes_client_id_prefix_and_never_token_bytes()
    -> anyhow::Result<()> {
        let key = test_signing_key();
        let cfg = test_config(&key)?;
        let state = OAuthState::with_test_users(cfg, lazy_pools()?, key, test_users()?)?;

        // Static client retains its clean actor without suffix.
        assert_eq!(
            broker::format_audit_actor("claude-mcp", "claude-lifecontext"),
            "claude-mcp"
        );
        // DCR client appends `:dcr_...` 12-char prefix, capped at <= 64 chars.
        let dcr_cid = "dcr_a1b2c3d4e5f6g7h8i9j0k1l2";
        assert_eq!(
            broker::format_audit_actor("google-antigravity", dcr_cid),
            "google-antigravity:dcr_a1b2c3d4"
        );
        let long_actor = broker::format_audit_actor(&"a".repeat(80), dcr_cid);
        assert!(long_actor.len() <= 64);
        assert!(long_actor.ends_with(":dcr_a1b2c3d4"));

        // Verify end-to-end JWT verification stamps AuthUser.actor with `:dcr_...` and never JWT bytes.
        let jwt = state.mint_access_token("alice", "rauthy-sub-alice", dcr_cid, "lifecontext")?;
        let auth = state.verify_access_token(&jwt).await?;
        assert_eq!(auth.actor, "mcp-dcr:dcr_a1b2c3d4");
        assert!(!auth.actor.contains(&jwt));
        Ok(())
    }

    #[tokio::test]
    async fn web_session_token_is_isolated_from_mcp_bearer_tokens() -> anyhow::Result<()> {
        let key = test_signing_key();
        let cfg = test_config(&key)?;
        let state = OAuthState::with_test_users(cfg, lazy_pools()?, key, test_users()?)?;

        let web_tok = state.mint_web_session_token("alice", "rauthy-sub-alice")?;
        let session = state.verify_web_session_token(&web_tok).await?;
        assert_eq!(session.db_role.as_str(), "alice");
        assert!(!session.csrf_token.is_empty());

        // Web session cookie MUST NOT be accepted as an /mcp Bearer JWT
        assert!(state.verify_access_token(&web_tok).await.is_err());

        // And an /mcp Bearer JWT MUST NOT be accepted as a /sources web session cookie
        let mcp_tok = state.mint_access_token(
            "alice",
            "rauthy-sub-alice",
            "claude-lifecontext",
            "lifecontext",
        )?;
        assert!(state.verify_web_session_token(&mcp_tok).await.is_err());

        // Wrong signing key, disabled/unmapped user, and rauthy_sub mismatch must fail.
        let other_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let other_cfg = test_config(&other_key)?;
        let other_state =
            OAuthState::with_test_users(other_cfg, lazy_pools()?, other_key, test_users()?)?;
        assert!(
            other_state
                .verify_web_session_token(&web_tok)
                .await
                .is_err()
        );

        let unknown_user_tok = state.mint_web_session_token("bob", "rauthy-sub-bob")?;
        assert!(
            state
                .verify_web_session_token(&unknown_user_tok)
                .await
                .is_err()
        );

        let mismatched_sub_tok = state.mint_web_session_token("alice", "rauthy-sub-wrong")?;
        assert!(
            state
                .verify_web_session_token(&mismatched_sub_tok)
                .await
                .is_err()
        );
        Ok(())
    }

    #[rstest::rstest]
    #[case::root("/", "/")]
    #[case::root_query("/?tab=sources", "/?tab=sources")]
    #[case::root_draft("/?draft=abc123", "/?draft=abc123")]
    #[case::deep_permalink(
        "/?space=family&tags=travel,italy&sort=title&item=019b1234-5678-7000-8000-000000000001&mode=focus&view=history&v=3&cmp=2",
        "/?space=family&tags=travel,italy&sort=title&item=019b1234-5678-7000-8000-000000000001&mode=focus&view=history&v=3&cmp=2"
    )]
    #[case::deep_permalink_encoded(
        "/?q=%D0%BF%D0%B0%D1%81%D0%BF%D0%BE%D1%80%D1%82&sort=version&find=passport%204821",
        "/?q=%D0%BF%D0%B0%D1%81%D0%BF%D0%BE%D1%80%D1%82&sort=version&find=passport%204821"
    )]
    #[case::legacy_sources("/sources", "/?tab=sources")]
    #[case::legacy_sources_slash("/sources/", "/?tab=sources")]
    #[case::legacy_sources_query("/sources?draft=123", "/?draft=123")]
    #[case::legacy_sources_edit("/sources?edit=123", "/?edit=123")]
    #[case::rejects_empty("", "/")]
    #[case::rejects_protocol_relative("//evil.example/", "/")]
    #[case::rejects_backslash("/\\evil.example", "/")]
    #[case::rejects_absolute_url("https://evil.example/", "/")]
    #[case::rejects_other_path_mcp("/mcp", "/")]
    #[case::rejects_other_path_files("/f/secret-tok", "/")]
    #[case::rejects_other_path_oauth("/oauth/callback", "/")]
    #[case::rejects_sub_path("/sources/sub/path", "/")]
    #[case::rejects_hyphen_lookalike("/sources-evil", "/")]
    #[case::rejects_at_lookalike("/sources@evil.example", "/")]
    #[case::rejects_dot_lookalike("/sources.evil", "/")]
    #[case::rejects_non_ascii_raw("/?q=паспорт", "/")]
    #[case::rejects_crlf("/?a=1\r\nSet-Cookie: a=b", "/")]
    #[case::rejects_lf("/?a=1\nX-Injected: 1", "/")]
    #[case::rejects_nul("/?a=1\0", "/")]
    fn web_return_to_cases(#[case] raw: &str, #[case] expected: &str) {
        assert_eq!(broker::sanitize_web_return_to(raw), expected);
    }

    #[test]
    fn web_return_to_enforces_length_bound() {
        let exact_1024 = format!("/?q={}", "a".repeat(1020));
        assert_eq!(exact_1024.len(), 1024);
        assert_eq!(broker::sanitize_web_return_to(&exact_1024), exact_1024);

        let over_1024 = format!("/?q={}", "a".repeat(1021));
        assert_eq!(over_1024.len(), 1025);
        assert_eq!(broker::sanitize_web_return_to(&over_1024), "/");
    }

    #[tokio::test]
    async fn web_cookie_flags_respect_https_vs_http() -> anyhow::Result<()> {
        let key = test_signing_key();
        let https_cfg = test_config(&key)?;
        let https_state =
            OAuthState::with_test_users(https_cfg, lazy_pools()?, key.clone(), test_users()?)?;

        let sess_https = https_state.build_web_session_cookie("tok");
        assert!(sess_https.starts_with("__Host-lc_session=tok"));
        assert!(sess_https.contains("HttpOnly"));
        assert!(sess_https.contains("SameSite=Lax"));
        assert!(sess_https.contains("Path=/;"));
        assert!(sess_https.contains("; Secure"));

        let clear_root_https = https_state.build_clear_web_session_cookie();
        assert!(clear_root_https.contains("Path=/; Max-Age=0; Secure"));
        let clear_legacy_https = https_state.build_clear_legacy_web_session_cookie();
        assert!(clear_legacy_https.contains("Path=/sources; Max-Age=0; Secure"));

        let login_https = https_state.build_web_login_cookie("nonce1");
        assert!(login_https.starts_with("__Host-lc_web_login=nonce1"));
        assert!(login_https.contains("HttpOnly"));
        assert!(login_https.contains("SameSite=Lax"));
        assert!(login_https.contains("Path=/;"));
        assert!(login_https.contains("Max-Age=300"));
        assert!(login_https.contains("; Secure"));

        let clear_https = https_state.build_clear_web_login_cookie();
        assert!(clear_https.starts_with("__Host-lc_web_login=;"));
        assert!(clear_https.contains("Max-Age=0"));
        assert!(clear_https.contains("; Secure"));

        // HTTP config (e.g. local integration test) omits Secure
        let der = broker::ed25519_pkcs8_der(&key);
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        );
        let http_toml = r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "http://127.0.0.1:8090"

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
rauthy_internal_url = "http://127.0.0.1:8085"
rauthy_client_id = "lifecontext-mcp"
allowed_origins = ["https://claude.ai"]

[[auth.clients]]
client_id = "claude-lifecontext"
actor = "claude-mcp"
redirect_uris = ["https://claude.ai/api/mcp/auth_callback"]

[files]
blob_dir = "/tmp/lifecontext-test-blobs"
"#;
        let secrets = RuntimeSecrets {
            db_url: SecretString::from(
                "postgres://lifecontext_mcp:pw@127.0.0.1/context".to_string(),
            ),
            oauth_signing_key_pem: SecretString::from(pem),
            oauth_signing_key_path: None,
            sources_key: None,
            sources_key_path: None,
        };
        let http_cfg = Arc::new(Config::from_toml_and_secrets(http_toml, secrets)?);
        let http_state = OAuthState::with_test_users(http_cfg, lazy_pools()?, key, test_users()?)?;

        let sess_http = http_state.build_web_session_cookie("tok");
        assert!(!sess_http.contains("Secure"));
        assert!(sess_http.starts_with("lc_session=tok; HttpOnly; SameSite=Lax; Path=/;"));

        let login_http = http_state.build_web_login_cookie("nonce1");
        assert!(!login_http.contains("Secure"));
        assert!(
            login_http
                .starts_with("lc_web_login=nonce1; HttpOnly; SameSite=Lax; Path=/; Max-Age=300")
        );
        Ok(())
    }

    #[tokio::test]
    async fn revoke_web_session_token_invalidates_jti_immediately() -> anyhow::Result<()> {
        let key = test_signing_key();
        let cfg = test_config(&key)?;
        let state = OAuthState::with_test_users(cfg, lazy_pools()?, key, test_users()?)?;

        let tok1 = state.mint_web_session_token("alice", "rauthy-sub-alice")?;
        let tok2 = state.mint_web_session_token("alice", "rauthy-sub-alice")?;

        assert!(state.verify_web_session_token(&tok1).await.is_ok());
        assert!(state.verify_web_session_token(&tok2).await.is_ok());

        state.revoke_web_session_token(&tok1).await;

        assert!(
            state.verify_web_session_token(&tok1).await.is_err(),
            "revoked session JWT must be rejected immediately"
        );
        assert!(
            state.verify_web_session_token(&tok2).await.is_ok(),
            "other session JWTs with different jti must remain valid"
        );
        Ok(())
    }

    #[tokio::test]
    async fn web_login_binding_cookie_enforced_and_isolated_from_oauth_budget() -> anyhow::Result<()>
    {
        use axum::body::Body;
        use axum::http::{HeaderMap, Request, StatusCode, header};
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
        use tokio::net::TcpListener;
        use tower::ServiceExt as _;

        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let rauthy_key = ed25519_dalek::SigningKey::from_bytes(&[43u8; 32]);
        let rauthy_pkcs8 = broker::ed25519_pkcs8_der(&rauthy_key);
        let rauthy_enc = Arc::new(EncodingKey::from_ed_der(&rauthy_pkcs8));
        let rauthy_pub_x = URL_SAFE_NO_PAD.encode(rauthy_key.verifying_key().as_bytes());
        let captured_nonce = Arc::new(tokio::sync::Mutex::new(String::new()));
        let nonce_for_token = captured_nonce.clone();
        let enc_for_token = rauthy_enc.clone();

        let mock_rauthy = Router::new()
            .route(
                "/auth/v1/oidc/certs",
                get(move || {
                    let x = rauthy_pub_x.clone();
                    async move {
                        Json(serde_json::json!({
                            "keys": [{
                                "kty": "OKP",
                                "crv": "Ed25519",
                                "alg": "EdDSA",
                                "use": "sig",
                                "kid": "rauthy-ed-web",
                                "x": x
                            }]
                        }))
                    }
                }),
            )
            .route(
                "/auth/v1/oidc/token",
                post(move |_headers: HeaderMap, _body: String| {
                    let nonce_lock = nonce_for_token.clone();
                    let enc = enc_for_token.clone();
                    async move {
                        let nonce = nonce_lock.lock().await.clone();
                        let now = chrono::Utc::now().timestamp();
                        let mut hdr = Header::new(Algorithm::EdDSA);
                        hdr.kid = Some("rauthy-ed-web".to_string());
                        let Ok(id_token) = encode(
                            &hdr,
                            &serde_json::json!({
                                "iss": "https://id.ts.example.com/auth/v1",
                                "sub": "rauthy-sub-alice",
                                "aud": "lifecontext-mcp",
                                "exp": now + 300,
                                "iat": now,
                                "nonce": nonce
                            }),
                            &enc,
                        ) else {
                            return Err(StatusCode::INTERNAL_SERVER_ERROR);
                        };
                        Ok(Json(serde_json::json!({
                            "access_token": "unused",
                            "token_type": "Bearer",
                            "id_token": id_token
                        })))
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server_task = tokio::spawn(async move { axum::serve(listener, mock_rauthy).await });

        let broker_key = test_signing_key();
        let der = broker::ed25519_pkcs8_der(&broker_key);
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        );
        let toml = format!(
            r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
rauthy_internal_url = "http://{addr}"
rauthy_client_id = "lifecontext-mcp"
allowed_origins = ["https://claude.ai"]

[[auth.clients]]
client_id = "claude-lifecontext"
actor = "claude-mcp"
redirect_uris = ["https://claude.ai/api/mcp/auth_callback"]

[files]
blob_dir = "/tmp/lifecontext-test-blobs"
"#
        );
        let secrets = RuntimeSecrets {
            db_url: SecretString::from(
                "postgres://lifecontext_mcp:pw@127.0.0.1/context".to_string(),
            ),
            oauth_signing_key_pem: SecretString::from(pem),
            oauth_signing_key_path: None,
            sources_key: None,
            sources_key_path: None,
        };
        let cfg = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
        let state = Arc::new(OAuthState::with_test_users(
            cfg,
            lazy_pools()?,
            broker_key,
            test_users()?,
        )?);
        let app = router(state.clone());

        // 1. Flood >200 web logins: oldest entries evict cleanly and /oauth/authorize still works.
        for _ in 0..205 {
            let _ = state.begin_web_login("/").await?;
        }
        let challenge = compute_pkce_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
        let oauth_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/oauth/authorize?response_type=code&client_id=claude-lifecontext&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&code_challenge={challenge}&code_challenge_method=S256"
                    ))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(oauth_resp.status(), StatusCode::FOUND);

        // 2. Callback WITHOUT lc_web_login cookie must fail closed (no lc_session set, clears binding cookie).
        let (auth_url, _set_cookie) = state.begin_web_login("/").await?;
        let parsed = url::Url::parse(&auth_url)?;
        let params: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        let st1 = params.get("state").context("state param")?.clone();
        *captured_nonce.lock().await = params.get("nonce").context("nonce param")?.clone();

        let missing_cookie_cb = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/oauth/callback?code=c1&state={st1}"))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(missing_cookie_cb.status(), StatusCode::SEE_OTHER);
        let loc = missing_cookie_cb
            .headers()
            .get(header::LOCATION)
            .context("Location header")?
            .to_str()?;
        assert!(
            loc.starts_with("/?err="),
            "expected error redirect, got {loc}"
        );
        let cookies: Vec<&str> = missing_cookie_cb
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str())
            .collect::<Result<Vec<_>, _>>()?;
        assert!(cookies.iter().all(|c| !c.starts_with("__Host-lc_session=")));
        assert!(
            cookies
                .iter()
                .any(|c| c.starts_with("__Host-lc_web_login=;") && c.contains("Max-Age=0"))
        );

        // 3. Callback with WRONG __Host-lc_web_login cookie must also fail closed.
        let (auth_url2, _set_cookie2) = state.begin_web_login("/").await?;
        let parsed2 = url::Url::parse(&auth_url2)?;
        let params2: std::collections::HashMap<_, _> = parsed2.query_pairs().into_owned().collect();
        let st2 = params2.get("state").context("state param")?.clone();
        *captured_nonce.lock().await = params2.get("nonce").context("nonce param")?.clone();

        let wrong_cookie_cb = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/oauth/callback?code=c2&state={st2}"))
                    .header(header::COOKIE, "__Host-lc_web_login=forged-nonce-value")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(wrong_cookie_cb.status(), StatusCode::SEE_OTHER);
        assert!(
            wrong_cookie_cb
                .headers()
                .get(header::LOCATION)
                .context("Location header")?
                .to_str()?
                .starts_with("/?err=")
        );

        // 4. Callback with MATCHING __Host-lc_web_login cookie succeeds, sets __Host-lc_session AND clears __Host-lc_web_login.
        let (auth_url3, set_cookie3) = state.begin_web_login("/?draft=abc").await?;
        assert!(set_cookie3.starts_with("__Host-lc_web_login="));
        assert!(set_cookie3.contains("HttpOnly; SameSite=Lax; Path=/; Max-Age=300; Secure"));
        let cookie_pair3 = set_cookie3
            .split(';')
            .next()
            .context("web login cookie pair")?;

        let parsed3 = url::Url::parse(&auth_url3)?;
        let params3: std::collections::HashMap<_, _> = parsed3.query_pairs().into_owned().collect();
        let st3 = params3.get("state").context("state param")?.clone();
        *captured_nonce.lock().await = params3.get("nonce").context("nonce param")?.clone();

        let ok_cb = app
            .oneshot(
                Request::builder()
                    .uri(format!("/oauth/callback?code=c3&state={st3}"))
                    .header(header::COOKIE, cookie_pair3)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(ok_cb.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            ok_cb
                .headers()
                .get(header::LOCATION)
                .context("Location header")?
                .to_str()?,
            "/?draft=abc"
        );
        let ok_cookies: Vec<&str> = ok_cb
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str())
            .collect::<Result<Vec<_>, _>>()?;
        let sess_cookie = ok_cookies
            .iter()
            .find(|c| c.starts_with("__Host-lc_session="))
            .context("expected __Host-lc_session Set-Cookie")?;
        assert!(sess_cookie.contains("HttpOnly; SameSite=Lax; Path=/;"));
        assert!(sess_cookie.contains("; Secure"));
        assert!(
            ok_cookies
                .iter()
                .any(|c| c.starts_with("__Host-lc_web_login=;") && c.contains("Max-Age=0")),
            "expected __Host-lc_web_login clear cookie, got {ok_cookies:?}"
        );

        let raw_jwt = sess_cookie
            .split(';')
            .next()
            .context("session cookie pair")?
            .strip_prefix("__Host-lc_session=")
            .context("session cookie prefix")?;
        let verified = state.verify_web_session_token(raw_jwt).await?;
        assert_eq!(verified.db_role.as_str(), "alice");

        server_task.abort();
        Ok(())
    }

    #[test]
    fn consent_csp_allows_exact_redirect_origin_for_302_form_navigation() {
        let claude = broker::build_consent_csp("https://claude.ai/api/mcp/auth_callback");
        assert_eq!(
            claude,
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://claude.ai; frame-ancestors 'none'; base-uri 'none'"
        );

        let loopback = broker::build_consent_csp("http://127.0.0.1:43210/callback");
        assert_eq!(
            loopback,
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' http://127.0.0.1:43210; frame-ancestors 'none'; base-uri 'none'"
        );

        let fallback = broker::build_consent_csp("javascript:alert(1)");
        assert_eq!(
            fallback,
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        );
    }

    #[test]
    fn verify_consent_submission_origin_allows_ios_safari_null_and_blocks_cross_origin()
    -> anyhow::Result<()> {
        use axum::http::{HeaderMap, HeaderValue, header};

        let issuer = "https://ctx.example.com";

        let make = |origins: &[&str], sfs: &[&str]| -> anyhow::Result<HeaderMap> {
            let mut h = HeaderMap::new();
            for o in origins {
                h.append(header::ORIGIN, HeaderValue::from_str(o)?);
            }
            for s in sfs {
                h.append("sec-fetch-site", HeaderValue::from_str(s)?);
            }
            Ok(h)
        };

        // Allowed: exact origin, Safari tainted `Origin: null`, or absent `Origin` with safe Sec-Fetch-Site
        for (origins, sfs) in [
            (&["https://ctx.example.com"][..], &[][..]),
            (&["https://ctx.example.com"][..], &["same-origin"][..]),
            (&["https://ctx.example.com"][..], &["none"][..]),
            (&["null"][..], &[][..]),
            (&["NULL"][..], &["same-origin"][..]),
            (&["null"][..], &["none"][..]),
            (&[][..], &[][..]),
            (&[][..], &["same-origin"][..]),
            (&[][..], &["none"][..]),
        ] {
            let headers = make(origins, sfs)?;
            assert!(
                broker::verify_consent_submission_origin(&headers, issuer).is_ok(),
                "expected allowed for origins={origins:?} sfs={sfs:?}"
            );
        }

        // Rejected: mismatched origin, cross-site/same-site Sec-Fetch-Site, empty/duplicate headers
        for (origins, sfs, exp_origin_kind, exp_sfs) in [
            (&["https://evil.example"][..], &[][..], "mismatch", "absent"),
            (
                &["https://evil.example"][..],
                &["same-origin"][..],
                "mismatch",
                "same-origin",
            ),
            (&["null"][..], &["cross-site"][..], "null", "cross-site"),
            (&["null"][..], &["same-site"][..], "null", "same-site"),
            (&[][..], &["cross-site"][..], "absent", "cross-site"),
            (&[][..], &["same-site"][..], "absent", "same-site"),
            (
                &["https://ctx.example.com"][..],
                &["cross-site"][..],
                "exact",
                "cross-site",
            ),
            (
                &["https://ctx.example.com", "https://ctx.example.com"][..],
                &["same-origin"][..],
                "duplicate",
                "same-origin",
            ),
            (
                &["null"][..],
                &["same-origin", "cross-site"][..],
                "unchecked",
                "duplicate",
            ),
            (&[""][..], &[][..], "empty", "absent"),
        ] {
            let headers = make(origins, sfs)?;
            let err = broker::verify_consent_submission_origin(&headers, issuer)
                .err()
                .context("expected rejection")?;
            assert_eq!(err.origin_kind, exp_origin_kind);
            assert_eq!(err.sec_fetch_site, exp_sfs);
        }

        Ok(())
    }

    #[tokio::test]
    async fn oauth_consent_flow_supports_ios_safari_null_origin_and_redirect_csp()
    -> anyhow::Result<()> {
        use axum::body::{Body, to_bytes};
        use axum::http::{Request, StatusCode, header};
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
        use serde_json::json;
        use tokio::net::TcpListener;
        use tokio::sync::Mutex;
        use tower::ServiceExt as _;

        let rauthy_key = ed25519_dalek::SigningKey::from_bytes(&[19u8; 32]);
        let rauthy_pkcs8 = broker::ed25519_pkcs8_der(&rauthy_key);
        let rauthy_pub = rauthy_key.verifying_key().to_bytes();
        let x_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rauthy_pub);
        let jwks = json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "alg": "EdDSA",
                "use": "sig",
                "kid": "rauthy-ios-1",
                "x": x_b64,
            }]
        });

        let captured_nonce = Arc::new(Mutex::new(None::<String>));
        let nonce_for_token = captured_nonce.clone();
        let rauthy_app = Router::new()
            .route(
                "/auth/v1/oidc/certs",
                get(move || {
                    let jwks = jwks.clone();
                    async move { Json(jwks) }
                }),
            )
            .route(
                "/auth/v1/oidc/token",
                post(move || {
                    let nonce_for_token = nonce_for_token.clone();
                    let pkcs8 = rauthy_pkcs8;
                    async move {
                        let nonce = nonce_for_token.lock().await.clone();
                        let now = chrono::Utc::now().timestamp();
                        let mut hdr = Header::new(Algorithm::EdDSA);
                        hdr.kid = Some("rauthy-ios-1".to_string());
                        let claims = json!({
                            "iss": "https://id.ts.example.com/auth/v1/",
                            "aud": "lifecontext-mcp",
                            "sub": "rauthy-sub-alice",
                            "nonce": nonce,
                            "iat": now,
                            "exp": now + 300,
                        });
                        let enc = EncodingKey::from_ed_der(&pkcs8);
                        let id_token = encode(&hdr, &claims, &enc)
                            .unwrap_or_else(|e| panic!("encode mock id_token: {e}"));
                        Json(json!({ "id_token": id_token, "token_type": "Bearer" }))
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let rauthy_addr = listener.local_addr()?;
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, rauthy_app).await;
        });

        let mcp_key = test_signing_key();
        let mut cfg_inner = (*test_config(&mcp_key)?).clone();
        cfg_inner.auth.rauthy_internal_url = format!("http://{rauthy_addr}");
        let state = Arc::new(OAuthState::with_test_users(
            Arc::new(cfg_inner),
            lazy_pools()?,
            mcp_key,
            test_users()?,
        )?);
        let app = router(state.clone());

        // Reject unrelated resource path with `invalid_target`
        let bad_res_uri = format!(
            "/oauth/authorize?response_type=code&client_id=claude-lifecontext&redirect_uri={}&scope=lifecontext&resource={}&state=ios-bad-res&code_challenge={}&code_challenge_method=S256",
            url::form_urlencoded::byte_serialize(b"https://claude.ai/api/mcp/auth_callback")
                .collect::<String>(),
            url::form_urlencoded::byte_serialize(b"https://ctx.example.com/other")
                .collect::<String>(),
            compute_pkce_s256("ios-safari-pkce-verifier-012345678901234567890123456789"),
        );
        let bad_res_resp = app
            .clone()
            .oneshot(Request::builder().uri(&bad_res_uri).body(Body::empty())?)
            .await?;
        assert_eq!(bad_res_resp.status(), StatusCode::FOUND);
        let bad_res_loc = url::Url::parse(
            bad_res_resp
                .headers()
                .get(header::LOCATION)
                .context("Location header")?
                .to_str()?,
        )?;
        let bad_res_params: std::collections::HashMap<_, _> =
            bad_res_loc.query_pairs().into_owned().collect();
        assert_eq!(
            bad_res_params.get("error").map(String::as_str),
            Some("invalid_target")
        );

        // Step 1: /oauth/authorize for claude-lifecontext with vendor scope + trailing-slash resource
        let client_verifier = "ios-safari-pkce-verifier-012345678901234567890123456789";
        let client_challenge = compute_pkce_s256(client_verifier);
        let auth_uri = format!(
            "/oauth/authorize?response_type=code&client_id=claude-lifecontext&redirect_uri={}&scope=lifecontext+claudeai&resource={}&state=ios-state-1&code_challenge={client_challenge}&code_challenge_method=S256",
            url::form_urlencoded::byte_serialize(b"https://claude.ai/api/mcp/auth_callback")
                .collect::<String>(),
            url::form_urlencoded::byte_serialize(b"https://ctx.example.com/mcp/")
                .collect::<String>(),
        );
        let auth_resp = app
            .clone()
            .oneshot(Request::builder().uri(&auth_uri).body(Body::empty())?)
            .await?;
        assert_eq!(auth_resp.status(), StatusCode::FOUND);
        let oauth_login_cookie = auth_resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|c| c.starts_with("__Host-lc_oauth_login="))
            .context("expected __Host-lc_oauth_login cookie")?
            .split(';')
            .next()
            .context("oauth login cookie pair")?
            .to_string();
        let loc = url::Url::parse(
            auth_resp
                .headers()
                .get(header::LOCATION)
                .context("Location header")?
                .to_str()?,
        )?;
        let params: std::collections::HashMap<_, _> = loc.query_pairs().into_owned().collect();
        let upstream_state = params.get("state").context("upstream state")?.clone();
        *captured_nonce.lock().await = params.get("nonce").cloned();

        // Step 2: /oauth/callback renders Consent page with redirect origin in CSP + SameSite=Lax cookie
        let cb_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/oauth/callback?code=rauthy-ios-code&state={upstream_state}"
                    ))
                    .header(header::COOKIE, &oauth_login_cookie)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(cb_resp.status(), StatusCode::OK);
        let csp = cb_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .context("CSP header")?
            .to_str()?;
        assert!(
            csp.contains("form-action 'self' https://claude.ai;"),
            "consent CSP must allow 302 redirect to client origin, got: {csp}"
        );
        let consent_set_cookie = cb_resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|c| c.starts_with("__Host-lc_consent=") && !c.contains("Max-Age=0"))
            .context("expected __Host-lc_consent Set-Cookie")?
            .to_string();
        assert!(
            consent_set_cookie.contains("HttpOnly; SameSite=Lax; Path=/; Max-Age=120; Secure"),
            "unexpected consent Set-Cookie: {consent_set_cookie}"
        );
        let consent_cookie = consent_set_cookie
            .split(';')
            .next()
            .context("consent cookie pair")?
            .to_string();

        let consent_html =
            String::from_utf8(to_bytes(cb_resp.into_body(), 32_768).await?.to_vec())?;
        let marker = r#"name="consent_token" value=""#;
        let start = consent_html
            .find(marker)
            .context("missing consent_token input")?
            + marker.len();
        let end = consent_html[start..]
            .find('"')
            .context("missing closing quote")?
            + start;
        let consent_token = consent_html[start..end].to_string();

        let consent_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("consent_token", &consent_token)
            .append_pair("decision", "approve")
            .finish();

        // Step 3a: Concrete cross-origin POST is rejected 403 (without consuming consent_token)
        let evil_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/consent")
                    .header(header::ORIGIN, "https://evil.example")
                    .header(header::COOKIE, &consent_cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(consent_form.clone()))?,
            )
            .await?;
        assert_eq!(evil_resp.status(), StatusCode::FORBIDDEN);

        // Step 3b: `Origin: null` + `Sec-Fetch-Site: cross-site` is rejected 403
        let sandbox_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/consent")
                    .header(header::ORIGIN, "null")
                    .header("sec-fetch-site", "cross-site")
                    .header(header::COOKIE, &consent_cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(consent_form.clone()))?,
            )
            .await?;
        assert_eq!(sandbox_resp.status(), StatusCode::FORBIDDEN);

        // Step 3c: iOS Safari tainted `Origin: null` + `Sec-Fetch-Site: same-origin` succeeds -> 302 ?code=
        let ios_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/consent")
                    .header(header::ORIGIN, "null")
                    .header("sec-fetch-site", "same-origin")
                    .header(header::COOKIE, &consent_cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(consent_form))?,
            )
            .await?;
        assert_eq!(ios_resp.status(), StatusCode::FOUND);
        let client_loc = url::Url::parse(
            ios_resp
                .headers()
                .get(header::LOCATION)
                .context("Location header")?
                .to_str()?,
        )?;
        assert_eq!(
            client_loc.origin().ascii_serialization(),
            "https://claude.ai"
        );
        let cb_params: std::collections::HashMap<_, _> =
            client_loc.query_pairs().into_owned().collect();
        let mcp_code = cb_params.get("code").context("code param")?.clone();
        assert!(!mcp_code.is_empty());
        assert_eq!(
            cb_params.get("state").context("state param")?,
            "ios-state-1"
        );

        // Step 4: /oauth/token with base-issuer `resource=https://ctx.example.com` succeeds and
        // mints a JWT bound to canonical `aud = https://ctx.example.com/mcp` and down-scoped `lifecontext`.
        let tok_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", &mcp_code)
            .append_pair("redirect_uri", "https://claude.ai/api/mcp/auth_callback")
            .append_pair("client_id", "claude-lifecontext")
            .append_pair("code_verifier", client_verifier)
            .append_pair("resource", "https://ctx.example.com")
            .finish();
        let tok_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(tok_form))?,
            )
            .await?;
        assert_eq!(tok_resp.status(), StatusCode::OK);
        let tok_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(tok_resp.into_body(), 16_384).await?)?;
        assert_eq!(tok_json["scope"], "lifecontext");
        let access_token = tok_json["access_token"]
            .as_str()
            .context("access_token string")?;
        let verified = state.verify_access_token(access_token).await?;
        assert_eq!(verified.db_role.as_str(), "alice");

        server_task.abort();
        Ok(())
    }
}
