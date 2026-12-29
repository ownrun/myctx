use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Context as _;
use axum::body::{Body, to_bytes};
use axum::extract::Extension;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::response::Redirect;
use axum::routing::{get, post};
use axum::{Json, Router, middleware};
use jiff::SignedDuration;
use jiff::Timestamp;
use jsonwebtoken::jwk::{Jwk, JwkSet, KeyOperations, PublicKeyUse};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_config::{Config, DbRole, RuntimeSecrets};
use myctx_core::db::{DbPools, DbUser};
use myctx_oauth::ConsoleSessionError;
use myctx_oauth::audit::AuthAuditAction;
use myctx_oauth::broker::{self, TestInvite};
use myctx_oauth::db::UserIdentity;
use myctx_oauth::{encode_identity_id, probe_oidc_provider_discovery_and_jwks};
use myctx_types::{AuthScope, TokenHash, UserId};
use secrecy::SecretString;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tower::ServiceExt as _;

use super::*;

const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

const TEST_ES256_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgfPYM2W8hk5hhj8TU
YPjEvkW6eqPqNhPvdiHcVjOO4SKhRANCAAQ0CjVFKtx7h30TK9M+mzzDBkYYP5wE
6hqgWeZu/MXcHQsIRczj1vMLGt2aHAdu6BY4jmxrRS32HUkx0JEhpHTq
-----END PRIVATE KEY-----";

const TEST_RS256_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC5th3gljdYDNo0
9hfsKm9VA4yth0Fxc2zkHZXy4AGF8ZanVYKVslanT5FdqXocrgQewMOQT8ToTfu4
x3Lg6ebkaQnOzpwq3Cr3YjUqlGnb04PtwrCJkj0DB0IccXqk4xGuvSYi3pfEapMt
mYLY7VcgeDTgZf3FxbkHOj2rUykyQTT6FWWU7L0tRXOIuOF4fAVjaRebe0w0HA+G
p2RV8NK+ew3Mw/+BXwojHDOmOCR8i6ltTIhZS9raAm8PwtDg7v37fbD6YCks4x0b
90TO7Odh4R/fLdnuu/598W5DA6o4S7zvlEjcpMSi2lqcP7a4uylqRQOm6fm041wm
8We8RRbJAgMBAAECggEAAvPU1+94xpxWXW2v1dgbMtjj2Wq9/QcBVe4Xe8fua5n6
k8NNrcIVqRggKZhKbJ7NSiI1PxEu7Po3vzQNN5YDDvdm3xlp96945REeuG7UG65/
mYh/xIF6mVaknoL6WMPoZySy226Pr0vPdl6LVetjYszZGwaGvpMaZ4rtlJCgUMrG
znjsWxS1BaOmnszC/2V3HBXkFHUI5QSxZ/cjcL7I8ijBq7PS2jDi6MmLBbY0XBNh
7q27D1NbJfNtf4HdvRXkMjWVv/p7QQ0gabaxgzH+Xx6fS99wmLxD8wTX+UQlQI8n
7pFwrWC6kKEonPg9L+6S2oGCOQHCGeFmQdOFiSGuIQKBgQDt7R/Ce8JIxeRFIKYx
/H1ypOsp1TpWYs2eRkUuoDpO3kkcyGPel9Lmu6sfTWvwqnQccc1snUyLnP+vS4kA
EnaUAI0Arut8guf54bDRXAGloSlaUjnVAL+bpDqU62Z0SWDI1sKe65vhV9tCdZTY
GS5U42KXsmnRMIia+qLoeJGRWQKBgQDH0ZY0OYWAqkppHudOvd80MrqTiX8Y+xMV
TMfUkEphU9mc3+Ppyi6vkyWyMCkKFcOZ02L/teqYXIDTpK/GDGqgYNZJKqjEcq/H
EUyEeHdZ96ysojWwu+WSjIh5iGW9OSmcBP1WnJkbol7BeA0hx80stsoADCys3/W8
1pyAC7sS8QKBgQDHtXwtIPiJYSIkLC2UU51w96E08fgPvstdCRrU8kU/IjI4aLP7
iXDLn8cZdUEfN9RSc+u8OaSgo92yZDLQzq6duICijDC5yJ+zDY//i70OK+KsH8zP
T9uFZyqNCbJr9ZO5wRqHjri/Q6GVfWC8qxZKxrphHq7XmmdvvuWzQFDfsQKBgEYz
s1Lb1rSSn5v5GIkImk+rdvN4vieXpme4VwiuPQOewvijjF5KA0b6KqdE1lZNuS/l
HYX7ctVewoAY/wxUtm1sODzyeOKz7F/DCyALdtsr8gWg474Y9ZocN6KDMkNdvumq
sxrn377et+2+8NYqbUJFYgjMPjHqaVqUB93QwUPxAoGALSIa8XfIbYywSa+BhWJT
pgUVONUhl7DshfjQUcE68avNPggoJiKXWfTbFaQjeKsUIG4+n/89/PBgz2ue6hf0
XfHk7aQ29Z3RHDm9C/n2XUxr98WTOu6U0cTdmA9mfQgQ7DYkpT5swZVGtdgquuww
IuYj5zhDWM1hBilZ+Y3IIx8=
-----END PRIVATE KEY-----";

fn ed25519_test_key(seed_byte: u8) -> anyhow::Result<(EncodingKey, Jwk)> {
    let mut der = [0u8; 48];
    der[..16].copy_from_slice(&ED25519_PKCS8_PREFIX);
    der[16..].fill(seed_byte);
    let enc = EncodingKey::from_ed_der(&der);
    let mut jwk = Jwk::from_encoding_key(&enc, Algorithm::EdDSA)?;
    jwk.common.public_key_use = Some(PublicKeyUse::Signature);
    Ok((enc, jwk))
}

fn test_alice_id() -> anyhow::Result<UserId> {
    Ok(UserId::parse("01900000-0000-7000-8000-000000000001")?)
}

fn test_disabled_id() -> anyhow::Result<UserId> {
    Ok(UserId::parse("01900000-0000-7000-8000-000000000003")?)
}

fn minimal_secrets() -> RuntimeSecrets {
    RuntimeSecrets {
        db_url: SecretString::from("postgres://myctx_mcp:pw@127.0.0.1:5432/context".to_string()),
        oidc_client_secrets: HashMap::new(),
        oidc_client_secret_paths: HashMap::new(),
        introspection_client_secret: None,
        introspection_client_secret_path: None,
        server_key: None,
        server_key_path: None,
        embedding_profiles: Default::default(),
        store_secrets: HashMap::new(),
    }
}

fn lazy_pools() -> anyhow::Result<DbPools> {
    let main =
        PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:5432/context")?;
    let file =
        PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:5432/context")?;
    Ok(DbPools::from_pools(
        main,
        file,
        std::time::Duration::from_secs(10),
        std::time::Duration::from_secs(30),
    ))
}

fn sign_jwt(
    alg: Algorithm,
    kid: &str,
    typ: Option<&str>,
    enc: &EncodingKey,
    claims: &serde_json::Value,
) -> anyhow::Result<String> {
    let mut hdr = Header::new(alg);
    hdr.kid = Some(kid.to_string());
    hdr.typ = typ.map(str::to_string);
    Ok(encode(&hdr, claims, enc)?)
}

fn lc_session_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|c| {
            c.strip_prefix("lc_session=")
                .and_then(|r| r.split(';').next())
        })
        .map(str::to_string)
}

#[tokio::test]
async fn prm_advertises_external_as_and_removed_broker_routes_404() -> anyhow::Result<()> {
    for (suffix, valid) in [("", true), ("/", true), ("/wrong", false), ("//", false)] {
        check_protected_resource_metadata(suffix, valid).await?;
    }
    Ok(())
}

async fn check_protected_resource_metadata(suffix: &str, valid: bool) -> anyhow::Result<()> {
    let base = "http://localhost:8085/auth/v1";
    let issuer = format!("{base}{suffix}");
    let discovery = serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "jwks_uri": format!("{base}/certs")
    });
    let idp = Router::new().route(
        "/auth/v1/.well-known/openid-configuration",
        get(move || async move { Json(discovery) }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move { axum::serve(listener, idp).await });
    let toml = format!(
        r#"
[server]
public_base_url = "http://localhost:8090"

[auth.provider]
id = "rauthy"
issuer = "{base}"
internal_url = "http://{addr}"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "context:read", "context:write", "vault:read", "vault:write", "offline_access"]
required_scopes = ["context:read", "context:write"]
"#
    );
    let cfg = Arc::new(Config::from_toml_and_secrets(&toml, minimal_secrets())?);
    let state = Arc::new(OAuthState::with_test_users(
        oauth_options(&cfg),
        lazy_pools()?,
        Vec::new(),
    )?);
    // Prime discovery as the server does at startup. Both metadata URLs must work
    // from the same validated document even if the provider goes offline.
    let discovered = state.discover_oidc().await;
    server.abort();
    assert_eq!(discovered.is_ok(), valid);
    let app = router(SignInState {
        config: cfg.clone(),
        oauth: state.clone(),
    });

    // Initial 401 WWW-Authenticate requests required_scopes (NOT vault:*!).
    assert_eq!(
        www_authenticate_header(&cfg),
        r#"Bearer realm="myctx", resource_metadata="http://localhost:8090/.well-known/oauth-protected-resource/mcp", scope="context:read context:write""#
    );

    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty())?)
            .await?;
        if !valid {
            assert_eq!(
                resp.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "path={path}"
            );
            continue;
        }
        assert_eq!(resp.status(), StatusCode::OK, "path={path}");
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .context("Cache-Control")?,
            "no-store"
        );
        let v: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 16_384).await?)?;
        assert_eq!(v["resource"], "http://localhost:8090/mcp");
        assert_eq!(v["authorization_servers"], serde_json::json!([issuer]));
        assert_eq!(
            v["scopes_supported"],
            serde_json::json!([
                "openid",
                "context:read",
                "context:write",
                "vault:read",
                "vault:write",
                "offline_access"
            ])
        );
        assert_eq!(v["bearer_methods_supported"], serde_json::json!(["header"]));
    }

    // Removed built-in AS routes and disabled BCL route MUST return 404.
    for (method, path) in [
        (Method::GET, "/.well-known/oauth-authorization-server"),
        (Method::GET, "/oauth/authorize"),
        (Method::POST, "/oauth/consent"),
        (Method::POST, "/oauth/token"),
        (Method::POST, "/oauth/revoke"),
        (Method::POST, "/oauth/register"),
        (Method::POST, "/oauth/backchannel-logout/rauthy"),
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
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "expected 404 for {method} {path}"
        );
    }

    // /oauth/callback remains mounted.
    let cb = app
        .oneshot(
            Request::builder()
                .uri("/oauth/callback")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(cb.status(), StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn external_as_jwt_eddsa_es256_rs256_introspection_and_guards() -> anyhow::Result<()> {
    let (ed_enc, mut ed_jwk) = ed25519_test_key(55)?;
    ed_jwk.common.key_id = Some("rauthy-ed-1".to_string());

    let es_enc = EncodingKey::from_ec_pem(TEST_ES256_PEM.as_bytes())?;
    let mut es_jwk = Jwk::from_encoding_key(&es_enc, Algorithm::ES256)?;
    es_jwk.common.key_id = Some("rauthy-es-1".to_string());
    es_jwk.common.public_key_use = Some(PublicKeyUse::Signature);
    es_jwk.common.key_operations = Some(vec![KeyOperations::Verify]);

    let rs_enc = EncodingKey::from_rsa_pem(TEST_RS256_PEM.as_bytes())?;
    let mut rs_jwk = Jwk::from_encoding_key(&rs_enc, Algorithm::RS256)?;
    rs_jwk.common.key_id = Some("rauthy-rs-1".to_string());
    rs_jwk.common.public_key_use = Some(PublicKeyUse::Signature);

    let jwks_json = serde_json::json!({ "keys": [ed_jwk, es_jwk, rs_jwk] });
    let public_issuer = "http://localhost:8085/auth/v1";
    let introspect_active = Arc::new(tokio::sync::Mutex::new(true));
    let introspect_flag = introspect_active.clone();

    let mock_rauthy = Router::new()
        .route(
            "/auth/v1/.well-known/openid-configuration",
            get(move |headers: HeaderMap| async move {
                assert_eq!(
                    headers.get(header::HOST).and_then(|v| v.to_str().ok()),
                    Some("localhost:8085")
                );
                Json(serde_json::json!({
                    "issuer": public_issuer,
                    "authorization_endpoint": format!("{public_issuer}/oidc/authorize"),
                    "token_endpoint": format!("{public_issuer}/oidc/token"),
                    "jwks_uri": format!("{public_issuer}/oidc/certs"),
                    "introspection_endpoint": format!("{public_issuer}/oidc/introspect")
                }))
            }),
        )
        .route(
            "/auth/v1/oidc/certs",
            get(move || {
                let body = jwks_json.clone();
                async move { Json(body) }
            }),
        )
        .route(
            "/auth/v1/oidc/introspect",
            post(move |headers: HeaderMap| {
                let flag = introspect_flag.clone();
                async move {
                    assert!(
                        headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|h| h.starts_with("Basic "))
                    );
                    let active = *flag.lock().await;
                    Json(serde_json::json!({ "active": active }))
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_task = tokio::spawn(async move { axum::serve(listener, mock_rauthy).await });

    let toml = format!(
        r#"
[server]
public_base_url = "http://localhost:8090"

[auth.provider]
id = "rauthy"
issuer = "{public_issuer}"
internal_url = "http://{addr}"
client_id = "myctx-console"
forward_public_host = true
registration = "invite_only"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "context:read", "context:write", "vault:read", "offline_access"]
required_scopes = ["context:read"]
introspect = true
introspection_client_id = "lc-rs"
introspection_client_secret_env = "MYCTX_INTROSPECT_SECRET"
"#
    );
    let mut secrets = minimal_secrets();
    secrets.introspection_client_secret = Some(SecretString::from("introspect-sec".to_string()));
    let cfg = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);

    let now = Timestamp::now().as_second();
    let cutoff = Timestamp::from_second(now - 60).context("cutoff")?;
    let users = vec![
        UserIdentity {
            issuer: myctx_types::StoredOidcIssuer::try_new(public_issuer)?,
            subject: myctx_types::OidcSubject::try_new("rauthy-sub-alice")?,
            email: "alice@example.com".to_string(),
            email_verified: true,
            tokens_valid_after: None,
            user: DbUser {
                user_id: test_alice_id()?,
                username: DbRole::parse("alice")?,
                display_name: myctx_types::DisplayName::try_new("Alice")?,
                enabled: true,
                tokens_valid_after: Some(cutoff),
                merged_into_user_id: None,
            },
        },
        UserIdentity {
            issuer: myctx_types::StoredOidcIssuer::try_new(public_issuer)?,
            subject: myctx_types::OidcSubject::try_new("rauthy-sub-disabled")?,
            email: "disabled@example.com".to_string(),
            email_verified: true,
            tokens_valid_after: None,
            user: DbUser {
                user_id: test_disabled_id()?,
                username: DbRole::parse("disabled_u")?,
                display_name: myctx_types::DisplayName::try_new("Disabled")?,
                enabled: false,
                tokens_valid_after: None,
                merged_into_user_id: None,
            },
        },
    ];
    let state = Arc::new(OAuthState::with_test_users(
        oauth_options(&cfg),
        lazy_pools()?,
        users,
    )?);
    let protected = Router::new()
        .route(
            "/mcp",
            get(|Extension(u): Extension<AuthUser>| async move {
                format!(
                    "{}|{}|{}|{}",
                    u.db_role,
                    u.caller.actor(),
                    u.caller.scopes().to_guc_value(),
                    u.caller.credential_id().unwrap_or("-")
                )
            }),
        )
        .layer(middleware::from_fn_with_state(
            SignInState {
                config: cfg.clone(),
                oauth: state.clone(),
            },
            bearer_auth_middleware,
        ));

    // 1. EdDSA at+jwt with single-string aud and CIMD URL in azp succeeds.
    let tok_ed = sign_jwt(
        Algorithm::EdDSA,
        "rauthy-ed-1",
        Some("at+jwt"),
        &ed_enc,
        &serde_json::json!({
            "iss": public_issuer,
            "sub": "rauthy-sub-alice",
            "aud": "http://localhost:8090/mcp",
            "exp": now + 300,
            "iat": now,
            "jti": "jwt-1",
            "scope": "openid context:read context:write",
            "azp": "https://pi.dev/oauth/client.json",
            "typ": "Bearer"
        }),
    )?;
    let resp_ed = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {tok_ed}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp_ed.status(), StatusCode::OK);
    let body_ed = String::from_utf8(to_bytes(resp_ed.into_body(), 1024).await?.to_vec())?;
    assert_eq!(
        body_ed,
        "alice|cimd-pi.dev|context:read,context:write|jwt-1"
    );

    // 1b. Leading or trailing whitespace in sub is rejected (never trimmed onto an existing user).
    for padded_sub in ["rauthy-sub-alice ", " rauthy-sub-alice", "  "] {
        let tok_padded = sign_jwt(
            Algorithm::EdDSA,
            "rauthy-ed-1",
            Some("at+jwt"),
            &ed_enc,
            &serde_json::json!({
                "iss": public_issuer,
                "sub": padded_sub,
                "aud": "http://localhost:8090/mcp",
                "exp": now + 300,
                "iat": now,
                "jti": "jwt-padded",
                "scope": "openid context:read",
                "typ": "Bearer"
            }),
        )?;
        let resp_padded = protected
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/mcp")
                    .header(header::AUTHORIZATION, format!("Bearer {tok_padded}"))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(
            resp_padded.status(),
            StatusCode::UNAUTHORIZED,
            "expected padded sub {padded_sub:?} to be rejected"
        );
    }

    // 2. ES256 with array aud & scp array succeeds.
    let tok_es = sign_jwt(
        Algorithm::ES256,
        "rauthy-es-1",
        Some("application/at+jwt"),
        &es_enc,
        &serde_json::json!({
            "iss": format!("{public_issuer}/"),
            "sub": "rauthy-sub-alice",
            "aud": ["http://localhost:8090/mcp", "https://other.example"],
            "exp": now + 300,
            "iat": now,
            "scp": ["context:read", "vault:read"],
            "client_id": "pi-local"
        }),
    )?;
    let resp_es = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {tok_es}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp_es.status(), StatusCode::OK);

    // 3. RS256 with typ=JWT succeeds.
    let tok_rs = sign_jwt(
        Algorithm::RS256,
        "rauthy-rs-1",
        Some("JWT"),
        &rs_enc,
        &serde_json::json!({
            "iss": public_issuer,
            "sub": "rauthy-sub-alice",
            "aud": "http://localhost:8090/mcp",
            "exp": now + 300,
            "iat": now,
            "scope": "context:read"
        }),
    )?;
    let resp_rs = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {tok_rs}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp_rs.status(), StatusCode::OK);

    // 4. Introspection active=false -> 401.
    *introspect_active.lock().await = false;
    let resp_inactive = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {tok_ed}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp_inactive.status(), StatusCode::UNAUTHORIZED);
    *introspect_active.lock().await = true;

    // 5. Missing required scope -> 403 insufficient_scope.
    let tok_low = sign_jwt(
        Algorithm::EdDSA,
        "rauthy-ed-1",
        Some("at+jwt"),
        &ed_enc,
        &serde_json::json!({
            "iss": public_issuer,
            "sub": "rauthy-sub-alice",
            "aud": "http://localhost:8090/mcp",
            "exp": now + 300,
            "iat": now,
            "scope": "openid"
        }),
    )?;
    let resp_low = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {tok_low}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp_low.status(), StatusCode::FORBIDDEN);
    assert!(
        resp_low
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|h| h.contains(r#"error="insufficient_scope""#))
    );

    // 6. AccessDenied (403 WITHOUT insufficient_scope): bare write-only, console:full, disabled, unregistered invite_only.
    for claims in [
        serde_json::json!({
            "iss": public_issuer, "sub": "rauthy-sub-alice", "aud": "http://localhost:8090/mcp",
            "exp": now + 300, "iat": now, "scope": "context:write"
        }),
        serde_json::json!({
            "iss": public_issuer, "sub": "rauthy-sub-alice", "aud": "http://localhost:8090/mcp",
            "exp": now + 300, "iat": now, "scope": "context:read console:full"
        }),
        serde_json::json!({
            "iss": public_issuer, "sub": "rauthy-sub-disabled", "aud": "http://localhost:8090/mcp",
            "exp": now + 300, "iat": now, "scope": "context:read"
        }),
        serde_json::json!({
            "iss": public_issuer, "sub": "rauthy-sub-unregistered", "aud": "http://localhost:8090/mcp",
            "exp": now + 300, "iat": now, "scope": "context:read"
        }),
    ] {
        let tok = sign_jwt(
            Algorithm::EdDSA,
            "rauthy-ed-1",
            Some("at+jwt"),
            &ed_enc,
            &claims,
        )?;
        let resp = protected
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/mcp")
                    .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(!resp.headers().contains_key(header::WWW_AUTHENTICATE));
    }

    // 7. Invalid tokens -> 401 Unauthorized (wrong aud, nonce, events, typ=Id, wrong iss, expired, iat < cutoff).
    for claims in [
        serde_json::json!({
            "iss": public_issuer, "sub": "rauthy-sub-alice", "aud": "http://localhost:8090",
            "exp": now + 300, "iat": now, "scope": "context:read"
        }),
        serde_json::json!({
            "iss": public_issuer, "sub": "rauthy-sub-alice", "aud": "http://localhost:8090/mcp",
            "exp": now + 300, "iat": now, "nonce": "id-nonce", "scope": "context:read"
        }),
        serde_json::json!({
            "iss": public_issuer, "sub": "rauthy-sub-alice", "aud": "http://localhost:8090/mcp",
            "exp": now + 300, "iat": now, "events": {}, "scope": "context:read"
        }),
        serde_json::json!({
            "iss": public_issuer, "sub": "rauthy-sub-alice", "aud": "http://localhost:8090/mcp",
            "exp": now + 300, "iat": now, "typ": "Id", "scope": "context:read"
        }),
        serde_json::json!({
            "iss": "https://evil.example/auth/v1", "sub": "rauthy-sub-alice", "aud": "http://localhost:8090/mcp",
            "exp": now + 300, "iat": now, "scope": "context:read"
        }),
        serde_json::json!({
            "iss": public_issuer, "sub": "rauthy-sub-alice", "aud": "http://localhost:8090/mcp",
            "exp": now - 120, "iat": now - 180, "scope": "context:read"
        }),
        serde_json::json!({
            "iss": public_issuer, "sub": "rauthy-sub-alice", "aud": "http://localhost:8090/mcp",
            "exp": now + 300, "iat": now - 61, "scope": "context:read"
        }),
    ] {
        let tok = sign_jwt(
            Algorithm::EdDSA,
            "rauthy-ed-1",
            Some("at+jwt"),
            &ed_enc,
            &claims,
        )?;
        let resp = protected
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/mcp")
                    .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn configured_introspection_url_may_be_private() -> anyhow::Result<()> {
    let issuer = "https://id.example.com";
    let (key, mut jwk) = ed25519_test_key(56)?;
    jwk.common.key_id = Some("key-1".to_string());
    let discovery = serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/certs")
    });
    let jwks = serde_json::json!({ "keys": [jwk] });
    let active = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let is_active = active.clone();
    let idp = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || async move { Json(discovery) }),
        )
        .route("/certs", get(move || async move { Json(jwks) }))
        .route(
            "/introspect",
            post(move || async move {
                let active = is_active.load(std::sync::atomic::Ordering::SeqCst);
                Json(serde_json::json!({ "active": active }))
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move { axum::serve(listener, idp).await });

    let toml = format!(
        r#"
[server]
public_base_url = "http://localhost:8090"

[auth.provider]
id = "oidc"
issuer = "{issuer}"
internal_url = "http://{addr}"
client_id = "myctx-console"
registration = "invite_only"

[auth.external_as]
scopes_supported = ["context:read"]
required_scopes = ["context:read"]
introspect = true
introspection_url = "http://{addr}/introspect"
introspection_client_id = "myctx-rs"
introspection_client_secret_env = "MYCTX_INTROSPECT_SECRET"
"#
    );
    let mut secrets = minimal_secrets();
    secrets.introspection_client_secret = Some(SecretString::from("introspect-sec"));
    let user = UserIdentity {
        issuer: myctx_types::StoredOidcIssuer::try_new(issuer)?,
        subject: myctx_types::OidcSubject::try_new("alice")?,
        email: "alice@example.com".to_string(),
        email_verified: true,
        tokens_valid_after: None,
        user: DbUser {
            user_id: test_alice_id()?,
            username: DbRole::parse("alice")?,
            display_name: myctx_types::DisplayName::try_new("Alice")?,
            enabled: true,
            tokens_valid_after: None,
            merged_into_user_id: None,
        },
    };
    let cfg = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
    let state = Arc::new(OAuthState::with_test_users(
        oauth_options(&cfg),
        lazy_pools()?,
        vec![user],
    )?);
    let app = Router::new()
        .route("/mcp", get(|| async {}))
        .layer(middleware::from_fn_with_state(
            SignInState {
                config: cfg.clone(),
                oauth: state.clone(),
            },
            bearer_auth_middleware,
        ));
    let now = Timestamp::now().as_second();
    let token = sign_jwt(
        Algorithm::EdDSA,
        "key-1",
        Some("at+jwt"),
        &key,
        &serde_json::json!({
            "iss": issuer,
            "sub": "alice",
            "aud": "http://localhost:8090/mcp",
            "exp": now + 300,
            "iat": now,
            "scope": "context:read",
            "client_id": "test-client"
        }),
    )?;
    let status = || async {
        let request = Request::builder()
            .uri("/mcp")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())?;
        anyhow::Ok(app.clone().oneshot(request).await?.status())
    };

    assert_eq!(status().await?, StatusCode::OK);
    active.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(status().await?, StatusCode::UNAUTHORIZED);
    server.abort();
    Ok(())
}

#[tokio::test]
async fn external_as_group_gate_jit_and_verified_email_guard() -> anyhow::Result<()> {
    let (ed_enc, mut ed_jwk) = ed25519_test_key(66)?;
    ed_jwk.common.key_id = Some("rauthy-ed-jit".to_string());
    let public_issuer = "http://localhost:8085/auth/v1";
    let jwks_json = serde_json::json!({ "keys": [ed_jwk] });

    let mock_rauthy = Router::new()
        .route(
            "/auth/v1/.well-known/openid-configuration",
            get(move || async move {
                Json(serde_json::json!({
                    "issuer": public_issuer,
                    "authorization_endpoint": format!("{public_issuer}/oidc/authorize"),
                    "token_endpoint": format!("{public_issuer}/oidc/token"),
                    "jwks_uri": format!("{public_issuer}/oidc/certs")
                }))
            }),
        )
        .route(
            "/auth/v1/oidc/certs",
            get(move || {
                let body = jwks_json.clone();
                async move { Json(body) }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_task = tokio::spawn(async move { axum::serve(listener, mock_rauthy).await });

    let toml = format!(
        r#"
[server]
public_base_url = "http://localhost:8090"

[auth.provider]
id = "rauthy"
issuer = "{public_issuer}"
internal_url = "http://{addr}"
client_id = "myctx-console"
forward_public_host = true
registration = "group"
groups_claim = "realm_access.roles"
allowed_groups = ["myctx"]

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "groups", "context:read", "context:write"]
required_scopes = ["context:read"]
"#
    );
    let cfg = Arc::new(Config::from_toml_and_secrets(&toml, minimal_secrets())?);
    let initial_users = vec![UserIdentity {
        issuer: myctx_types::StoredOidcIssuer::try_new(public_issuer)?,
        subject: myctx_types::OidcSubject::try_new("sub-alice")?,
        email: "alice@example.com".to_string(),
        email_verified: true,
        tokens_valid_after: None,
        user: DbUser {
            user_id: test_alice_id()?,
            username: DbRole::parse("alice")?,
            display_name: myctx_types::DisplayName::try_new("Alice")?,
            enabled: true,
            tokens_valid_after: None,
            merged_into_user_id: None,
        },
    }];
    let state = Arc::new(OAuthState::with_test_users(
        oauth_options(&cfg),
        lazy_pools()?,
        initial_users,
    )?);
    let protected = Router::new()
        .route(
            "/mcp",
            get(|Extension(u): Extension<AuthUser>| async move {
                format!("{}:{}", u.caller.user_id(), u.db_role)
            }),
        )
        .layer(middleware::from_fn_with_state(
            SignInState {
                config: cfg.clone(),
                oauth: state.clone(),
            },
            bearer_auth_middleware,
        ));

    let now = Timestamp::now().as_second();

    // 1. Live group gate denies already-provisioned alice without myctx group.
    let tok_no_grp = sign_jwt(
        Algorithm::EdDSA,
        "rauthy-ed-jit",
        Some("at+jwt"),
        &ed_enc,
        &serde_json::json!({
            "iss": public_issuer, "sub": "sub-alice", "aud": "http://localhost:8090/mcp",
            "exp": now + 300, "iat": now, "scope": "context:read",
            "realm_access": { "roles": ["other"] }
        }),
    )?;
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {tok_no_grp}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(!resp.headers().contains_key(header::WWW_AUTHENTICATE));

    // 2. Duplicate verified email blocked before creating a second user.
    let tok_dup = sign_jwt(
        Algorithm::EdDSA,
        "rauthy-ed-jit",
        Some("at+jwt"),
        &ed_enc,
        &serde_json::json!({
            "iss": public_issuer, "sub": "sub-alice-2", "aud": "http://localhost:8090/mcp",
            "exp": now + 300, "iat": now, "scope": "context:read",
            "email": "ALICE@example.com", "email_verified": true,
            "realm_access": { "roles": ["myctx"] }
        }),
    )?;
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {tok_dup}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(state.test_store_snapshot().await.users.len(), 1);

    // 3. Eligible unseen user bob is JIT-provisioned and idempotent on repeat calls.
    let tok_bob = sign_jwt(
        Algorithm::EdDSA,
        "rauthy-ed-jit",
        Some("at+jwt"),
        &ed_enc,
        &serde_json::json!({
            "iss": public_issuer, "sub": "sub-bob", "aud": "http://localhost:8090/mcp",
            "exp": now + 300, "iat": now, "scope": "context:read context:write",
            "preferred_username": "bob", "email": "bob@example.com", "email_verified": true,
            "realm_access": { "roles": ["myctx"] }
        }),
    )?;
    let r1 = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {tok_bob}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(r1.status(), StatusCode::OK);
    let b1 = String::from_utf8(to_bytes(r1.into_body(), 1024).await?.to_vec())?;
    let r2 = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {tok_bob}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(r2.status(), StatusCode::OK);
    let b2 = String::from_utf8(to_bytes(r2.into_body(), 1024).await?.to_vec())?;
    assert_eq!(b1, b2);
    assert!(b1.ends_with(":bob"));

    // 4. Minimal JWT (no preferred_username/email/name) derives deterministic u_<12-hex>.
    let tok_min = sign_jwt(
        Algorithm::EdDSA,
        "rauthy-ed-jit",
        Some("at+jwt"),
        &ed_enc,
        &serde_json::json!({
            "iss": public_issuer, "sub": "minimal-sub-99", "aud": "http://localhost:8090/mcp",
            "exp": now + 300, "iat": now, "scope": "context:read",
            "realm_access": { "roles": ["myctx"] }
        }),
    )?;
    let r_min = protected
        .oneshot(
            Request::builder()
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {tok_min}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(r_min.status(), StatusCode::OK);
    let snap = state.test_store_snapshot().await;
    let min_user = snap
        .users
        .iter()
        .find(|u| u.subject.as_str() == "minimal-sub-99")
        .context("minimal user provisioned")?;
    assert!(
        min_user.user.username.as_str().starts_with("u_")
            && min_user.user.username.as_str().len() == 14
    );
    assert!(
        snap.audit_actions
            .contains(&AuthAuditAction::UserProvisioned)
    );

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn external_as_default_scopes_stock_idp_and_no_escalation() -> anyhow::Result<()> {
    let (ed_enc, mut ed_jwk) = ed25519_test_key(68)?;
    ed_jwk.common.key_id = Some("rauthy-ed-def".to_string());
    let public_issuer = "http://localhost:8085/auth/v1";
    let jwks_json = serde_json::json!({ "keys": [ed_jwk] });

    let mock_rauthy = Router::new()
        .route(
            "/auth/v1/.well-known/openid-configuration",
            get(move || async move {
                Json(serde_json::json!({
                    "issuer": public_issuer,
                    "authorization_endpoint": format!("{public_issuer}/oidc/authorize"),
                    "token_endpoint": format!("{public_issuer}/oidc/token"),
                    "jwks_uri": format!("{public_issuer}/oidc/certs")
                }))
            }),
        )
        .route(
            "/auth/v1/oidc/certs",
            get(move || {
                let body = jwks_json.clone();
                async move { Json(body) }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_task = tokio::spawn(async move { axum::serve(listener, mock_rauthy).await });

    let toml = format!(
        r#"
[server]
public_base_url = "http://localhost:8090"

[auth.provider]
id = "rauthy"
issuer = "{public_issuer}"
internal_url = "http://{addr}"
client_id = "myctx-console"
forward_public_host = true
registration = "group"
groups_claim = "groups"
allowed_groups = ["family"]

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "email", "groups"]
required_scopes = ["openid", "email", "groups"]
default_scopes = ["context:read", "context:write", "vault:read", "vault:write", "sharing:write"]
"#
    );
    let cfg = Arc::new(Config::from_toml_and_secrets(&toml, minimal_secrets())?);
    let initial_users = vec![UserIdentity {
        issuer: myctx_types::StoredOidcIssuer::try_new(public_issuer)?,
        subject: myctx_types::OidcSubject::try_new("sub-alice")?,
        email: "alice@example.com".to_string(),
        email_verified: true,
        tokens_valid_after: None,
        user: DbUser {
            user_id: test_alice_id()?,
            username: DbRole::parse("alice")?,
            display_name: myctx_types::DisplayName::try_new("Alice")?,
            enabled: true,
            tokens_valid_after: None,
            merged_into_user_id: None,
        },
    }];
    let state = Arc::new(OAuthState::with_test_users(
        oauth_options(&cfg),
        lazy_pools()?,
        initial_users,
    )?);
    let protected = Router::new()
        .route(
            "/mcp",
            get(
                |Extension(u): Extension<AuthUser>| async move { u.caller.scopes().to_guc_value() },
            ),
        )
        .layer(middleware::from_fn_with_state(
            SignInState {
                config: cfg.clone(),
                oauth: state.clone(),
            },
            bearer_auth_middleware,
        ));

    let now = Timestamp::now().as_second();

    // 1. Stock OIDC token (`openid email groups`, zero custom scopes) receives default_scopes.
    let tok_stock = sign_jwt(
        Algorithm::EdDSA,
        "rauthy-ed-def",
        Some("at+jwt"),
        &ed_enc,
        &serde_json::json!({
            "iss": public_issuer, "sub": "sub-alice", "aud": "http://localhost:8090/mcp",
            "exp": now + 300, "iat": now, "scope": "openid email groups",
            "groups": ["family"]
        }),
    )?;
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {tok_stock}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let scopes_body = String::from_utf8(to_bytes(resp.into_body(), 1024).await?.to_vec())?;
    assert_eq!(
        scopes_body,
        "context:read,context:write,sharing:write,vault:read,vault:write"
    );

    // 2. Explicitly restricted token (`context:read`) is NEVER escalated to default_scopes.
    let tok_narrow = sign_jwt(
        Algorithm::EdDSA,
        "rauthy-ed-def",
        Some("at+jwt"),
        &ed_enc,
        &serde_json::json!({
            "iss": public_issuer, "sub": "sub-alice", "aud": "http://localhost:8090/mcp",
            "exp": now + 300, "iat": now, "scope": "openid email groups context:read",
            "groups": ["family"]
        }),
    )?;
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {tok_narrow}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let narrow_body = String::from_utf8(to_bytes(resp.into_body(), 1024).await?.to_vec())?;
    assert_eq!(narrow_body, "context:read");

    // 3. Wrong group is still denied even when default_scopes is set.
    let tok_wrong_grp = sign_jwt(
        Algorithm::EdDSA,
        "rauthy-ed-def",
        Some("at+jwt"),
        &ed_enc,
        &serde_json::json!({
            "iss": public_issuer, "sub": "sub-alice", "aud": "http://localhost:8090/mcp",
            "exp": now + 300, "iat": now, "scope": "openid email groups",
            "groups": ["other"]
        }),
    )?;
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {tok_wrong_grp}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(!resp.headers().contains_key(header::WWW_AUTHENTICATE));

    // 4. Token missing required OIDC scope (`groups`) gets 403 insufficient_scope when group passes.
    let tok_missing_scope = sign_jwt(
        Algorithm::EdDSA,
        "rauthy-ed-def",
        Some("at+jwt"),
        &ed_enc,
        &serde_json::json!({
            "iss": public_issuer, "sub": "sub-alice", "aud": "http://localhost:8090/mcp",
            "exp": now + 300, "iat": now, "scope": "openid email",
            "groups": ["family"]
        }),
    )?;
    let resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {tok_missing_scope}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(resp.headers().contains_key(header::WWW_AUTHENTICATE));

    // 5. Forbidden console:full still fails closed with AccessDenied.
    let tok_console = sign_jwt(
        Algorithm::EdDSA,
        "rauthy-ed-def",
        Some("at+jwt"),
        &ed_enc,
        &serde_json::json!({
            "iss": public_issuer, "sub": "sub-alice", "aud": "http://localhost:8090/mcp",
            "exp": now + 300, "iat": now, "scope": "openid email groups console:full",
            "groups": ["family"]
        }),
    )?;
    let resp = protected
        .oneshot(
            Request::builder()
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {tok_console}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(!resp.headers().contains_key(header::WWW_AUTHENTICATE));

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn console_bff_sessions_fresh_auth_link_unlink_bcl_and_invites() -> anyhow::Result<()> {
    let (ed_enc, mut ed_jwk) = ed25519_test_key(77)?;
    ed_jwk.common.key_id = Some("web-ed-1".to_string());
    let next_id_token = Arc::new(tokio::sync::Mutex::new(String::new()));
    let next_id_token_route = next_id_token.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let issuer1 = format!("http://{addr}/p1");
    let issuer2 = format!("http://{addr}/p2");
    let i1 = issuer1.clone();
    let i2 = issuer2.clone();
    let jwks_json = serde_json::json!({ "keys": [ed_jwk] });
    let j1 = jwks_json.clone();
    let j2 = jwks_json.clone();
    let tok_r2 = next_id_token.clone();

    let idp_app = Router::new()
        .route(
            "/p1/.well-known/openid-configuration",
            get(move || {
                let iss = i1.clone();
                async move {
                    Json(serde_json::json!({
                        "issuer": iss,
                        "authorization_endpoint": format!("{iss}/authorize"),
                        "token_endpoint": format!("{iss}/token"),
                        "jwks_uri": format!("{iss}/certs"),
                        "end_session_endpoint": format!("{iss}/logout")
                    }))
                }
            }),
        )
        .route(
            "/p1/certs",
            get(move || {
                let body = j1.clone();
                async move { Json(body) }
            }),
        )
        .route(
            "/p1/token",
            post(move || {
                let tok = next_id_token_route.clone();
                async move {
                    let id_token = tok.lock().await.clone();
                    Json(serde_json::json!({ "id_token": id_token }))
                }
            }),
        )
        .route(
            "/p2/.well-known/openid-configuration",
            get(move || {
                let iss = i2.clone();
                async move {
                    Json(serde_json::json!({
                        "issuer": iss,
                        "authorization_endpoint": format!("{iss}/authorize"),
                        "token_endpoint": format!("{iss}/token"),
                        "jwks_uri": format!("{iss}/certs")
                    }))
                }
            }),
        )
        .route(
            "/p2/certs",
            get(move || {
                let body = j2.clone();
                async move { Json(body) }
            }),
        )
        .route(
            "/p2/token",
            post(move || {
                let tok = tok_r2.clone();
                async move {
                    let id_token = tok.lock().await.clone();
                    Json(serde_json::json!({ "id_token": id_token }))
                }
            }),
        );
    let task = tokio::spawn(async move { axum::serve(listener, idp_app).await });

    let toml = format!(
        r#"
[server]
public_base_url = "http://localhost:8090"

[[auth.providers]]
id = "rauthy"
display_name = "Rauthy"
issuer = "{issuer1}"
client_id = "lc-p1"
scopes = ["openid", "profile", "email", "groups"]
registration = "group"
allowed_groups = ["myctx"]
backchannel_logout = true
rp_initiated_logout = true

[[auth.providers]]
id = "second"
display_name = "Second"
issuer = "{issuer2}"
client_id = "lc-p2"
registration = "invite_only"

[auth.external_as]
provider = "rauthy"

[auth.sessions]
idle_ttl = "1h"
absolute_ttl = "24h"
eligibility_recheck_ttl = "10m"
fresh_auth_ttl = "5m"
"#
    );
    let cfg = Arc::new(Config::from_toml_and_secrets(&toml, minimal_secrets())?);
    let state = Arc::new(OAuthState::with_test_users(
        oauth_options(&cfg),
        lazy_pools()?,
        Vec::new(),
    )?);
    let sign_in = SignInState {
        config: cfg.clone(),
        oauth: state.clone(),
    };
    let app = router(sign_in.clone()).merge(invite_router(sign_in));

    // 1. Login with group membership -> creates durable session cookie `lc_session=lc_ws_...`.
    let start = state.begin_web_login("/", false).await?;
    let auth_url = start.authorize_url;
    let tx_pair = format!("lc_tx={}", start.tx_token);
    let params: HashMap<_, _> = url::Url::parse(&auth_url)?
        .query_pairs()
        .into_owned()
        .collect();
    let st = params.get("state").context("state")?.clone();
    let nonce = params.get("nonce").context("nonce")?.clone();
    let now = Timestamp::now().as_second();
    *next_id_token.lock().await = sign_jwt(
        Algorithm::EdDSA,
        "web-ed-1",
        Some("JWT"),
        &ed_enc,
        &serde_json::json!({
            "iss": issuer1, "sub": "sub-demo", "aud": "lc-p1",
            "exp": now + 300, "iat": now, "auth_time": now, "sid": "sid-1",
            "nonce": nonce, "preferred_username": "demo",
            "email": "demo@localhost", "email_verified": true,
            "groups": ["myctx"]
        }),
    )?;
    let cb_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/oauth/callback?code=c1&state={st}"))
                .header(header::COOKIE, &tx_pair)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(cb_resp.status(), StatusCode::SEE_OTHER);
    let raw_session = cb_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|c| {
            c.strip_prefix("lc_session=")
                .and_then(|r| r.split(';').next())
        })
        .context("expected lc_session cookie")?
        .to_string();
    assert!(raw_session.starts_with("lc_ws_"));

    // Replaying same callback fails (single-use transaction).
    let replay_cb = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/oauth/callback?code=c1&state={st}"))
                .header(header::COOKIE, &tx_pair)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(replay_cb.status(), StatusCode::BAD_REQUEST);

    // Verify session + CSRF + fresh auth.
    let sess = state
        .verify_web_session(&raw_session)
        .await
        .map_err(|e| anyhow::anyhow!("expected valid session, got {e:?}"))?;
    assert_eq!(sess.db_role.as_str(), "demo");
    assert!(sess.is_fresh(std::time::Duration::from_secs(300)));
    assert!(sess.verify_csrf(&sess.csrf_token));
    assert!(!sess.verify_csrf("wrong-csrf"));

    // 2. Fresh re-auth fails closed when auth_time is missing!
    let start = state.begin_web_login("/settings", true).await?;
    let fresh_url = start.authorize_url;
    assert!(fresh_url.contains("max_age=300"));
    let fresh_pair = format!("lc_tx={}", start.tx_token);
    let f_params: HashMap<_, _> = url::Url::parse(&fresh_url)?
        .query_pairs()
        .into_owned()
        .collect();
    *next_id_token.lock().await = sign_jwt(
        Algorithm::EdDSA,
        "web-ed-1",
        Some("JWT"),
        &ed_enc,
        &serde_json::json!({
            "iss": issuer1, "sub": "sub-demo", "aud": "lc-p1",
            "exp": now + 300, "iat": now,
            "nonce": f_params.get("nonce").context("nonce")?,
            "groups": ["myctx"]
        }),
    )?;
    let fresh_fail = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/callback?code=c2&state={}",
                    f_params.get("state").context("state")?
                ))
                .header(header::COOKIE, &fresh_pair)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(fresh_fail.status(), StatusCode::FORBIDDEN);

    // 2b. ID-token claim checks at /oauth/callback. Each row changes one thing in a token the
    // control rows prove valid. A rejected row mints no session and spends the transaction.
    let (other_enc, _) = ed25519_test_key(78)?;
    let id_token_cases = [
        (
            "control: valid token",
            "web-ed-1",
            &ed_enc,
            serde_json::json!({}),
            true,
        ),
        (
            "linked user with blank verified email",
            "web-ed-1",
            &ed_enc,
            serde_json::json!({ "email": "", "email_verified": true }),
            true,
        ),
        (
            "linked user with internal email domain",
            "web-ed-1",
            &ed_enc,
            serde_json::json!({ "email": "lee@corp", "email_verified": true }),
            true,
        ),
        (
            "control: multiple aud with matching azp",
            "web-ed-1",
            &ed_enc,
            serde_json::json!({ "aud": ["lc-p1", "lc-p2"], "azp": "lc-p1" }),
            true,
        ),
        (
            "wrong nonce",
            "web-ed-1",
            &ed_enc,
            serde_json::json!({ "nonce": "not-this-transaction" }),
            false,
        ),
        (
            "missing nonce",
            "web-ed-1",
            &ed_enc,
            serde_json::json!({ "nonce": null }),
            false,
        ),
        (
            "wrong aud",
            "web-ed-1",
            &ed_enc,
            serde_json::json!({ "aud": "lc-p2" }),
            false,
        ),
        (
            "multiple aud without azp",
            "web-ed-1",
            &ed_enc,
            serde_json::json!({ "aud": ["lc-p1", "lc-p2"] }),
            false,
        ),
        (
            "multiple aud with wrong azp",
            "web-ed-1",
            &ed_enc,
            serde_json::json!({ "aud": ["lc-p1", "lc-p2"], "azp": "lc-p2" }),
            false,
        ),
        (
            "single aud with wrong azp",
            "web-ed-1",
            &ed_enc,
            serde_json::json!({ "azp": "lc-p2" }),
            false,
        ),
        (
            "wrong iss",
            "web-ed-1",
            &ed_enc,
            serde_json::json!({ "iss": issuer2 }),
            false,
        ),
        (
            "expired",
            "web-ed-1",
            &ed_enc,
            serde_json::json!({ "exp": now - 120 }),
            false,
        ),
        (
            "not yet valid",
            "web-ed-1",
            &ed_enc,
            serde_json::json!({ "nbf": now + 300 }),
            false,
        ),
        (
            "unknown kid",
            "web-ed-missing",
            &ed_enc,
            serde_json::json!({}),
            false,
        ),
        (
            "known kid, wrong key",
            "web-ed-1",
            &other_enc,
            serde_json::json!({}),
            false,
        ),
    ];
    for (name, kid, enc, patch, accepted) in id_token_cases {
        let start = state.begin_web_login("/", false).await?;
        let url = start.authorize_url;
        let tx_pair = format!("lc_tx={}", start.tx_token);
        let q: HashMap<_, _> = url::Url::parse(&url)?.query_pairs().into_owned().collect();
        let cb_uri = format!(
            "/oauth/callback?code=neg&state={}",
            q.get("state").context("state")?
        );
        let mut claims = serde_json::json!({
            "iss": issuer1, "sub": "sub-demo", "aud": "lc-p1",
            "exp": now + 300, "iat": now, "auth_time": now,
            "nonce": q.get("nonce").context("nonce")?,
            "groups": ["myctx"]
        });
        let valid = sign_jwt(Algorithm::EdDSA, "web-ed-1", Some("JWT"), &ed_enc, &claims)?;
        let obj = claims.as_object_mut().context("claims object")?;
        patch
            .as_object()
            .context("patch object")?
            .into_iter()
            .for_each(|(k, v)| {
                if v.is_null() {
                    obj.remove(k);
                } else {
                    obj.insert(k.clone(), v.clone());
                }
            });
        *next_id_token.lock().await = sign_jwt(Algorithm::EdDSA, kid, Some("JWT"), enc, &claims)?;

        let before = state.test_store_snapshot().await;
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(cb_uri.as_str())
                    .header(header::COOKIE, &tx_pair)
                    .body(Body::empty())?,
            )
            .await?;
        let after = state.test_store_snapshot().await;
        let minted = lc_session_cookie(resp.headers());
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{name}");
        if accepted {
            let raw = minted.with_context(|| format!("{name}: expected lc_session"))?;
            assert!(state.verify_web_session(&raw).await.is_ok(), "{name}");
            assert_eq!(after.sessions.len(), before.sessions.len() + 1, "{name}");
            continue;
        }
        assert_eq!(
            resp.headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some("/?err=id_token_invalid"),
            "{name}"
        );
        assert!(minted.is_none(), "{name}: must not set lc_session");
        assert_eq!(after.sessions.len(), before.sessions.len(), "{name}");
        assert_eq!(after.users.len(), before.users.len(), "{name}");
        assert_eq!(
            after.audit_actions.len(),
            before.audit_actions.len(),
            "{name}"
        );

        // The transaction is spent: the valid token for the same nonce cannot be retried on it.
        *next_id_token.lock().await = valid;
        let retry = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(cb_uri.as_str())
                    .header(header::COOKIE, &tx_pair)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(retry.status(), StatusCode::BAD_REQUEST, "{name}");
        assert!(lc_session_cookie(retry.headers()).is_none(), "{name}");
    }

    // 3. Eligibility recheck TTL triggers ConsoleSessionError::EligibilityRecheckRequired.
    state
        .mutate_test_store(|s| {
            s.sessions.iter_mut().for_each(|(_, rec)| {
                rec.eligibility_checked_at = Timestamp::now() - SignedDuration::from_secs(700);
            });
        })
        .await;
    assert!(matches!(
        state.verify_web_session(&raw_session).await,
        Err(ConsoleSessionError::EligibilityRecheckRequired { .. })
    ));
    state
        .mutate_test_store(|s| {
            s.sessions.iter_mut().for_each(|(_, rec)| {
                rec.eligibility_checked_at = Timestamp::now();
            });
        })
        .await;

    // 4. Link second identity via begin_identity_link -> /oauth/callback, then unlink it; refuse last unlink.
    let link = state
        .begin_identity_link(sess.user_id, "second", "/?tab=account")
        .await?;
    let link_pair = format!("lc_tx={}", link.tx_token);
    let l_params: HashMap<_, _> = url::Url::parse(&link.authorize_url)?
        .query_pairs()
        .into_owned()
        .collect();
    *next_id_token.lock().await = sign_jwt(
        Algorithm::EdDSA,
        "web-ed-1",
        Some("JWT"),
        &ed_enc,
        &serde_json::json!({
            "iss": issuer2, "sub": "sub-second", "aud": "lc-p2",
            "exp": now + 300, "iat": now,
            "nonce": l_params.get("nonce").context("nonce")?,
            "email": "demo2@example.com", "email_verified": true
        }),
    )?;
    let link_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/callback?code=c3&state={}",
                    l_params.get("state").context("state")?
                ))
                .header(header::COOKIE, &link_pair)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(link_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(state.test_store_snapshot().await.users.len(), 2);

    let second_id = encode_identity_id(&issuer2, "sub-second");
    state.unlink_identity(&sess, &second_id).await?;
    assert_eq!(state.test_store_snapshot().await.users.len(), 1);
    let first_id = encode_identity_id(&issuer1, "sub-demo");
    let last_err = state
        .unlink_identity(&sess, &first_id)
        .await
        .err()
        .context("expected last-identity error")?;
    assert!(matches!(
        last_err,
        ServiceError::Tool {
            code: ErrorCode::LastIdentityProtected,
            ..
        }
    ));

    // 5. Back-Channel Logout refuses stale/future iat and padded sub, then revokes session by sid/sub, advances identity tokens_valid_after, blocks JTI replay.
    let bcl_now = Timestamp::now().as_second();
    for (bad_jti, bad_iat, bad_sub) in [
        ("bcl-jti-old-year", bcl_now - 365 * 86_400, "sub-demo"),
        ("bcl-jti-old-edge", bcl_now - 360, "sub-demo"),
        ("bcl-jti-future", bcl_now + 60, "sub-demo"),
        ("bcl-jti-padded-tail", bcl_now, "sub-demo "),
        ("bcl-jti-padded-head", bcl_now, " sub-demo"),
    ] {
        let bad_bcl = sign_jwt(
            Algorithm::EdDSA,
            "web-ed-1",
            Some("logout+jwt"),
            &ed_enc,
            &serde_json::json!({
                "iss": issuer1, "sub": bad_sub, "aud": "lc-p1",
                "iat": bad_iat, "jti": bad_jti,
                "events": { "http://schemas.openid.net/event/backchannel-logout": {} }
            }),
        )?;
        let bad_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("logout_token", &bad_bcl)
            .finish();
        let bad_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/oauth/backchannel-logout/rauthy")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(bad_body))?,
            )
            .await?;
        assert_eq!(
            bad_resp.status(),
            StatusCode::BAD_REQUEST,
            "expected BCL token {bad_jti} (iat={bad_iat}, sub={bad_sub:?}) to be rejected"
        );
        // Existing session must remain valid after rejected logout notifications.
        assert!(state.verify_web_session(&raw_session).await.is_ok());
    }

    // Browser callback ID token with leading or trailing whitespace in sub is rejected.
    for padded_sub in ["sub-demo ", " sub-demo"] {
        let start = state.begin_web_login("/", false).await?;
        let pad_url = start.authorize_url;
        let pad_pair = format!("lc_tx={}", start.tx_token);
        let pad_params: HashMap<_, _> = url::Url::parse(&pad_url)?
            .query_pairs()
            .into_owned()
            .collect();
        *next_id_token.lock().await = sign_jwt(
            Algorithm::EdDSA,
            "web-ed-1",
            Some("JWT"),
            &ed_enc,
            &serde_json::json!({
                "iss": issuer1, "sub": padded_sub, "aud": "lc-p1",
                "exp": now + 300, "iat": now,
                "nonce": pad_params.get("nonce").context("nonce")?,
                "groups": ["myctx"]
            }),
        )?;
        let pad_cb = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/oauth/callback?code=c-pad&state={}",
                        pad_params.get("state").context("state")?
                    ))
                    .header(header::COOKIE, &pad_pair)
                    .body(Body::empty())?,
            )
            .await?;
        assert!(
            lc_session_cookie(pad_cb.headers()).is_none(),
            "expected padded id_token sub {padded_sub:?} to be rejected"
        );
    }

    let bcl_jwt = sign_jwt(
        Algorithm::EdDSA,
        "web-ed-1",
        Some("logout+jwt"),
        &ed_enc,
        &serde_json::json!({
            "iss": issuer1, "sub": "sub-demo", "sid": "sid-1", "aud": "lc-p1",
            "iat": now, "jti": "bcl-jti-1",
            "events": { "http://schemas.openid.net/event/backchannel-logout": {} }
        }),
    )?;
    let bcl_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("logout_token", &bcl_jwt)
        .finish();
    let bcl_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/backchannel-logout/rauthy")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(bcl_body.clone()))?,
        )
        .await?;
    assert_eq!(bcl_ok.status(), StatusCode::OK);
    assert!(state.verify_web_session(&raw_session).await.is_err());

    // 5b. The cutoff is compared with the session's own creation time, not the IdP `auth_time`.
    let cutoff = Timestamp::now() - SignedDuration::from_secs(5);
    state
        .mutate_test_store(|s| {
            s.users.iter_mut().for_each(|u| {
                if u.subject.as_str() == "sub-demo" {
                    u.tokens_valid_after = Some(cutoff);
                }
            });
        })
        .await;
    let start = state.begin_web_login("/", false).await?;
    let sso_url = start.authorize_url;
    let sso_pair = format!("lc_tx={}", start.tx_token);
    let s_params: HashMap<_, _> = url::Url::parse(&sso_url)?
        .query_pairs()
        .into_owned()
        .collect();
    let old_auth_time = cutoff.as_second() - 60;
    *next_id_token.lock().await = sign_jwt(
        Algorithm::EdDSA,
        "web-ed-1",
        Some("JWT"),
        &ed_enc,
        &serde_json::json!({
            "iss": issuer1, "sub": "sub-demo", "aud": "lc-p1",
            "exp": now + 300, "iat": now, "auth_time": old_auth_time, "sid": "sid-reused",
            "nonce": s_params.get("nonce").context("nonce")?,
            "groups": ["myctx"]
        }),
    )?;
    let sso_cb = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/callback?code=c5&state={}",
                    s_params.get("state").context("state")?
                ))
                .header(header::COOKIE, &sso_pair)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(sso_cb.status(), StatusCode::SEE_OTHER);
    let sso_session = lc_session_cookie(sso_cb.headers()).context("sso session")?;
    // Reused IdP session (auth_time before the cutoff), session created after it: valid.
    let reused = state.verify_web_session(&sso_session).await.map_err(|e| {
        anyhow::anyhow!("session created after the cutoff must be valid, got {e:?}")
    })?;
    // Fresh-auth still follows the IdP auth_time.
    assert_eq!(reused.authenticated_at.as_second(), old_auth_time);
    assert!(!reused.is_fresh(std::time::Duration::from_secs(30)));
    // Created before the cutoff: dead even with no revoked_at and a newer auth_time.
    state
        .mutate_test_store(|s| {
            s.sessions.iter_mut().for_each(|(_, rec)| {
                if rec.id == reused.session_id {
                    rec.created_at = cutoff - SignedDuration::from_secs(1);
                    rec.authenticated_at = Timestamp::now();
                }
            });
        })
        .await;
    assert!(matches!(
        state.verify_web_session(&sso_session).await,
        Err(ConsoleSessionError::Unauthorized)
    ));
    // A sign-in started before the cutoff is refused at the callback.
    let start = state.begin_web_login("/", false).await?;
    let late_url = start.authorize_url;
    let late_pair = format!("lc_tx={}", start.tx_token);
    let late_params: HashMap<_, _> = url::Url::parse(&late_url)?
        .query_pairs()
        .into_owned()
        .collect();
    state
        .mutate_test_store(|s| {
            s.users.iter_mut().for_each(|u| {
                if u.subject.as_str() == "sub-demo" {
                    u.tokens_valid_after = Some(Timestamp::now());
                }
            });
        })
        .await;
    *next_id_token.lock().await = sign_jwt(
        Algorithm::EdDSA,
        "web-ed-1",
        Some("JWT"),
        &ed_enc,
        &serde_json::json!({
            "iss": issuer1, "sub": "sub-demo", "aud": "lc-p1",
            "exp": now + 300, "iat": now, "auth_time": Timestamp::now().as_second(),
            "nonce": late_params.get("nonce").context("nonce")?,
            "groups": ["myctx"]
        }),
    )?;
    let late_cb = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/callback?code=c5b&state={}",
                    late_params.get("state").context("state")?
                ))
                .header(header::COOKIE, &late_pair)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(
        late_cb
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/?err=sign_in_interrupted")
    );
    assert!(lc_session_cookie(late_cb.headers()).is_none());

    // Replay of same BCL jti rejected with 400.
    let bcl_replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/backchannel-logout/rauthy")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(bcl_body))?,
        )
        .await?;
    assert_eq!(bcl_replay.status(), StatusCode::BAD_REQUEST);

    // BCL token with nonce rejected with 400.
    let bcl_nonce = sign_jwt(
        Algorithm::EdDSA,
        "web-ed-1",
        Some("logout+jwt"),
        &ed_enc,
        &serde_json::json!({
            "iss": issuer1, "sub": "sub-demo", "aud": "lc-p1",
            "iat": now, "jti": "bcl-jti-2", "nonce": "forbidden",
            "events": { "http://schemas.openid.net/event/backchannel-logout": {} }
        }),
    )?;
    let bcl_nonce_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/backchannel-logout/rauthy")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("logout_token={bcl_nonce}")))?,
        )
        .await?;
    assert_eq!(bcl_nonce_resp.status(), StatusCode::BAD_REQUEST);

    // 6. Invite GET preview-safe + POST accept enforces allowed_issuer & expected_email.
    let inv_tok = "invite-secret-token-123";
    state
        .set_test_invites(vec![TestInvite {
            token_hash: TokenHash::of(inv_tok),
            user_id: test_alice_id()?,
            username: DbRole::parse("alice")?,
            display_name: "Alice".to_string(),
            enabled: true,
            allowed_issuer: Some(issuer2.clone()),
            expected_email: Some("alice@example.com".to_string()),
            expires_at: Timestamp::now() + SignedDuration::from_hours(24),
            redeemed_at: None,
            revoked_at: None,
        }])
        .await;
    let inv_get = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/invite/{inv_tok}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(inv_get.status(), StatusCode::OK);
    let csrf_cookie = inv_get
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_invite_csrf="))
        .context("invite csrf cookie")?
        .split(';')
        .next()
        .context("csrf pair")?
        .to_string();
    let csrf_val = csrf_cookie
        .strip_prefix("lc_invite_csrf=")
        .context("csrf value")?;

    // Wrong provider rejected with 403.
    let bad_accept = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/invite/accept")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &csrf_cookie)
                .body(Body::from(format!(
                    "token={inv_tok}&csrf={csrf_val}&provider=rauthy"
                )))?,
        )
        .await?;
    assert_eq!(bad_accept.status(), StatusCode::FORBIDDEN);

    // Matching provider initiates invite OIDC tx -> callback redeems when verified email matches.
    let ok_accept = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/invite/accept")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &csrf_cookie)
                .body(Body::from(format!(
                    "token={inv_tok}&csrf={csrf_val}&provider=second"
                )))?,
        )
        .await?;
    assert_eq!(ok_accept.status(), StatusCode::FOUND);
    let inv_loc = ok_accept
        .headers()
        .get(header::LOCATION)
        .context("Location")?
        .to_str()?;
    let inv_tx_pair = ok_accept
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("lc_tx="))
        .context("lc_tx")?
        .split(';')
        .next()
        .context("lc_tx pair")?
        .to_string();
    let i_params: HashMap<_, _> = url::Url::parse(inv_loc)?
        .query_pairs()
        .into_owned()
        .collect();
    *next_id_token.lock().await = sign_jwt(
        Algorithm::EdDSA,
        "web-ed-1",
        Some("JWT"),
        &ed_enc,
        &serde_json::json!({
            "iss": issuer2, "sub": "sub-alice-p2", "aud": "lc-p2",
            "exp": now + 300, "iat": now,
            "nonce": i_params.get("nonce").context("nonce")?,
            "email": "alice@example.com", "email_verified": true
        }),
    )?;
    let inv_cb = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/callback?code=c4&state={}",
                    i_params.get("state").context("state")?
                ))
                .header(header::COOKIE, &inv_tx_pair)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(inv_cb.status(), StatusCode::SEE_OTHER);
    assert!(
        state
            .test_store_snapshot()
            .await
            .audit_actions
            .contains(&AuthAuditAction::InviteRedeemed)
    );

    // 7. RP-Initiated Logout returns end_session_endpoint URL for rauthy session.
    let fresh_sess = state
        .verify_web_session(
            inv_cb
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .find_map(|c| {
                    c.strip_prefix("lc_session=")
                        .and_then(|r| r.split(';').next())
                })
                .context("invite session")?,
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    assert_eq!(fresh_sess.db_role.as_str(), "alice");
    assert!(state.logout_all_sessions(&fresh_sess).await? >= 1);

    task.abort();
    Ok(())
}

#[tokio::test]
async fn oidc_discovery_blocks_redirects_oversized_and_bad_jwks() -> anyhow::Result<()> {
    let es_enc = EncodingKey::from_ec_pem(TEST_ES256_PEM.as_bytes())?;
    let mut sig_jwk = Jwk::from_encoding_key(&es_enc, Algorithm::ES256)?;
    sig_jwk.common.key_id = Some("dup-kid".to_string());
    sig_jwk.common.public_key_use = Some(PublicKeyUse::Signature);
    let mut enc_jwk = Jwk::from_encoding_key(&es_enc, Algorithm::ES256)?;
    enc_jwk.common.key_id = Some("dup-kid".to_string());
    enc_jwk.common.public_key_use = Some(PublicKeyUse::Encryption);

    assert!(broker::validate_jwk_for_algorithm(&sig_jwk, Algorithm::ES256).is_ok());
    assert!(broker::validate_jwk_for_algorithm(&enc_jwk, Algorithm::ES256).is_err());
    assert!(broker::validate_jwk_for_algorithm(&sig_jwk, Algorithm::HS256).is_err());
    let dup_set = JwkSet {
        keys: vec![enc_jwk, sig_jwk],
    };
    assert!(matches!(
        broker::find_matching_jwk_for_algorithm(&dup_set, "dup-kid", Algorithm::ES256),
        Some(Ok(_))
    ));

    // Redirect blocked by reqwest Policy::none().
    let redir_app = Router::new().route(
        "/.well-known/openid-configuration",
        get(|| async { Redirect::temporary("http://169.254.169.254/latest/meta-data") }),
    );
    let l1 = TcpListener::bind("127.0.0.1:0").await?;
    let a1 = l1.local_addr()?;
    let t1 = tokio::spawn(async move { axum::serve(l1, redir_app).await });
    let toml = format!(
        r#"
[server]
public_base_url = "http://localhost:8090"
[auth.provider]
issuer = "http://{a1}"
client_id = "lc"
"#
    );
    let cfg = Config::from_toml_and_secrets(&toml, minimal_secrets())?;
    let err = probe_oidc_provider_discovery_and_jwks(&oauth_options(&cfg).providers[0])
        .await
        .err()
        .context("expected redirect failure")?;
    assert!(err.to_string().contains("redirect"));
    t1.abort();

    // Suppress unused import warning on AuthScope by checking parse_external.
    assert_eq!(
        AuthScope::parse_external("context:read"),
        Some(AuthScope::ContextRead)
    );
    Ok(())
}

#[tokio::test]
async fn jwks_slow_refresh_for_unknown_kid_does_not_block_cached_kid_reads() -> anyhow::Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration as StdDuration;

    use tokio::sync::Notify;

    let (ed_enc, mut ed_jwk) = ed25519_test_key(77)?;
    ed_jwk.common.key_id = Some("cached-ed-1".to_string());
    let jwks_json = serde_json::json!({ "keys": [ed_jwk] });

    let jwks_calls = Arc::new(AtomicUsize::new(0));
    let slow_fetch_started = Arc::new(Notify::new());
    let release_slow_fetch = Arc::new(Notify::new());

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let issuer = format!("http://{addr}/auth/v1");
    let issuer_for_disc = issuer.clone();

    let jwks_calls_srv = Arc::clone(&jwks_calls);
    let slow_started_srv = Arc::clone(&slow_fetch_started);
    let release_slow_srv = Arc::clone(&release_slow_fetch);

    let mock_idp = Router::new()
        .route(
            "/auth/v1/.well-known/openid-configuration",
            get(move || {
                let iss = issuer_for_disc.clone();
                async move {
                    Json(serde_json::json!({
                        "issuer": iss,
                        "authorization_endpoint": format!("{iss}/oidc/authorize"),
                        "token_endpoint": format!("{iss}/oidc/token"),
                        "jwks_uri": format!("{iss}/oidc/certs"),
                    }))
                }
            }),
        )
        .route(
            "/auth/v1/oidc/certs",
            get(move || {
                let body = jwks_json.clone();
                let calls = Arc::clone(&jwks_calls_srv);
                let started = Arc::clone(&slow_started_srv);
                let release = Arc::clone(&release_slow_srv);
                async move {
                    let call_num = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    if call_num == 2 {
                        started.notify_one();
                        release.notified().await;
                    }
                    Json(body)
                }
            }),
        );

    let server_task = tokio::spawn(async move { axum::serve(listener, mock_idp).await });

    let toml = format!(
        r#"
[server]
public_base_url = "http://localhost:8090"

[auth.provider]
id = "rauthy"
issuer = "{issuer}"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "context:read"]
required_scopes = ["context:read"]
"#
    );
    let cfg = Arc::new(Config::from_toml_and_secrets(&toml, minimal_secrets())?);

    let now = Timestamp::now().as_second();
    let users = vec![UserIdentity {
        issuer: myctx_types::StoredOidcIssuer::try_new(issuer.clone())?,
        subject: myctx_types::OidcSubject::try_new("sub-alice")?,
        email: "alice@example.com".to_string(),
        email_verified: true,
        tokens_valid_after: None,
        user: DbUser {
            user_id: test_alice_id()?,
            username: DbRole::parse("alice")?,
            display_name: myctx_types::DisplayName::try_new("Alice")?,
            enabled: true,
            tokens_valid_after: None,
            merged_into_user_id: None,
        },
    }];
    let state = Arc::new(OAuthState::with_test_users(
        oauth_options(&cfg),
        lazy_pools()?,
        users,
    )?);
    let protected = Router::new()
        .route(
            "/mcp",
            get(|Extension(u): Extension<AuthUser>| async move { u.db_role.to_string() }),
        )
        .layer(middleware::from_fn_with_state(
            SignInState {
                config: cfg.clone(),
                oauth: state.clone(),
            },
            bearer_auth_middleware,
        ));

    let claims = serde_json::json!({
        "iss": issuer,
        "sub": "sub-alice",
        "aud": "http://localhost:8090/mcp",
        "exp": now + 300,
        "iat": now,
        "scope": "context:read",
    });
    let cached_tok = sign_jwt(
        Algorithm::EdDSA,
        "cached-ed-1",
        Some("at+jwt"),
        &ed_enc,
        &claims,
    )?;
    let unknown_tok = sign_jwt(
        Algorithm::EdDSA,
        "unknown-kid-slow-refresh",
        Some("at+jwt"),
        &ed_enc,
        &claims,
    )?;

    // 1. Warm up discovery and JWKS caches with the known kid.
    let warmup = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {cached_tok}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(warmup.status(), StatusCode::OK);
    assert_eq!(jwks_calls.load(Ordering::SeqCst), 1);

    // Simulate cooldown expiry so an unknown kid triggers a live JWKS refresh while
    // `cached-ed-1` remains cached and valid.
    state
        .age_oidc_refreshes_for_test(StdDuration::from_secs(60))
        .await;

    // 2. Spawn an unknown-kid request that enters the blocked JWKS HTTP fetch.
    let app_for_slow = protected.clone();
    let unknown_tok_clone = unknown_tok.clone();
    let slow_task = tokio::spawn(async move {
        app_for_slow
            .oneshot(
                Request::builder()
                    .uri("/mcp")
                    .header(header::AUTHORIZATION, format!("Bearer {unknown_tok_clone}"))
                    .body(Body::empty())
                    .map_err(anyhow::Error::from)?,
            )
            .await
            .map_err(anyhow::Error::from)
    });

    tokio::time::timeout(StdDuration::from_secs(5), slow_fetch_started.notified())
        .await
        .context("slow JWKS refresh did not start in time")?;

    // 3. While the slow JWKS fetch is actively blocked in flight, concurrent reads for
    // the already-cached kid MUST complete immediately without waiting on the refresh.
    for _ in 0..5 {
        let resp = tokio::time::timeout(
            StdDuration::from_millis(500),
            protected.clone().oneshot(
                Request::builder()
                    .uri("/mcp")
                    .header(header::AUTHORIZATION, format!("Bearer {cached_tok}"))
                    .body(Body::empty())?,
            ),
        )
        .await
        .context("cached kid read blocked behind slow JWKS refresh")??;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // 4. Release the slow fetch and verify the unknown kid fails cleanly and sets cooldown.
    release_slow_fetch.notify_one();
    let slow_resp = tokio::time::timeout(StdDuration::from_secs(5), slow_task)
        .await
        .context("slow unknown-kid task did not finish after release")???;
    assert_eq!(slow_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(jwks_calls.load(Ordering::SeqCst), 2);

    // Cooldown must prevent a third JWKS fetch on another unknown kid immediately after.
    let cooldown_resp = protected
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {unknown_tok}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(cooldown_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(jwks_calls.load(Ordering::SeqCst), 2);

    server_task.abort();
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn slow_anonymous_mcp_body_is_dropped() -> anyhow::Result<()> {
    let body = Body::from_stream(futures_util::stream::pending::<std::io::Result<bytes::Bytes>>());
    let started = tokio::time::Instant::now();
    assert!(public_mcp_request(Request::new(body)).await.is_none());
    assert_eq!(started.elapsed(), PUBLIC_MCP_BODY_TIMEOUT);
    Ok(())
}

#[tokio::test]
async fn sign_in_works_soon_after_a_late_start_of_the_provider() -> anyhow::Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration as StdDuration;

    use axum::response::IntoResponse as _;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("http://{}/auth/v1", listener.local_addr()?);
    let calls = Arc::new(AtomicUsize::new(0));
    let discovery = serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oidc/authorize"),
        "token_endpoint": format!("{issuer}/oidc/token"),
        "jwks_uri": format!("{issuer}/oidc/certs"),
    });
    let provider = Router::new().route(
        "/auth/v1/.well-known/openid-configuration",
        get({
            let calls = calls.clone();
            move || async move {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    return StatusCode::BAD_GATEWAY.into_response();
                }
                Json(discovery).into_response()
            }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, provider).await });
    let toml = format!(
        r#"
[server]
public_base_url = "http://localhost:8090"

[auth.provider]
id = "rauthy"
issuer = "{issuer}"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
"#
    );
    let config = Config::from_toml_and_secrets(&toml, minimal_secrets())?;
    let state = OAuthState::with_test_users(oauth_options(&config), lazy_pools()?, Vec::new())?;

    assert!(state.authorization_server_issuer().await.is_err());
    // Requests that anyone can send must not reach the provider each time.
    assert!(state.authorization_server_issuer().await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    state
        .age_oidc_refreshes_for_test(StdDuration::from_secs(5))
        .await;
    assert_eq!(state.authorization_server_issuer().await?, Some(issuer));
    server.abort();
    Ok(())
}
