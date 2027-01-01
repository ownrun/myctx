//! Which tokens of a provider let an assistant in, and as whom.
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use anyhow::{Context as _, Result};
use axum::body::{Body, to_bytes};
use axum::extract::Extension;
use axum::routing::{get, post};
use axum::{Json, Router};
use http::{HeaderMap, Request, StatusCode, header};
use jiff::Timestamp;
use jsonwebtoken::jwk::{Jwk, KeyOperations, PublicKeyUse};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use myctx_caller::AuthUser;
use myctx_connector_host::Connections;
use myctx_database::Database;
use myctx_database::auth::audit::AuthAuditAction;
use myctx_identity::OAuthState;
use myctx_identity::options::OAuthOptions;
use myctx_oidc::{IntrospectionOptions, IntrospectionSecret};
use myctx_search::Search;
use myctx_server::options::{http_options, oauth_options};
use myctx_test_server::fixtures::TestServer;
use myctx_test_server::mocks::{TEST_E2E_ES256_PEM, ed25519_test_key, mock_connectors};
use myctx_types::{AuthScope, EffectiveScopes, OidcIssuer, ProviderRegistrationMode, UserId};
use myctx_web_server::{Readiness, WebServer, router};
use serde_json::{Value, json};
use sqlx::Executor as _;
use tokio::net::TcpListener;
use tower::ServiceExt as _;
use uuid::Uuid;

use crate::{patched, sign_jwt, with_database};

const ISSUER: &str = "http://localhost:8085/auth/v1";

const RS256_PEM: &str = "\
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

/// With a 401, the app would ask the person to connect it again.
pub async fn a_broken_lookup_disconnects_no_assistant(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let list = async || env.mcp_raw(&jwt, "tools/list", json!({})).await;
    for (schema, table) in [("mcp", "user_identities"), ("context", "agents")] {
        let rename = async |from: &str, to: &str| {
            let sql = format!("ALTER TABLE {schema}.{from} RENAME TO {to}");
            env.ephemeral_admin_pool
                .execute(sqlx::AssertSqlSafe(sql))
                .await
        };
        rename(table, "away").await?;
        let answer = list().await?;
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE, "{table}");
        assert!(!answer.headers().contains_key(header::WWW_AUTHENTICATE));
        rename("away", table).await?;
        assert_eq!(list().await?.status(), StatusCode::OK, "{table}");
    }
    Ok(())
}

/// The settings of the server, with this provider behind another address.
fn options(env: &TestServer, issuer: &str, addr: SocketAddr) -> Result<OAuthOptions> {
    let mut options = oauth_options(&env.config);
    let provider = &mut options.providers[0].client;
    provider.issuer = OidcIssuer::try_new(issuer)?;
    provider.internal_url = Some(format!("http://{addr}").parse()?);
    provider.forward_public_host = true;
    Ok(options)
}

struct Provider {
    addr: SocketAddr,
    /// What it says about each token.
    active: Arc<AtomicBool>,
    /// How often the server asked for the keys.
    key_requests: Arc<AtomicUsize>,
}

async fn start_provider(keys: Vec<Jwk>) -> Result<Provider> {
    let active = Arc::new(AtomicBool::new(true));
    let is_active = active.clone();
    let key_requests = Arc::new(AtomicUsize::new(0));
    let count = key_requests.clone();
    let jwks = json!({ "keys": keys });
    let provider = Router::new()
        .route(
            "/auth/v1/.well-known/openid-configuration",
            get(|headers: HeaderMap| async move {
                assert_eq!(
                    headers.get(header::HOST).and_then(|v| v.to_str().ok()),
                    Some("localhost:8085")
                );
                Json(json!({
                    "issuer": ISSUER,
                    "authorization_endpoint": format!("{ISSUER}/oidc/authorize"),
                    "token_endpoint": format!("{ISSUER}/oidc/token"),
                    "jwks_uri": format!("{ISSUER}/oidc/certs"),
                    "introspection_endpoint": format!("{ISSUER}/oidc/introspect")
                }))
            }),
        )
        .route(
            "/auth/v1/oidc/certs",
            get(move || async move {
                count.fetch_add(1, Ordering::SeqCst);
                Json(jwks)
            }),
        )
        .route(
            "/auth/v1/oidc/introspect",
            post(move |headers: HeaderMap| async move {
                assert!(
                    headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|h| h.starts_with("Basic "))
                );
                Json(json!({ "active": is_active.load(Ordering::SeqCst) }))
            }),
        );
    Ok(Provider {
        addr: serve(provider).await?,
        active,
        key_requests,
    })
}

/// Runs until the test ends.
async fn serve(app: Router) -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move { axum::serve(listener, app).await });
    Ok(addr)
}

/// The complete server. At `/mcp`, behind its check of tokens, it says who calls instead of offering tools.
fn protected(env: &TestServer, options: OAuthOptions) -> Result<Router> {
    // The addresses get the same settings as the sign-in.
    let mut web = http_options(&env.config);
    web.external_as.issuer = options.providers[0].client.issuer.clone();
    web.external_as.required_scopes = options.external_as.required_scopes.clone();
    let who = |Extension(user): Extension<AuthUser>| async move {
        Json(json!({
            "id": user.caller.user_id(),
            "name": user.db_role,
            "actor": user.caller.actor(),
            "scopes": user.caller.scopes().to_guc_value(),
            "credential": user.caller.credential_id(),
        }))
    };
    let pools = env.pools.clone();
    let database = Database::new(
        pools.clone(),
        env.keys.clone(),
        env.config.server.trash_days,
    );
    router(WebServer {
        options: Arc::new(web),
        search: Search::new(Arc::default(), database.clone()),
        database: database.clone(),
        connections: Connections::new(database, pools.clone(), env.keys.clone(), mock_connectors()),
        oauth: Arc::new(OAuthState::new(options, pools)?),
        transfers: env.transfers.clone(),
        connected_accounts: None,
        mcp: get(who),
        ready: Arc::new(|| {
            Box::pin(async {
                Readiness {
                    database: true,
                    blob_store: true,
                }
            })
        }),
    })
}

struct Answer {
    status: StatusCode,
    challenge: Option<String>,
    /// Who called, or the error.
    body: Value,
}

async fn call(app: &Router, token: &str) -> Result<Answer> {
    let request = Request::builder()
        .uri("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())?;
    let resp = app.clone().oneshot(request).await?;
    let challenge = resp.headers().get(header::WWW_AUTHENTICATE);
    Ok(Answer {
        status: resp.status(),
        challenge: challenge
            .map(|v| v.to_str().map(str::to_owned))
            .transpose()?,
        body: serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await?)?,
    })
}

/// Adds a person who can sign in at the provider, with a verified address.
async fn add_person(env: &TestServer, name: &str, issuer: &str, subject: &str) -> Result<UserId> {
    let id = UserId::from_non_nil(Uuid::now_v7())?;
    sqlx::query("INSERT INTO context.users (id, username, display_name) VALUES ($1, $2, $2)")
        .bind(id.as_uuid())
        .bind(name)
        .execute(&env.ephemeral_admin_pool)
        .await?;
    sqlx::query(
        "INSERT INTO mcp.user_identities (issuer, subject, user_id, email, email_verified)
         VALUES ($1, $2, $3, $4, true)",
    )
    .bind(issuer)
    .bind(subject)
    .bind(id.as_uuid())
    .bind(format!("{name}@example.com"))
    .execute(&env.ephemeral_admin_pool)
    .await?;
    Ok(id)
}

/// How many people there are, and how many of them can sign in at the provider.
async fn count_people(env: &TestServer) -> Result<(i64, i64)> {
    Ok(sqlx::query_as(
        "SELECT (SELECT count(*) FROM context.users),
                (SELECT count(*) FROM mcp.user_identities WHERE issuer = $1)",
    )
    .bind(ISSUER)
    .fetch_one(&env.ephemeral_admin_pool)
    .await?)
}

async fn algorithms_introspection_and_guards(env: &TestServer) -> Result<()> {
    let (ed_enc, ed_jwk) = ed25519_test_key([55; 32], "rauthy-ed-1")?;

    let es_enc = EncodingKey::from_ec_pem(TEST_E2E_ES256_PEM.as_bytes())?;
    let mut es_jwk = Jwk::from_encoding_key(&es_enc, Algorithm::ES256)?;
    es_jwk.common.key_id = Some("rauthy-es-1".to_string());
    es_jwk.common.public_key_use = Some(PublicKeyUse::Signature);
    es_jwk.common.key_operations = Some(vec![KeyOperations::Verify]);

    let rs_enc = EncodingKey::from_rsa_pem(RS256_PEM.as_bytes())?;
    let mut rs_jwk = Jwk::from_encoding_key(&rs_enc, Algorithm::RS256)?;
    rs_jwk.common.key_id = Some("rauthy-rs-1".to_string());
    rs_jwk.common.public_key_use = Some(PublicKeyUse::Signature);

    let provider = start_provider(vec![ed_jwk, es_jwk, rs_jwk]).await?;
    let mut options = options(env, ISSUER, provider.addr)?;
    options.providers[0].client.introspection = Some(IntrospectionOptions {
        url: None,
        client_id: Some("lc-rs".to_owned()),
        client_secret: Some(IntrospectionSecret::new("introspect-sec".into())),
    });
    let (base, resource) = (
        options.public_base_url.clone(),
        options.mcp_resource.clone(),
    );
    let app = protected(env, options)?;

    let alice = add_person(env, "alice", ISSUER, "rauthy-sub-alice").await?;
    let disabled = add_person(env, "disabled_u", ISSUER, "rauthy-sub-disabled").await?;
    let now = Timestamp::now().as_second();
    sqlx::query("UPDATE context.users SET tokens_valid_after = to_timestamp($2) WHERE id = $1")
        .bind(alice.as_uuid())
        .bind((now - 60) as f64)
        .execute(&env.ephemeral_admin_pool)
        .await?;
    sqlx::query("UPDATE context.users SET enabled = false WHERE id = $1")
        .bind(disabled.as_uuid())
        .execute(&env.ephemeral_admin_pool)
        .await?;

    let claims = json!({
        "iss": ISSUER, "sub": "rauthy-sub-alice", "aud": resource,
        "exp": now + 300, "iat": now, "scope": "context:read"
    });
    let ed_token = |patch: Value| {
        sign_jwt(
            "rauthy-ed-1",
            Some("at+jwt"),
            &ed_enc,
            &patched(claims.clone(), &patch)?,
        )
    };

    // An unknown key is refused before the server has any keys, and again without another question
    // to the provider.
    let unknown_key = sign_jwt("rauthy-ed-2", Some("at+jwt"), &ed_enc, &claims)?;
    for _ in 0..2 {
        let answer = call(&app, &unknown_key).await?;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        assert_eq!(provider.key_requests.load(Ordering::SeqCst), 1);
    }

    // 1. EdDSA at+jwt with single-string aud and CIMD URL in azp succeeds.
    let tok_ed = ed_token(json!({
        "jti": "jwt-1",
        "scope": "openid context:read context:write",
        "azp": "https://pi.dev/oauth/client.json",
        "typ": "Bearer"
    }))?;
    let answer = call(&app, &tok_ed).await?;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        answer.body,
        json!({
            "id": alice, "name": "alice", "actor": "cimd-pi.dev",
            "scopes": "context:read,context:write", "credential": "jwt-1"
        })
    );

    // 1b. Leading or trailing whitespace in sub is rejected (never trimmed onto an existing user).
    for padded_sub in ["rauthy-sub-alice ", " rauthy-sub-alice", "  "] {
        let token = ed_token(json!({
            "sub": padded_sub, "jti": "jwt-padded", "scope": "openid context:read", "typ": "Bearer"
        }))?;
        assert_eq!(
            call(&app, &token).await?.status,
            StatusCode::UNAUTHORIZED,
            "expected padded sub {padded_sub:?} to be rejected"
        );
    }

    // 2. ES256 with array aud & scp array succeeds. 3. RS256 with typ=JWT succeeds.
    for (alg, kid, typ, enc, patch) in [
        (
            Algorithm::ES256,
            "rauthy-es-1",
            "application/at+jwt",
            &es_enc,
            json!({
                "iss": format!("{ISSUER}/"),
                "aud": [resource, "https://other.example"],
                "scope": null,
                "scp": ["context:read", "vault:read"],
                "client_id": "pi-local"
            }),
        ),
        (Algorithm::RS256, "rauthy-rs-1", "JWT", &rs_enc, json!({})),
    ] {
        let mut header = Header::new(alg);
        header.kid = Some(kid.to_owned());
        header.typ = Some(typ.to_owned());
        let token = encode(&header, &patched(claims.clone(), &patch)?, enc)?;
        assert_eq!(call(&app, &token).await?.status, StatusCode::OK, "{alg:?}");
    }

    // 4. Introspection active=false -> 401.
    provider.active.store(false, Ordering::SeqCst);
    assert_eq!(call(&app, &tok_ed).await?.status, StatusCode::UNAUTHORIZED);
    provider.active.store(true, Ordering::SeqCst);

    // 5. Missing required scope -> 403 insufficient_scope.
    let answer = call(&app, &ed_token(json!({ "scope": "openid" }))?).await?;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert!(
        answer
            .challenge
            .is_some_and(|h| h.contains(r#"error="insufficient_scope""#))
    );

    // 6. AccessDenied (403 WITHOUT insufficient_scope): bare write-only, console:full, disabled, unregistered invite_only.
    for patch in [
        json!({ "scope": "context:write" }),
        json!({ "scope": "context:read console:full" }),
        json!({ "sub": "rauthy-sub-disabled" }),
        json!({ "sub": "rauthy-sub-unregistered" }),
    ] {
        let answer = call(&app, &ed_token(patch.clone())?).await?;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{patch}");
        assert_eq!(answer.challenge, None, "{patch}");
    }

    // 7. Invalid tokens -> 401 Unauthorized (wrong aud, nonce, events, typ=Id, wrong iss, expired, iat < cutoff).
    for patch in [
        json!({ "aud": base }),
        json!({ "nonce": "id-nonce" }),
        json!({ "events": {} }),
        json!({ "typ": "Id" }),
        json!({ "iss": "https://evil.example/auth/v1" }),
        json!({ "exp": now - 120, "iat": now - 180 }),
        json!({ "iat": now - 61 }),
    ] {
        let answer = call(&app, &ed_token(patch.clone())?).await?;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{patch}");
    }
    Ok(())
}

async fn private_introspection_url(env: &TestServer) -> Result<()> {
    let issuer = "https://id.example.com";
    let (key, jwk) = ed25519_test_key([56; 32], "key-1")?;
    let discovery = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/certs")
    });
    let jwks = json!({ "keys": [jwk] });
    let active = Arc::new(AtomicBool::new(true));
    let is_active = active.clone();
    let addr =
        serve(
            Router::new()
                .route(
                    "/.well-known/openid-configuration",
                    get(move || async move { Json(discovery) }),
                )
                .route("/certs", get(move || async move { Json(jwks) }))
                .route(
                    "/introspect",
                    post(move || async move {
                        Json(json!({ "active": is_active.load(Ordering::SeqCst) }))
                    }),
                ),
        )
        .await?;

    let mut options = options(env, issuer, addr)?;
    options.providers[0].client.forward_public_host = false;
    options.providers[0].client.introspection = Some(IntrospectionOptions {
        url: Some(format!("http://{addr}/introspect").parse()?),
        client_id: Some("myctx-rs".to_owned()),
        client_secret: Some(IntrospectionSecret::new("introspect-sec".into())),
    });
    let resource = options.mcp_resource.clone();
    let app = protected(env, options)?;
    add_person(env, "alice", issuer, "alice").await?;
    let now = Timestamp::now().as_second();
    let token = sign_jwt(
        "key-1",
        Some("at+jwt"),
        &key,
        &json!({
            "iss": issuer,
            "sub": "alice",
            "aud": resource,
            "exp": now + 300,
            "iat": now,
            "scope": "context:read",
            "client_id": "test-client"
        }),
    )?;

    assert_eq!(call(&app, &token).await?.status, StatusCode::OK);
    active.store(false, Ordering::SeqCst);
    assert_eq!(call(&app, &token).await?.status, StatusCode::UNAUTHORIZED);
    Ok(())
}

/// It may only be down, but so far an assistant gets the same answer as for a wrong token.
async fn provider_down(env: &TestServer) -> Result<()> {
    let options = options(env, ISSUER, "127.0.0.1:1".parse()?)?;
    let now = Timestamp::now().as_second();
    let claims = json!({
        "iss": ISSUER, "sub": "alice", "aud": options.mcp_resource,
        "exp": now + 300, "iat": now, "scope": "context:read"
    });
    let (key, _) = ed25519_test_key([57; 32], "key-1")?;
    let app = protected(env, options)?;
    let answer = call(&app, &sign_jwt("key-1", Some("at+jwt"), &key, &claims)?).await?;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    Ok(())
}

async fn groups_new_people_and_verified_emails(env: &TestServer) -> Result<()> {
    let (ed_enc, ed_jwk) = ed25519_test_key([66; 32], "rauthy-ed-jit")?;
    let addr = start_provider(vec![ed_jwk]).await?.addr;
    let mut options = options(env, ISSUER, addr)?;
    let provider = &mut options.providers[0];
    provider.registration = ProviderRegistrationMode::Group;
    provider.groups_claim = "realm_access.roles".to_owned();
    provider.allowed_groups = vec!["myctx".to_owned()];
    let resource = options.mcp_resource.clone();
    let app = protected(env, options)?;
    add_person(env, "alice", ISSUER, "sub-alice").await?;

    let now = Timestamp::now().as_second();
    let token = |patch: Value| {
        let claims = json!({
            "iss": ISSUER, "aud": resource, "exp": now + 300, "iat": now,
            "scope": "context:read", "realm_access": { "roles": ["myctx"] }
        });
        sign_jwt(
            "rauthy-ed-jit",
            Some("at+jwt"),
            &ed_enc,
            &patched(claims, &patch)?,
        )
    };

    // 1. Live group gate denies already-provisioned alice without myctx group.
    let tok_no_grp = token(json!({ "sub": "sub-alice", "realm_access": { "roles": ["other"] } }))?;
    let answer = call(&app, &tok_no_grp).await?;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(answer.challenge, None);

    // 2. Duplicate verified email blocked before creating a second user.
    let before = count_people(env).await?;
    assert_eq!(before.1, 1);
    let tok_dup = token(json!({
        "sub": "sub-alice-2", "email": "ALICE@example.com", "email_verified": true
    }))?;
    assert_eq!(call(&app, &tok_dup).await?.status, StatusCode::FORBIDDEN);
    assert_eq!(count_people(env).await?, before);

    // 3. Eligible unseen user bob is JIT-provisioned and idempotent on repeat calls.
    let tok_bob = token(json!({
        "sub": "sub-bob", "scope": "context:read context:write",
        "preferred_username": "bob", "email": "bob@example.com", "email_verified": true
    }))?;
    let first = call(&app, &tok_bob).await?;
    assert_eq!(first.status, StatusCode::OK);
    let second = call(&app, &tok_bob).await?;
    assert_eq!(second.status, StatusCode::OK);
    assert_eq!(first.body, second.body);
    assert_eq!(first.body["name"], "bob");

    // 4. Minimal JWT (no preferred_username/email/name) derives deterministic u_<12-hex>.
    //    If the account cannot be saved right now, the token stays good. The subject is as long as it can be.
    let subject = "s".repeat(512);
    let minimal = token(json!({ "sub": subject }))?;
    let admin = &env.ephemeral_admin_pool;
    admin
        .execute("ALTER TABLE context.audit_log RENAME TO away")
        .await?;
    let failed = call(&app, &minimal).await?;
    assert_eq!(failed.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(failed.challenge, None);
    admin
        .execute("ALTER TABLE context.away RENAME TO audit_log")
        .await?;
    let minimal = call(&app, &minimal).await?;
    assert_eq!(minimal.status, StatusCode::OK);
    let (name, audited): (String, bool) = sqlx::query_as(
        "SELECT u.username::text,
                EXISTS (SELECT FROM mcp.auth_audit_log l WHERE l.user_id = u.id AND l.action = $2)
         FROM mcp.user_identities i JOIN context.users u ON u.id = i.user_id
         WHERE i.issuer = $1 AND i.subject = $3",
    )
    .bind(ISSUER)
    .bind(AuthAuditAction::UserProvisioned.as_str())
    .bind(&subject)
    .fetch_one(admin)
    .await?;
    assert_eq!(minimal.body["name"], name);
    assert!(name.starts_with("u_") && name.len() == 14, "{name}");
    assert!(audited);
    Ok(())
}

async fn default_scopes_and_no_escalation(env: &TestServer) -> Result<()> {
    let (ed_enc, ed_jwk) = ed25519_test_key([68; 32], "rauthy-ed-def")?;
    let addr = start_provider(vec![ed_jwk]).await?.addr;
    let mut options = options(env, ISSUER, addr)?;
    let provider = &mut options.providers[0];
    provider.registration = ProviderRegistrationMode::Group;
    provider.allowed_groups = vec!["family".to_owned()];
    options.external_as.required_scopes = ["openid", "email", "groups"].map(str::to_owned).into();
    options.external_as.default_scopes = EffectiveScopes::from_scopes([
        AuthScope::ContextRead,
        AuthScope::ContextWrite,
        AuthScope::VaultRead,
        AuthScope::VaultWrite,
        AuthScope::SharingWrite,
    ])?;
    let resource = options.mcp_resource.clone();
    let app = protected(env, options)?;
    add_person(env, "alice", ISSUER, "sub-alice").await?;

    let now = Timestamp::now().as_second();
    let token = |scope: &str, group: &str| {
        sign_jwt(
            "rauthy-ed-def",
            Some("at+jwt"),
            &ed_enc,
            &json!({
                "iss": ISSUER, "sub": "sub-alice", "aud": resource,
                "exp": now + 300, "iat": now, "scope": scope, "groups": [group]
            }),
        )
    };

    // 1. Stock OIDC token (`openid email groups`, zero custom scopes) receives default_scopes.
    let answer = call(&app, &token("openid email groups", "family")?).await?;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        answer.body["scopes"],
        "context:read,context:write,sharing:write,vault:read,vault:write"
    );

    // 2. Explicitly restricted token (`context:read`) is NEVER escalated to default_scopes.
    let answer = call(&app, &token("openid email groups context:read", "family")?).await?;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body["scopes"], "context:read");

    // One that asked only for mail and Paperless, by the names of old scopes, is refused and gets no default_scopes.
    let old = token("openid email groups sources:read sources:write", "family")?;
    assert_eq!(call(&app, &old).await?.status, StatusCode::FORBIDDEN);

    // 3. Wrong group is still denied even when default_scopes is set.
    let answer = call(&app, &token("openid email groups", "other")?).await?;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(answer.challenge, None);

    // 4. Token missing required OIDC scope (`groups`) gets 403 insufficient_scope when group passes.
    let answer = call(&app, &token("openid email", "family")?).await?;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    let challenge = answer.challenge.context("WWW-Authenticate")?;
    assert!(challenge.contains(r#"error="insufficient_scope", scope="openid email groups""#));

    // 5. Forbidden console:full still fails closed with AccessDenied.
    let answer = call(&app, &token("openid email groups console:full", "family")?).await?;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(answer.challenge, None);
    Ok(())
}

#[tokio::test]
async fn external_as_jwt_eddsa_es256_rs256_introspection_and_guards() -> Result<()> {
    with_database(algorithms_introspection_and_guards).await
}

#[tokio::test]
async fn configured_introspection_url_may_be_private() -> Result<()> {
    with_database(private_introspection_url).await
}

#[tokio::test]
async fn a_token_is_refused_while_the_provider_is_down() -> Result<()> {
    with_database(provider_down).await
}

#[tokio::test]
async fn external_as_group_gate_jit_and_verified_email_guard() -> Result<()> {
    with_database(groups_new_people_and_verified_emails).await
}

#[tokio::test]
async fn external_as_default_scopes_stock_idp_and_no_escalation() -> Result<()> {
    with_database(default_scopes_and_no_escalation).await
}
