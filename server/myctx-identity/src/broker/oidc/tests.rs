use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use jsonwebtoken::{EncodingKey, Header, encode};
use myctx_transactions::db::DbPools;
use myctx_types::{OidcIssuer, OidcProviderId};
use sqlx::postgres::PgPoolOptions;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::time::timeout;

use super::*;
use crate::options::{IntrospectionClientSecret, OAuthOptions, SessionOptions};

const ES256_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgfPYM2W8hk5hhj8TU
YPjEvkW6eqPqNhPvdiHcVjOO4SKhRANCAAQ0CjVFKtx7h30TK9M+mzzDBkYYP5wE
6hqgWeZu/MXcHQsIRczj1vMLGt2aHAdu6BY4jmxrRS32HUkx0JEhpHTq
-----END PRIVATE KEY-----";

fn es256_key() -> Result<EncodingKey> {
    Ok(EncodingKey::from_ec_pem(ES256_PEM.as_bytes())?)
}

fn es256_jwk(kid: &str, key_use: PublicKeyUse) -> Result<Jwk> {
    let key = es256_key()?;
    let mut jwk = Jwk::from_encoding_key(&key, Algorithm::ES256)?;
    jwk.common.key_id = Some(kid.to_owned());
    jwk.common.public_key_use = Some(key_use);
    Ok(jwk)
}

fn provider(issuer: &str) -> Result<ProviderOptions> {
    Ok(ProviderOptions {
        id: OidcProviderId::try_new("oidc")?,
        display_name: "OIDC".into(),
        issuer: OidcIssuer::try_new(issuer)?,
        client_id: "myctx".into(),
        client_auth: ClientAuthMethod::None,
        client_secret: None,
        scopes: vec!["openid".into()],
        registration: ProviderRegistrationMode::InviteOnly,
        groups_claim: "groups".into(),
        allowed_groups: Vec::new(),
        backchannel_logout: false,
        rp_initiated_logout: false,
        internal_url: None,
        forward_public_host: false,
    })
}

/// Sign-in with one provider. Nothing here may reach the database.
fn state(issuer: &str) -> Result<OAuthState> {
    let provider = provider(issuer)?;
    let options = OAuthOptions {
        public_base_url: "http://localhost:8090".into(),
        mcp_resource: "http://localhost:8090/mcp".into(),
        external_as: ExternalAsOptions {
            provider_id: provider.id.clone(),
            required_scopes: vec!["context:read".into()],
            default_scopes: EffectiveScopes::default(),
            introspect: false,
            introspection_url: None,
            introspection_client_id: None,
            introspection_client_secret: None,
        },
        providers: vec![provider],
        sessions: SessionOptions {
            idle_ttl: StdDuration::from_hours(1),
            absolute_ttl: StdDuration::from_hours(24),
            eligibility_recheck_ttl: StdDuration::from_mins(10),
            fresh_auth_ttl: StdDuration::from_mins(5),
        },
    };
    let wait = StdDuration::from_millis(100);
    let pool = PgPoolOptions::new()
        .acquire_timeout(wait)
        .connect_lazy("postgres://nobody@127.0.0.1:1/nothing")?;
    OAuthState::new(options, DbPools::from_pools(pool.clone(), pool, wait, wait))
}

/// A status, perhaps with more headers, and a body.
type Answer = (&'static str, String);

fn not_found() -> Answer {
    ("404 Not Found", String::new())
}

/// Answers each request by its method and path, such as `GET /certs`.
fn serve<F>(listener: TcpListener, answer: impl Fn(String) -> F + Send + Sync + 'static)
where
    F: Future<Output = Answer> + Send + 'static,
{
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let answer = answer.clone();
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut request = String::new();
                stream.read_line(&mut request).await?;
                // The headers end with an empty line.
                let mut headers = String::new();
                while stream.read_line(&mut headers).await? > 2 {}
                let request = request.trim_end().trim_end_matches(" HTTP/1.1");
                let (head, body) = answer(request.to_owned()).await;
                let length = body.len();
                let response = format!(
                    "HTTP/1.1 {head}\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{body}"
                );
                stream.write_all(response.as_bytes()).await?;
                stream.flush().await
            });
        }
    });
}

fn discovery(issuer: &str) -> String {
    serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oidc/authorize"),
        "token_endpoint": format!("{issuer}/oidc/token"),
        "jwks_uri": format!("{issuer}/oidc/certs"),
    })
    .to_string()
}

/// As if the provider had been asked this much earlier.
async fn age_refreshes(provider: &OidcProviderRuntime, by: StdDuration) {
    let earlier = |at: Option<Instant>| at.and_then(|at| at.checked_sub(by));
    let mut discovery = provider.discovery.write().await;
    discovery.last_refresh_attempt = earlier(discovery.last_refresh_attempt);
    let mut jwks = provider.jwks.write().await;
    jwks.last_refresh_attempt = earlier(jwks.last_refresh_attempt);
}

/// The page for a click warns about changes of assistants, and it knows them by this name.
#[test]
fn no_app_has_the_name_of_the_server() {
    SERVER_ACTORS.iter().for_each(|name| {
        assert_eq!(
            derive_external_as_actor(&name.to_ascii_uppercase()),
            format!("mcp-{name}")
        );
    });
    assert_eq!(derive_external_as_actor("Notes-App"), "notes-app");
}

#[test]
fn introspection_trusts_the_configured_url_but_checks_a_discovered_one() -> Result<()> {
    let client = reqwest::Client::new();
    let target = |configured: Option<&str>, discovered: Option<&str>| -> Result<String> {
        let provider = ProviderOptions {
            internal_url: Some(Url::parse("http://login:8080")?),
            ..provider("https://id.example.com")?
        };
        let ext = ExternalAsOptions {
            provider_id: provider.id.clone(),
            required_scopes: vec!["context:read".into()],
            default_scopes: EffectiveScopes::default(),
            introspect: true,
            introspection_url: configured.map(Url::parse).transpose()?,
            introspection_client_id: Some("myctx-rs".into()),
            introspection_client_secret: Some(IntrospectionClientSecret::new("test".into())),
        };
        let request = build_introspection_request(&client, &provider, &ext, discovered)?;
        Ok(request.build()?.url().to_string())
    };

    let private = "https://10.0.0.5/introspect";
    let loopback = "http://127.0.0.1:8080/introspect";
    assert_eq!(target(Some(private), None)?, private);
    assert_eq!(target(Some(loopback), None)?, loopback);
    assert_eq!(
        target(Some("https://id.example.com/introspect"), Some(private))?,
        "http://login:8080/introspect"
    );
    assert!(target(None, Some(private)).is_err());
    assert!(target(None, None).is_err());
    Ok(())
}

#[test]
fn verified_email_preserves_complete_addresses_and_requires_a_boolean_claim() -> Result<()> {
    let yes = serde_json::json!(true);
    let full = format!("{}@Example.com", "X".repeat(308));
    let parsed = verified_email(Some(&full), Some(&yes))?.context("verified address")?;
    assert_eq!(parsed.as_str(), full);
    assert!(verified_email(Some("lee@localhost"), Some(&yes))?.is_some());
    [
        format!("x{full}"),
        "lee\n@example.com".into(),
        "lee@@example.com".into(),
        " ".into(),
    ]
    .into_iter()
    .try_for_each(|invalid| {
        assert!(verified_email(Some(&invalid), Some(&yes)).is_err());
        assert_eq!(
            verified_email(Some(&invalid), Some(&serde_json::json!("true")))?,
            None
        );
        assert_eq!(verified_email(Some(&invalid), None)?, None);
        anyhow::Ok(())
    })?;
    assert_eq!(verified_email(None, Some(&yes))?, None);
    Ok(())
}

#[test]
fn oidc_display_names_are_cleaned_before_shortening() -> Result<()> {
    let derive = |name: &str| {
        derive_jit_username_and_display(
            "https://id.example.com",
            "sub",
            Some("alice"),
            None,
            Some(name),
        )
        .map(|(_, display)| display)
    };
    assert_eq!(derive("  Alice\n\tSmith\x07 ")?, "Alice Smith");
    assert_eq!(derive("Al\u{AD}ice\u{202E}")?, "Alice\u{FFFD}");
    assert_eq!(derive("   ")?, "alice");
    let long = "É".repeat(150);
    assert_eq!(
        derive(&format!("\n{long}"))?,
        DisplayName::try_truncated(&long)?.as_str()
    );
    Ok(())
}

#[test]
fn logout_token_iat_rejects_old_and_future_timestamps() -> Result<()> {
    let now = Timestamp::from_second(1_800_000_000)?;
    let max_age_secs = (BCL_TOKEN_MAX_AGE + JWT_CLOCK_SKEW).as_secs() as i64;
    let skew_secs = JWT_CLOCK_SKEW.as_secs() as i64;

    // Fresh, within max age + clock skew, and within future clock skew are accepted.
    validate_logout_token_iat(now.as_second(), now)?;
    validate_logout_token_iat(now.as_second() - BCL_TOKEN_MAX_AGE.as_secs() as i64, now)?;
    validate_logout_token_iat(now.as_second() - max_age_secs, now)?;
    validate_logout_token_iat(now.as_second() + skew_secs, now)?;

    // Older than max_age + skew, a year old, past future skew, or out of range are rejected.
    [
        now.as_second() - max_age_secs - 1,
        now.as_second() - 365 * 86_400,
        now.as_second() + skew_secs + 1,
        i64::MIN,
        i64::MAX,
    ]
    .into_iter()
    .for_each(|iat| {
        assert!(
            validate_logout_token_iat(iat, now).is_err(),
            "expected logout_token iat {iat} to be rejected"
        );
    });
    Ok(())
}

#[test]
fn validate_oidc_endpoint_url_blocks_rfc6890_non_public_ips_on_non_issuer_origins()
-> anyhow::Result<()> {
    let issuer = url::Url::parse("https://id.example.com/auth/v1")?;
    [
        "https://127.0.0.1/jwks",
        "https://10.0.0.1/jwks",
        "https://100.64.0.10/jwks",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/jwks",
        "https://[fc00::1]/jwks",
        "https://[fe80::1]/jwks",
        "https://[::ffff:127.0.0.1]/jwks",
        "https://[64:ff9b::127.0.0.1]/jwks",
        "https://[2001::1]/jwks",
        "https://[2002:7f00:1::1]/jwks",
        "https://[5f00::1]/jwks",
        "https://localhost/jwks",
    ]
    .into_iter()
    .for_each(|blocked| {
        assert!(
            validate_oidc_endpoint_url(blocked, "jwks_uri", &issuer, false).is_err(),
            "expected SSRF guard to block {blocked}"
        );
    });
    // Hostnames are not resolved, so a provider may use a private address behind a name.
    validate_oidc_endpoint_url("https://keys.example.net/jwks", "jwks_uri", &issuer, false)?;
    assert!(
        validate_oidc_endpoint_url("https://142.250.185.109/jwks", "jwks_uri", &issuer, false)
            .is_ok()
    );
    assert!(
        validate_oidc_endpoint_url(
            "https://[2607:f8b0:4005:80b::2005]/jwks",
            "jwks_uri",
            &issuer,
            false
        )
        .is_ok()
    );
    Ok(())
}

#[test]
fn a_key_must_be_for_signatures_and_fit_the_algorithm() -> Result<()> {
    let sig_jwk = es256_jwk("dup-kid", PublicKeyUse::Signature)?;
    let enc_jwk = es256_jwk("dup-kid", PublicKeyUse::Encryption)?;
    assert!(validate_jwk_for_algorithm(&sig_jwk, Algorithm::ES256).is_ok());
    assert!(validate_jwk_for_algorithm(&enc_jwk, Algorithm::ES256).is_err());
    assert!(validate_jwk_for_algorithm(&sig_jwk, Algorithm::HS256).is_err());
    let dup_set = JwkSet {
        keys: vec![enc_jwk, sig_jwk],
    };
    assert!(matches!(
        find_matching_jwk_for_algorithm(&dup_set, "dup-kid", Algorithm::ES256),
        Some(Ok(_))
    ));
    Ok(())
}

#[tokio::test]
async fn discovery_follows_no_redirect_and_reads_no_big_answer() -> Result<()> {
    // The command `doctor` and the running server have a client each.
    let errors = async |head: &'static str, body: String| {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let issuer = format!("http://{}", listener.local_addr()?);
        serve(listener, move |request| {
            let body = body.clone();
            async move {
                match request.as_str() {
                    "GET /.well-known/openid-configuration" => (head, body),
                    _ => not_found(),
                }
            }
        });
        let probe = probe_oidc_provider_discovery_and_jwks(&provider(&issuer)?).await;
        let state = state(&issuer)?;
        let running = discover_oidc_provider(&state, state.default_provider()).await;
        anyhow::Ok([
            probe.err().context("the probe accepted it")?.to_string(),
            running.err().context("the server accepted it")?.to_string(),
        ])
    };
    let redirect = "307 Temporary Redirect\r\nlocation: http://169.254.169.254/latest/meta-data";
    let refused = errors(redirect, String::new()).await?;
    assert!(
        refused.iter().all(|err| err.contains("redirect")),
        "{refused:?}"
    );
    let refused = errors("200 OK", " ".repeat(MAX_OIDC_RESPONSE_BYTES + 1)).await?;
    assert!(
        refused.iter().all(|err| err.contains("byte limit")),
        "{refused:?}"
    );
    Ok(())
}

#[tokio::test]
async fn slow_refresh_for_an_unknown_key_does_not_block_known_keys() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("http://{}/auth/v1", listener.local_addr()?);
    let cached = es256_jwk("cached", PublicKeyUse::Signature)?;
    let added = es256_jwk("added", PublicKeyUse::Signature)?;
    let first = serde_json::json!({ "keys": [cached] }).to_string();
    let refreshed = serde_json::json!({ "keys": [cached, added] }).to_string();
    let calls = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    serve(listener, {
        let issuer = issuer.clone();
        let (calls, started, release) = (calls.clone(), started.clone(), release.clone());
        move |request| {
            let discovery = discovery(&issuer);
            let (first, refreshed) = (first.clone(), refreshed.clone());
            let (calls, started, release) = (calls.clone(), started.clone(), release.clone());
            async move {
                match request.as_str() {
                    "GET /auth/v1/.well-known/openid-configuration" => ("200 OK", discovery),
                    "GET /auth/v1/oidc/certs" => {
                        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                            return ("200 OK", first);
                        }
                        started.notify_one();
                        release.notified().await;
                        ("200 OK", refreshed)
                    }
                    _ => not_found(),
                }
            }
        }
    });
    let state = state(&issuer)?;
    let signing_key = es256_key()?;
    let now = Timestamp::now().as_second();
    // The server refuses this scope only after it has checked the signature, and before it asks the
    // database. So `AccessDenied` means that it found the key.
    let claims = serde_json::json!({
        "iss": issuer, "sub": "sub-alice", "aud": state.mcp_resource,
        "exp": now + 300, "iat": now, "scope": "context:read console:full"
    });
    let verify = async |kid: &str| {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(kid.to_owned());
        let token = encode(&header, &claims, &signing_key)?;
        match verify_access_token_detailed(&state, &token).await {
            Err(AccessTokenVerifyError::AccessDenied { .. }) => Ok(true),
            Err(AccessTokenVerifyError::InvalidToken(_)) => Ok(false),
            Err(err) => Err(err.into()),
            Ok(_) => Err(anyhow::anyhow!("the token was accepted")),
        }
    };

    assert!(verify("cached").await?);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // A minute later, an unknown key makes the server ask again.
    age_refreshes(state.default_provider(), StdDuration::from_secs(60)).await;

    let mut unknown = std::pin::pin!(verify("unknown"));
    let read_known = async {
        timeout(StdDuration::from_secs(5), started.notified())
            .await
            .context("the refresh did not start")?;
        for _ in 0..5 {
            let found = timeout(StdDuration::from_millis(500), verify("cached"))
                .await
                .context("a known key waited for the refresh")??;
            assert!(found);
        }
        anyhow::Ok(())
    };
    tokio::select! {
        _ = &mut unknown => anyhow::bail!("the refresh did not wait for the provider"),
        known = read_known => known?,
    }

    release.notify_one();
    let found = timeout(StdDuration::from_secs(5), unknown)
        .await
        .context("the refresh did not end")??;
    assert!(!found);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // The new keys are in use, and another unknown key has to wait.
    assert!(verify("added").await?);
    assert!(!verify("unknown").await?);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test]
async fn sign_in_works_soon_after_a_late_start_of_the_provider() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("http://{}/auth/v1", listener.local_addr()?);
    let calls = Arc::new(AtomicUsize::new(0));
    serve(listener, {
        let (issuer, calls) = (issuer.clone(), calls.clone());
        move |request| {
            let (discovery, calls) = (discovery(&issuer), calls.clone());
            async move {
                if request != "GET /auth/v1/.well-known/openid-configuration" {
                    return not_found();
                }
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    return ("502 Bad Gateway", String::new());
                }
                ("200 OK", discovery)
            }
        }
    });
    let state = state(&issuer)?;

    assert!(state.authorization_server_issuer().await.is_err());
    // Requests that anyone can send must not reach the provider each time.
    assert!(state.authorization_server_issuer().await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    age_refreshes(state.default_provider(), StdDuration::from_secs(5)).await;
    assert_eq!(state.authorization_server_issuer().await?, Some(issuer));
    Ok(())
}

#[test]
fn no_text_shows_the_token_of_the_provider() -> Result<()> {
    let response: OidcTokenResponse =
        serde_json::from_value(serde_json::json!({"id_token": "secret"}))?;
    let text = format!("{response:?}");
    assert!(!text.contains("secret"), "{text}");
    Ok(())
}
