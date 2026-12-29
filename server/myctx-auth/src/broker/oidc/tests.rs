use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use jsonwebtoken::EncodingKey;
use myctx_db::db::DbPools;
use myctx_types::{OidcIssuer, OidcProviderId};
use sqlx::postgres::PgPoolOptions;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::time::timeout;

use super::*;
use crate::options::{OAuthOptions, SessionOptions};

const ES256_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgfPYM2W8hk5hhj8TU
YPjEvkW6eqPqNhPvdiHcVjOO4SKhRANCAAQ0CjVFKtx7h30TK9M+mzzDBkYYP5wE
6hqgWeZu/MXcHQsIRczj1vMLGt2aHAdu6BY4jmxrRS32HUkx0JEhpHTq
-----END PRIVATE KEY-----";

fn es256_jwk(kid: &str, key_use: PublicKeyUse) -> Result<Jwk> {
    let key = EncodingKey::from_ec_pem(ES256_PEM.as_bytes())?;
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
    let wait = StdDuration::from_secs(5);
    let pool = PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1/context")?;
    OAuthState::new(options, DbPools::from_pools(pool.clone(), pool, wait, wait))
}

/// Answers each request for a path with a status, perhaps more headers, and a body.
fn serve<F>(listener: TcpListener, answer: impl Fn(String) -> F + Send + Sync + 'static)
where
    F: Future<Output = (&'static str, String)> + Send + 'static,
{
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let answer = answer.clone();
            tokio::spawn(async move {
                let mut request = [0; 4096];
                let read = stream.read(&mut request).await?;
                let request = String::from_utf8_lossy(&request[..read]).into_owned();
                let path = request.split(' ').nth(1).unwrap_or_default();
                let (head, body) = answer(path.to_owned()).await;
                let length = body.len();
                let response = format!(
                    "HTTP/1.1 {head}\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{body}"
                );
                stream.write_all(response.as_bytes()).await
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
            introspection_client_secret: Some(SecretString::from("test")),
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
    let error = async |head: &'static str, body: String| {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let provider = provider(&format!("http://{}", listener.local_addr()?))?;
        serve(listener, move |_| {
            let body = body.clone();
            async move { (head, body) }
        });
        let err = probe_oidc_provider_discovery_and_jwks(&provider)
            .await
            .err()
            .context("the answer was accepted")?;
        anyhow::Ok(err.to_string())
    };
    let redirect = "307 Temporary Redirect\r\nlocation: http://169.254.169.254/latest/meta-data";
    assert!(error(redirect, String::new()).await?.contains("redirect"));
    let big = " ".repeat(MAX_OIDC_RESPONSE_BYTES + 1);
    assert!(error("200 OK", big).await?.contains("byte limit"));
    Ok(())
}

#[tokio::test]
async fn slow_refresh_for_an_unknown_key_does_not_block_known_keys() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("http://{}/auth/v1", listener.local_addr()?);
    let jwks = serde_json::json!({ "keys": [es256_jwk("cached", PublicKeyUse::Signature)?] });
    let calls = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    serve(listener, {
        let (issuer, jwks) = (issuer.clone(), jwks.to_string());
        let (calls, started, release) = (calls.clone(), started.clone(), release.clone());
        move |path| {
            let (discovery, jwks) = (discovery(&issuer), jwks.clone());
            let (calls, started, release) = (calls.clone(), started.clone(), release.clone());
            async move {
                if path != "/auth/v1/oidc/certs" {
                    return ("200 OK", discovery);
                }
                if calls.fetch_add(1, Ordering::SeqCst) == 1 {
                    started.notify_one();
                    release.notified().await;
                }
                ("200 OK", jwks)
            }
        }
    });
    let state = state(&issuer)?;
    let provider = state.default_provider();
    let key = async |kid: &str| {
        let doc = discover_oidc_provider(&state, provider).await?;
        get_oidc_decoding_key(&state, provider, &doc.jwks_uri, kid, Algorithm::ES256).await
    };

    key("cached").await?;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // After the cooldown, an unknown key makes the server ask again.
    age_refreshes(provider, JWKS_REFRESH_COOLDOWN).await;

    let read_known = async {
        timeout(StdDuration::from_secs(5), started.notified())
            .await
            .context("the refresh did not start")?;
        for _ in 0..5 {
            timeout(StdDuration::from_millis(500), key("cached"))
                .await
                .context("a known key waited for the refresh")??;
        }
        anyhow::Ok(())
    };
    let (unknown, known) = timeout(StdDuration::from_secs(20), async {
        tokio::join!(key("unknown"), async {
            let known = read_known.await;
            release.notify_one();
            known
        })
    })
    .await
    .context("the refresh did not end")?;
    known?;
    assert!(unknown.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // The cooldown holds again.
    assert!(key("unknown").await.is_err());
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
        move |_| {
            let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
            let discovery = discovery(&issuer);
            async move {
                if first {
                    ("502 Bad Gateway", String::new())
                } else {
                    ("200 OK", discovery)
                }
            }
        }
    });
    let state = state(&issuer)?;

    assert!(state.authorization_server_issuer().await.is_err());
    // Requests that anyone can send must not reach the provider each time.
    assert!(state.authorization_server_issuer().await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    age_refreshes(state.default_provider(), DISCOVERY_FIRST_RETRY).await;
    assert_eq!(state.authorization_server_issuer().await?, Some(issuer));
    Ok(())
}
