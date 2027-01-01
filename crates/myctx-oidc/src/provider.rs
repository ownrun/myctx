//! What the provider says about itself: its addresses and the keys that check its signatures.

use std::collections::HashSet;
use std::time::{Duration as StdDuration, Instant};

use anyhow::{Context as _, Result};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey};
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock};
use url::Url;

use crate::jwk::{alg_name, find_matching_jwk_for_algorithm, jwk_supported_signature_alg};
use crate::options::ClientOptions;
use crate::request::{build_request, read_bounded_json, validate_endpoint_url};
use crate::token::VerifyError;

const DISCOVERY_CACHE_TTL: StdDuration = StdDuration::from_secs(3600);
const DISCOVERY_REFRESH_COOLDOWN: StdDuration = StdDuration::from_secs(60);
/// Nobody can sign in before the first answer. The provider often starts together with myctx.
const DISCOVERY_FIRST_RETRY: StdDuration = StdDuration::from_secs(5);
const JWKS_CACHE_TTL: StdDuration = StdDuration::from_secs(600);
const JWKS_REFRESH_COOLDOWN: StdDuration = StdDuration::from_secs(60);

/// Validated OIDC Discovery metadata (`/.well-known/openid-configuration`).
#[derive(Debug, Clone, Deserialize)]
pub struct Discovery {
    /// As the provider writes it, perhaps with a slash at the end.
    pub issuer: String,
    pub(crate) authorization_endpoint: String,
    pub(crate) token_endpoint: String,
    pub(crate) jwks_uri: String,
    #[serde(default)]
    pub(crate) end_session_endpoint: Option<String>,
    #[serde(default)]
    pub(crate) introspection_endpoint: Option<String>,
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: Option<bool>,
}

/// What [`probe`] found.
#[derive(Debug, Clone)]
pub struct ProbeSummary {
    pub issuer: String,
    pub total_keys: usize,
    pub supported_sig_keys: usize,
    pub algorithms: Vec<String>,
}

#[derive(Debug, Default)]
struct DiscoveryCache {
    doc: Option<Discovery>,
    fetched_at: Option<Instant>,
    last_refresh_attempt: Option<Instant>,
}

#[derive(Debug, Default)]
struct JwksCache {
    jwks: Option<JwkSet>,
    fetched_at: Option<Instant>,
    last_refresh_attempt: Option<Instant>,
}

/// One provider, with what it said about itself and its keys.
pub struct Provider {
    http_client: reqwest::Client,
    options: ClientOptions,
    discovery: RwLock<DiscoveryCache>,
    discovery_refresh_lock: Mutex<()>,
    jwks: RwLock<JwksCache>,
    jwks_refresh_lock: Mutex<()>,
}

impl Provider {
    pub fn new(options: ClientOptions) -> Result<Self> {
        Ok(Self {
            http_client: http_client()?,
            options,
            discovery: RwLock::new(DiscoveryCache::default()),
            discovery_refresh_lock: Mutex::new(()),
            jwks: RwLock::new(JwksCache::default()),
            jwks_refresh_lock: Mutex::new(()),
        })
    }

    pub fn options(&self) -> &ClientOptions {
        &self.options
    }

    pub(crate) fn http_client(&self) -> &reqwest::Client {
        &self.http_client
    }

    pub async fn discover(&self) -> Result<Discovery> {
        {
            let cache = self.discovery.read().await;
            if let (Some(doc), Some(fetched_at)) = (&cache.doc, cache.fetched_at)
                && fetched_at.elapsed() < DISCOVERY_CACHE_TTL
            {
                return Ok(doc.clone());
            }
        }

        let _refresh_guard = self.discovery_refresh_lock.lock().await;
        {
            let cache = self.discovery.read().await;
            if let (Some(doc), Some(fetched_at)) = (&cache.doc, cache.fetched_at)
                && fetched_at.elapsed() < DISCOVERY_CACHE_TTL
            {
                return Ok(doc.clone());
            }
            let wait = if cache.doc.is_some() {
                DISCOVERY_REFRESH_COOLDOWN
            } else {
                DISCOVERY_FIRST_RETRY
            };
            if let Some(last_attempt) = cache.last_refresh_attempt
                && last_attempt.elapsed() < wait
            {
                // Bound retries from public metadata requests even on a cold cache.
                return cache.doc.clone().context("OIDC discovery retry pending");
            }
        }

        // Record cooldown timestamp without holding the RwLock write guard across network I/O.
        {
            let mut cache = self.discovery.write().await;
            cache.last_refresh_attempt = Some(Instant::now());
        }

        let fetched = fetch_discovery(&self.http_client, &self.options)
            .await
            .inspect_err(|err| {
                tracing::warn!(
                    provider_id = %self.options.id,
                    error = %format!("{err:#}"),
                    "OIDC discovery failed"
                );
            })?;
        {
            let mut cache = self.discovery.write().await;
            cache.doc = Some(fetched.clone());
            cache.fetched_at = Some(Instant::now());
        }
        Ok(fetched)
    }

    pub(crate) async fn decoding_key(
        &self,
        jwks_uri: &str,
        kid: &str,
        header_alg: Algorithm,
    ) -> Result<DecodingKey, VerifyError> {
        {
            let cache = self.jwks.read().await;
            if let (Some(jwks), Some(fetched_at)) = (&cache.jwks, cache.fetched_at)
                && fetched_at.elapsed() < JWKS_CACHE_TTL
                && let Some(res) = find_matching_jwk_for_algorithm(jwks, kid, header_alg)
            {
                return res.map_err(VerifyError::Invalid);
            }
        }

        let _refresh_guard = self.jwks_refresh_lock.lock().await;
        {
            let cache = self.jwks.read().await;
            if let (Some(jwks), Some(fetched_at)) = (&cache.jwks, cache.fetched_at)
                && fetched_at.elapsed() < JWKS_CACHE_TTL
            {
                if let Some(res) = find_matching_jwk_for_algorithm(jwks, kid, header_alg) {
                    return res.map_err(VerifyError::Invalid);
                }
                if let Some(last_attempt) = cache.last_refresh_attempt
                    && last_attempt.elapsed() < JWKS_REFRESH_COOLDOWN
                {
                    let err = anyhow::anyhow!("unknown OIDC JWK kid (refresh on cooldown)");
                    // Without an answer to the last question, the key may be a new one.
                    return Err(if fetched_at < last_attempt {
                        VerifyError::Unavailable(err)
                    } else {
                        VerifyError::Invalid(err)
                    });
                }
            }
        }

        // Record cooldown timestamp without holding the RwLock write guard across network I/O.
        {
            let mut cache = self.jwks.write().await;
            cache.last_refresh_attempt = Some(Instant::now());
        }

        let resp = build_request(
            &self.http_client,
            &self.options,
            reqwest::Method::GET,
            jwks_uri,
        )
        .map_err(VerifyError::Unavailable)?
        .send()
        .await
        .context("failed to fetch OIDC JWKS")
        .map_err(VerifyError::Unavailable)?;

        let jwks: JwkSet = read_bounded_json(resp, "OIDC JWKS")
            .await
            .map_err(VerifyError::Unavailable)?;
        let lookup = find_matching_jwk_for_algorithm(&jwks, kid, header_alg);
        {
            let mut cache = self.jwks.write().await;
            cache.jwks = Some(jwks);
            cache.fetched_at = Some(Instant::now());
        }

        lookup
            .context("kid not found in refreshed OIDC JWKS")
            .flatten()
            .map_err(VerifyError::Invalid)
    }
}

fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(StdDuration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("failed to build reqwest client for OIDC")
}

async fn fetch_discovery(client: &reqwest::Client, provider: &ClientOptions) -> Result<Discovery> {
    let discovery_url = format!(
        "{}/.well-known/openid-configuration",
        provider.issuer.as_str()
    );
    let resp = build_request(client, provider, reqwest::Method::GET, &discovery_url)?
        .send()
        .await
        .context("failed to reach OIDC discovery endpoint")?;
    let doc: Discovery = read_bounded_json(resp, "OIDC discovery document").await?;

    let expected_issuer = provider.issuer.as_str();
    let discovered_issuer = doc.issuer.strip_suffix('/').unwrap_or(&doc.issuer);
    if discovered_issuer != expected_issuer {
        anyhow::bail!(
            "OIDC discovery issuer mismatch: expected {expected_issuer:?}, got {discovered_issuer:?}"
        );
    }

    let issuer_url = Url::parse(expected_issuer).context("invalid provider issuer URL")?;
    let allow_internal = provider.internal_url.is_some();
    let _ = validate_endpoint_url(
        &doc.authorization_endpoint,
        "OIDC authorization_endpoint",
        &issuer_url,
        false,
    )?;
    let _ = validate_endpoint_url(
        &doc.token_endpoint,
        "OIDC token_endpoint",
        &issuer_url,
        allow_internal,
    )?;
    let _ = validate_endpoint_url(&doc.jwks_uri, "OIDC jwks_uri", &issuer_url, allow_internal)?;
    if let Some(ref end_session) = doc.end_session_endpoint {
        let _ =
            validate_endpoint_url(end_session, "OIDC end_session_endpoint", &issuer_url, false)?;
    }
    if let Some(ref introspect_ep) = doc.introspection_endpoint {
        let _ = validate_endpoint_url(
            introspect_ep,
            "OIDC introspection_endpoint",
            &issuer_url,
            allow_internal,
        )?;
    }

    Ok(doc)
}

/// Standalone OIDC Discovery & JWKS reachability probe for one provider.
pub async fn probe(provider: &ClientOptions) -> Result<ProbeSummary> {
    let client = http_client()?;

    let doc = fetch_discovery(&client, provider).await?;
    let resp = build_request(&client, provider, reqwest::Method::GET, &doc.jwks_uri)?
        .send()
        .await
        .context("failed to reach OIDC JWKS endpoint")?;

    let jwks: JwkSet = read_bounded_json(resp, "OIDC JWKS").await?;
    let supported: Vec<_> = jwks
        .keys
        .iter()
        .filter_map(jwk_supported_signature_alg)
        .map(alg_name)
        .collect();
    let supported_sig_keys = supported.len();
    let mut seen = HashSet::new();
    let algorithms: Vec<_> = supported
        .into_iter()
        .filter(|name| seen.insert(*name))
        .map(String::from)
        .collect();
    if supported_sig_keys == 0 {
        anyhow::bail!(
            "OIDC JWKS returned zero supported signature keys (expected EdDSA, ES256, or RS256 with use='sig' or omitted)"
        );
    }

    Ok(ProbeSummary {
        issuer: doc.issuer.trim_end_matches('/').to_string(),
        total_keys: jwks.keys.len(),
        supported_sig_keys,
        algorithms,
    })
}

#[cfg(test)]
mod tests;
