use std::collections::HashSet;
use std::net::IpAddr;
use std::time::{Duration as StdDuration, Instant};

use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use jiff::{SignedDuration, Timestamp};
use jsonwebtoken::jwk::{
    AlgorithmParameters, EllipticCurve, Jwk, JwkSet, KeyAlgorithm, KeyOperations, PublicKeyUse,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use myctx_caller::{AuthUser, Caller, ErrorCode, ServiceError};
use myctx_outbound::is_non_public_ip;
use myctx_types::{
    AllowedEmailError, AuthScope, DisplayName, DisplayNameError, EffectiveScopes,
    InvalidScopeCombination, OidcEmail, OidcSubject, ProviderRegistrationMode, SERVER_ACTORS,
    Username, is_loopback_url,
};
use reqwest::header;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::sync::{Mutex, RwLock};
use url::{Host, Url};
use zeroize::Zeroizing;

use super::OAuthState;
use crate::audit::AuthAuditAction;
use crate::db::{IdentityLookupStatus, ProvisionOidcUserParams};
use crate::options::{ClientAuthMethod, ExternalAsOptions, ProviderOptions};

pub const BCL_EVENT_URI: &str = "http://schemas.openid.net/event/backchannel-logout";
pub const MAX_OIDC_RESPONSE_BYTES: usize = 256 * 1024;
pub const DISCOVERY_CACHE_TTL: StdDuration = StdDuration::from_secs(3600);
pub const DISCOVERY_REFRESH_COOLDOWN: StdDuration = StdDuration::from_secs(60);
/// Nobody can sign in before the first answer. The provider often starts together with myctx.
pub const DISCOVERY_FIRST_RETRY: StdDuration = StdDuration::from_secs(5);
pub const JWKS_CACHE_TTL: StdDuration = StdDuration::from_secs(600);
pub const JWKS_REFRESH_COOLDOWN: StdDuration = StdDuration::from_secs(60);
pub const JWT_CLOCK_SKEW: StdDuration = StdDuration::from_secs(30);
/// Maximum allowed age of a Back-Channel Logout token's `iat` claim (OIDC BCL 1.0 Sec 2.4/2.6).
/// Kept well within `BCL_JTI_RETENTION` (24h) so tokens without `exp` cannot replay after JTI pruning.
pub const BCL_TOKEN_MAX_AGE: StdDuration = StdDuration::from_secs(300);

/// Validated OIDC Discovery metadata (`/.well-known/openid-configuration`).
#[derive(Debug, Clone, Deserialize)]
pub struct OidcDiscoveryDoc {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
    #[serde(default)]
    pub introspection_endpoint: Option<String>,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: Option<bool>,
}

/// Summary returned by `probe_oidc_discovery_and_jwks` for `myctx doctor`.
#[derive(Debug, Clone)]
pub struct OidcProbeSummary {
    pub issuer: String,
    pub total_keys: usize,
    pub supported_sig_keys: usize,
    pub algorithms: Vec<String>,
}

#[derive(Debug, Default)]
pub struct DiscoveryCache {
    pub doc: Option<OidcDiscoveryDoc>,
    pub fetched_at: Option<Instant>,
    pub last_refresh_attempt: Option<Instant>,
}

#[derive(Debug, Default)]
pub struct JwksCache {
    pub jwks: Option<JwkSet>,
    pub fetched_at: Option<Instant>,
    pub last_refresh_attempt: Option<Instant>,
}

pub struct OidcProviderRuntime {
    pub options: ProviderOptions,
    pub discovery: RwLock<DiscoveryCache>,
    pub discovery_refresh_lock: Mutex<()>,
    pub jwks: RwLock<JwksCache>,
    pub jwks_refresh_lock: Mutex<()>,
}

#[derive(Debug, thiserror::Error)]
pub enum AccessTokenVerifyError {
    #[error("Invalid access token")]
    InvalidToken(#[source] anyhow::Error),
    #[error("Access denied")]
    AccessDenied {
        description: String,
        #[source]
        detail: anyhow::Error,
    },
    #[error("Insufficient scope")]
    InsufficientScope {
        required_scopes: String,
        #[source]
        detail: anyhow::Error,
    },
}

#[derive(Debug, Deserialize)]
struct IntrospectionResponse {
    active: bool,
}

#[derive(Debug, Deserialize)]
struct ExternalAccessTokenClaims {
    exp: i64,
    sub: String,
    aud: AudClaim,
    iat: i64,
    #[serde(default)]
    jti: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    scp: Option<Vec<String>>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    nonce: Option<serde_json::Value>,
    #[serde(default)]
    events: Option<serde_json::Value>,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<serde_json::Value>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}

/// Only a boolean true from the provider establishes a verified address.
pub fn verified_email(
    email: Option<&str>,
    verified: Option<&serde_json::Value>,
) -> Result<Option<OidcEmail>, AllowedEmailError> {
    if verified.and_then(serde_json::Value::as_bool) != Some(true) {
        return Ok(None);
    }
    email.map(OidcEmail::try_new).transpose()
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum AudClaim {
    Single(String),
    Multiple(Vec<String>),
}

impl AudClaim {
    pub fn len(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Multiple(list) => list.len(),
        }
    }

    pub fn contains(&self, target: &str) -> bool {
        match self {
            Self::Single(s) => s == target,
            Self::Multiple(list) => list.iter().any(|s| s == target),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct OidcIdTokenClaims {
    pub sub: String,
    pub nonce: Option<String>,
    #[serde(default)]
    pub auth_time: Option<i64>,
    #[serde(default)]
    pub sid: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: Option<serde_json::Value>,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    pub aud: AudClaim,
    pub azp: Option<String>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
pub struct BackchannelLogoutClaims {
    pub jti: String,
    pub iat: i64,
    #[serde(default)]
    pub sub: Option<String>,
    #[serde(default)]
    pub sid: Option<String>,
    #[serde(default)]
    pub exp: Option<i64>,
    #[serde(default)]
    pub nonce: Option<serde_json::Value>,
    pub aud: AudClaim,
    pub events: serde_json::Value,
}

#[derive(Debug, Deserialize)]
pub struct OidcTokenResponse {
    pub id_token: Option<String>,
}

impl OAuthState {
    /// Verify an external-AS Bearer JWT on `/mcp` and resolve an enabled `AuthUser`.
    pub async fn verify_access_token(&self, token: &str) -> Result<AuthUser> {
        verify_access_token_detailed(self, token)
            .await
            .map_err(|err| match err {
                AccessTokenVerifyError::InvalidToken(e)
                | AccessTokenVerifyError::AccessDenied { detail: e, .. }
                | AccessTokenVerifyError::InsufficientScope { detail: e, .. } => e,
            })
    }

    pub async fn discover_oidc(&self) -> Result<OidcDiscoveryDoc> {
        let provider = self.default_provider();
        discover_oidc_provider(self, provider).await
    }

    pub async fn discover_all_oidc_providers(
        &self,
    ) -> Vec<(String, String, Result<OidcDiscoveryDoc>)> {
        let mut out = Vec::with_capacity(self.providers.len());
        for provider in &self.providers {
            let res = discover_oidc_provider(self, provider).await;
            out.push((
                provider.options.id.as_str().to_string(),
                provider.options.issuer.as_str().to_string(),
                res,
            ));
        }
        out
    }
}

pub async fn verify_access_token_detailed(
    state: &OAuthState,
    token: &str,
) -> std::result::Result<AuthUser, AccessTokenVerifyError> {
    let ext = &state.external_as;
    let provider = state
        .resolve_provider(ext.provider_id.as_str())
        .ok_or_else(|| {
            AccessTokenVerifyError::InvalidToken(anyhow::anyhow!(
                "configured external_as provider {:?} not found",
                ext.provider_id
            ))
        })?;

    let header = decode_header(token)
        .context("malformed external AS JWT header")
        .map_err(AccessTokenVerifyError::InvalidToken)?;
    if !is_allowed_oidc_alg(header.alg) {
        return Err(AccessTokenVerifyError::InvalidToken(anyhow::anyhow!(
            "external AS access token used unsupported alg {:?} (allowed: EdDSA, ES256, RS256)",
            header.alg
        )));
    }
    if let Some(ref typ) = header.typ
        && !is_allowed_external_access_token_typ(typ)
    {
        return Err(AccessTokenVerifyError::InvalidToken(anyhow::anyhow!(
            "external AS access token used unsupported header typ {typ:?}"
        )));
    }
    let kid = header
        .kid
        .as_deref()
        .filter(|k| !k.is_empty())
        .ok_or_else(|| {
            AccessTokenVerifyError::InvalidToken(anyhow::anyhow!(
                "external AS access token missing kid header"
            ))
        })?
        .to_string();

    let doc = discover_oidc_provider(state, provider)
        .await
        .map_err(AccessTokenVerifyError::InvalidToken)?;
    let decoding_key = get_oidc_decoding_key(state, provider, &doc.jwks_uri, &kid, header.alg)
        .await
        .map_err(AccessTokenVerifyError::InvalidToken)?;

    let issuer_no_slash = provider.options.issuer.as_str();
    let issuer_with_slash = format!("{issuer_no_slash}/");
    let mcp_resource = &state.mcp_resource;

    let mut validation = Validation::new(header.alg);
    validation.leeway = JWT_CLOCK_SKEW.as_secs();
    validation.validate_nbf = true;
    validation.set_issuer(&[issuer_no_slash, issuer_with_slash.as_str()]);
    validation.set_audience(&[mcp_resource.as_str()]);
    validation.set_required_spec_claims(&["exp", "iat", "iss", "sub", "aud"]);

    let data = decode::<ExternalAccessTokenClaims>(token, &decoding_key, &validation)
        .context("invalid or expired external AS JWT")
        .map_err(AccessTokenVerifyError::InvalidToken)?;
    let claims = data.claims;

    let sub = OidcSubject::try_new(claims.sub)
        .context("invalid external AS access token sub")
        .map_err(AccessTokenVerifyError::InvalidToken)?;
    let sub = sub.as_str();
    if !claims.aud.contains(mcp_resource) {
        return Err(AccessTokenVerifyError::InvalidToken(anyhow::anyhow!(
            "external AS access token aud does not contain {mcp_resource}"
        )));
    }
    if claims.nonce.is_some() {
        return Err(AccessTokenVerifyError::InvalidToken(anyhow::anyhow!(
            "external AS JWT with nonce claim is not a valid access token"
        )));
    }
    if claims.events.is_some() {
        return Err(AccessTokenVerifyError::InvalidToken(anyhow::anyhow!(
            "external AS JWT with events claim is not a valid access token"
        )));
    }
    if let Some(ref claim_typ) = claims.typ
        && !claim_typ.eq_ignore_ascii_case("bearer")
        && !claim_typ.eq_ignore_ascii_case("access")
        && !claim_typ.eq_ignore_ascii_case("at+jwt")
    {
        return Err(AccessTokenVerifyError::InvalidToken(anyhow::anyhow!(
            "external AS JWT has non-access-token typ claim {claim_typ:?}"
        )));
    }

    // Optional RFC 7662 token introspection for real-time revocation checks.
    if ext.introspect {
        verify_token_introspection(state, provider, &doc, ext, token)
            .await
            .map_err(AccessTokenVerifyError::InvalidToken)?;
    }

    let token_scope = extract_external_token_scope(claims.scope.as_deref(), claims.scp.as_deref());
    let token_effective_scopes = match EffectiveScopes::from_external_scope_str(&token_scope) {
        Ok(s) => s,
        Err(InvalidScopeCombination::InternalScopeForbidden) => {
            return Err(AccessTokenVerifyError::AccessDenied {
                description: "Token contains forbidden internal scope.".to_string(),
                detail: anyhow::anyhow!("external AS access token attempted console:full scope"),
            });
        }
        Err(InvalidScopeCombination::WriteRequiresRead {
            write_scope,
            read_scope,
        }) => {
            return Err(AccessTokenVerifyError::AccessDenied {
                description: format!("Scope {write_scope} requires {read_scope}."),
                detail: anyhow::anyhow!("external AS access token had invalid write-only scope"),
            });
        }
    };
    // It asked for mail and Paperless only. `default_scopes` would give it more than that.
    if token_effective_scopes.is_empty()
        && token_scope
            .split_ascii_whitespace()
            .any(AuthScope::is_old_plugin_scope)
    {
        return Err(AccessTokenVerifyError::InsufficientScope {
            required_scopes: ext.required_scopes.join(" "),
            detail: anyhow::anyhow!(
                "external AS access token has only the old scopes sources:read and sources:write"
            ),
        });
    }
    // When configured for stock OIDC IdPs without custom MCP scopes, fall back to
    // `default_scopes` ONLY if the token carries no explicit canonical myctx scopes
    // (never escalate an explicitly restricted client token).
    let effective_scopes = if token_effective_scopes.is_empty() && !ext.default_scopes.is_empty() {
        ext.default_scopes.clone()
    } else {
        token_effective_scopes
    };

    let group_gate_required = provider.options.registration == ProviderRegistrationMode::Group;
    let groups_ok = if group_gate_required {
        let token_groups =
            extract_groups_from_claims(&claims.extra, &provider.options.groups_claim);
        provider.options.matches_allowed_groups(&token_groups)
    } else {
        true
    };

    let identity = match state
        .repo
        .lookup_identity_status(issuer_no_slash, sub)
        .await
        .map_err(AccessTokenVerifyError::InvalidToken)?
    {
        IdentityLookupStatus::Enabled(identity) => {
            if let Some(cutoff) = identity.effective_tokens_valid_after()
                && claims.iat < cutoff.as_second()
            {
                return Err(AccessTokenVerifyError::InvalidToken(anyhow::anyhow!(
                    "external AS access token invalidated by tokens_valid_after"
                )));
            }
            if !groups_ok {
                return Err(AccessTokenVerifyError::AccessDenied {
                    description: "Token does not satisfy required group membership.".to_string(),
                    detail: anyhow::anyhow!(
                        "external AS access token failed live group gate on claim {:?}",
                        provider.options.groups_claim
                    ),
                });
            }
            check_required_external_scopes(ext, &token_scope, &effective_scopes)?;
            *identity
        }
        IdentityLookupStatus::Disabled => {
            return Err(AccessTokenVerifyError::AccessDenied {
                description: "User account is disabled.".to_string(),
                detail: anyhow::anyhow!("external AS subject user is disabled in mcp.users_ro"),
            });
        }
        IdentityLookupStatus::NotFound => {
            if !provider.options.registration.allows_jit_provisioning() {
                return Err(AccessTokenVerifyError::AccessDenied {
                    description: "Account is not registered on this server.".to_string(),
                    detail: anyhow::anyhow!(
                        "external AS subject is not linked in mcp.user_identities (registration = invite_only)"
                    ),
                });
            }
            if !groups_ok {
                return Err(AccessTokenVerifyError::AccessDenied {
                    description: "Token does not satisfy required group membership.".to_string(),
                    detail: anyhow::anyhow!(
                        "external AS access token failed live group gate on claim {:?}",
                        provider.options.groups_claim
                    ),
                });
            }
            check_required_external_scopes(ext, &token_scope, &effective_scopes)?;

            let email = verified_email(claims.email.as_deref(), claims.email_verified.as_ref())
                .map_err(|err| AccessTokenVerifyError::InvalidToken(err.into()))?;
            let email = email.as_ref().map(OidcEmail::as_str);
            let (preferred, display) = derive_jit_username_and_display(
                issuer_no_slash,
                sub,
                claims.preferred_username.as_deref(),
                email,
                claims.name.as_deref(),
            )
            .map_err(|err| AccessTokenVerifyError::InvalidToken(err.into()))?;
            let params = ProvisionOidcUserParams {
                issuer: issuer_no_slash,
                subject: sub,
                preferred_username: &preferred,
                display_name: &display,
                email: email.unwrap_or_default(),
                email_verified: email.is_some(),
                starter_circles: &[],
            };
            let provisioned = match state.repo.provision_oidc_user(&params).await {
                Ok(p) => p,
                Err(ServiceError::Tool {
                    code: ErrorCode::UserDisabled,
                    ..
                }) => {
                    return Err(AccessTokenVerifyError::AccessDenied {
                        description: "User account is disabled.".to_string(),
                        detail: anyhow::anyhow!("external AS subject user is disabled"),
                    });
                }
                Err(ServiceError::Tool {
                    code: ErrorCode::VerifiedEmailExists,
                    message,
                    ..
                }) => {
                    return Err(AccessTokenVerifyError::AccessDenied {
                        description: message,
                        detail: anyhow::anyhow!(
                            "external AS JIT blocked by atomic verified-email duplicate guard"
                        ),
                    });
                }
                Err(err) => {
                    return Err(AccessTokenVerifyError::InvalidToken(anyhow::anyhow!(
                        "failed JIT auto-provisioning external AS user: {err}"
                    )));
                }
            };
            if let Some(cutoff) = provisioned.identity.effective_tokens_valid_after()
                && claims.iat < cutoff.as_second()
            {
                return Err(AccessTokenVerifyError::InvalidToken(anyhow::anyhow!(
                    "external AS access token invalidated by tokens_valid_after"
                )));
            }
            if provisioned.created {
                state
                    .repo
                    .record_auth_audit(
                        Some(provisioned.identity.user.user_id),
                        AuthAuditAction::UserProvisioned,
                        "mcp-jit",
                        Some(provider.options.id.as_str()),
                        None,
                        serde_json::json!({ "via": "mcp" }),
                    )
                    .await;
            }
            provisioned.identity
        }
    };

    let client_id = claims
        .client_id
        .as_deref()
        .or(claims.azp.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("external-as")
        .to_string();
    let actor = derive_external_as_actor(&client_id);
    // Never use the self-reported MCP name for access. Ambiguous registrations
    // share a ceiling for this sign-in, but never a persistent secret grant.
    let token_expiry = Timestamp::from_second(claims.exp)
        .context("access token exp out of supported timestamp range")
        .map_err(AccessTokenVerifyError::InvalidToken)?;
    let registered = !claims
        .client_id
        .as_deref()
        .is_some_and(|id| id != client_id)
        && !claims.azp.as_deref().is_some_and(|id| id != client_id)
        && !client_id.chars().any(char::is_control)
        && (1..=253402300799).contains(&token_expiry.as_second());
    #[derive(serde::Serialize)]
    struct SecretClientBinding<'a> {
        #[serde(flatten)]
        client: &'a myctx_types::AgentClientIdentity,
        binding: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        connection_until: Option<i64>,
    }

    let verified = myctx_types::AgentClientIdentity {
        issuer: identity.issuer.clone(),
        subject: identity.subject.clone(),
        client_id: if registered {
            client_id.clone()
        } else {
            "external-as".to_string()
        },
    };
    let effective_scopes = state
        .repo
        .observe_agent(
            identity.user.user_id,
            effective_scopes,
            verified.clone(),
            token_expiry,
        )
        .await
        .map_err(AccessTokenVerifyError::InvalidToken)?;
    // Pending requests, retries and one-time grants always require this exact token.
    // Never turn an approval service outage into a bearer authentication
    // failure. Load the current deployment key, including after a restore.
    let binding = if effective_scopes.can_ask() {
        match state.repo.approval_binding_key().await {
            Ok(key) => Hmac::<Sha256>::new_from_slice(&key).ok().map(|mut mac| {
                mac.update(token.as_bytes());
                hex::encode(mac.finalize().into_bytes())
            }),
            Err(_) => {
                tracing::warn!("secret approval binding key unavailable");
                None
            }
        }
    } else {
        None
    };
    let secret_client = binding
        .and_then(|binding| {
            serde_json::to_string(&SecretClientBinding {
                client: &verified,
                binding,
                connection_until: (1..=253402300799)
                    .contains(&claims.exp)
                    .then_some(claims.exp),
            })
            .ok()
        })
        .map(SecretString::from);

    #[expect(clippy::disallowed_methods, reason = "a signed-in assistant")]
    let caller = Caller::new(identity.user.user_id, effective_scopes, actor)
        .with_credential_id(claims.jti.filter(|s| !s.trim().is_empty()))
        .with_secret_client(secret_client);
    Ok(AuthUser {
        caller,
        db_role: identity.user.username,
    })
}

async fn verify_token_introspection(
    state: &OAuthState,
    provider: &OidcProviderRuntime,
    doc: &OidcDiscoveryDoc,
    ext: &ExternalAsOptions,
    token: &str,
) -> Result<()> {
    let client_id = ext
        .introspection_client_id
        .as_deref()
        .context("missing introspection_client_id")?;
    let secret = ext
        .introspection_client_secret
        .as_ref()
        .context("missing introspection client secret")?;

    let enc_id: String = url::form_urlencoded::byte_serialize(client_id.as_bytes()).collect();
    let enc_secret: Zeroizing<String> = Zeroizing::new(
        url::form_urlencoded::byte_serialize(secret.expose_secret().as_bytes()).collect(),
    );
    let raw_creds = Zeroizing::new(format!("{enc_id}:{}", enc_secret.as_str()));
    let auth_hdr = Zeroizing::new(format!("Basic {}", STANDARD.encode(raw_creds.as_bytes())));
    let body = {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("token", token);
        form.append_pair("token_type_hint", "access_token");
        Zeroizing::new(form.finish())
    };

    let resp = build_introspection_request(
        &state.http_client,
        &provider.options,
        ext,
        doc.introspection_endpoint.as_deref(),
    )?
    .header(header::AUTHORIZATION, auth_hdr.as_str())
    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
    .body(body.as_bytes().to_vec())
    .send()
    .await
    .context("failed contacting RFC 7662 introspection endpoint")?;

    let parsed: IntrospectionResponse =
        read_bounded_json(resp, "RFC 7662 introspection response").await?;
    if !parsed.active {
        anyhow::bail!("RFC 7662 token introspection reported active=false");
    }
    Ok(())
}

pub async fn discover_oidc_provider(
    state: &OAuthState,
    provider: &OidcProviderRuntime,
) -> Result<OidcDiscoveryDoc> {
    {
        let cache = provider.discovery.read().await;
        if let (Some(doc), Some(fetched_at)) = (&cache.doc, cache.fetched_at)
            && fetched_at.elapsed() < DISCOVERY_CACHE_TTL
        {
            return Ok(doc.clone());
        }
    }

    let _refresh_guard = provider.discovery_refresh_lock.lock().await;
    {
        let cache = provider.discovery.read().await;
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
        let mut cache = provider.discovery.write().await;
        cache.last_refresh_attempt = Some(Instant::now());
    }

    let fetched = fetch_oidc_discovery(&state.http_client, &provider.options)
        .await
        .inspect_err(|err| {
            tracing::warn!(
                provider_id = %provider.options.id,
                error = %format!("{err:#}"),
                "OIDC discovery failed"
            );
        })?;
    {
        let mut cache = provider.discovery.write().await;
        cache.doc = Some(fetched.clone());
        cache.fetched_at = Some(Instant::now());
    }
    Ok(fetched)
}

pub async fn get_oidc_decoding_key(
    state: &OAuthState,
    provider: &OidcProviderRuntime,
    jwks_uri: &str,
    kid: &str,
    header_alg: Algorithm,
) -> Result<DecodingKey> {
    {
        let cache = provider.jwks.read().await;
        if let (Some(jwks), Some(fetched_at)) = (&cache.jwks, cache.fetched_at)
            && fetched_at.elapsed() < JWKS_CACHE_TTL
            && let Some(res) = find_matching_jwk_for_algorithm(jwks, kid, header_alg)
        {
            return res;
        }
    }

    let _refresh_guard = provider.jwks_refresh_lock.lock().await;
    {
        let cache = provider.jwks.read().await;
        if let (Some(jwks), Some(fetched_at)) = (&cache.jwks, cache.fetched_at)
            && fetched_at.elapsed() < JWKS_CACHE_TTL
        {
            if let Some(res) = find_matching_jwk_for_algorithm(jwks, kid, header_alg) {
                return res;
            }
            if let Some(last_attempt) = cache.last_refresh_attempt
                && last_attempt.elapsed() < JWKS_REFRESH_COOLDOWN
            {
                return Err(anyhow::anyhow!(
                    "unknown OIDC JWK kid (refresh on cooldown)"
                ));
            }
        }
    }

    // Record cooldown timestamp without holding the RwLock write guard across network I/O.
    {
        let mut cache = provider.jwks.write().await;
        cache.last_refresh_attempt = Some(Instant::now());
    }

    let resp = build_oidc_request(
        &state.http_client,
        &provider.options,
        reqwest::Method::GET,
        jwks_uri,
    )?
    .send()
    .await
    .context("failed to fetch OIDC JWKS")?;

    let jwks: JwkSet = read_bounded_json(resp, "OIDC JWKS").await?;
    let lookup = find_matching_jwk_for_algorithm(&jwks, kid, header_alg);
    {
        let mut cache = provider.jwks.write().await;
        cache.jwks = Some(jwks);
        cache.fetched_at = Some(Instant::now());
    }

    lookup.ok_or_else(|| anyhow::anyhow!("kid not found in refreshed OIDC JWKS"))?
}

pub async fn verify_oidc_id_token(
    state: &OAuthState,
    provider: &OidcProviderRuntime,
    jwks_uri: &str,
    id_token: &str,
    expected_nonce: &str,
) -> Result<(OidcIdTokenClaims, String)> {
    let header = decode_header(id_token).context("malformed OIDC id_token header")?;
    if !is_allowed_oidc_alg(header.alg) {
        return Err(anyhow::anyhow!(
            "OIDC id_token used unsupported alg {:?} (allowed: EdDSA, ES256, RS256)",
            header.alg
        ));
    }
    let kid = header
        .kid
        .as_deref()
        .filter(|k| !k.is_empty())
        .ok_or_else(|| anyhow::anyhow!("OIDC id_token missing kid header"))?
        .to_string();

    let decoding_key = get_oidc_decoding_key(state, provider, jwks_uri, &kid, header.alg).await?;

    let mut validation = Validation::new(header.alg);
    validation.leeway = JWT_CLOCK_SKEW.as_secs();
    validation.validate_nbf = true;
    let issuer_no_slash = provider.options.issuer.as_str();
    let issuer_with_slash = format!("{issuer_no_slash}/");
    validation.set_issuer(&[issuer_no_slash, issuer_with_slash.as_str()]);
    validation.set_audience(&[provider.options.client_id.as_str()]);
    validation.set_required_spec_claims(&["exp", "iat", "iss", "sub", "aud"]);

    let data = decode::<OidcIdTokenClaims>(id_token, &decoding_key, &validation)
        .context("invalid OIDC id_token")?;
    let claims = data.claims;

    let _ = OidcSubject::try_new(claims.sub.as_str()).context("invalid OIDC id_token sub")?;

    let client_id = provider.options.client_id.as_str();
    if !claims.aud.contains(client_id) {
        return Err(anyhow::anyhow!(
            "OIDC id_token aud does not contain client_id"
        ));
    }
    if claims.aud.len() > 1 {
        if claims.azp.as_deref() != Some(client_id) {
            return Err(anyhow::anyhow!(
                "OIDC id_token with multiple aud values missing matching azp claim"
            ));
        }
    } else if let Some(azp) = claims.azp.as_deref()
        && azp != client_id
    {
        return Err(anyhow::anyhow!(
            "OIDC id_token azp does not match client_id"
        ));
    }

    let nonce_ok = claims
        .nonce
        .as_deref()
        .map(|n| bool::from(n.as_bytes().ct_eq(expected_nonce.as_bytes())))
        .unwrap_or(false);
    if !nonce_ok {
        return Err(anyhow::anyhow!("OIDC id_token nonce mismatch"));
    }

    Ok((claims, kid))
}

pub async fn verify_backchannel_logout_token(
    state: &OAuthState,
    provider: &OidcProviderRuntime,
    jwks_uri: &str,
    logout_token: &str,
) -> Result<BackchannelLogoutClaims> {
    let header = decode_header(logout_token).context("malformed logout_token header")?;
    if !is_allowed_oidc_alg(header.alg) {
        return Err(anyhow::anyhow!(
            "logout_token used unsupported alg {:?}",
            header.alg
        ));
    }
    if let Some(ref typ) = header.typ
        && !typ.eq_ignore_ascii_case("logout+jwt")
        && !typ.eq_ignore_ascii_case("application/logout+jwt")
        && !typ.eq_ignore_ascii_case("jwt")
        && !typ.eq_ignore_ascii_case("application/jwt")
    {
        return Err(anyhow::anyhow!(
            "logout_token used unsupported header typ {typ:?}"
        ));
    }
    let kid = header
        .kid
        .as_deref()
        .filter(|k| !k.is_empty())
        .ok_or_else(|| anyhow::anyhow!("logout_token missing kid header"))?
        .to_string();

    let decoding_key = get_oidc_decoding_key(state, provider, jwks_uri, &kid, header.alg).await?;

    let mut validation = Validation::new(header.alg);
    validation.leeway = JWT_CLOCK_SKEW.as_secs();
    validation.validate_nbf = true;
    // OIDC Back-Channel Logout 1.0 Sec 2.4: `exp` MAY be present (validated if present) or omitted.
    validation.validate_exp = true;
    let issuer_no_slash = provider.options.issuer.as_str();
    let issuer_with_slash = format!("{issuer_no_slash}/");
    validation.set_issuer(&[issuer_no_slash, issuer_with_slash.as_str()]);
    validation.set_audience(&[provider.options.client_id.as_str()]);
    validation.set_required_spec_claims(&["iat", "iss", "aud"]);

    let data = decode::<BackchannelLogoutClaims>(logout_token, &decoding_key, &validation)
        .context("invalid OIDC logout_token")?;
    let claims = data.claims;

    validate_logout_token_iat(claims.iat, Timestamp::now())?;

    if claims.nonce.is_some() {
        return Err(anyhow::anyhow!(
            "OIDC logout_token MUST NOT contain nonce claim"
        ));
    }
    if claims.jti.trim().is_empty() {
        return Err(anyhow::anyhow!("OIDC logout_token missing jti claim"));
    }
    let has_bcl_event = claims
        .events
        .as_object()
        .and_then(|map| map.get(BCL_EVENT_URI))
        .is_some_and(|v| v.is_object());
    if !has_bcl_event {
        return Err(anyhow::anyhow!(
            "OIDC logout_token missing required backchannel-logout events entry"
        ));
    }
    if let Some(ref raw_sub) = claims.sub {
        let _ = OidcSubject::try_new(raw_sub.as_str()).context("invalid OIDC logout_token sub")?;
    }
    let has_sub = claims.sub.is_some();
    let has_sid = claims.sid.as_deref().is_some_and(|s| !s.trim().is_empty());
    if !has_sub && !has_sid {
        return Err(anyhow::anyhow!("OIDC logout_token must include sub or sid"));
    }
    if !claims.aud.contains(&provider.options.client_id) {
        return Err(anyhow::anyhow!(
            "OIDC logout_token aud does not contain client_id"
        ));
    }

    Ok(claims)
}

fn validate_logout_token_iat(iat_secs: i64, now: Timestamp) -> Result<()> {
    let iat = Timestamp::from_second(iat_secs)
        .context("OIDC logout_token iat out of supported timestamp range")?;
    let skew = SignedDuration::try_from(JWT_CLOCK_SKEW).unwrap_or(SignedDuration::ZERO);
    let max_age = SignedDuration::try_from(BCL_TOKEN_MAX_AGE.saturating_add(JWT_CLOCK_SKEW))
        .unwrap_or(SignedDuration::MAX);
    if now.duration_since(iat) > max_age {
        return Err(anyhow::anyhow!(
            "OIDC logout_token iat is older than allowed maximum age"
        ));
    }
    if iat.duration_since(now) > skew {
        return Err(anyhow::anyhow!(
            "OIDC logout_token iat is too far in the future"
        ));
    }
    Ok(())
}

fn check_required_external_scopes(
    ext: &ExternalAsOptions,
    token_scope: &str,
    effective_scopes: &EffectiveScopes,
) -> std::result::Result<(), AccessTokenVerifyError> {
    let missing: Vec<_> = ext
        .required_scopes
        .iter()
        .filter(|req| match AuthScope::parse_external(req) {
            Some(canonical) => !effective_scopes.has(canonical),
            None => !scope_contains(token_scope, req),
        })
        .map(|req| req.as_str())
        .collect();
    if !missing.is_empty() {
        return Err(AccessTokenVerifyError::InsufficientScope {
            required_scopes: ext.required_scopes.join(" "),
            detail: anyhow::anyhow!(
                "external AS access token missing required scope(s): {}",
                missing.join(" ")
            ),
        });
    }
    Ok(())
}

fn scope_contains(scope: &str, required: &str) -> bool {
    scope.split_ascii_whitespace().any(|s| s == required)
}

fn is_allowed_external_access_token_typ(typ: &str) -> bool {
    typ.eq_ignore_ascii_case("at+jwt")
        || typ.eq_ignore_ascii_case("application/at+jwt")
        || typ.eq_ignore_ascii_case("jwt")
        || typ.eq_ignore_ascii_case("application/jwt")
}

fn extract_external_token_scope(scope: Option<&str>, scp: Option<&[String]>) -> String {
    let mut seen = HashSet::new();
    scope
        .into_iter()
        .chain(scp.into_iter().flatten().map(String::as_str))
        .flat_map(str::split_ascii_whitespace)
        .filter(|tok| seen.insert(*tok))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn extract_groups_from_claims(
    extra: &serde_json::Map<String, serde_json::Value>,
    claim_path: &str,
) -> Vec<String> {
    let resolved = if let Some(direct) = extra.get(claim_path) {
        Some(direct)
    } else if claim_path.contains('.') {
        let mut segments = claim_path.split('.');
        let first = segments.next();
        segments.fold(first.and_then(|seg| extra.get(seg)), |cur, seg| {
            cur.and_then(|v| v.get(seg))
        })
    } else {
        None
    };

    let Some(serde_json::Value::Array(items)) = resolved else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Normalize whitespace and strip non-printing characters from an OIDC name claim.
fn clean_display_claim(raw: &str) -> Option<String> {
    let printable: String = raw
        .chars()
        .filter(|ch| ch.is_whitespace() || !ch.is_control())
        .collect();
    let out = printable.split_whitespace().collect::<Vec<_>>().join(" ");
    (!out.is_empty()).then_some(out)
}

pub fn derive_jit_username_and_display(
    issuer: &str,
    sub: &str,
    preferred_username: Option<&str>,
    email: Option<&str>,
    name: Option<&str>,
) -> Result<(String, String), DisplayNameError> {
    let fallback_sub_slug = || {
        let mut hasher = Sha256::new();
        hasher.update(issuer.as_bytes());
        hasher.update([0x1f]);
        hasher.update(sub.as_bytes());
        let digest = hasher.finalize();
        format!("u_{}", hex::encode(&digest[..6]))
    };
    let has_hint = [preferred_username, email, name]
        .into_iter()
        .flatten()
        .any(|s| !s.trim().is_empty());
    let preferred = if has_hint {
        let candidate = Username::derive_candidate(preferred_username, email, name);
        if candidate == "u_user" {
            fallback_sub_slug()
        } else {
            candidate
        }
    } else {
        fallback_sub_slug()
    };
    let fallback = preferred_username.or(email).unwrap_or(&preferred);
    let display = name
        .and_then(clean_display_claim)
        .or_else(|| clean_display_claim(fallback))
        .unwrap_or_default();
    let display = DisplayName::try_truncated(display)?;
    Ok((preferred, display.into_inner()))
}

fn derive_external_as_actor(client_id: &str) -> String {
    if let Ok(parsed) = Url::parse(client_id)
        && matches!(parsed.scheme(), "https" | "http")
        && let Some(host) = parsed.host_str()
    {
        return sanitize_actor(&format!("cimd-{host}"));
    }
    let actor = sanitize_actor(client_id);
    if SERVER_ACTORS.contains(&actor.as_str()) {
        return format!("mcp-{actor}");
    }
    actor
}

/// Sanitize an OAuth actor string to `[a-z0-9._-]`, max 48 chars, fallback `"mcp-remote"`.
fn sanitize_actor(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "mcp-remote".to_string()
    } else {
        cleaned
    }
}

fn is_allowed_oidc_alg(alg: Algorithm) -> bool {
    matches!(alg, Algorithm::EdDSA | Algorithm::ES256 | Algorithm::RS256)
}

fn oidc_alg_name(alg: Algorithm) -> &'static str {
    match alg {
        Algorithm::EdDSA => "EdDSA",
        Algorithm::ES256 => "ES256",
        Algorithm::RS256 => "RS256",
        _ => "unsupported",
    }
}

pub fn validate_jwk_for_algorithm(jwk: &Jwk, header_alg: Algorithm) -> Result<DecodingKey> {
    if !is_allowed_oidc_alg(header_alg) {
        anyhow::bail!("unsupported OIDC JWT algorithm {header_alg:?}");
    }
    if let Some(ref key_use) = jwk.common.public_key_use
        && *key_use != PublicKeyUse::Signature
    {
        anyhow::bail!("JWK has disallowed public_key_use {key_use:?} (expected 'sig' or omitted)");
    }
    if let Some(ref key_ops) = jwk.common.key_operations
        && !key_ops.contains(&KeyOperations::Verify)
    {
        anyhow::bail!("JWK key_operations does not include 'verify'");
    }
    if let Some(jwk_alg) = jwk.common.key_algorithm {
        let expected: KeyAlgorithm = header_alg.into();
        if jwk_alg != expected {
            anyhow::bail!("JWK alg {jwk_alg:?} does not match JWT header alg {header_alg:?}");
        }
    }
    match (header_alg, &jwk.algorithm) {
        (Algorithm::EdDSA, AlgorithmParameters::OctetKeyPair(okp))
            if okp.curve == EllipticCurve::Ed25519 => {}
        (Algorithm::ES256, AlgorithmParameters::EllipticCurve(ec))
            if ec.curve == EllipticCurve::P256 => {}
        (Algorithm::RS256, AlgorithmParameters::RSA(_)) => {}
        _ => {
            anyhow::bail!("JWK key parameters do not match JWT header alg {header_alg:?}");
        }
    }
    DecodingKey::from_jwk(jwk).context("invalid JWK key material")
}

pub fn find_matching_jwk_for_algorithm(
    jwks: &JwkSet,
    kid: &str,
    header_alg: Algorithm,
) -> Option<Result<DecodingKey>> {
    let mut last_err: Option<anyhow::Error> = None;
    let key = jwks
        .keys
        .iter()
        .filter(|k| k.common.key_id.as_deref() == Some(kid))
        .find_map(|jwk| {
            validate_jwk_for_algorithm(jwk, header_alg)
                .map_err(|err| last_err = Some(err))
                .ok()
        });
    key.map(Ok).or(last_err.map(Err))
}

fn jwk_supported_signature_alg(jwk: &Jwk) -> Option<Algorithm> {
    if let Some(ref key_use) = jwk.common.public_key_use
        && *key_use != PublicKeyUse::Signature
    {
        return None;
    }
    let candidate = match &jwk.algorithm {
        AlgorithmParameters::OctetKeyPair(okp) if okp.curve == EllipticCurve::Ed25519 => {
            Algorithm::EdDSA
        }
        AlgorithmParameters::EllipticCurve(ec) if ec.curve == EllipticCurve::P256 => {
            Algorithm::ES256
        }
        AlgorithmParameters::RSA(_) => Algorithm::RS256,
        _ => return None,
    };
    validate_jwk_for_algorithm(jwk, candidate).ok()?;
    Some(candidate)
}

fn is_link_local_or_unspecified_ip(url: &Url) -> bool {
    let ip = match url.host() {
        Some(Host::Ipv4(ip)) => IpAddr::V4(ip),
        Some(Host::Ipv6(ip)) => ip.to_canonical(),
        _ => return false,
    };
    ip.is_unspecified()
        || match ip {
            IpAddr::V4(ip) => ip.is_link_local(),
            IpAddr::V6(ip) => ip.is_unicast_link_local(),
        }
}

/// Other hostnames pass unresolved: the operator trusts the issuer, and self-hosted identity
/// providers often have a public name with a private address.
fn is_non_public_ip_or_localhost(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => is_non_public_ip(ip.into()),
        Some(Host::Ipv6(ip)) => is_non_public_ip(ip.into()),
        None => true,
    }
}

fn same_origin(a: &Url, b: &Url) -> bool {
    if a.scheme() != b.scheme() || a.port_or_known_default() != b.port_or_known_default() {
        return false;
    }
    match (a.host(), b.host()) {
        (Some(Host::Domain(da)), Some(Host::Domain(db))) => da.eq_ignore_ascii_case(db),
        (Some(Host::Ipv4(ia)), Some(Host::Ipv4(ib))) => ia == ib,
        (Some(Host::Ipv6(ia)), Some(Host::Ipv6(ib))) => ia == ib,
        _ => false,
    }
}

pub fn validate_oidc_endpoint_url(
    raw: &str,
    label: &str,
    issuer_url: &Url,
    allow_internal_rewrite: bool,
) -> Result<Url> {
    let parsed = Url::parse(raw).with_context(|| format!("invalid {label} URL: {raw}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!("{label} must not contain userinfo: {raw}");
    }
    if parsed.fragment().is_some() {
        anyhow::bail!("{label} must not contain a fragment: {raw}");
    }
    if parsed.host_str().is_none() {
        anyhow::bail!("{label} missing host: {raw}");
    }

    let issuer_is_loopback_http = issuer_url.scheme() == "http" && is_loopback_url(issuer_url);
    match parsed.scheme() {
        "https" => {}
        "http" if issuer_is_loopback_http && is_loopback_url(&parsed) => {}
        _ => {
            anyhow::bail!(
                "{label} must use https:// (loopback http:// is permitted only when provider issuer is loopback http://): {raw}"
            );
        }
    }

    if same_origin(&parsed, issuer_url) {
        if !allow_internal_rewrite && is_link_local_or_unspecified_ip(&parsed) {
            anyhow::bail!("{label} must not target link-local or unspecified IP addresses: {raw}");
        }
    } else if issuer_is_loopback_http && is_loopback_url(&parsed) {
        // Local loopback test IdP targeting another local loopback port.
    } else if is_non_public_ip_or_localhost(&parsed) {
        anyhow::bail!(
            "{label} on a non-issuer origin must not target loopback, private, or link-local addresses: {raw}"
        );
    }

    Ok(parsed)
}

fn rewrite_oidc_backend_url_for_provider(
    target_url: Url,
    provider: &ProviderOptions,
) -> Result<(Url, bool)> {
    let issuer_url = Url::parse(provider.issuer.as_str()).context("invalid provider issuer URL")?;

    if let Some(ref internal_url) = provider.internal_url {
        if same_origin(&target_url, &issuer_url) {
            let mut rewritten = target_url;
            rewritten
                .set_scheme(internal_url.scheme())
                .map_err(|()| anyhow::anyhow!("failed rewriting scheme for OIDC internal_url"))?;
            let internal_host = internal_url
                .host_str()
                .context("provider internal_url missing host")?;
            rewritten
                .set_host(Some(internal_host))
                .context("failed rewriting host for OIDC internal_url")?;
            rewritten
                .set_port(internal_url.port())
                .map_err(|()| anyhow::anyhow!("failed rewriting port for OIDC internal_url"))?;
            return Ok((rewritten, provider.forward_public_host));
        }
        return Ok((target_url, false));
    }

    Ok((target_url, false))
}

pub fn build_oidc_request(
    client: &reqwest::Client,
    provider: &ProviderOptions,
    method: reqwest::Method,
    target_url: &str,
) -> Result<reqwest::RequestBuilder> {
    let issuer_url = Url::parse(provider.issuer.as_str()).context("invalid provider issuer URL")?;
    let target_url = validate_oidc_endpoint_url(
        target_url,
        "OIDC endpoint",
        &issuer_url,
        provider.internal_url.is_some(),
    )?;
    build_trusted_oidc_request(client, provider, method, target_url)
}

/// The operator's own `introspection_url` was validated with the configuration and may be on a
/// private address. A discovered endpoint gets the checks for discovered URLs.
fn build_introspection_request(
    client: &reqwest::Client,
    provider: &ProviderOptions,
    ext: &ExternalAsOptions,
    discovered: Option<&str>,
) -> Result<reqwest::RequestBuilder> {
    let method = reqwest::Method::POST;
    if let Some(url) = &ext.introspection_url {
        return build_trusted_oidc_request(client, provider, method, url.clone());
    }
    let url = discovered.context(
        "auth.external_as.introspect = true but neither introspection_url nor discovered introspection_endpoint is available",
    )?;
    build_oidc_request(client, provider, method, url)
}

fn build_trusted_oidc_request(
    client: &reqwest::Client,
    provider: &ProviderOptions,
    method: reqwest::Method,
    target_url: Url,
) -> Result<reqwest::RequestBuilder> {
    let (url, forward_host) = rewrite_oidc_backend_url_for_provider(target_url, provider)?;
    let mut req = client.request(method, url);
    if forward_host {
        let public_host = provider.public_host()?;
        let issuer_scheme = Url::parse(provider.issuer.as_str())
            .map(|u| u.scheme().to_string())
            .unwrap_or_else(|_| "https".to_string());
        req = req
            .header(header::HOST, public_host)
            .header("X-Forwarded-Proto", issuer_scheme)
            .header("X-Forwarded-For", "127.0.0.1");
    }
    Ok(req)
}

pub async fn read_bounded_json<T: serde::de::DeserializeOwned>(
    mut resp: reqwest::Response,
    label: &str,
) -> Result<T> {
    if resp.status().is_redirection() {
        anyhow::bail!(
            "{label} returned HTTP {} redirect (redirects are forbidden)",
            resp.status()
        );
    }
    if !resp.status().is_success() {
        anyhow::bail!("{label} returned HTTP {}", resp.status());
    }
    if resp
        .content_length()
        .is_some_and(|len| len > MAX_OIDC_RESPONSE_BYTES as u64)
    {
        anyhow::bail!("{label} response exceeds {MAX_OIDC_RESPONSE_BYTES} byte limit");
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("failed reading {label} response body"))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_OIDC_RESPONSE_BYTES {
            anyhow::bail!("{label} response exceeds {MAX_OIDC_RESPONSE_BYTES} byte limit");
        }
        buf.extend_from_slice(&chunk);
    }

    serde_json::from_slice(&buf).with_context(|| format!("failed to parse {label} JSON"))
}

async fn fetch_oidc_discovery(
    client: &reqwest::Client,
    provider: &ProviderOptions,
) -> Result<OidcDiscoveryDoc> {
    let discovery_url = format!(
        "{}/.well-known/openid-configuration",
        provider.issuer.as_str()
    );
    let resp = build_oidc_request(client, provider, reqwest::Method::GET, &discovery_url)?
        .send()
        .await
        .context("failed to reach OIDC discovery endpoint")?;
    let doc: OidcDiscoveryDoc = read_bounded_json(resp, "OIDC discovery document").await?;

    let expected_issuer = provider.issuer.as_str();
    let discovered_issuer = doc.issuer.strip_suffix('/').unwrap_or(&doc.issuer);
    if discovered_issuer != expected_issuer {
        anyhow::bail!(
            "OIDC discovery issuer mismatch: expected {expected_issuer:?}, got {discovered_issuer:?}"
        );
    }

    let issuer_url = Url::parse(expected_issuer).context("invalid provider issuer URL")?;
    let allow_internal = provider.internal_url.is_some();
    let _ = validate_oidc_endpoint_url(
        &doc.authorization_endpoint,
        "OIDC authorization_endpoint",
        &issuer_url,
        false,
    )?;
    let _ = validate_oidc_endpoint_url(
        &doc.token_endpoint,
        "OIDC token_endpoint",
        &issuer_url,
        allow_internal,
    )?;
    let _ =
        validate_oidc_endpoint_url(&doc.jwks_uri, "OIDC jwks_uri", &issuer_url, allow_internal)?;
    if let Some(ref end_session) = doc.end_session_endpoint {
        let _ = validate_oidc_endpoint_url(
            end_session,
            "OIDC end_session_endpoint",
            &issuer_url,
            false,
        )?;
    }
    if let Some(ref introspect_ep) = doc.introspection_endpoint {
        let _ = validate_oidc_endpoint_url(
            introspect_ep,
            "OIDC introspection_endpoint",
            &issuer_url,
            allow_internal,
        )?;
    }

    Ok(doc)
}

pub fn apply_oidc_token_client_auth(
    mut req: reqwest::RequestBuilder,
    form: &mut url::form_urlencoded::Serializer<'_, String>,
    provider: &ProviderOptions,
) -> Result<reqwest::RequestBuilder> {
    match provider.client_auth {
        ClientAuthMethod::None => {
            form.append_pair("client_id", provider.client_id.as_str());
        }
        ClientAuthMethod::ClientSecretBasic => {
            let secret = provider
                .client_secret
                .as_ref()
                .context("missing OIDC client secret for client_auth = \"client_secret_basic\"")?;
            let enc_id: String =
                url::form_urlencoded::byte_serialize(provider.client_id.as_bytes()).collect();
            let enc_secret: Zeroizing<String> = Zeroizing::new(
                url::form_urlencoded::byte_serialize(secret.expose_secret().as_bytes()).collect(),
            );
            let raw_creds = Zeroizing::new(format!("{enc_id}:{}", enc_secret.as_str()));
            let creds = Zeroizing::new(STANDARD.encode(raw_creds.as_bytes()));
            let auth_value = Zeroizing::new(format!("Basic {}", creds.as_str()));
            req = req.header(header::AUTHORIZATION, auth_value.as_str());
        }
        ClientAuthMethod::ClientSecretPost => {
            let secret = provider
                .client_secret
                .as_ref()
                .context("missing OIDC client secret for client_auth = \"client_secret_post\"")?;
            form.append_pair("client_id", provider.client_id.as_str());
            form.append_pair("client_secret", secret.expose_secret());
        }
    }
    Ok(req)
}

/// Standalone OIDC Discovery & JWKS reachability probe for one provider.
pub async fn probe_oidc_provider_discovery_and_jwks(
    provider: &ProviderOptions,
) -> Result<OidcProbeSummary> {
    let client = reqwest::Client::builder()
        .timeout(StdDuration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("failed to build HTTP client for OIDC discovery probe")?;

    let doc = fetch_oidc_discovery(&client, provider).await?;
    let resp = build_oidc_request(&client, provider, reqwest::Method::GET, &doc.jwks_uri)?
        .send()
        .await
        .context("failed to reach OIDC JWKS endpoint")?;

    let jwks: JwkSet = read_bounded_json(resp, "OIDC JWKS").await?;
    let supported: Vec<_> = jwks
        .keys
        .iter()
        .filter_map(jwk_supported_signature_alg)
        .map(oidc_alg_name)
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

    Ok(OidcProbeSummary {
        issuer: doc.issuer.trim_end_matches('/').to_string(),
        total_keys: jwks.keys.len(),
        supported_sig_keys,
        algorithms,
    })
}

#[cfg(test)]
mod tests {
    use myctx_types::{OidcIssuer, OidcProviderId};

    use super::*;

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
            let id = OidcProviderId::try_new("oidc")?;
            let provider = ProviderOptions {
                id: id.clone(),
                display_name: "OIDC".into(),
                issuer: OidcIssuer::try_new("https://id.example.com")?,
                client_id: "myctx".into(),
                client_auth: ClientAuthMethod::None,
                client_secret: None,
                scopes: vec!["openid".into()],
                registration: ProviderRegistrationMode::InviteOnly,
                groups_claim: "groups".into(),
                allowed_groups: Vec::new(),
                backchannel_logout: false,
                rp_initiated_logout: false,
                internal_url: Some(Url::parse("http://login:8080")?),
                forward_public_host: false,
            };
            let ext = ExternalAsOptions {
                provider_id: id,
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
}
