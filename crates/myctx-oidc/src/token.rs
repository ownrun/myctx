//! What the provider signed, and the checks that it needs.

use std::time::Duration as StdDuration;

use anyhow::{Context as _, Result};
use jiff::{SignedDuration, Timestamp};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use myctx_secret::SecretText;
use myctx_types::OidcSubject;
use nutype::nutype;
use reqwest::header;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::jwk::is_allowed_alg;
use crate::options::{ClientOptions, IntrospectionOptions};
use crate::provider::Provider;
use crate::request::{basic_auth, build_introspection_request, read_bounded_json};

const BCL_EVENT_URI: &str = "http://schemas.openid.net/event/backchannel-logout";
pub const CLOCK_SKEW: StdDuration = StdDuration::from_secs(30);
/// Maximum allowed age of a Back-Channel Logout token's `iat` claim (OIDC BCL 1.0 Sec 2.4/2.6). It also limits for how
/// long the caller must remember a token without `exp`.
const BCL_TOKEN_MAX_AGE: StdDuration = StdDuration::from_secs(300);

/// Why a token does not count.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error(transparent)]
    Invalid(anyhow::Error),
    /// The provider could not be asked, or its answer cannot be used. The token may well be valid.
    #[error(transparent)]
    Unavailable(anyhow::Error),
}

/// Says who signed in, with the signature of the provider.
#[nutype(constructor(visibility = private), derive(Debug, AsRef, Deserialize))]
pub struct IdToken(SecretText);

#[derive(Debug, Deserialize)]
struct IntrospectionResponse {
    active: bool,
}

#[derive(Debug, Deserialize)]
pub struct AccessTokenClaims {
    pub exp: i64,
    pub sub: OidcSubject,
    aud: AudClaim,
    pub iat: i64,
    #[serde(default)]
    pub jti: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub scp: Option<Vec<String>>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub azp: Option<String>,
    #[serde(default)]
    nonce: Option<serde_json::Value>,
    #[serde(default)]
    events: Option<serde_json::Value>,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: Option<serde_json::Value>,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AudClaim {
    Single(String),
    Multiple(Vec<String>),
}

impl AudClaim {
    fn len(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Multiple(list) => list.len(),
        }
    }

    fn contains(&self, target: &str) -> bool {
        match self {
            Self::Single(s) => s == target,
            Self::Multiple(list) => list.iter().any(|s| s == target),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct IdTokenClaims {
    pub sub: OidcSubject,
    nonce: Option<String>,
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
    aud: AudClaim,
    azp: Option<String>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
pub struct LogoutClaims {
    pub jti: String,
    pub iat: i64,
    #[serde(default)]
    pub sub: Option<OidcSubject>,
    #[serde(default)]
    pub sid: Option<String>,
    #[serde(default)]
    pub exp: Option<i64>,
    #[serde(default)]
    nonce: Option<serde_json::Value>,
    aud: AudClaim,
    events: serde_json::Value,
}

#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    pub id_token: Option<IdToken>,
}

impl Provider {
    pub async fn verify_id_token(
        &self,
        id_token: &IdToken,
        expected_nonce: &SecretText,
    ) -> Result<(IdTokenClaims, String), VerifyError> {
        let id_token = id_token.as_ref().expose();
        let (alg, kid) = id_token_header(id_token).map_err(VerifyError::Invalid)?;
        let key = self.signing_key(&kid, alg).await?;
        let claims = id_token_claims(self.options(), id_token, alg, &key, expected_nonce)
            .map_err(VerifyError::Invalid)?;
        Ok((claims, kid))
    }

    /// Check the message of the provider that somebody signed out there.
    pub async fn verify_logout_token(
        &self,
        logout_token: &str,
    ) -> Result<LogoutClaims, VerifyError> {
        let (alg, kid) = logout_token_header(logout_token).map_err(VerifyError::Invalid)?;
        let key = self.signing_key(&kid, alg).await?;
        logout_token_claims(self.options(), logout_token, alg, &key).map_err(VerifyError::Invalid)
    }

    /// Check the access token of an assistant that was made for `audience`.
    pub async fn verify_access_token(
        &self,
        token: &str,
        audience: &str,
    ) -> Result<AccessTokenClaims, VerifyError> {
        let (alg, kid) = access_token_header(token).map_err(VerifyError::Invalid)?;
        let key = self.signing_key(&kid, alg).await?;
        let claims = access_token_claims(self.options(), token, alg, &key, audience)
            .map_err(VerifyError::Invalid)?;

        // Optional RFC 7662 token introspection for real-time revocation checks.
        if let Some(introspection) = &self.options().introspection {
            self.introspect(introspection, token).await?;
        }
        Ok(claims)
    }

    async fn signing_key(&self, kid: &str, alg: Algorithm) -> Result<DecodingKey, VerifyError> {
        let doc = self.discover().await.map_err(VerifyError::Unavailable)?;
        self.decoding_key(&doc.jwks_uri, kid, alg).await
    }

    async fn introspect(
        &self,
        introspection: &IntrospectionOptions,
        token: &str,
    ) -> Result<(), VerifyError> {
        let doc = self.discover().await.map_err(VerifyError::Unavailable)?;
        let endpoint = doc.introspection_endpoint.as_deref();
        let request = self
            .introspection_request(introspection, endpoint, token)
            .map_err(VerifyError::Unavailable)?;
        let resp = request
            .send()
            .await
            .context("failed contacting RFC 7662 introspection endpoint")
            .map_err(VerifyError::Unavailable)?;

        let parsed: IntrospectionResponse =
            read_bounded_json(resp, "RFC 7662 introspection response")
                .await
                .map_err(VerifyError::Unavailable)?;
        if !parsed.active {
            return Err(VerifyError::Invalid(anyhow::anyhow!(
                "RFC 7662 token introspection reported active=false"
            )));
        }
        Ok(())
    }

    fn introspection_request(
        &self,
        introspection: &IntrospectionOptions,
        discovered: Option<&str>,
        token: &str,
    ) -> Result<reqwest::RequestBuilder> {
        let client_id = introspection
            .client_id
            .as_deref()
            .context("introspection has no client ID")?;
        let secret = introspection
            .client_secret
            .as_ref()
            .context("introspection has no client secret")?;
        let auth_hdr = basic_auth(client_id, secret.as_ref());
        let body = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("token", token);
            form.append_pair("token_type_hint", "access_token");
            Zeroizing::new(form.finish())
        };
        Ok(build_introspection_request(
            self.http_client(),
            self.options(),
            introspection,
            discovered,
        )?
        .header(header::AUTHORIZATION, auth_hdr.as_str())
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body.as_bytes().to_vec()))
    }
}

fn id_token_header(id_token: &str) -> Result<(Algorithm, String)> {
    let header = decode_header(id_token).context("malformed OIDC id_token header")?;
    if !is_allowed_alg(header.alg) {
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

    Ok((header.alg, kid))
}

fn id_token_claims(
    options: &ClientOptions,
    id_token: &str,
    alg: Algorithm,
    key: &DecodingKey,
    expected_nonce: &SecretText,
) -> Result<IdTokenClaims> {
    let mut validation = Validation::new(alg);
    validation.leeway = CLOCK_SKEW.as_secs();
    validation.validate_nbf = true;
    let issuer_no_slash = options.issuer.as_str();
    let issuer_with_slash = format!("{issuer_no_slash}/");
    validation.set_issuer(&[issuer_no_slash, issuer_with_slash.as_str()]);
    validation.set_audience(&[options.client_id.as_str()]);
    validation.set_required_spec_claims(&["exp", "iat", "iss", "sub", "aud"]);

    let data =
        decode::<IdTokenClaims>(id_token, key, &validation).context("invalid OIDC id_token")?;
    let claims = data.claims;

    let client_id = options.client_id.as_str();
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
        .is_some_and(|nonce| *expected_nonce == SecretText::from(nonce));
    if !nonce_ok {
        return Err(anyhow::anyhow!("OIDC id_token nonce mismatch"));
    }

    Ok(claims)
}

fn logout_token_header(logout_token: &str) -> Result<(Algorithm, String)> {
    let header = decode_header(logout_token).context("malformed logout_token header")?;
    if !is_allowed_alg(header.alg) {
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

    Ok((header.alg, kid))
}

fn logout_token_claims(
    options: &ClientOptions,
    logout_token: &str,
    alg: Algorithm,
    key: &DecodingKey,
) -> Result<LogoutClaims> {
    let mut validation = Validation::new(alg);
    validation.leeway = CLOCK_SKEW.as_secs();
    validation.validate_nbf = true;
    // OIDC Back-Channel Logout 1.0 Sec 2.4: `exp` MAY be present (validated if present) or omitted.
    validation.validate_exp = true;
    let issuer_no_slash = options.issuer.as_str();
    let issuer_with_slash = format!("{issuer_no_slash}/");
    validation.set_issuer(&[issuer_no_slash, issuer_with_slash.as_str()]);
    validation.set_audience(&[options.client_id.as_str()]);
    validation.set_required_spec_claims(&["iat", "iss", "aud"]);

    let data = decode::<LogoutClaims>(logout_token, key, &validation)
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
    let has_sub = claims.sub.is_some();
    let has_sid = claims.sid.as_deref().is_some_and(|s| !s.trim().is_empty());
    if !has_sub && !has_sid {
        return Err(anyhow::anyhow!("OIDC logout_token must include sub or sid"));
    }
    if !claims.aud.contains(&options.client_id) {
        return Err(anyhow::anyhow!(
            "OIDC logout_token aud does not contain client_id"
        ));
    }

    Ok(claims)
}

fn access_token_header(token: &str) -> Result<(Algorithm, String)> {
    let header = decode_header(token).context("malformed external AS JWT header")?;
    if !is_allowed_alg(header.alg) {
        return Err(anyhow::anyhow!(
            "external AS access token used unsupported alg {:?} (allowed: EdDSA, ES256, RS256)",
            header.alg
        ));
    }
    if let Some(ref typ) = header.typ
        && !is_allowed_access_token_typ(typ)
    {
        return Err(anyhow::anyhow!(
            "external AS access token used unsupported header typ {typ:?}"
        ));
    }
    let kid = header
        .kid
        .as_deref()
        .filter(|k| !k.is_empty())
        .context("external AS access token missing kid header")?
        .to_string();

    Ok((header.alg, kid))
}

fn access_token_claims(
    options: &ClientOptions,
    token: &str,
    alg: Algorithm,
    key: &DecodingKey,
    audience: &str,
) -> Result<AccessTokenClaims> {
    let issuer_no_slash = options.issuer.as_str();
    let issuer_with_slash = format!("{issuer_no_slash}/");

    let mut validation = Validation::new(alg);
    validation.leeway = CLOCK_SKEW.as_secs();
    validation.validate_nbf = true;
    validation.set_issuer(&[issuer_no_slash, issuer_with_slash.as_str()]);
    validation.set_audience(&[audience]);
    validation.set_required_spec_claims(&["exp", "iat", "iss", "sub", "aud"]);

    let data = decode::<AccessTokenClaims>(token, key, &validation)
        .context("invalid or expired external AS JWT")?;
    let claims = data.claims;

    if !claims.aud.contains(audience) {
        return Err(anyhow::anyhow!(
            "external AS access token aud does not contain {audience}"
        ));
    }
    if claims.nonce.is_some() {
        return Err(anyhow::anyhow!(
            "external AS JWT with nonce claim is not a valid access token"
        ));
    }
    if claims.events.is_some() {
        return Err(anyhow::anyhow!(
            "external AS JWT with events claim is not a valid access token"
        ));
    }
    if let Some(ref claim_typ) = claims.typ
        && !claim_typ.eq_ignore_ascii_case("bearer")
        && !claim_typ.eq_ignore_ascii_case("access")
        && !claim_typ.eq_ignore_ascii_case("at+jwt")
    {
        return Err(anyhow::anyhow!(
            "external AS JWT has non-access-token typ claim {claim_typ:?}"
        ));
    }

    Ok(claims)
}

fn validate_logout_token_iat(iat_secs: i64, now: Timestamp) -> Result<()> {
    let iat = Timestamp::from_second(iat_secs)
        .context("OIDC logout_token iat out of supported timestamp range")?;
    let skew = SignedDuration::try_from(CLOCK_SKEW).unwrap_or(SignedDuration::ZERO);
    let max_age = SignedDuration::try_from(BCL_TOKEN_MAX_AGE.saturating_add(CLOCK_SKEW))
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

fn is_allowed_access_token_typ(typ: &str) -> bool {
    typ.eq_ignore_ascii_case("at+jwt")
        || typ.eq_ignore_ascii_case("application/at+jwt")
        || typ.eq_ignore_ascii_case("jwt")
        || typ.eq_ignore_ascii_case("application/jwt")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logout_token_iat_rejects_old_and_future_timestamps() -> Result<()> {
        let now = Timestamp::from_second(1_800_000_000)?;
        let max_age_secs = (BCL_TOKEN_MAX_AGE + CLOCK_SKEW).as_secs() as i64;
        let skew_secs = CLOCK_SKEW.as_secs() as i64;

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
    fn no_text_shows_the_token_of_the_provider() -> Result<()> {
        let response: TokenResponse =
            serde_json::from_value(serde_json::json!({"id_token": "secret"}))?;
        let text = format!("{response:?}");
        assert!(!text.contains("secret"), "{text}");
        Ok(())
    }
}
