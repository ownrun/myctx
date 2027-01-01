//! What the provider signed, and the checks that it needs.

use std::time::Duration as StdDuration;

use anyhow::{Context as _, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use jiff::{SignedDuration, Timestamp};
use jsonwebtoken::{Validation, decode, decode_header};
use myctx_secret::SecretText;
use myctx_types::OidcSubject;
use nutype::nutype;
use reqwest::header;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::oidc::jwk::is_allowed_alg;
use crate::oidc::options::IntrospectionOptions;
use crate::oidc::provider::{Discovery, Provider};
use crate::oidc::request::{build_introspection_request, read_bounded_json};

const BCL_EVENT_URI: &str = "http://schemas.openid.net/event/backchannel-logout";
pub const CLOCK_SKEW: StdDuration = StdDuration::from_secs(30);
/// Maximum allowed age of a Back-Channel Logout token's `iat` claim (OIDC BCL 1.0 Sec 2.4/2.6).
/// Kept well within `BCL_JTI_RETENTION` (24h) so tokens without `exp` cannot replay after JTI pruning.
const BCL_TOKEN_MAX_AGE: StdDuration = StdDuration::from_secs(300);

/// Why a token does not count.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error(transparent)]
    Invalid(#[from] anyhow::Error),
    /// The provider did not answer, so the token may well be valid.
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
    pub sub: String,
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
pub struct IdTokenClaims {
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
pub struct LogoutClaims {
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
pub struct TokenResponse {
    pub id_token: Option<IdToken>,
}

impl Provider {
    pub async fn verify_id_token(
        &self,
        jwks_uri: &str,
        id_token: &IdToken,
        expected_nonce: &SecretText,
    ) -> Result<(IdTokenClaims, String), VerifyError> {
        let id_token = id_token.as_ref().expose();
        let header = decode_header(id_token).context("malformed OIDC id_token header")?;
        if !is_allowed_alg(header.alg) {
            return Err(anyhow::anyhow!(
                "OIDC id_token used unsupported alg {:?} (allowed: EdDSA, ES256, RS256)",
                header.alg
            )
            .into());
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| anyhow::anyhow!("OIDC id_token missing kid header"))?
            .to_string();

        let decoding_key = self.decoding_key(jwks_uri, &kid, header.alg).await?;

        let mut validation = Validation::new(header.alg);
        validation.leeway = CLOCK_SKEW.as_secs();
        validation.validate_nbf = true;
        let issuer_no_slash = self.options().issuer.as_str();
        let issuer_with_slash = format!("{issuer_no_slash}/");
        validation.set_issuer(&[issuer_no_slash, issuer_with_slash.as_str()]);
        validation.set_audience(&[self.options().client_id.as_str()]);
        validation.set_required_spec_claims(&["exp", "iat", "iss", "sub", "aud"]);

        let data = decode::<IdTokenClaims>(id_token, &decoding_key, &validation)
            .context("invalid OIDC id_token")?;
        let claims = data.claims;

        let _ = OidcSubject::try_new(claims.sub.as_str()).context("invalid OIDC id_token sub")?;

        let client_id = self.options().client_id.as_str();
        if !claims.aud.contains(client_id) {
            return Err(anyhow::anyhow!("OIDC id_token aud does not contain client_id").into());
        }
        if claims.aud.len() > 1 {
            if claims.azp.as_deref() != Some(client_id) {
                return Err(anyhow::anyhow!(
                    "OIDC id_token with multiple aud values missing matching azp claim"
                )
                .into());
            }
        } else if let Some(azp) = claims.azp.as_deref()
            && azp != client_id
        {
            return Err(anyhow::anyhow!("OIDC id_token azp does not match client_id").into());
        }

        let nonce_ok = claims
            .nonce
            .as_deref()
            .is_some_and(|nonce| *expected_nonce == SecretText::from(nonce));
        if !nonce_ok {
            return Err(anyhow::anyhow!("OIDC id_token nonce mismatch").into());
        }

        Ok((claims, kid))
    }

    pub async fn verify_logout_token(
        &self,
        jwks_uri: &str,
        logout_token: &str,
    ) -> Result<LogoutClaims, VerifyError> {
        let header = decode_header(logout_token).context("malformed logout_token header")?;
        if !is_allowed_alg(header.alg) {
            return Err(
                anyhow::anyhow!("logout_token used unsupported alg {:?}", header.alg).into(),
            );
        }
        if let Some(ref typ) = header.typ
            && !typ.eq_ignore_ascii_case("logout+jwt")
            && !typ.eq_ignore_ascii_case("application/logout+jwt")
            && !typ.eq_ignore_ascii_case("jwt")
            && !typ.eq_ignore_ascii_case("application/jwt")
        {
            return Err(anyhow::anyhow!("logout_token used unsupported header typ {typ:?}").into());
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| anyhow::anyhow!("logout_token missing kid header"))?
            .to_string();

        let decoding_key = self.decoding_key(jwks_uri, &kid, header.alg).await?;

        let mut validation = Validation::new(header.alg);
        validation.leeway = CLOCK_SKEW.as_secs();
        validation.validate_nbf = true;
        // OIDC Back-Channel Logout 1.0 Sec 2.4: `exp` MAY be present (validated if present) or omitted.
        validation.validate_exp = true;
        let issuer_no_slash = self.options().issuer.as_str();
        let issuer_with_slash = format!("{issuer_no_slash}/");
        validation.set_issuer(&[issuer_no_slash, issuer_with_slash.as_str()]);
        validation.set_audience(&[self.options().client_id.as_str()]);
        validation.set_required_spec_claims(&["iat", "iss", "aud"]);

        let data = decode::<LogoutClaims>(logout_token, &decoding_key, &validation)
            .context("invalid OIDC logout_token")?;
        let claims = data.claims;

        validate_logout_token_iat(claims.iat, Timestamp::now())?;

        if claims.nonce.is_some() {
            return Err(anyhow::anyhow!("OIDC logout_token MUST NOT contain nonce claim").into());
        }
        if claims.jti.trim().is_empty() {
            return Err(anyhow::anyhow!("OIDC logout_token missing jti claim").into());
        }
        let has_bcl_event = claims
            .events
            .as_object()
            .and_then(|map| map.get(BCL_EVENT_URI))
            .is_some_and(|v| v.is_object());
        if !has_bcl_event {
            return Err(anyhow::anyhow!(
                "OIDC logout_token missing required backchannel-logout events entry"
            )
            .into());
        }
        if let Some(ref raw_sub) = claims.sub {
            let _ =
                OidcSubject::try_new(raw_sub.as_str()).context("invalid OIDC logout_token sub")?;
        }
        let has_sub = claims.sub.is_some();
        let has_sid = claims.sid.as_deref().is_some_and(|s| !s.trim().is_empty());
        if !has_sub && !has_sid {
            return Err(anyhow::anyhow!("OIDC logout_token must include sub or sid").into());
        }
        if !claims.aud.contains(&self.options().client_id) {
            return Err(anyhow::anyhow!("OIDC logout_token aud does not contain client_id").into());
        }

        Ok(claims)
    }

    /// Check the access token of an assistant that was made for `audience`.
    pub async fn verify_access_token(
        &self,
        token: &str,
        audience: &str,
    ) -> Result<AccessTokenClaims, VerifyError> {
        let header = decode_header(token).context("malformed external AS JWT header")?;
        if !is_allowed_alg(header.alg) {
            return Err(anyhow::anyhow!(
                "external AS access token used unsupported alg {:?} (allowed: EdDSA, ES256, RS256)",
                header.alg
            )
            .into());
        }
        if let Some(ref typ) = header.typ
            && !is_allowed_access_token_typ(typ)
        {
            return Err(anyhow::anyhow!(
                "external AS access token used unsupported header typ {typ:?}"
            )
            .into());
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|k| !k.is_empty())
            .context("external AS access token missing kid header")?
            .to_string();

        let doc = self.discover().await.map_err(VerifyError::Unavailable)?;
        let decoding_key = self.decoding_key(&doc.jwks_uri, &kid, header.alg).await?;

        let issuer_no_slash = self.options().issuer.as_str();
        let issuer_with_slash = format!("{issuer_no_slash}/");

        let mut validation = Validation::new(header.alg);
        validation.leeway = CLOCK_SKEW.as_secs();
        validation.validate_nbf = true;
        validation.set_issuer(&[issuer_no_slash, issuer_with_slash.as_str()]);
        validation.set_audience(&[audience]);
        validation.set_required_spec_claims(&["exp", "iat", "iss", "sub", "aud"]);

        let data = decode::<AccessTokenClaims>(token, &decoding_key, &validation)
            .context("invalid or expired external AS JWT")?;
        let claims = data.claims;

        let _ = OidcSubject::try_new(claims.sub.as_str())
            .context("invalid external AS access token sub")?;
        if !claims.aud.contains(audience) {
            return Err(anyhow::anyhow!(
                "external AS access token aud does not contain {audience}"
            )
            .into());
        }
        if claims.nonce.is_some() {
            return Err(anyhow::anyhow!(
                "external AS JWT with nonce claim is not a valid access token"
            )
            .into());
        }
        if claims.events.is_some() {
            return Err(anyhow::anyhow!(
                "external AS JWT with events claim is not a valid access token"
            )
            .into());
        }
        if let Some(ref claim_typ) = claims.typ
            && !claim_typ.eq_ignore_ascii_case("bearer")
            && !claim_typ.eq_ignore_ascii_case("access")
            && !claim_typ.eq_ignore_ascii_case("at+jwt")
        {
            return Err(anyhow::anyhow!(
                "external AS JWT has non-access-token typ claim {claim_typ:?}"
            )
            .into());
        }

        // Optional RFC 7662 token introspection for real-time revocation checks.
        if let Some(introspection) = &self.options().introspection {
            self.introspect(introspection, &doc, token).await?;
        }

        Ok(claims)
    }

    async fn introspect(
        &self,
        introspection: &IntrospectionOptions,
        doc: &Discovery,
        token: &str,
    ) -> Result<(), VerifyError> {
        let client_id = introspection
            .client_id
            .as_deref()
            .context("missing introspection_client_id")?;
        let secret = introspection
            .client_secret
            .as_ref()
            .context("missing introspection client secret")?;

        let enc_id: String = url::form_urlencoded::byte_serialize(client_id.as_bytes()).collect();
        let enc_secret: Zeroizing<String> = Zeroizing::new(
            url::form_urlencoded::byte_serialize(secret.as_ref().expose().as_bytes()).collect(),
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
            self.http_client(),
            self.options(),
            introspection,
            doc.introspection_endpoint.as_deref(),
        )?
        .header(header::AUTHORIZATION, auth_hdr.as_str())
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body.as_bytes().to_vec())
        .send()
        .await
        .context("failed contacting RFC 7662 introspection endpoint")
        .map_err(VerifyError::Unavailable)?;

        let parsed: IntrospectionResponse =
            read_bounded_json(resp, "RFC 7662 introspection response")
                .await
                .map_err(VerifyError::Unavailable)?;
        if !parsed.active {
            return Err(
                anyhow::anyhow!("RFC 7662 token introspection reported active=false").into(),
            );
        }
        Ok(())
    }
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
