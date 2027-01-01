//! What the provider signed, and the checks that it needs.

use std::time::Duration as StdDuration;

use anyhow::{Context as _, Result};
use jiff::{SignedDuration, Timestamp};
use jsonwebtoken::{Algorithm, Validation, decode, decode_header};
use myctx_secret::SecretText;
use myctx_types::{OidcIssuer, OidcSubject};
use nutype::nutype;
use reqwest::header;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::jwk::is_allowed_alg;
use crate::options::IntrospectionOptions;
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
pub(crate) struct IdToken(SecretText);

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
    /// Not a claim, but which key of the provider signed it.
    #[serde(skip)]
    pub key_id: String,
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

/// What is different between the kinds of tokens.
struct Kind {
    /// For errors.
    name: &'static str,
    /// What its header may say that it is. `None` if that does not matter.
    types: Option<&'static [&'static str]>,
    required_claims: &'static [&'static str],
}

const ID_TOKEN: Kind = Kind {
    name: "OIDC id_token",
    types: None,
    required_claims: &["exp", "iss", "sub", "aud"],
};

const LOGOUT_TOKEN: Kind = Kind {
    name: "OIDC logout_token",
    types: Some(&[
        "logout+jwt",
        "application/logout+jwt",
        "jwt",
        "application/jwt",
    ]),
    // `exp` may be missing (OIDC Back-Channel Logout 1.0, section 2.4). If it is there, it counts.
    required_claims: &["iss", "aud"],
};

const ACCESS_TOKEN: Kind = Kind {
    name: "external AS access token",
    types: Some(&["at+jwt", "application/at+jwt", "jwt", "application/jwt"]),
    required_claims: &["exp", "iss", "sub", "aud"],
};

impl Provider {
    /// The claims of a token that the provider signed for `audience`, and the ID of the key.
    async fn signed_claims<T: DeserializeOwned>(
        &self,
        kind: &Kind,
        token: &str,
        audience: &str,
    ) -> Result<(T, String), VerifyError> {
        let (alg, key_id) = read_header(kind, token).map_err(VerifyError::Invalid)?;
        let doc = self.discover().await.map_err(VerifyError::Unavailable)?;
        let key = self.decoding_key(&doc.jwks_uri, &key_id, alg).await?;
        let claims = decode::<T>(
            token,
            &key,
            &validation(kind, alg, &self.options().issuer, audience),
        )
        .with_context(|| format!("invalid or expired {}", kind.name))
        .map_err(VerifyError::Invalid)?
        .claims;
        Ok((claims, key_id))
    }

    pub(crate) async fn verify_id_token(
        &self,
        id_token: &IdToken,
        expected_nonce: &SecretText,
    ) -> Result<IdTokenClaims, VerifyError> {
        let client_id = &self.options().client_id;
        let (mut claims, key_id): (IdTokenClaims, _) = self
            .signed_claims(&ID_TOKEN, id_token.as_ref().expose(), client_id)
            .await?;
        claims.key_id = key_id;
        check_id_token(&claims, client_id, expected_nonce).map_err(VerifyError::Invalid)?;
        Ok(claims)
    }

    /// Check the message of the provider that somebody signed out there.
    pub async fn verify_logout_token(
        &self,
        logout_token: &str,
    ) -> Result<LogoutClaims, VerifyError> {
        let client_id = &self.options().client_id;
        let (claims, _) = self
            .signed_claims(&LOGOUT_TOKEN, logout_token, client_id)
            .await?;
        check_logout_token(&claims, client_id).map_err(VerifyError::Invalid)?;
        Ok(claims)
    }

    /// Check the access token of an assistant that was made for `audience`.
    pub async fn verify_access_token(
        &self,
        token: &str,
        audience: &str,
    ) -> Result<AccessTokenClaims, VerifyError> {
        let (claims, _) = self.signed_claims(&ACCESS_TOKEN, token, audience).await?;
        check_access_token(&claims, audience).map_err(VerifyError::Invalid)?;

        // Optional RFC 7662 token introspection for real-time revocation checks.
        if let Some(introspection) = &self.options().introspection {
            self.introspect(introspection, token).await?;
        }
        Ok(claims)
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

fn read_header(kind: &Kind, token: &str) -> Result<(Algorithm, String)> {
    let name = kind.name;
    let header = decode_header(token).with_context(|| format!("malformed {name} header"))?;
    if !is_allowed_alg(header.alg) {
        return Err(anyhow::anyhow!(
            "{name} used unsupported alg {:?} (allowed: EdDSA, ES256, RS256)",
            header.alg
        ));
    }
    if let (Some(typ), Some(types)) = (&header.typ, kind.types)
        && !types.iter().any(|known| typ.eq_ignore_ascii_case(known))
    {
        return Err(anyhow::anyhow!(
            "{name} used unsupported header typ {typ:?}"
        ));
    }
    let key_id = header
        .kid
        .filter(|k| !k.is_empty())
        .with_context(|| format!("{name} missing kid header"))?;
    Ok((header.alg, key_id))
}

fn validation(kind: &Kind, alg: Algorithm, issuer: &OidcIssuer, audience: &str) -> Validation {
    let issuer_no_slash = issuer.as_str();
    let issuer_with_slash = format!("{issuer_no_slash}/");
    let mut validation = Validation::new(alg);
    validation.leeway = CLOCK_SKEW.as_secs();
    validation.validate_nbf = true;
    validation.validate_exp = true;
    validation.set_issuer(&[issuer_no_slash, issuer_with_slash.as_str()]);
    validation.set_audience(&[audience]);
    validation.set_required_spec_claims(kind.required_claims);
    validation
}

fn check_id_token(
    claims: &IdTokenClaims,
    client_id: &str,
    expected_nonce: &SecretText,
) -> Result<()> {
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

    Ok(())
}

fn check_logout_token(claims: &LogoutClaims, client_id: &str) -> Result<()> {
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
    if !claims.aud.contains(client_id) {
        return Err(anyhow::anyhow!(
            "OIDC logout_token aud does not contain client_id"
        ));
    }

    Ok(())
}

fn check_access_token(claims: &AccessTokenClaims, audience: &str) -> Result<()> {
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

    Ok(())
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

#[cfg(test)]
mod tests {
    use jsonwebtoken::jwk::PublicKeyUse;
    use jsonwebtoken::{DecodingKey, Header, encode};

    use super::*;
    use crate::test_support::{es256_jwk, es256_key, signed};

    #[test]
    fn the_type_in_the_header_fits_unless_it_is_an_id_token() -> Result<()> {
        let accepts = |kind: &Kind, typ: &str| {
            let mut header = Header::new(Algorithm::ES256);
            header.kid = Some("key".into());
            header.typ = Some(typ.to_owned());
            let token = encode(&header, &serde_json::json!({}), &es256_key()?)?;
            anyhow::Ok(read_header(kind, &token).is_ok())
        };
        assert!(accepts(&ACCESS_TOKEN, "at+JWT")?);
        assert!(accepts(&ACCESS_TOKEN, "JWT")?);
        assert!(!accepts(&ACCESS_TOKEN, "logout+jwt")?);
        assert!(accepts(&LOGOUT_TOKEN, "logout+JWT")?);
        assert!(accepts(&LOGOUT_TOKEN, "JWT")?);
        assert!(!accepts(&LOGOUT_TOKEN, "at+jwt")?);
        assert!(accepts(&ID_TOKEN, "JWT")?);
        Ok(())
    }

    #[test]
    fn only_a_logout_token_may_leave_out_when_it_ends_and_whom_it_is_about() -> Result<()> {
        let issuer = OidcIssuer::try_new("https://id.example.com")?;
        let key = DecodingKey::from_jwk(&es256_jwk("key", PublicKeyUse::Signature)?)?;
        let now = Timestamp::now().as_second();
        let complete = serde_json::json!({
            "iss": issuer.as_str(), "sub": "alice", "aud": "myctx", "exp": now + 300
        });
        let accepts_without = |kind: &Kind, claim: &str| {
            let mut claims = complete.clone();
            claims.as_object_mut().context("no claims")?.remove(claim);
            let validation = validation(kind, Algorithm::ES256, &issuer, "myctx");
            let token = signed("key", &claims)?;
            anyhow::Ok(decode::<serde_json::Value>(&token, &key, &validation).is_ok())
        };
        [&ID_TOKEN, &ACCESS_TOKEN, &LOGOUT_TOKEN]
            .into_iter()
            .try_for_each(|kind| {
                assert!(accepts_without(kind, "nothing")?, "{}", kind.name);
                assert!(!accepts_without(kind, "iss")?, "{}", kind.name);
                assert!(!accepts_without(kind, "aud")?, "{}", kind.name);
                anyhow::Ok(())
            })?;
        ["exp", "sub"].into_iter().try_for_each(|claim| {
            assert!(!accepts_without(&ID_TOKEN, claim)?, "{claim}");
            assert!(!accepts_without(&ACCESS_TOKEN, claim)?, "{claim}");
            assert!(accepts_without(&LOGOUT_TOKEN, claim)?, "{claim}");
            Ok(())
        })
    }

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
}
