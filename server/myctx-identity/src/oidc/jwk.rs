//! Which keys of the provider can check a signature.

use anyhow::{Context as _, Result};
use jsonwebtoken::jwk::{
    AlgorithmParameters, EllipticCurve, Jwk, JwkSet, KeyAlgorithm, KeyOperations, PublicKeyUse,
};
use jsonwebtoken::{Algorithm, DecodingKey};

pub(super) fn is_allowed_alg(alg: Algorithm) -> bool {
    matches!(alg, Algorithm::EdDSA | Algorithm::ES256 | Algorithm::RS256)
}

pub(super) fn alg_name(alg: Algorithm) -> &'static str {
    match alg {
        Algorithm::EdDSA => "EdDSA",
        Algorithm::ES256 => "ES256",
        Algorithm::RS256 => "RS256",
        _ => "unsupported",
    }
}

fn validate_jwk_for_algorithm(jwk: &Jwk, header_alg: Algorithm) -> Result<DecodingKey> {
    if !is_allowed_alg(header_alg) {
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

pub(super) fn find_matching_jwk_for_algorithm(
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

pub(super) fn jwk_supported_signature_alg(jwk: &Jwk) -> Option<Algorithm> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::test_support::es256_jwk;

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
}
