use anyhow::Result;
use jsonwebtoken::jwk::{Jwk, PublicKeyUse};
use jsonwebtoken::{Algorithm, EncodingKey};
use myctx_types::{OidcIssuer, OidcProviderId};

use crate::oidc::{ClientAuthMethod, ClientOptions};

const ES256_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgfPYM2W8hk5hhj8TU
YPjEvkW6eqPqNhPvdiHcVjOO4SKhRANCAAQ0CjVFKtx7h30TK9M+mzzDBkYYP5wE
6hqgWeZu/MXcHQsIRczj1vMLGt2aHAdu6BY4jmxrRS32HUkx0JEhpHTq
-----END PRIVATE KEY-----";

pub(super) fn es256_key() -> Result<EncodingKey> {
    Ok(EncodingKey::from_ec_pem(ES256_PEM.as_bytes())?)
}

pub(super) fn es256_jwk(kid: &str, key_use: PublicKeyUse) -> Result<Jwk> {
    let key = es256_key()?;
    let mut jwk = Jwk::from_encoding_key(&key, Algorithm::ES256)?;
    jwk.common.key_id = Some(kid.to_owned());
    jwk.common.public_key_use = Some(key_use);
    Ok(jwk)
}

pub(super) fn options(issuer: &str) -> Result<ClientOptions> {
    Ok(ClientOptions {
        id: OidcProviderId::try_new("oidc")?,
        issuer: OidcIssuer::try_new(issuer)?,
        client_id: "myctx".into(),
        client_auth: ClientAuthMethod::None,
        client_secret: None,
        scopes: vec!["openid".into()],
        internal_url: None,
        forward_public_host: false,
        introspection: None,
    })
}
