use std::sync::Arc;

use anyhow::Result;
use jsonwebtoken::jwk::{Jwk, PublicKeyUse};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use myctx_types::{OidcIssuer, OidcProviderId};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;

use crate::{ClientAuthMethod, ClientOptions};

const ES256_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgfPYM2W8hk5hhj8TU
YPjEvkW6eqPqNhPvdiHcVjOO4SKhRANCAAQ0CjVFKtx7h30TK9M+mzzDBkYYP5wE
6hqgWeZu/MXcHQsIRczj1vMLGt2aHAdu6BY4jmxrRS32HUkx0JEhpHTq
-----END PRIVATE KEY-----";

pub(crate) fn es256_key() -> Result<EncodingKey> {
    Ok(EncodingKey::from_ec_pem(ES256_PEM.as_bytes())?)
}

pub(crate) fn es256_jwk(kid: &str, key_use: PublicKeyUse) -> Result<Jwk> {
    let key = es256_key()?;
    let mut jwk = Jwk::from_encoding_key(&key, Algorithm::ES256)?;
    jwk.common.key_id = Some(kid.to_owned());
    jwk.common.public_key_use = Some(key_use);
    Ok(jwk)
}

pub(crate) fn signed(kid: &str, claims: &serde_json::Value) -> Result<String> {
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(kid.to_owned());
    Ok(encode(&header, claims, &es256_key()?)?)
}

pub(crate) fn options(issuer: &str) -> Result<ClientOptions> {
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

/// A status, perhaps with more headers, and a body.
pub(crate) type Answer = (&'static str, String);

pub(crate) fn not_found() -> Answer {
    ("404 Not Found", String::new())
}

/// Answers each request by its text, such as `GET /certs`. Behind it come the login and the body, if there are any.
pub(crate) fn serve<F>(listener: TcpListener, answer: impl Fn(String) -> F + Send + Sync + 'static)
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
                let length = headers
                    .to_ascii_lowercase()
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:")?.trim().parse().ok());
                let mut body = vec![0; length.unwrap_or(0)];
                stream.read_exact(&mut body).await?;
                let request = request.trim_end().trim_end_matches(" HTTP/1.1");
                let login = headers.lines().find_map(|line| {
                    let (name, value) = line.split_once(": ")?;
                    name.eq_ignore_ascii_case("authorization").then_some(value)
                });
                let body = String::from_utf8_lossy(&body);
                let request = [Some(request), login, Some(&*body).filter(|b| !b.is_empty())];
                let request: Vec<_> = request.into_iter().flatten().collect();
                let (head, body) = answer(request.join(" ")).await;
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

pub(crate) fn discovery(issuer: &str) -> serde_json::Value {
    serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oidc/authorize"),
        "token_endpoint": format!("{issuer}/oidc/token"),
        "jwks_uri": format!("{issuer}/oidc/certs"),
    })
}
