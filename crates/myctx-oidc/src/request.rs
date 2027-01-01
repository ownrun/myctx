//! Requests to the provider, and to which addresses they may go.

use std::net::IpAddr;

use anyhow::{Context as _, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use myctx_net_guard::is_public_ip;
use myctx_secret::SecretText;
use myctx_types::is_loopback_url;
use reqwest::header;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::options::{ClientAuthMethod, ClientOptions, IntrospectionOptions};

pub(crate) const MAX_RESPONSE_BYTES: usize = 256 * 1024;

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
        Some(Host::Ipv4(ip)) => !is_public_ip(ip.into()),
        Some(Host::Ipv6(ip)) => !is_public_ip(ip.into()),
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

/// No error shows the address, because it can have a password in it.
pub(crate) fn validate_endpoint_url(
    raw: &str,
    label: &str,
    issuer_url: &Url,
    allow_internal_rewrite: bool,
) -> Result<Url> {
    let parsed = Url::parse(raw).with_context(|| format!("invalid {label} URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!("{label} must not contain userinfo");
    }
    if parsed.fragment().is_some() {
        anyhow::bail!("{label} must not contain a fragment");
    }
    if parsed.host_str().is_none() {
        anyhow::bail!("{label} missing host");
    }

    let issuer_is_loopback_http = issuer_url.scheme() == "http" && is_loopback_url(issuer_url);
    match parsed.scheme() {
        "https" => {}
        "http" if issuer_is_loopback_http && is_loopback_url(&parsed) => {}
        _ => {
            anyhow::bail!(
                "{label} must use https:// (loopback http:// is permitted only when provider issuer is loopback http://)"
            );
        }
    }

    if same_origin(&parsed, issuer_url) {
        if !allow_internal_rewrite && is_link_local_or_unspecified_ip(&parsed) {
            anyhow::bail!("{label} must not target link-local or unspecified IP addresses");
        }
    } else if issuer_is_loopback_http && is_loopback_url(&parsed) {
        // Local loopback test IdP targeting another local loopback port.
    } else if is_non_public_ip_or_localhost(&parsed) {
        anyhow::bail!(
            "{label} on a non-issuer origin must not target loopback, private, or link-local addresses"
        );
    }

    Ok(parsed)
}

fn rewrite_backend_url(target_url: Url, provider: &ClientOptions) -> Result<(Url, bool)> {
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

pub(crate) fn build_request(
    client: &reqwest::Client,
    provider: &ClientOptions,
    method: reqwest::Method,
    target_url: &str,
) -> Result<reqwest::RequestBuilder> {
    let issuer_url = Url::parse(provider.issuer.as_str()).context("invalid provider issuer URL")?;
    let target_url = validate_endpoint_url(
        target_url,
        "OIDC endpoint",
        &issuer_url,
        provider.internal_url.is_some(),
    )?;
    build_trusted_request(client, provider, method, target_url)
}

/// The operator's own `introspection_url` was validated with the configuration and may be on a
/// private address. A discovered endpoint gets the checks for discovered URLs.
pub(crate) fn build_introspection_request(
    client: &reqwest::Client,
    provider: &ClientOptions,
    introspection: &IntrospectionOptions,
    discovered: Option<&str>,
) -> Result<reqwest::RequestBuilder> {
    let method = reqwest::Method::POST;
    if let Some(url) = &introspection.url {
        return build_trusted_request(client, provider, method, url.clone());
    }
    let url = discovered
        .context("introspection has no address: none is set, and the provider names none")?;
    build_request(client, provider, method, url)
}

fn build_trusted_request(
    client: &reqwest::Client,
    provider: &ClientOptions,
    method: reqwest::Method,
    target_url: Url,
) -> Result<reqwest::RequestBuilder> {
    let (url, forward_host) = rewrite_backend_url(target_url, provider)?;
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

pub(crate) async fn read_bounded_json<T: serde::de::DeserializeOwned>(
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
        .is_some_and(|len| len > MAX_RESPONSE_BYTES as u64)
    {
        anyhow::bail!("{label} response exceeds {MAX_RESPONSE_BYTES} byte limit");
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("failed reading {label} response body"))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            anyhow::bail!("{label} response exceeds {MAX_RESPONSE_BYTES} byte limit");
        }
        buf.extend_from_slice(&chunk);
    }

    // Serde can quote the answer, which may have a token in it.
    serde_json::from_slice(&buf).map_err(|err| {
        anyhow::anyhow!(
            "failed to parse {label} JSON ({:?} error at line {} column {})",
            err.classify(),
            err.line(),
            err.column()
        )
    })
}

pub(crate) fn basic_auth(client_id: &str, secret: &SecretText) -> Zeroizing<String> {
    let enc_id: String = url::form_urlencoded::byte_serialize(client_id.as_bytes()).collect();
    let enc_secret: Zeroizing<String> =
        Zeroizing::new(url::form_urlencoded::byte_serialize(secret.expose().as_bytes()).collect());
    let raw_creds = Zeroizing::new(format!("{enc_id}:{}", enc_secret.as_str()));
    let creds = Zeroizing::new(STANDARD.encode(raw_creds.as_bytes()));
    Zeroizing::new(format!("Basic {}", creds.as_str()))
}

pub(crate) fn apply_client_auth(
    mut req: reqwest::RequestBuilder,
    form: &mut url::form_urlencoded::Serializer<'_, String>,
    provider: &ClientOptions,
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
            let auth_value = basic_auth(&provider.client_id, secret.as_ref());
            req = req.header(header::AUTHORIZATION, auth_value.as_str());
        }
        ClientAuthMethod::ClientSecretPost => {
            let secret = provider
                .client_secret
                .as_ref()
                .context("missing OIDC client secret for client_auth = \"client_secret_post\"")?;
            form.append_pair("client_id", provider.client_id.as_str());
            form.append_pair("client_secret", secret.as_ref().expose());
        }
    }
    Ok(req)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IntrospectionSecret;
    use crate::test_support::options;

    #[test]
    fn introspection_trusts_the_configured_url_but_checks_a_discovered_one() -> Result<()> {
        let client = reqwest::Client::new();
        let target = |configured: Option<&str>, discovered: Option<&str>| -> Result<String> {
            let provider = ClientOptions {
                internal_url: Some(Url::parse("http://login:8080")?),
                ..options("https://id.example.com")?
            };
            let introspection = IntrospectionOptions {
                url: configured.map(Url::parse).transpose()?,
                client_id: Some("myctx-rs".into()),
                client_secret: Some(IntrospectionSecret::new("test".into())),
            };
            let request =
                build_introspection_request(&client, &provider, &introspection, discovered)?;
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
    fn an_address_with_a_login_is_refused_without_showing_it() -> Result<()> {
        let issuer = Url::parse("https://id.example.com")?;
        [
            "https://alice:secret@id.example.com/",
            "https://alice:secret@id.example.com:port/",
        ]
        .into_iter()
        .try_for_each(|address| {
            let error = validate_endpoint_url(address, "jwks_uri", &issuer, false)
                .err()
                .context("the address was accepted")?;
            let text = format!("{error:#} {error:?}");
            assert!(
                text.contains("jwks_uri") && !text.contains("secret"),
                "{text}"
            );
            Ok(())
        })
    }

    #[test]
    fn validate_endpoint_url_blocks_rfc6890_non_public_ips_on_non_issuer_origins() -> Result<()> {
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
                validate_endpoint_url(blocked, "jwks_uri", &issuer, false).is_err(),
                "expected SSRF guard to block {blocked}"
            );
        });
        // Hostnames are not resolved, so a provider may use a private address behind a name.
        validate_endpoint_url("https://keys.example.net/jwks", "jwks_uri", &issuer, false)?;
        assert!(
            validate_endpoint_url("https://142.250.185.109/jwks", "jwks_uri", &issuer, false)
                .is_ok()
        );
        assert!(
            validate_endpoint_url(
                "https://[2607:f8b0:4005:80b::2005]/jwks",
                "jwks_uri",
                &issuer,
                false
            )
            .is_ok()
        );
        Ok(())
    }
}
