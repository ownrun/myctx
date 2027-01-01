//! The address of a request and its signature.

use std::time::SystemTime;

use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    PayloadChecksumKind, PercentEncodingMode, SessionTokenMode, SignableBody, SignableRequest,
    SigningParams, SigningSettings, UriPathNormalizationMode,
};
use aws_sigv4::sign::v4;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

use crate::error::S3Error;
use crate::options::{S3Connection, S3Credentials};

/// RFC 3986 unreserved character complement: encode everything except ALPHA / DIGIT / `-` / `.` / `_` / `~`.
const RFC3986_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// The address of an object, or of the bucket without a key, and the `Host` header for it.
pub(crate) fn url_and_host(
    connection: &S3Connection,
    key: Option<&str>,
    query: &[(&str, &str)],
) -> Result<(String, String), S3Error> {
    let scheme = connection.endpoint.scheme();
    let base_host = connection
        .endpoint
        .host_str()
        .ok_or_else(|| S3Error::Protocol("S3 endpoint URL missing host".to_string()))?;
    let host_only = if connection.path_style {
        base_host.to_string()
    } else {
        format!("{}.{base_host}", connection.bucket)
    };
    let host_header = match connection.endpoint.port() {
        Some(port) => format!("{host_only}:{port}"),
        None => host_only,
    };

    let base_path = connection.endpoint.path().trim_end_matches('/');
    let encoded_key = key.map(encode_s3_key_path);
    let full_path = if connection.path_style {
        let encoded_bucket = rfc3986_encode(&connection.bucket);
        match encoded_key {
            Some(ref k) if !k.is_empty() => format!("{base_path}/{encoded_bucket}/{k}"),
            _ => format!("{base_path}/{encoded_bucket}"),
        }
    } else {
        match encoded_key {
            Some(ref k) if !k.is_empty() => format!("{base_path}/{k}"),
            _ if base_path.is_empty() => "/".to_string(),
            _ => base_path.to_string(),
        }
    };

    let mut url = format!("{scheme}://{host_header}{full_path}");
    if !query.is_empty() {
        let mut encoded_pairs: Vec<(String, String)> = query
            .iter()
            .map(|(k, v)| (rfc3986_encode(k), rfc3986_encode(v)))
            .collect();
        encoded_pairs.sort();
        url.push('?');
        encoded_pairs.iter().enumerate().for_each(|(idx, (k, v))| {
            if idx > 0 {
                url.push('&');
            }
            url.push_str(k);
            url.push('=');
            url.push_str(v);
        });
    }

    Ok((url, host_header))
}

/// Adds the signature to `extra_headers`, and marks what nobody may see in a log.
pub(crate) fn sign(
    credentials: &S3Credentials,
    region: &str,
    method: &Method,
    url: &str,
    host_header: &str,
    extra_headers: &[(&str, String)],
    signable_body: SignableBody<'_>,
) -> Result<HeaderMap, S3Error> {
    let mut signing_settings = SigningSettings::default();
    signing_settings.percent_encoding_mode = PercentEncodingMode::Single;
    signing_settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
    signing_settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
    signing_settings.session_token_mode = SessionTokenMode::Include;

    let mut headers_to_sign: Vec<(&str, &str)> = Vec::with_capacity(extra_headers.len() + 1);
    headers_to_sign.push(("host", host_header));
    extra_headers.iter().for_each(|(k, v)| {
        headers_to_sign.push((*k, v.as_str()));
    });

    let signable_req = SignableRequest::new(
        method.as_str(),
        url,
        headers_to_sign.iter().copied(),
        signable_body,
    )
    .map_err(|err| S3Error::Signing(err.into()))?;

    let (instructions, _sig) = credentials
        .secret_access_key
        .as_ref()
        .expose_to(|secret_access_key| {
            let identity = Credentials::new(
                credentials.access_key_id.as_ref().expose(),
                secret_access_key,
                credentials
                    .session_token
                    .as_ref()
                    .map(|t| t.as_ref().expose().to_string()),
                None,
                "myctx-s3",
            )
            .into();
            let signing_params: SigningParams<'_> = v4::SigningParams::builder()
                .identity(&identity)
                .region(region)
                .name("s3")
                .time(SystemTime::now())
                .settings(signing_settings)
                .build()
                .map_err(|err| S3Error::Signing(err.into()))?
                .into();
            aws_sigv4::http_request::sign(signable_req, &signing_params)
                .map_err(|err| S3Error::Signing(err.into()))
        })?
        .into_parts();

    let mut header_map = HeaderMap::new();
    extra_headers.iter().try_for_each(|(k, v)| {
        let name =
            HeaderName::from_bytes(k.as_bytes()).map_err(|err| S3Error::Signing(err.into()))?;
        let val = HeaderValue::from_str(v).map_err(|err| S3Error::Signing(err.into()))?;
        header_map.insert(name, val);
        Ok::<_, S3Error>(())
    })?;
    instructions.headers().into_iter().try_for_each(|(k, v)| {
        let name =
            HeaderName::from_bytes(k.as_bytes()).map_err(|err| S3Error::Signing(err.into()))?;
        let mut val = HeaderValue::from_str(v).map_err(|err| S3Error::Signing(err.into()))?;
        if k.eq_ignore_ascii_case("authorization") || k.eq_ignore_ascii_case("x-amz-security-token")
        {
            val.set_sensitive(true);
        }
        header_map.insert(name, val);
        Ok::<_, S3Error>(())
    })?;
    Ok(header_map)
}

fn rfc3986_encode(input: &str) -> String {
    utf8_percent_encode(input, RFC3986_ENCODE_SET).to_string()
}

fn encode_s3_key_path(key: &str) -> String {
    let trimmed = key.trim_start_matches('/');
    trimmed
        .split('/')
        .map(rfc3986_encode)
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use anyhow::Result;

    use super::*;
    use crate::client::tests::test_s3_connection_and_creds;

    #[test]
    fn url_builder_handles_path_style_and_virtual_host_and_rfc3986_encoding() -> Result<()> {
        let (base, _creds) = test_s3_connection_and_creds(
            "https://s3.us-east-1.amazonaws.com".to_string(),
            "my-vault-bucket",
            120,
        )?;

        let (url, host) = url_and_host(
            &base,
            Some("prod/blobs/aa/bb/id"),
            &[("continuation-token", "a/b+c=d"), ("list-type", "2")],
        )?;
        assert_eq!(host, "s3.us-east-1.amazonaws.com");
        assert_eq!(
            url,
            "https://s3.us-east-1.amazonaws.com/my-vault-bucket/prod/blobs/aa/bb/id?continuation-token=a%2Fb%2Bc%3Dd&list-type=2"
        );

        let vhost = S3Connection {
            path_style: false,
            ..base
        };
        let (vurl, vhost) = url_and_host(&vhost, Some("prod/keys/gen-1.age"), &[])?;
        assert_eq!(vhost, "my-vault-bucket.s3.us-east-1.amazonaws.com");
        assert_eq!(
            vurl,
            "https://my-vault-bucket.s3.us-east-1.amazonaws.com/prod/keys/gen-1.age"
        );
        Ok(())
    }
}
