//! One request to S3 and its answer.

use std::fmt;
use std::time::{Duration, SystemTime};

use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    PayloadChecksumKind, PercentEncodingMode, SessionTokenMode, SignableBody, SignableRequest,
    SigningParams, SigningSettings, UriPathNormalizationMode, sign,
};
use aws_sigv4::sign::v4;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use futures_util::{Stream, TryStreamExt as _};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use md5::{Digest as _, Md5};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rand::RngExt as _;
use url::Url;

use crate::answers::{
    CompleteMultipartOutput, CompletedPart, DeleteObjectsOutput, HeadObjectOutput,
    ListObjectsV2Output, PutObjectOutput,
};
use crate::byte_range::{ByteRange, ContentRangeHeader};
use crate::download::GetObjectOutput;
use crate::error::S3Error;
use crate::etag::{PutCondition, normalize_etag};
use crate::options::{S3Connection, S3Credentials, S3Limits, S3SseMode};
use crate::xml::{
    build_complete_multipart_xml, build_delete_objects_xml, parse_complete_multipart_xml,
    parse_delete_objects_xml, parse_initiate_multipart_upload_xml, parse_list_objects_v2_xml,
    try_parse_s3_xml_error,
};

/// RFC 3986 unreserved character complement: encode everything except ALPHA / DIGIT / `-` / `.` / `_` / `~`.
const RFC3986_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Minimum per-part total timeout applied to streaming uploads (`360 s`).
const MIN_STREAMING_UPLOAD_TIMEOUT: Duration = Duration::from_secs(360);

/// Maximum retry attempts for idempotent/buffered S3 operations on transient failures.
const MAX_RETRY_ATTEMPTS: usize = 4;

/// Base backoff duration for transient S3 retries (`100 ms`).
const BASE_BACKOFF: Duration = Duration::from_millis(100);

/// Cap on Retry-After / backoff delay (`10 s`).
const MAX_BACKOFF: Duration = Duration::from_secs(10);

/// Maximum XML error/metadata response body size (`2 MiB`) to prevent OOM from rogue endpoints.
const MAX_XML_BODY_BYTES: usize = 2 * 1024 * 1024;

/// AWS SigV4 S3 HTTP client over `reqwest` with streaming support.
#[derive(Clone)]
pub struct S3Client {
    http: reqwest::Client,
    streaming_upload_http: reqwest::Client,
    endpoint_url: Url,
    region: String,
    bucket: String,
    path_style: bool,
    sse: S3SseMode,
    request_timeout: Duration,
    streaming_upload_timeout: Duration,
    credentials: S3Credentials,
    limits: S3Limits,
}

impl fmt::Debug for S3Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Client")
            .field("endpoint_url", &self.endpoint_url.as_str())
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("path_style", &self.path_style)
            .field("sse", &self.sse)
            .field("credentials", &self.credentials)
            .finish()
    }
}

impl S3Client {
    pub fn new(connection: &S3Connection, credentials: &S3Credentials) -> Result<Self, S3Error> {
        let request_timeout = connection.request_timeout;
        let streaming_upload_timeout = request_timeout.max(MIN_STREAMING_UPLOAD_TIMEOUT);
        let builder = || {
            reqwest::Client::builder()
                .connect_timeout(connection.connect_timeout)
                .redirect(reqwest::redirect::Policy::none())
        };
        // `read_timeout` also runs while a body is sent. It would end a streamed part of a person
        // with a slow connection long before `streaming_upload_timeout`.
        let streaming_upload_http = builder().build()?;
        let http = builder()
            // Use `read_timeout` (per-chunk idle timeout) on the shared client so large streaming
            // `GetObject` downloads are never cut off at `request_timeout`; bounded control
            // operations still enforce a total per-request `.timeout(self.request_timeout)`.
            .read_timeout(request_timeout)
            .build()?;

        Ok(Self {
            http,
            streaming_upload_http,
            endpoint_url: connection.endpoint.clone(),
            region: connection.region.as_str().to_string(),
            bucket: connection.bucket.as_str().to_string(),
            path_style: connection.path_style,
            sse: connection.sse,
            request_timeout,
            streaming_upload_timeout,
            credentials: credentials.clone(),
            limits: connection.limits,
        })
    }

    pub fn limits(&self) -> &S3Limits {
        &self.limits
    }

    /// Return the total per-part timeout applied to streaming uploads (`upload_part_stream`).
    fn streaming_upload_timeout(&self) -> Duration {
        self.streaming_upload_timeout
    }

    /// Override the total per-part timeout applied to streaming uploads (`upload_part_stream`).
    #[cfg(test)]
    fn with_streaming_upload_timeout(mut self, timeout: Duration) -> Self {
        self.streaming_upload_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// `PutObject`: `PUT /<key>` with optional strict conditional CAS (`If-None-Match: *` or
    /// `If-Match: <etag>`). Retries unconditional buffered puts on transient 5xx/429 errors;
    /// never retries conditional writes (`If-None-Match` / `If-Match`) on ambiguous transport
    /// errors so an already-committed attempt never returns a misleading 412.
    pub async fn put_object(
        &self,
        key: &str,
        body: Bytes,
        condition: PutCondition,
    ) -> Result<PutObjectOutput, S3Error> {
        let is_conditional = !matches!(condition, PutCondition::None);
        let condition_header = match condition {
            PutCondition::None => None,
            PutCondition::IfNoneMatchStar => Some(("if-none-match", "*".to_string())),
            PutCondition::IfMatch(etag) => {
                let normalized = normalize_etag(&etag)?;
                Some(("if-match", normalized))
            }
        };

        let attempt = || {
            let body = body.clone();
            let cond = condition_header.clone();
            async move {
                let mut extra_headers =
                    vec![("content-type", "application/octet-stream".to_string())];
                if self.sse == S3SseMode::Aes256 {
                    extra_headers.push(("x-amz-server-side-encryption", "AES256".to_string()));
                }
                if let Some((k, v)) = cond {
                    extra_headers.push((k, v));
                }
                extra_headers.push(("content-length", body.len().to_string()));

                let resp = self
                    .send_signed_buffered(Method::PUT, Some(key), &[], &extra_headers, body)
                    .await?;
                let status = resp.status();
                if status.is_success() {
                    let etag = extract_required_etag(resp.headers(), "PutObject")?;
                    return Ok(PutObjectOutput { etag });
                }
                Err(parse_error_response(status, resp, Some(key), self.request_timeout).await)
            }
        };

        if is_conditional {
            self.retry_loop_if(attempt, S3Error::is_retryable_for_conditional_write)
                .await
        } else {
            self.retry_loop(attempt).await
        }
    }

    /// `GetObject`: `GET /<key>` of a whole object.
    pub async fn get_object(&self, key: &str) -> Result<GetObjectOutput, S3Error> {
        let resp = self.send_get(key, &[], StatusCode::OK).await?;
        Ok(GetObjectOutput::new(
            extract_optional_etag(resp.headers())?,
            parse_content_length(resp.headers())?,
            self.request_timeout,
            resp,
        ))
    }

    /// `GetObject` with `Range`, and with `If-Match` if there is an ETag. Also returns the size of the whole object.
    ///
    /// Any other bytes than those of `range` are an error, also a whole object from a proxy that ignores `Range`.
    pub async fn get_range(
        &self,
        key: &str,
        range: ByteRange,
        if_match: Option<&str>,
    ) -> Result<(GetObjectOutput, u64), S3Error> {
        let mut headers = vec![("range", range.to_string())];
        if let Some(etag) = if_match {
            headers.push(("if-match", normalize_etag(etag)?));
        }
        let resp = self
            .send_get(key, &headers, StatusCode::PARTIAL_CONTENT)
            .await?;
        // First what cannot be read, so that the caller can try again. Another range is final for an upload.
        let etag = extract_optional_etag(resp.headers())?;
        let length = parse_content_length(resp.headers())?;
        match parse_content_range(resp.headers())? {
            Some(found) if range.is(found, length) => Ok((
                GetObjectOutput::new(etag, length, self.request_timeout, resp),
                found.total,
            )),
            found => Err(S3Error::OtherRange {
                wanted: range,
                found,
                length,
            }),
        }
    }

    /// Any other status than `wanted` is an error.
    async fn send_get(
        &self,
        key: &str,
        headers: &[(&str, String)],
        wanted: StatusCode,
    ) -> Result<reqwest::Response, S3Error> {
        self.retry_loop(|| async move {
            let resp = self
                .send_signed_buffered_inner(
                    Method::GET,
                    Some(key),
                    &[],
                    headers,
                    Bytes::new(),
                    false,
                )
                .await?;
            let status = resp.status();
            if status == wanted {
                return Ok(resp);
            }
            if status == StatusCode::OK {
                return Err(S3Error::Protocol(format!(
                    "S3 returned 200 OK instead of 206 Partial Content for Range GET on {key}"
                )));
            }
            Err(parse_error_response(status, resp, Some(key), self.request_timeout).await)
        })
        .await
    }

    /// `HeadObject`: `HEAD /<key>`, returning `Ok(None)` on `404`.
    pub async fn head_object(&self, key: &str) -> Result<Option<HeadObjectOutput>, S3Error> {
        self.retry_loop(|| async move {
            let resp = self
                .send_signed_buffered(Method::HEAD, Some(key), &[], &[], Bytes::new())
                .await?;
            let status = resp.status();
            if status == StatusCode::NOT_FOUND {
                return Ok(None);
            }
            if !status.is_success() {
                return Err(
                    parse_error_response(status, resp, Some(key), self.request_timeout).await,
                );
            }
            let headers = resp.headers();
            let content_length = parse_content_length(headers)?.ok_or_else(|| {
                S3Error::Protocol(format!("HeadObject for {key} missing Content-Length"))
            })?;
            let etag = extract_optional_etag(headers)?;
            Ok(Some(HeadObjectOutput {
                content_length,
                etag,
            }))
        })
        .await
    }

    /// `DeleteObject`: `DELETE /<key>` (idempotent: treats 204/200/404 as success).
    pub async fn delete_object(&self, key: &str) -> Result<(), S3Error> {
        self.retry_loop(|| async move {
            let resp = self
                .send_signed_buffered(Method::DELETE, Some(key), &[], &[], Bytes::new())
                .await?;
            let status = resp.status();
            if status.is_success() || status == StatusCode::NOT_FOUND {
                return Ok(());
            }
            Err(parse_error_response(status, resp, Some(key), self.request_timeout).await)
        })
        .await
    }

    /// `CreateMultipartUpload`: `POST /<key>?uploads`, returning `UploadId`.
    pub async fn create_multipart_upload(&self, key: &str) -> Result<String, S3Error> {
        self.retry_loop(|| async move {
            let mut extra_headers = vec![("content-type", "application/octet-stream".to_string())];
            if self.sse == S3SseMode::Aes256 {
                extra_headers.push(("x-amz-server-side-encryption", "AES256".to_string()));
            }
            let resp = self
                .send_signed_buffered(
                    Method::POST,
                    Some(key),
                    &[("uploads", "")],
                    &extra_headers,
                    Bytes::new(),
                )
                .await?;
            let status = resp.status();
            if !status.is_success() {
                return Err(
                    parse_error_response(status, resp, Some(key), self.request_timeout).await,
                );
            }
            let body = read_bounded_xml_body(resp, self.request_timeout).await?;
            if let Some(err) = try_parse_s3_xml_error(&body, status, None) {
                return Err(err);
            }
            parse_initiate_multipart_upload_xml(&body)
        })
        .await
    }

    fn check_part_number(&self, part_number: u32) -> Result<(), S3Error> {
        let max_parts = self.limits.max_parts.get();
        if (1..=max_parts).contains(&part_number) {
            return Ok(());
        }
        Err(S3Error::Protocol(format!(
            "invalid S3 multipart part_number {part_number} (expected 1..={max_parts})"
        )))
    }

    /// 6a. `UploadPart` (buffered): `PUT /<key>?partNumber=N&uploadId=ID`.
    /// Retries identical buffered bytes on transient 5xx/429 errors.
    pub async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        body: Bytes,
    ) -> Result<CompletedPart, S3Error> {
        self.check_part_number(part_number)?;
        let part_num_str = part_number.to_string();
        self.retry_loop(|| {
            let body = body.clone();
            let part_num_str = part_num_str.clone();
            async move {
                let extra_headers = vec![("content-length", body.len().to_string())];
                let resp = self
                    .send_signed_buffered(
                        Method::PUT,
                        Some(key),
                        &[("partNumber", &part_num_str), ("uploadId", upload_id)],
                        &extra_headers,
                        body,
                    )
                    .await?;
                let status = resp.status();
                if status.is_success() {
                    let etag = extract_required_etag(resp.headers(), "UploadPart")?;
                    return Ok(CompletedPart { part_number, etag });
                }
                Err(parse_error_response(status, resp, Some(key), self.request_timeout).await)
            }
        })
        .await
    }

    /// 6b. `UploadPart` (streaming, `UNSIGNED-PAYLOAD`, single attempt -- never replays consumed stream).
    pub async fn upload_part_stream(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        content_length: u64,
        body: impl Stream<Item = std::io::Result<Bytes>> + Send + 'static,
    ) -> Result<CompletedPart, S3Error> {
        self.check_part_number(part_number)?;
        let part_num_str = part_number.to_string();
        let extra_headers = vec![("content-length", content_length.to_string())];
        let resp = self
            .send_signed_streaming(
                Method::PUT,
                Some(key),
                &[("partNumber", &part_num_str), ("uploadId", upload_id)],
                &extra_headers,
                reqwest::Body::wrap_stream(body),
            )
            .await?;
        let status = resp.status();
        if status.is_success() {
            let etag = extract_required_etag(resp.headers(), "UploadPart")?;
            return Ok(CompletedPart { part_number, etag });
        }
        Err(parse_error_response(status, resp, Some(key), self.request_timeout).await)
    }

    /// `CompleteMultipartUpload`: `POST /<key>?uploadId=ID` with `quick-xml` serialized XML body.
    /// Strictly inspects HTTP `200 OK` bodies for top-level `<Error>` XML elements!
    pub async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[CompletedPart],
    ) -> Result<CompleteMultipartOutput, S3Error> {
        if parts.is_empty() {
            return Err(S3Error::Protocol(
                "CompleteMultipartUpload requires at least one part".to_string(),
            ));
        }
        let mut sorted: Vec<CompletedPart> = parts.to_vec();
        sorted.sort_by_key(|p| p.part_number);
        sorted.windows(2).try_for_each(|pair| {
            if pair[0].part_number == pair[1].part_number {
                return Err(S3Error::Protocol(format!(
                    "duplicate part_number {} in CompleteMultipartUpload",
                    pair[0].part_number
                )));
            }
            Ok::<_, S3Error>(())
        })?;
        sorted.iter_mut().try_for_each(|part| {
            part.etag = normalize_etag(&part.etag)?;
            Ok::<_, S3Error>(())
        })?;

        let xml_body = build_complete_multipart_xml(&sorted)?;
        let extra_headers = vec![
            ("content-type", "application/xml".to_string()),
            ("content-length", xml_body.len().to_string()),
        ];

        // Do NOT blindly retry CompleteMultipartUpload on ambiguous transport error, because
        // S3 may have already committed the object and a retry would return 404 NoSuchUpload.
        // The caller has to look at the object to learn what happened.
        let resp = self
            .send_signed_buffered(
                Method::POST,
                Some(key),
                &[("uploadId", upload_id)],
                &extra_headers,
                xml_body,
            )
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(parse_error_response(status, resp, Some(key), self.request_timeout).await);
        }
        let body = read_bounded_xml_body(resp, self.request_timeout).await?;
        if let Some(err) = try_parse_s3_xml_error(&body, status, None) {
            return Err(err);
        }
        let etag = parse_complete_multipart_xml(&body)?;
        Ok(CompleteMultipartOutput { etag })
    }

    /// `AbortMultipartUpload`: `DELETE /<key>?uploadId=ID` (tolerates `404` / `NoSuchUpload`).
    pub async fn abort_multipart_upload(&self, key: &str, upload_id: &str) -> Result<(), S3Error> {
        self.retry_loop(|| async move {
            let resp = self
                .send_signed_buffered(
                    Method::DELETE,
                    Some(key),
                    &[("uploadId", upload_id)],
                    &[],
                    Bytes::new(),
                )
                .await?;
            let status = resp.status();
            if status.is_success() || status == StatusCode::NOT_FOUND {
                return Ok(());
            }
            let err = parse_error_response(status, resp, Some(key), self.request_timeout).await;
            if err.is_no_such_upload() {
                return Ok(());
            }
            Err(err)
        })
        .await
    }

    /// `ListObjectsV2`: `GET /?list-type=2&prefix=...&max-keys=...[&continuation-token=...]`.
    pub async fn list_objects_v2(
        &self,
        prefix: &str,
        continuation_token: Option<&str>,
        max_keys: usize,
    ) -> Result<ListObjectsV2Output, S3Error> {
        let max_keys_clamped = max_keys.clamp(1, 1000).to_string();
        let token_owned = continuation_token.map(str::to_string);
        self.retry_loop(|| {
            let max_keys_clamped = max_keys_clamped.clone();
            let token_owned = token_owned.clone();
            async move {
                let mut query: Vec<(&str, &str)> =
                    vec![("list-type", "2"), ("max-keys", &max_keys_clamped)];
                if !prefix.is_empty() {
                    query.push(("prefix", prefix));
                }
                if let Some(ref tok) = token_owned {
                    query.push(("continuation-token", tok));
                }
                let resp = self
                    .send_signed_buffered(Method::GET, None, &query, &[], Bytes::new())
                    .await?;
                let status = resp.status();
                if !status.is_success() {
                    return Err(
                        parse_error_response(status, resp, None, self.request_timeout).await,
                    );
                }
                let body = read_bounded_xml_body(resp, self.request_timeout).await?;
                if let Some(err) = try_parse_s3_xml_error(&body, status, None) {
                    return Err(err);
                }
                parse_list_objects_v2_xml(&body)
            }
        })
        .await
    }

    /// `DeleteObjects`: `POST /?delete` with `Content-MD5` and `<DeleteResult><Error>` reporting.
    pub async fn delete_objects(&self, keys: &[String]) -> Result<DeleteObjectsOutput, S3Error> {
        if keys.is_empty() {
            return Ok(DeleteObjectsOutput::default());
        }
        let max_deletions = self.limits.max_deletions.get();
        if keys.len() > max_deletions {
            return Err(S3Error::Protocol(format!(
                "DeleteObjects batch size {} exceeds S3 maximum {max_deletions}",
                keys.len()
            )));
        }
        let xml_body = build_delete_objects_xml(keys)?;
        let md5_digest = Md5::digest(&xml_body);
        let content_md5 = BASE64_STANDARD.encode(md5_digest);

        self.retry_loop(|| {
            let xml_body = xml_body.clone();
            let content_md5 = content_md5.clone();
            async move {
                let extra_headers = vec![
                    ("content-type", "application/xml".to_string()),
                    ("content-md5", content_md5),
                    ("content-length", xml_body.len().to_string()),
                ];
                let resp = self
                    .send_signed_buffered(
                        Method::POST,
                        None,
                        &[("delete", "")],
                        &extra_headers,
                        xml_body,
                    )
                    .await?;
                let status = resp.status();
                if !status.is_success() {
                    return Err(
                        parse_error_response(status, resp, None, self.request_timeout).await,
                    );
                }
                let body = read_bounded_xml_body(resp, self.request_timeout).await?;
                if let Some(err) = try_parse_s3_xml_error(&body, status, None) {
                    return Err(err);
                }
                parse_delete_objects_xml(&body)
            }
        })
        .await
    }

    fn build_request_url_and_host(
        &self,
        key: Option<&str>,
        query: &[(&str, &str)],
    ) -> Result<(String, String), S3Error> {
        let scheme = self.endpoint_url.scheme();
        let base_host = self
            .endpoint_url
            .host_str()
            .ok_or_else(|| S3Error::Protocol("S3 endpoint URL missing host".to_string()))?;
        let host_only = if self.path_style {
            base_host.to_string()
        } else {
            format!("{}.{base_host}", self.bucket)
        };
        let host_header = match self.endpoint_url.port() {
            Some(port) => format!("{host_only}:{port}"),
            None => host_only,
        };

        let base_path = self.endpoint_url.path().trim_end_matches('/');
        let encoded_key = key.map(encode_s3_key_path);
        let full_path = if self.path_style {
            let encoded_bucket = rfc3986_encode(&self.bucket);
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

    fn sign_request(
        &self,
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

        let (instructions, _sig) = self
            .credentials
            .secret_access_key
            .as_ref()
            .expose_to(|secret_access_key| {
                let identity = Credentials::new(
                    self.credentials.access_key_id.as_ref().expose(),
                    secret_access_key,
                    self.credentials
                        .session_token
                        .as_ref()
                        .map(|t| t.as_ref().expose().to_string()),
                    None,
                    "myctx-s3",
                )
                .into();
                let signing_params: SigningParams<'_> = v4::SigningParams::builder()
                    .identity(&identity)
                    .region(&self.region)
                    .name("s3")
                    .time(SystemTime::now())
                    .settings(signing_settings)
                    .build()
                    .map_err(|err| S3Error::Signing(err.into()))?
                    .into();
                sign(signable_req, &signing_params).map_err(|err| S3Error::Signing(err.into()))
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
            if k.eq_ignore_ascii_case("authorization")
                || k.eq_ignore_ascii_case("x-amz-security-token")
            {
                val.set_sensitive(true);
            }
            header_map.insert(name, val);
            Ok::<_, S3Error>(())
        })?;
        Ok(header_map)
    }

    async fn send_signed_buffered(
        &self,
        method: Method,
        key: Option<&str>,
        query: &[(&str, &str)],
        extra_headers: &[(&str, String)],
        body: Bytes,
    ) -> Result<reqwest::Response, S3Error> {
        self.send_signed_buffered_inner(method, key, query, extra_headers, body, true)
            .await
    }

    async fn send_signed_buffered_inner(
        &self,
        method: Method,
        key: Option<&str>,
        query: &[(&str, &str)],
        extra_headers: &[(&str, String)],
        body: Bytes,
        apply_total_timeout: bool,
    ) -> Result<reqwest::Response, S3Error> {
        let (url, host_header) = self.build_request_url_and_host(key, query)?;
        let header_map = self.sign_request(
            &method,
            &url,
            &host_header,
            extra_headers,
            SignableBody::Bytes(&body),
        )?;
        let mut req = self.http.request(method, &url).headers(header_map);
        if apply_total_timeout {
            req = req.timeout(self.request_timeout);
        }
        if !body.is_empty() {
            req = req.body(body);
        }
        req.send().await.map_err(S3Error::Transport)
    }

    async fn send_signed_streaming(
        &self,
        method: Method,
        key: Option<&str>,
        query: &[(&str, &str)],
        extra_headers: &[(&str, String)],
        body: reqwest::Body,
    ) -> Result<reqwest::Response, S3Error> {
        let (url, host_header) = self.build_request_url_and_host(key, query)?;
        let header_map = self.sign_request(
            &method,
            &url,
            &host_header,
            extra_headers,
            SignableBody::UnsignedPayload,
        )?;
        self.streaming_upload_http
            .request(method, &url)
            .headers(header_map)
            .timeout(self.streaming_upload_timeout())
            .body(body)
            .send()
            .await
            .map_err(S3Error::Transport)
    }

    async fn retry_loop<T, F, Fut>(&self, op: F) -> Result<T, S3Error>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, S3Error>>,
    {
        self.retry_loop_if(op, S3Error::is_retryable).await
    }

    async fn retry_loop_if<T, F, Fut, P>(&self, mut op: F, can_retry: P) -> Result<T, S3Error>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, S3Error>>,
        P: Fn(&S3Error) -> bool,
    {
        let mut attempt = 0usize;
        loop {
            match op().await {
                Ok(val) => return Ok(val),
                Err(err) => {
                    attempt += 1;
                    if !can_retry(&err) || attempt >= MAX_RETRY_ATTEMPTS {
                        return Err(err);
                    }
                    let delay = compute_retry_delay(attempt, err.retry_after());
                    tracing::warn!(
                        attempt,
                        delay_ms = delay.as_millis() as u64,
                        error = %format!("{:#}", anyhow::Error::from(err)),
                        "transient S3 error; retrying with backoff"
                    );
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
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

fn compute_retry_delay(attempt: usize, retry_after: Option<Duration>) -> Duration {
    if let Some(ra) = retry_after {
        return ra.min(MAX_BACKOFF);
    }
    let exp = BASE_BACKOFF.saturating_mul(1u32 << attempt.min(6));
    let exp_ms = u64::try_from(exp.as_millis()).unwrap_or(u64::MAX);
    let jitter_ms = if exp_ms > 0 {
        rand::rng().random_range(0..=exp_ms)
    } else {
        0
    };
    Duration::from_millis((exp_ms / 2).saturating_add(jitter_ms / 2)).min(MAX_BACKOFF)
}

fn extract_optional_etag(headers: &HeaderMap) -> Result<Option<String>, S3Error> {
    let Some(val) = headers.get(http::header::ETAG) else {
        return Ok(None);
    };
    let s = val
        .to_str()
        .map_err(|_not_text| S3Error::Protocol("non-ASCII ETag header".to_string()))?;
    normalize_etag(s).map(Some)
}

fn extract_required_etag(headers: &HeaderMap, op: &str) -> Result<String, S3Error> {
    extract_optional_etag(headers)?
        .ok_or_else(|| S3Error::Protocol(format!("S3 {op} response missing ETag header")))
}

fn parse_content_length(headers: &HeaderMap) -> Result<Option<u64>, S3Error> {
    let Some(val) = headers.get(http::header::CONTENT_LENGTH) else {
        return Ok(None);
    };
    let s = val
        .to_str()
        .map_err(|_not_text| S3Error::Protocol("non-ASCII Content-Length header".to_string()))?;
    let parsed = s.trim().parse::<u64>().map_err(|_not_a_number| {
        S3Error::Protocol(format!("invalid Content-Length header: {s:?}"))
    })?;
    Ok(Some(parsed))
}

fn parse_content_range(headers: &HeaderMap) -> Result<Option<ContentRangeHeader>, S3Error> {
    let Some(val) = headers.get(http::header::CONTENT_RANGE) else {
        return Ok(None);
    };
    let s = val
        .to_str()
        .map_err(|_not_text| S3Error::Protocol("non-ASCII Content-Range header".to_string()))?;
    ContentRangeHeader::parse(s).map(Some)
}

fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    let val = headers.get(http::header::RETRY_AFTER)?;
    let s = val.to_str().ok()?.trim();
    s.parse::<u64>()
        .ok()
        .map(|secs| Duration::from_secs(secs).min(MAX_BACKOFF))
}

async fn read_bounded_xml_body(
    resp: reqwest::Response,
    body_timeout: Duration,
) -> Result<String, S3Error> {
    tokio::time::timeout(body_timeout, async move {
        let mut out = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.try_next().await.map_err(S3Error::Transport)? {
            if out.len().saturating_add(chunk.len()) > MAX_XML_BODY_BYTES {
                return Err(S3Error::Protocol(format!(
                    "S3 XML response exceeded {MAX_XML_BODY_BYTES} byte limit"
                )));
            }
            out.extend_from_slice(&chunk);
        }
        String::from_utf8(out).map_err(|_not_text| {
            S3Error::Protocol("S3 XML response is not valid UTF-8".to_string())
        })
    })
    .await
    .map_err(|_elapsed| S3Error::AnswerTimeout(body_timeout))?
}

async fn parse_error_response(
    status: StatusCode,
    resp: reqwest::Response,
    key: Option<&str>,
    body_timeout: Duration,
) -> S3Error {
    let retry_after = parse_retry_after(resp.headers());
    let body = match read_bounded_xml_body(resp, body_timeout).await {
        Ok(body) => body,
        Err(err) => {
            tracing::warn!(
                %status,
                error = %format!("{:#}", anyhow::Error::from(err)),
                "failed to read why S3 refused a request"
            );
            String::new()
        }
    };
    if let Some(err) = try_parse_s3_xml_error(&body, status, retry_after) {
        if status == StatusCode::NOT_FOUND
            && let Some(k) = key
            && matches!(
                &err,
                S3Error::HttpStatus { code, .. } if code == "NoSuchKey" || code == "NotFound"
            )
        {
            return S3Error::NotFound { key: k.to_string() };
        }
        return err;
    }

    let status_u16 = status.as_u16();
    let message = if body.trim().is_empty() {
        status
            .canonical_reason()
            .unwrap_or("HTTP error")
            .to_string()
    } else {
        body.chars().take(256).collect()
    };

    if status == StatusCode::NOT_FOUND
        && let Some(k) = key
    {
        return S3Error::NotFound { key: k.to_string() };
    }
    if status == StatusCode::PRECONDITION_FAILED {
        return S3Error::PreconditionFailed {
            status: status_u16,
            code: "PreconditionFailed".to_string(),
            message,
        };
    }
    if status == StatusCode::RANGE_NOT_SATISFIABLE {
        return S3Error::RangeNotSatisfiable {
            status: status_u16,
            message,
        };
    }
    S3Error::HttpStatus {
        status: status_u16,
        code: format!("HTTP{status_u16}"),
        message,
        retry_after,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::num::{NonZeroU32, NonZeroUsize};

    use anyhow::{Context as _, Result};
    use futures_util::StreamExt as _;
    use myctx_test_stores::MockS3Server;
    use myctx_types::{S3Bucket, S3Region};
    use rstest::rstest;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;
    use crate::options::{S3AccessKeyId, S3SecretAccessKey, S3SessionToken};

    pub(crate) fn test_s3_connection_and_creds(
        endpoint: String,
        bucket: &str,
        request_timeout_secs: u64,
    ) -> Result<(S3Connection, S3Credentials)> {
        let connection = S3Connection {
            endpoint: endpoint.parse()?,
            region: S3Region::try_new("us-east-1")?,
            bucket: S3Bucket::try_new(bucket)?,
            path_style: true,
            sse: S3SseMode::None,
            request_timeout: Duration::from_secs(request_timeout_secs),
            connect_timeout: Duration::from_secs(10),
            limits: S3Limits::DEFAULT,
        };
        let credentials = S3Credentials {
            access_key_id: S3AccessKeyId::new("AKIA".into()),
            secret_access_key: S3SecretAccessKey::new("SECRET".into()),
            session_token: None,
        };
        Ok((connection, credentials))
    }

    #[tokio::test]
    async fn the_caller_can_change_the_limits() -> Result<()> {
        let (mut connection, credentials) =
            test_s3_connection_and_creds("http://127.0.0.1:9".to_string(), "bucket", 1)?;
        connection.limits = S3Limits {
            max_parts: NonZeroU32::MIN,
            max_deletions: NonZeroUsize::MIN,
            ..S3Limits::DEFAULT
        };
        let client = S3Client::new(&connection, &credentials)?;
        let part = client.upload_part("file", "id", 2, Bytes::new()).await;
        assert!(matches!(part, Err(S3Error::Protocol(_))), "{part:?}");
        let keys = ["a".to_string(), "b".to_string()];
        let deleted = client.delete_objects(&keys).await;
        assert!(matches!(deleted, Err(S3Error::Protocol(_))), "{deleted:?}");
        Ok(())
    }

    #[test]
    fn debug_shows_no_secret() -> Result<()> {
        let (connection, mut credentials) =
            test_s3_connection_and_creds("https://s3.example.com".to_string(), "bucket", 120)?;
        credentials.access_key_id = S3AccessKeyId::new("hidden-id".into());
        credentials.secret_access_key = S3SecretAccessKey::new("hidden-key".into());
        credentials.session_token = Some(S3SessionToken::new("hidden-token".into()));

        let client = S3Client::new(&connection, &credentials)?;
        let shown = format!("{client:?} {connection:?}");

        assert!(shown.contains("REDACTED"), "{shown}");
        assert!(!shown.contains("hidden"), "{shown}");
        Ok(())
    }

    #[test]
    fn url_builder_handles_path_style_and_virtual_host_and_rfc3986_encoding() -> Result<()> {
        let (base, creds) = test_s3_connection_and_creds(
            "https://s3.us-east-1.amazonaws.com".to_string(),
            "my-vault-bucket",
            120,
        )?;

        let path_client = S3Client::new(&base, &creds)?;
        let (url, host) = path_client.build_request_url_and_host(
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
        let vhost_client = S3Client::new(&vhost, &creds)?;
        let (vurl, vhost) =
            vhost_client.build_request_url_and_host(Some("prod/keys/gen-1.age"), &[])?;
        assert_eq!(vhost, "my-vault-bucket.s3.us-east-1.amazonaws.com");
        assert_eq!(
            vurl,
            "https://my-vault-bucket.s3.us-east-1.amazonaws.com/prod/keys/gen-1.age"
        );
        Ok(())
    }

    #[tokio::test]
    async fn conditional_put_object_does_not_retry_on_ambiguous_500() -> Result<()> {
        let mock = MockS3Server::start("cond-no-retry").await?;
        let (connection, creds) =
            test_s3_connection_and_creds(mock.endpoint(), mock.bucket(), 120)?;
        let client = S3Client::new(&connection, &creds)?;

        mock.reset_request_count();
        mock.inject_next_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            "ambiguous",
        );
        let Err(err) = client
            .put_object(
                "prod/keys/gen-1.age",
                Bytes::from_static(b"key file"),
                PutCondition::IfNoneMatchStar,
            )
            .await
        else {
            anyhow::bail!("conditional PutObject must not retry on ambiguous 500");
        };
        assert!(matches!(err, S3Error::HttpStatus { status: 500, .. }));
        assert_eq!(
            mock.request_count(),
            1,
            "conditional PutObject must issue strictly 1 attempt on ambiguous 500 (zero retries)"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_request_is_tried_four_times() -> Result<()> {
        let mock = MockS3Server::start("four-times").await?;
        let (connection, creds) =
            test_s3_connection_and_creds(mock.endpoint(), mock.bucket(), 120)?;
        let client = S3Client::new(&connection, &creds)?;
        (0..5).for_each(|_| {
            mock.inject_next_error(StatusCode::SERVICE_UNAVAILABLE, "SlowDown", "later");
        });

        let refused = client.head_object("prod/keys/gen-1.age").await;
        assert!(matches!(
            refused,
            Err(S3Error::HttpStatus { status: 503, .. })
        ));
        assert_eq!(mock.request_count(), 4);
        Ok(())
    }

    /// The status 400 is not tried again, so nothing waits here.
    #[rstest]
    #[case::two_seconds(2, 2)]
    #[case::one_hour(3600, 10)]
    #[tokio::test]
    async fn s3_cannot_ask_for_a_longer_pause_than_ten_seconds(
        #[case] asked: u64,
        #[case] allowed: u64,
    ) -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}", listener.local_addr()?);
        let answer = tokio::spawn(async move {
            let (mut socket, _peer) = listener.accept().await?;
            let received = socket.read(&mut [0; 4096]).await?;
            anyhow::ensure!(received > 0, "no request");
            let head = format!("HTTP/1.1 400 Bad Request\r\nRetry-After: {asked}\r\n\r\n");
            anyhow::Ok(socket.write_all(head.as_bytes()).await?)
        });

        let (connection, creds) = test_s3_connection_and_creds(endpoint, "test-bucket", 10)?;
        let refused = S3Client::new(&connection, &creds)?
            .head_object("prod/keys/gen-1.age")
            .await
            .err()
            .context("must be refused")?;
        answer.await??;
        assert_eq!(refused.retry_after(), Some(Duration::from_secs(allowed)));
        Ok(())
    }

    /// Without the short limit, the same error would come only after minutes.
    #[rstest]
    #[timeout(Duration::from_secs(10))]
    #[tokio::test]
    async fn streaming_upload_part_times_out_on_stalled_body_write() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let accept_task = tokio::spawn(async move {
            if let Ok((_sock, _peer)) = listener.accept().await {
                // Keep the TCP connection open without reading or responding.
                std::future::pending::<()>().await;
            }
        });

        let (cfg, creds) =
            test_s3_connection_and_creds(format!("http://{addr}"), "test-bucket", 10)?;
        let client = S3Client::new(&cfg, &creds)?;
        assert_eq!(client.streaming_upload_timeout(), Duration::from_secs(360));
        let client = client.with_streaming_upload_timeout(Duration::from_millis(150));

        // Yield one initial chunk and then stall, so that only the streaming upload timeout can end the request.
        let stalled_stream = futures_util::stream::once(async {
            Ok::<Bytes, std::io::Error>(Bytes::from_static(b"partial-chunk"))
        })
        .chain(futures_util::stream::pending());

        let Err(err) = client
            .upload_part_stream(
                "prod/blobs/part",
                "upload-1",
                1,
                1024 * 1024,
                stalled_stream,
            )
            .await
        else {
            anyhow::bail!("stalled upload_part_stream must time out");
        };
        assert!(
            matches!(err, S3Error::Transport(ref req_err) if req_err.is_timeout()),
            "expected reqwest timeout error, got: {err:?}"
        );

        accept_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn a_streamed_part_may_take_longer_than_the_request_timeout() -> Result<()> {
        let mock = MockS3Server::start("test-bucket").await?;
        let (mut connection, creds) =
            test_s3_connection_and_creds(mock.endpoint(), mock.bucket(), 120)?;
        let key = "prod/blobs/part";
        let upload_id = S3Client::new(&connection, &creds)?
            .create_multipart_upload(key)
            .await?;

        connection.request_timeout = Duration::from_millis(200);
        let slow_body = futures_util::stream::iter(0..4).then(|_| async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok::<Bytes, std::io::Error>(Bytes::from_static(b"0123456789"))
        });
        let part = S3Client::new(&connection, &creds)?
            .upload_part_stream(key, &upload_id, 1, 40, slow_body)
            .await?;
        assert_eq!(part.part_number, 1);
        Ok(())
    }

    /// The server never stops sending. Without the short limits, an error would come late or never.
    #[rstest]
    #[timeout(Duration::from_secs(10))]
    #[tokio::test]
    async fn get_object_slow_drip_bounds_async_read_into_bytes_and_error_body() -> Result<()> {
        let mock = MockS3Server::start("test-bucket").await?;
        mock.put_raw_object("slow", b"replaced".to_vec());
        mock.set_drip_bodies(true);

        // 1s request_timeout > 30ms chunk interval, so reqwest per-chunk read_timeout never fires.
        let (cfg, creds) = test_s3_connection_and_creds(mock.endpoint(), mock.bucket(), 1)?;
        let client = S3Client::new(&cfg, &creds)?;

        // 1. Slow-drip streaming download terminates with TimedOut at the configured stream deadline.
        let out = client
            .get_object("slow")
            .await?
            .with_stream_deadline(Duration::from_millis(150));
        let mut reader = out.into_async_read();
        let mut buf = Vec::new();
        let Err(io_err) = reader.read_to_end(&mut buf).await else {
            anyhow::bail!("slow-drip into_async_read must fail with TimedOut");
        };
        assert_eq!(io_err.kind(), std::io::ErrorKind::TimedOut);

        // 2. Slow-drip into_bytes_bounded terminates at request_timeout (1s) despite 30ms chunks.
        let out_bytes = client.get_object("slow").await?;
        let Err(bytes_err) = out_bytes.into_bytes_bounded(64 * 1024).await else {
            anyhow::bail!("slow-drip into_bytes_bounded must time out");
        };
        assert!(
            matches!(bytes_err, S3Error::AnswerTimeout(_)),
            "{bytes_err:?}"
        );

        // 3. Slow-drip error body terminates cleanly at request_timeout (1s) instead of hanging.
        mock.inject_next_error(StatusCode::BAD_REQUEST, "InvalidRequest", "replaced");
        let Err(err_resp) = client.get_object("slow").await else {
            anyhow::bail!("slow-drip 400 response must return an error");
        };
        assert!(
            matches!(err_resp, S3Error::HttpStatus { status: 400, .. }),
            "expected HttpStatus 400, got: {err_resp:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_failure_of_s3_is_tried_again_or_reported() -> Result<()> {
        let mock = MockS3Server::start("myctx-r2").await?;
        let (connection, login) =
            test_s3_connection_and_creds(mock.endpoint(), mock.bucket(), 120)?;
        let client = S3Client::new(&connection, &login)?;

        // 1. HTTP 200 OK with <Error> XML on CompleteMultipartUpload detected as error
        let uid = client.create_multipart_upload("r2/http200-err").await?;
        let p = client
            .upload_part("r2/http200-err", &uid, 1, Bytes::from_static(b"final-part"))
            .await?;
        mock.inject_complete_http200_error("InternalError", "Simulated async S3 error");
        let err200 = client
            .complete_multipart_upload("r2/http200-err", &uid, &[p])
            .await
            .err()
            .context("HTTP 200 <Error> XML must be rejected")?;
        assert!(matches!(
            err200,
            S3Error::HttpStatus { status: 200, ref code, .. } if code == "InternalError"
        ));
        client
            .abort_multipart_upload("r2/http200-err", &uid)
            .await?;

        // 2. Transient 503 SlowDown retried automatically on buffered PutObject
        mock.inject_next_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SlowDown",
            "Please reduce your request rate.",
        );
        mock.inject_next_error(StatusCode::TOO_MANY_REQUESTS, "SlowDown", "Rate limited");
        let put = client
            .put_object(
                "r2/retry-ok",
                Bytes::from_static(b"retried-payload"),
                PutCondition::IfNoneMatchStar,
            )
            .await?;
        assert!(!put.etag.is_empty());

        // 3. S3 returning 200 OK on Range GET rejected with Protocol error
        mock.set_ignore_range_return_200(true);
        let err_range200 = client
            .get_range("r2/retry-ok", ByteRange::Last(4), None)
            .await
            .err()
            .context("200 OK on Range GET must be rejected")?;
        assert!(matches!(err_range200, S3Error::Protocol(_)));
        mock.set_ignore_range_return_200(false);

        // 4. Partial failure reporting in DeleteObjects
        client
            .put_object(
                "r2/fail-del",
                Bytes::from_static(b"sticky"),
                PutCondition::None,
            )
            .await?;
        mock.set_delete_error_keys(["r2/fail-del".to_string()]);
        let del = client
            .delete_objects(&["r2/retry-ok".to_string(), "r2/fail-del".to_string()])
            .await?;
        assert_eq!(del.deleted, vec!["r2/retry-ok".to_string()]);
        assert_eq!(del.errors.len(), 1);
        assert_eq!(del.errors[0].key, "r2/fail-del");
        assert_eq!(del.errors[0].code, "AccessDenied");
        Ok(())
    }
}
