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
use futures_util::TryStreamExt as _;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use md5::{Digest as _, Md5};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rand::RngExt as _;
use url::Url;

use super::types::{
    BASE_BACKOFF, CompleteMultipartOutput, CompletedPart, ContentRangeHeader, DeleteObjectsOutput,
    GetObjectOutput, HeadObjectOutput, ListObjectsV2Output, MAX_BACKOFF, MAX_DELETE_OBJECTS_BATCH,
    MAX_RETRY_ATTEMPTS, MAX_XML_BODY_BYTES, PutCondition, PutObjectOutput, S3Error,
    new_get_object_output,
};
use super::xml::{
    build_complete_multipart_xml, build_delete_objects_xml, parse_complete_multipart_xml,
    parse_delete_objects_xml, parse_initiate_multipart_upload_xml, parse_list_objects_v2_xml,
    try_parse_s3_xml_error,
};
use crate::options::{S3Connection, S3Credentials, S3SseMode};

/// RFC 3986 unreserved character complement: encode everything except ALPHA / DIGIT / `-` / `.` / `_` / `~`.
const RFC3986_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Minimum per-part total timeout applied to streaming uploads (`360 s`).
const MIN_STREAMING_UPLOAD_TIMEOUT: Duration = Duration::from_secs(360);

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
        })
    }

    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// Return the total per-part timeout applied to streaming uploads (`upload_part_stream`).
    pub fn streaming_upload_timeout(&self) -> Duration {
        self.streaming_upload_timeout
    }

    /// Override the total per-part timeout applied to streaming uploads (`upload_part_stream`).
    #[cfg(test)]
    pub fn with_streaming_upload_timeout(mut self, timeout: Duration) -> Self {
        self.streaming_upload_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// 1. `PutObject`: `PUT /<key>` with optional strict conditional CAS (`If-None-Match: *` or
    ///    `If-Match: <etag>`). Retries unconditional buffered puts on transient 5xx/429 errors;
    ///    never retries conditional writes (`If-None-Match` / `If-Match`) on ambiguous transport
    ///    errors so an already-committed attempt never returns a misleading 412.
    pub async fn put_object(
        &self,
        key: &str,
        body: Bytes,
        content_type: Option<&str>,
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
                let mut extra_headers = Vec::new();
                if let Some(ct) = content_type {
                    extra_headers.push(("content-type", ct.to_string()));
                }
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

    /// 2. `GetObject`: `GET /<key>` with optional `Range` and `If-Match` headers.
    ///
    /// Strict protocol enforcement: when `range` is `Some(...)`, requires HTTP `206 Partial Content`
    /// and rejects `200 OK` (preventing unbounded full-object reads from broken proxies).
    pub async fn get_object(
        &self,
        key: &str,
        range: Option<&str>,
        if_match: Option<&str>,
    ) -> Result<GetObjectOutput, S3Error> {
        let normalized_if_match = match if_match {
            Some(raw) => Some(normalize_etag(raw)?),
            None => None,
        };
        let range_owned = range.map(str::to_string);

        self.retry_loop(|| {
            let range_owned = range_owned.clone();
            let normalized_if_match = normalized_if_match.clone();
            async move {
                let mut extra_headers = Vec::new();
                if let Some(ref r) = range_owned {
                    extra_headers.push(("range", r.clone()));
                }
                if let Some(ref et) = normalized_if_match {
                    extra_headers.push(("if-match", et.clone()));
                }

                let resp = self
                    .send_signed_buffered_inner(
                        Method::GET,
                        Some(key),
                        &[],
                        &extra_headers,
                        Bytes::new(),
                        false,
                    )
                    .await?;
                let status = resp.status();
                if range_owned.is_some() {
                    if status == StatusCode::OK {
                        return Err(S3Error::Protocol(format!(
                            "S3 returned 200 OK instead of 206 Partial Content for Range GET on {key}"
                        )));
                    }
                    if status != StatusCode::PARTIAL_CONTENT {
                        return Err(
                            parse_error_response(status, resp, Some(key), self.request_timeout)
                                .await,
                        );
                    }
                } else if status != StatusCode::OK {
                    return Err(
                        parse_error_response(status, resp, Some(key), self.request_timeout).await,
                    );
                }

                let headers = resp.headers();
                let etag = extract_optional_etag(headers)?;
                let content_length = parse_content_length(headers)?;
                let content_range = match headers.get(http::header::CONTENT_RANGE) {
                    Some(v) => {
                        let s = v.to_str().map_err(|_not_text| {
                            S3Error::Protocol("non-ASCII Content-Range header".to_string())
                        })?;
                        Some(ContentRangeHeader::parse(s)?)
                    }
                    None => None,
                };
                let last_modified = parse_last_modified(headers);

                Ok(new_get_object_output(
                    status,
                    etag,
                    content_length,
                    content_range,
                    last_modified,
                    self.request_timeout,
                    resp,
                ))
            }
        })
        .await
    }

    /// 3. `HeadObject`: `HEAD /<key>`, returning `Ok(None)` on `404`.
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
            let last_modified = parse_last_modified(headers);
            Ok(Some(HeadObjectOutput {
                content_length,
                etag,
                last_modified,
            }))
        })
        .await
    }

    /// 4. `DeleteObject`: `DELETE /<key>` (idempotent: treats 204/200/404 as success).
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

    /// 5. `CreateMultipartUpload`: `POST /<key>?uploads`, returning `UploadId`.
    pub async fn create_multipart_upload(
        &self,
        key: &str,
        content_type: Option<&str>,
    ) -> Result<String, S3Error> {
        self.retry_loop(|| async move {
            let mut extra_headers = Vec::new();
            if let Some(ct) = content_type {
                extra_headers.push(("content-type", ct.to_string()));
            }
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

    /// 6a. `UploadPart` (buffered): `PUT /<key>?partNumber=N&uploadId=ID`.
    /// Retries identical buffered bytes on transient 5xx/429 errors.
    pub async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        body: Bytes,
    ) -> Result<CompletedPart, S3Error> {
        if !(1..=10_000).contains(&part_number) {
            return Err(S3Error::Protocol(format!(
                "invalid S3 multipart part_number {part_number} (expected 1..=10000)"
            )));
        }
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
        body: reqwest::Body,
    ) -> Result<CompletedPart, S3Error> {
        if !(1..=10_000).contains(&part_number) {
            return Err(S3Error::Protocol(format!(
                "invalid S3 multipart part_number {part_number} (expected 1..=10000)"
            )));
        }
        let part_num_str = part_number.to_string();
        let extra_headers = vec![("content-length", content_length.to_string())];
        let resp = self
            .send_signed_streaming(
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

    /// 7. `CompleteMultipartUpload`: `POST /<key>?uploadId=ID` with `quick-xml` serialized XML body.
    ///    Strictly inspects HTTP `200 OK` bodies for top-level `<Error>` XML elements!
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
        // `PartUpload::finish` reads the footer to learn what happened.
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

    /// 8. `AbortMultipartUpload`: `DELETE /<key>?uploadId=ID` (tolerates `404` / `NoSuchUpload`).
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

    /// 9. `ListObjectsV2`: `GET /?list-type=2&prefix=...&max-keys=...[&continuation-token=...]`.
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

    /// 10. `DeleteObjects`: `POST /?delete` with `Content-MD5` and `<DeleteResult><Error>` reporting.
    pub async fn delete_objects(&self, keys: &[String]) -> Result<DeleteObjectsOutput, S3Error> {
        if keys.is_empty() {
            return Ok(DeleteObjectsOutput::default());
        }
        if keys.len() > MAX_DELETE_OBJECTS_BATCH {
            return Err(S3Error::Protocol(format!(
                "DeleteObjects batch size {} exceeds S3 maximum {MAX_DELETE_OBJECTS_BATCH}",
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
        .map_err(|e| S3Error::Signing(format!("failed to create SignableRequest: {e}")))?;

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
                    .map_err(|e| S3Error::Signing(format!("failed to build SigV4 params: {e}")))?
                    .into();
                sign(signable_req, &signing_params)
                    .map_err(|e| S3Error::Signing(format!("SigV4 signing failed: {e}")))
            })?
            .into_parts();

        let mut header_map = HeaderMap::new();
        extra_headers.iter().try_for_each(|(k, v)| {
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| S3Error::Protocol(format!("invalid header name {k:?}: {e}")))?;
            let val = HeaderValue::from_str(v)
                .map_err(|e| S3Error::Protocol(format!("invalid header value for {k:?}: {e}")))?;
            header_map.insert(name, val);
            Ok::<_, S3Error>(())
        })?;
        instructions.headers().into_iter().try_for_each(|(k, v)| {
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| S3Error::Signing(format!("invalid signed header name {k:?}: {e}")))?;
            let mut val = HeaderValue::from_str(v)
                .map_err(|e| S3Error::Signing(format!("invalid signed header value: {e}")))?;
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

/// Normalize an opaque S3 ETag string: trim whitespace, reject empty, weak (`W/`), or ASCII
/// control chars, and wrap consistently in outer double quotes (`"..."`).
pub fn normalize_etag(raw: &str) -> Result<String, S3Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(S3Error::Protocol("S3 ETag is empty".to_string()));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(S3Error::Protocol(
            "S3 ETag contains ASCII control characters".to_string(),
        ));
    }
    if trimmed.starts_with("W/") || trimmed.starts_with("w/") {
        return Err(S3Error::Protocol(
            "weak S3 ETags (W/...) are not supported".to_string(),
        ));
    }
    let inner = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    if inner.is_empty() {
        return Err(S3Error::Protocol("S3 ETag is empty".to_string()));
    }
    Ok(format!("\"{inner}\""))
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

fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    let val = headers.get(http::header::RETRY_AFTER)?;
    let s = val.to_str().ok()?.trim();
    s.parse::<u64>()
        .ok()
        .map(|secs| Duration::from_secs(secs).min(MAX_BACKOFF))
}

pub fn parse_last_modified(headers: &HeaderMap) -> Option<SystemTime> {
    let val = headers.get(http::header::LAST_MODIFIED)?;
    let s = val.to_str().ok()?.trim();
    httpdate::parse_http_date(s)
        .ok()
        .or_else(|| s.parse::<jiff::Timestamp>().ok()?.try_into().ok())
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
pub fn build_request_url_and_host_for_test(
    client: &S3Client,
    key: Option<&str>,
    query: &[(&str, &str)],
) -> Result<(String, String), S3Error> {
    client.build_request_url_and_host(key, query)
}
