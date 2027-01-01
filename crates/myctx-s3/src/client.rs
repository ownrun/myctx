//! One request to S3 and its answer.

use std::fmt;
use std::time::{Duration, SystemTime};

use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    PayloadChecksumKind, PercentEncodingMode, SessionTokenMode, SignableBody, SignableRequest,
    SigningParams, SigningSettings, UriPathNormalizationMode,
};
use aws_sigv4::sign::v4;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use futures_util::Stream;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use md5::{Digest as _, Md5};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rand::RngExt as _;

use crate::answers::{CompletedPart, DeleteObjectsOutput, HeadObjectOutput, ListObjectsV2Output};
use crate::byte_range::{ByteRange, ContentRangeHeader};
use crate::download::{GetObjectOutput, read_bounded};
use crate::error::S3Error;
use crate::etag::{ETag, PutCondition};
use crate::options::{S3Connection, S3Credentials, S3SseMode};
use crate::xml::{
    S3ErrorXml, build_complete_multipart_xml, build_delete_objects_xml,
    parse_complete_multipart_xml, parse_delete_objects_xml, parse_initiate_multipart_upload_xml,
    parse_list_objects_v2_xml, read_error_xml,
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
    /// Limits each pause. All requests except a download also limit their whole time.
    http: reqwest::Client,
    /// Has no limit for a pause. `read_timeout` also runs while a body is sent, and would end a streamed part of a
    /// person with a slow connection long before `streaming_upload_timeout`.
    streaming_upload_http: reqwest::Client,
    streaming_upload_timeout: Duration,
    connection: S3Connection,
    credentials: S3Credentials,
}

impl fmt::Debug for S3Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Client")
            .field("connection", &self.connection)
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}

impl S3Client {
    pub fn new(connection: &S3Connection, credentials: &S3Credentials) -> Result<Self, S3Error> {
        let builder = || {
            reqwest::Client::builder()
                .connect_timeout(connection.connect_timeout)
                .redirect(reqwest::redirect::Policy::none())
        };
        Ok(Self {
            http: builder().read_timeout(connection.request_timeout).build()?,
            streaming_upload_http: builder().build()?,
            streaming_upload_timeout: connection.request_timeout.max(MIN_STREAMING_UPLOAD_TIMEOUT),
            connection: connection.clone(),
            credentials: credentials.clone(),
        })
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
    ) -> Result<ETag, S3Error> {
        type CanRetry = fn(&S3Error) -> bool;
        let conditional: CanRetry = S3Error::is_retryable_for_conditional_write;
        let (condition, can_retry) = match condition {
            PutCondition::Always => (None, S3Error::is_retryable as CanRetry),
            PutCondition::IfAbsent => (Some(("if-none-match", "*".to_string())), conditional),
            PutCondition::IfUnchanged(etag) => (Some(("if-match", etag.into_inner())), conditional),
        };
        let mut headers = self.new_object_headers();
        headers.push(("content-length", body.len().to_string()));
        headers.extend(condition);

        let attempt = || async {
            let resp = self
                .send_buffered(Method::PUT, Some(key), &[], &headers, body.clone())
                .await?;
            self.read_saved_etag(resp, key).await
        };
        self.retry_loop_if(attempt, can_retry).await
    }

    /// For each way to create an object.
    fn new_object_headers(&self) -> Vec<(&'static str, String)> {
        let encrypted = self.connection.sse == S3SseMode::Aes256;
        [("content-type", "application/octet-stream".to_string())]
            .into_iter()
            .chain(encrypted.then(|| ("x-amz-server-side-encryption", "AES256".to_string())))
            .collect()
    }

    /// The ETag of what S3 has just saved.
    async fn read_saved_etag(&self, resp: reqwest::Response, key: &str) -> Result<ETag, S3Error> {
        if !resp.status().is_success() {
            return Err(self.read_error(resp, Some(key)).await);
        }
        extract_optional_etag(resp.headers())?
            .ok_or_else(|| S3Error::Protocol(format!("S3 saved {key} without naming its ETag")))
    }

    /// `GetObject`: `GET /<key>` of a whole object.
    pub async fn get_object(&self, key: &str) -> Result<GetObjectOutput, S3Error> {
        let resp = self.send_get(key, &[], StatusCode::OK).await?;
        Ok(GetObjectOutput::new(
            extract_optional_etag(resp.headers())?,
            parse_content_length(resp.headers())?,
            self.connection.request_timeout,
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
        if_match: Option<&ETag>,
    ) -> Result<(GetObjectOutput, u64), S3Error> {
        let mut headers = vec![("range", range.to_string())];
        if let Some(etag) = if_match {
            headers.push(("if-match", etag.to_string()));
        }
        let resp = self
            .send_get(key, &headers, StatusCode::PARTIAL_CONTENT)
            .await?;
        // First what cannot be read, so that the caller can try again. Another range is final for an upload.
        let etag = extract_optional_etag(resp.headers())?;
        let length = parse_content_length(resp.headers())?;
        match parse_content_range(resp.headers())? {
            Some(found) if range.is(found, length) => Ok((
                GetObjectOutput::new(etag, length, self.connection.request_timeout, resp),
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
            // Only each pause is limited, because nobody knows here how long a large download may take.
            // `GetObjectOutput` has the limits for the contents.
            let request = self.signed_request(
                &self.http,
                Method::GET,
                Some(key),
                &[],
                headers,
                SignableBody::Bytes(&[]),
            )?;
            let resp = request.send().await?;
            let status = resp.status();
            if status == wanted {
                return Ok(resp);
            }
            if status == StatusCode::OK {
                return Err(S3Error::Protocol(format!(
                    "S3 returned 200 OK instead of 206 Partial Content for Range GET on {key}"
                )));
            }
            Err(self.read_error(resp, Some(key)).await)
        })
        .await
    }

    /// The XML of an answer, or the error in it, which S3 can also send after a `200 OK`.
    async fn read_xml(
        &self,
        resp: reqwest::Response,
        key: Option<&str>,
    ) -> Result<String, S3Error> {
        let status = resp.status();
        if !status.is_success() {
            return Err(self.read_error(resp, key).await);
        }
        let body = self.read_text(resp).await?;
        match read_error_xml(&body) {
            Some(S3ErrorXml { code, message }) => {
                Err(S3Error::of_answer(status, Some(code), message, None, key))
            }
            None => Ok(body),
        }
    }

    async fn read_text(&self, resp: reqwest::Response) -> Result<String, S3Error> {
        let body = read_bounded(resp, MAX_XML_BODY_BYTES, self.connection.request_timeout).await?;
        String::from_utf8(body).map_err(|_not_text| {
            S3Error::Protocol("S3 XML response is not valid UTF-8".to_string())
        })
    }

    /// Why S3 refused a request. An answer that cannot be read still has its status.
    async fn read_error(&self, resp: reqwest::Response, key: Option<&str>) -> S3Error {
        let status = resp.status();
        let retry_after = parse_retry_after(resp.headers());
        let body = self.read_text(resp).await.unwrap_or_else(|err| {
            tracing::warn!(
                %status,
                error = %format!("{:#}", anyhow::Error::from(err)),
                "failed to read why S3 refused a request"
            );
            String::new()
        });
        let (code, message) = match read_error_xml(&body) {
            Some(S3ErrorXml { code, message }) => (Some(code), message),
            None if body.trim().is_empty() => {
                let reason = status.canonical_reason().unwrap_or("HTTP error");
                (None, reason.to_string())
            }
            None => (None, body.chars().take(256).collect()),
        };
        S3Error::of_answer(status, code, message, retry_after, key)
    }

    /// `HeadObject`: `HEAD /<key>`, returning `Ok(None)` on `404`.
    pub async fn head_object(&self, key: &str) -> Result<Option<HeadObjectOutput>, S3Error> {
        self.retry_loop(|| async move {
            let resp = self
                .send_buffered(Method::HEAD, Some(key), &[], &[], Bytes::new())
                .await?;
            let status = resp.status();
            if status == StatusCode::NOT_FOUND {
                return Ok(None);
            }
            if !status.is_success() {
                return Err(self.read_error(resp, Some(key)).await);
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
                .send_buffered(Method::DELETE, Some(key), &[], &[], Bytes::new())
                .await?;
            let status = resp.status();
            if status.is_success() || status == StatusCode::NOT_FOUND {
                return Ok(());
            }
            Err(self.read_error(resp, Some(key)).await)
        })
        .await
    }

    /// `CreateMultipartUpload`: `POST /<key>?uploads`, returning `UploadId`.
    pub async fn create_multipart_upload(&self, key: &str) -> Result<String, S3Error> {
        let headers = self.new_object_headers();
        self.retry_loop(|| async {
            let resp = self
                .send_buffered(
                    Method::POST,
                    Some(key),
                    &[("uploads", "")],
                    &headers,
                    Bytes::new(),
                )
                .await?;
            let body = self.read_xml(resp, Some(key)).await?;
            parse_initiate_multipart_upload_xml(&body)
        })
        .await
    }

    /// `UploadPart` (buffered): `PUT /<key>?partNumber=N&uploadId=ID`.
    /// Retries identical buffered bytes on transient 5xx/429 errors.
    pub async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        body: Bytes,
    ) -> Result<CompletedPart, S3Error> {
        let number = part_number.to_string();
        let headers = [("content-length", body.len().to_string())];
        self.retry_loop(|| async {
            let query = [("partNumber", number.as_str()), ("uploadId", upload_id)];
            let resp = self
                .send_buffered(Method::PUT, Some(key), &query, &headers, body.clone())
                .await?;
            let etag = self.read_saved_etag(resp, key).await?;
            Ok(CompletedPart { part_number, etag })
        })
        .await
    }

    /// `UploadPart` (streaming, `UNSIGNED-PAYLOAD`, single attempt -- never replays consumed stream).
    pub async fn upload_part_stream(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        content_length: u64,
        body: impl Stream<Item = std::io::Result<Bytes>> + Send + 'static,
    ) -> Result<CompletedPart, S3Error> {
        let number = part_number.to_string();
        let resp = self
            .signed_request(
                &self.streaming_upload_http,
                Method::PUT,
                Some(key),
                &[("partNumber", &number), ("uploadId", upload_id)],
                &[("content-length", content_length.to_string())],
                SignableBody::UnsignedPayload,
            )?
            .timeout(self.streaming_upload_timeout)
            .body(reqwest::Body::wrap_stream(body))
            .send()
            .await?;
        let etag = self.read_saved_etag(resp, key).await?;
        Ok(CompletedPart { part_number, etag })
    }

    /// `CompleteMultipartUpload`: `POST /<key>?uploadId=ID`, with `parts` in the order of their numbers.
    pub async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[CompletedPart],
    ) -> Result<ETag, S3Error> {
        let xml_body = build_complete_multipart_xml(parts)?;
        let extra_headers = vec![
            ("content-type", "application/xml".to_string()),
            ("content-length", xml_body.len().to_string()),
        ];

        // Do NOT blindly retry CompleteMultipartUpload on ambiguous transport error, because
        // S3 may have already committed the object and a retry would return 404 NoSuchUpload.
        // The caller has to look at the object to learn what happened.
        let resp = self
            .send_buffered(
                Method::POST,
                Some(key),
                &[("uploadId", upload_id)],
                &extra_headers,
                xml_body,
            )
            .await?;
        let body = self.read_xml(resp, Some(key)).await?;
        parse_complete_multipart_xml(&body)
    }

    /// `AbortMultipartUpload`: `DELETE /<key>?uploadId=ID` (tolerates `404` / `NoSuchUpload`).
    pub async fn abort_multipart_upload(&self, key: &str, upload_id: &str) -> Result<(), S3Error> {
        self.retry_loop(|| async move {
            let resp = self
                .send_buffered(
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
            let err = self.read_error(resp, Some(key)).await;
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
        let max_keys = max_keys.clamp(1, 1000).to_string();
        let query: Vec<(&str, &str)> = [("list-type", "2"), ("max-keys", &max_keys)]
            .into_iter()
            .chain((!prefix.is_empty()).then_some(("prefix", prefix)))
            .chain(continuation_token.map(|token| ("continuation-token", token)))
            .collect();
        self.retry_loop(|| async {
            let resp = self
                .send_buffered(Method::GET, None, &query, &[], Bytes::new())
                .await?;
            let body = self.read_xml(resp, None).await?;
            parse_list_objects_v2_xml(&body)
        })
        .await
    }

    /// Deletes all `keys`, with as many requests as the provider needs for them. After an error, nobody knows which of
    /// them are deleted.
    pub async fn delete_objects(&self, keys: &[String]) -> Result<DeleteObjectsOutput, S3Error> {
        let mut out = DeleteObjectsOutput::default();
        for keys in keys.chunks(self.connection.limits.max_deletions.get()) {
            let DeleteObjectsOutput { deleted, errors } = self.delete_in_one_request(keys).await?;
            out.deleted.extend(deleted);
            out.errors.extend(errors);
        }
        Ok(out)
    }

    /// `DeleteObjects`: `POST /?delete` with `Content-MD5` and `<DeleteResult><Error>` reporting.
    async fn delete_in_one_request(&self, keys: &[String]) -> Result<DeleteObjectsOutput, S3Error> {
        let xml_body = build_delete_objects_xml(keys)?;
        let headers = [
            ("content-type", "application/xml".to_string()),
            (
                "content-md5",
                BASE64_STANDARD.encode(Md5::digest(&xml_body)),
            ),
            ("content-length", xml_body.len().to_string()),
        ];
        self.retry_loop(|| async {
            let resp = self
                .send_buffered(
                    Method::POST,
                    None,
                    &[("delete", "")],
                    &headers,
                    xml_body.clone(),
                )
                .await?;
            let body = self.read_xml(resp, None).await?;
            parse_delete_objects_xml(&body)
        })
        .await
    }

    /// A request with its address, its headers and its signature. It has neither a body nor a limit for its whole time yet.
    fn signed_request(
        &self,
        http: &reqwest::Client,
        method: Method,
        key: Option<&str>,
        query: &[(&str, &str)],
        headers: &[(&str, String)],
        body: SignableBody<'_>,
    ) -> Result<reqwest::RequestBuilder, S3Error> {
        let (url, host) = url_and_host(&self.connection, key, query)?;
        let region = self.connection.region.as_str();
        let headers = sign(
            &self.credentials,
            region,
            &method,
            &url,
            &host,
            headers,
            body,
        )?;
        Ok(http.request(method, &url).headers(headers))
    }

    async fn send_buffered(
        &self,
        method: Method,
        key: Option<&str>,
        query: &[(&str, &str)],
        headers: &[(&str, String)],
        body: Bytes,
    ) -> Result<reqwest::Response, S3Error> {
        let signed = SignableBody::Bytes(&body);
        let mut request = self
            .signed_request(&self.http, method, key, query, headers, signed)?
            .timeout(self.connection.request_timeout);
        if !body.is_empty() {
            request = request.body(body);
        }
        Ok(request.send().await?)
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

fn url_and_host(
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

fn sign(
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

fn extract_optional_etag(headers: &HeaderMap) -> Result<Option<ETag>, S3Error> {
    let Some(val) = headers.get(http::header::ETAG) else {
        return Ok(None);
    };
    let s = val
        .to_str()
        .map_err(|_not_text| S3Error::Protocol("non-ASCII ETag header".to_string()))?;
    Ok(Some(ETag::try_new(s)?))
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

#[cfg(test)]
pub(crate) mod tests {
    use std::num::NonZeroUsize;

    use anyhow::{Context as _, Result};
    use futures_util::StreamExt as _;
    use myctx_test_stores::MockS3Server;
    use myctx_types::{S3Bucket, S3Region};
    use rstest::rstest;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;
    use crate::options::{S3AccessKeyId, S3Limits, S3SecretAccessKey, S3SessionToken};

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
    async fn a_long_list_is_deleted_with_several_requests() -> Result<()> {
        let mock = MockS3Server::start("long-list").await?;
        let (mut connection, credentials) =
            test_s3_connection_and_creds(mock.endpoint(), mock.bucket(), 120)?;
        connection.limits.max_deletions = NonZeroUsize::MIN.saturating_add(1);
        let client = S3Client::new(&connection, &credentials)?;
        let keys = ["a", "b", "c"].map(str::to_string);
        keys.iter().for_each(|key| {
            mock.put_raw_object(key, b"old".to_vec());
        });
        mock.set_delete_error_keys([keys[0].clone()]);

        let answer = client.delete_objects(&keys).await?;
        assert_eq!(mock.request_count(), 2);
        assert_eq!(answer.deleted, keys[1..]);
        assert_eq!(answer.errors.len(), 1);

        let nothing = client.delete_objects(&[]).await?;
        assert_eq!(nothing, DeleteObjectsOutput::default());
        assert_eq!(mock.request_count(), 2);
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

    /// S3 may have saved the object already.
    #[rstest]
    #[case::error_of_s3(StatusCode::INTERNAL_SERVER_ERROR, "InternalError")]
    #[case::answer_of_a_proxy(StatusCode::SERVICE_UNAVAILABLE, "")]
    #[tokio::test]
    async fn a_conditional_write_is_not_sent_again_after_an_unclear_answer(
        #[case] status: StatusCode,
        #[case] code: &str,
    ) -> Result<()> {
        let mock = MockS3Server::start("cond-no-retry").await?;
        let (connection, creds) =
            test_s3_connection_and_creds(mock.endpoint(), mock.bucket(), 120)?;
        let client = S3Client::new(&connection, &creds)?;

        mock.reset_request_count();
        mock.inject_next_error(status, code, "ambiguous");
        let written = client
            .put_object(
                "prod/keys/gen-1.age",
                Bytes::from_static(b"key file"),
                PutCondition::IfAbsent,
            )
            .await;
        assert!(
            matches!(written, Err(S3Error::HttpStatus { status: got, .. }) if got == status.as_u16())
        );
        assert_eq!(mock.request_count(), 1);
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
        assert_eq!(client.streaming_upload_timeout, Duration::from_secs(360));
        let client = S3Client {
            streaming_upload_timeout: Duration::from_millis(150),
            ..client
        };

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
            S3Error::HttpStatus { status: 200, code: Some(ref code), .. } if code == "InternalError"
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
        client
            .put_object(
                "r2/retry-ok",
                Bytes::from_static(b"retried-payload"),
                PutCondition::IfAbsent,
            )
            .await?;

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
                PutCondition::Always,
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
