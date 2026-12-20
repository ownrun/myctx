use std::fmt;

use gloo_net::http::{Request, RequestBuilder};
use myctx_wire::ApiErrorEnvelope;
use myctx_wire::auth::{AuthInfoResponse, LogoutResponse, MeResponse};
use myctx_wire::circles::CirclesListResponse;
use myctx_wire::content::{
    ContentDocumentDetailResponse, ContentDocumentsResponse, ContentOverviewResponse,
    DocumentDetailQuery, DocumentsQuery, FilesQuery, FilesResponse, UpdateContentDocumentRequest,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use url::form_urlencoded;
use uuid::Uuid;
use web_sys::RequestCredentials;

const MAX_BODY_CHUNKS: usize = 32;
const MAX_VERSION_RESTARTS: usize = 3;

#[derive(Debug, Clone, PartialEq)]
pub struct ApiClientError {
    pub status: u16,
    pub code: Option<String>,
    pub message: String,
    pub reauth_url: Option<String>,
    pub details: Option<serde_json::Value>,
    /// True when a network or response-read error leaves the server mutation outcome uncertain.
    pub ambiguous: bool,
}

impl ApiClientError {
    pub fn is_version_conflict(&self) -> bool {
        self.status == 409 && self.code.as_deref() == Some("version_conflict")
    }

    pub fn is_unauthorized(&self) -> bool {
        self.status == 401
    }
}

impl fmt::Display for ApiClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ApiClientError {}

#[derive(Debug, Clone, Default)]
pub struct ConsoleApi {
    csrf_token: String,
}

impl ConsoleApi {
    pub fn new(csrf_token: impl Into<String>) -> Self {
        Self {
            csrf_token: csrf_token.into(),
        }
    }

    pub async fn me(&self) -> Result<MeResponse, ApiClientError> {
        self.get_json("/api/me").await
    }

    pub async fn overview(
        &self,
        space: Option<&str>,
    ) -> Result<ContentOverviewResponse, ApiClientError> {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        if let Some(sp) = space.filter(|s| !s.is_empty()) {
            ser.append_pair("space", sp);
        }
        let qs = ser.finish();
        let path = if qs.is_empty() {
            "/api/content/overview".to_string()
        } else {
            format!("/api/content/overview?{qs}")
        };
        self.get_json(&path).await
    }

    pub async fn documents(
        &self,
        query: &DocumentsQuery,
    ) -> Result<ContentDocumentsResponse, ApiClientError> {
        self.get_json(&build_documents_path(query)).await
    }

    pub async fn document(
        &self,
        id: Uuid,
        query: &DocumentDetailQuery,
    ) -> Result<ContentDocumentDetailResponse, ApiClientError> {
        self.get_json(&build_document_detail_path(id, query)).await
    }

    /// Load a complete, version-consistent document body across paginated chunks.
    /// Restarts from offset 0 if the document version advances mid-fetch, and fails closed
    /// if the server does not advance `next_body_offset`.
    pub async fn document_full(
        &self,
        id: Uuid,
        initial: Option<ContentDocumentDetailResponse>,
    ) -> Result<ContentDocumentDetailResponse, ApiClientError> {
        let mut restarts = 0usize;
        let mut first_opt = initial;

        loop {
            let mut full = match first_opt.take() {
                Some(doc) => doc,
                None => self.document(id, &DocumentDetailQuery::default()).await?,
            };
            if !full.body_truncated {
                return Ok(full);
            }

            let expected_version = full.version;
            let mut stitched = full.body.clone();
            let mut next_offset = full.next_body_offset;
            let mut chunks = 1usize;
            let mut restarted = false;

            while let Some(offset) = next_offset {
                if chunks >= MAX_BODY_CHUNKS {
                    return Err(ApiClientError {
                        status: 0,
                        code: None,
                        message: "Document body exceeded maximum pagination chunks.".to_string(),
                        reauth_url: None,
                        details: None,
                        ambiguous: false,
                    });
                }
                let page = self
                    .document(
                        id,
                        &DocumentDetailQuery {
                            body_offset: Some(offset.to_string()),
                            ..DocumentDetailQuery::default()
                        },
                    )
                    .await?;
                if page.version != expected_version {
                    restarts += 1;
                    if restarts > MAX_VERSION_RESTARTS {
                        return Err(ApiClientError {
                            status: 409,
                            code: Some("version_conflict".to_string()),
                            message: "Document changed repeatedly while loading full content."
                                .to_string(),
                            reauth_url: None,
                            details: None,
                            ambiguous: false,
                        });
                    }
                    restarted = true;
                    break;
                }
                stitched.push_str(&page.body);
                if !page.body_truncated {
                    full = page;
                    break;
                }
                let Some(next) = page.next_body_offset else {
                    return Err(ApiClientError {
                        status: 0,
                        code: None,
                        message: "Truncated document missing next_body_offset.".to_string(),
                        reauth_url: None,
                        details: None,
                        ambiguous: false,
                    });
                };
                if next <= offset {
                    return Err(ApiClientError {
                        status: 0,
                        code: None,
                        message: "Document body pagination failed to advance.".to_string(),
                        reauth_url: None,
                        details: None,
                        ambiguous: false,
                    });
                }
                next_offset = Some(next);
                full = page;
                chunks += 1;
            }

            if restarted {
                continue;
            }

            full.body = stitched;
            full.body_offset = 0;
            full.body_truncated = false;
            full.next_body_offset = None;
            return Ok(full);
        }
    }

    pub async fn patch_document(
        &self,
        id: Uuid,
        req: &UpdateContentDocumentRequest,
    ) -> Result<ContentDocumentDetailResponse, ApiClientError> {
        self.send_json(
            Request::patch(&format!("/api/content/documents/{id}")),
            Some(req),
        )
        .await
    }

    pub async fn files(&self, query: &FilesQuery) -> Result<FilesResponse, ApiClientError> {
        self.get_json(&build_files_path(query)).await
    }

    pub async fn circles(&self) -> Result<CirclesListResponse, ApiClientError> {
        self.get_json("/api/circles").await
    }

    pub async fn auth_info(&self) -> Result<AuthInfoResponse, ApiClientError> {
        self.get_json("/api/auth").await
    }

    pub async fn logout(&self) -> Result<LogoutResponse, ApiClientError> {
        self.send_json::<(), _>(Request::post("/api/auth/logout"), None)
            .await
    }

    async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, ApiClientError> {
        let resp = Request::get(path)
            .credentials(RequestCredentials::SameOrigin)
            .send()
            .await
            .map_err(|err| ApiClientError {
                status: 0,
                code: None,
                message: format!("Network error: {err}"),
                reauth_url: None,
                details: None,
                ambiguous: true,
            })?;
        decode_response(resp).await
    }

    async fn send_json<B: Serialize, T: DeserializeOwned>(
        &self,
        builder: RequestBuilder,
        body: Option<&B>,
    ) -> Result<T, ApiClientError> {
        let builder = builder
            .credentials(RequestCredentials::SameOrigin)
            .header("X-CSRF-Token", &self.csrf_token);
        let req = match body {
            Some(payload) => builder.json(payload).map_err(|err| ApiClientError {
                status: 0,
                code: None,
                message: format!("Failed serializing request: {err}"),
                reauth_url: None,
                details: None,
                ambiguous: false,
            })?,
            None => builder
                .header("Content-Type", "application/json")
                .body("{}")
                .map_err(|err| ApiClientError {
                    status: 0,
                    code: None,
                    message: format!("Failed building request: {err}"),
                    reauth_url: None,
                    details: None,
                    ambiguous: false,
                })?,
        };
        let resp = req.send().await.map_err(|err| ApiClientError {
            status: 0,
            code: None,
            message: format!("Network error (save outcome uncertain): {err}"),
            reauth_url: None,
            details: None,
            ambiguous: true,
        })?;
        decode_response(resp).await
    }
}

pub fn build_documents_path(query: &DocumentsQuery) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    let pairs: [(&str, Option<&str>); 11] = [
        ("q", query.q.as_deref()),
        ("space", query.space.as_deref()),
        ("tag", query.tag.as_deref()),
        ("tags", query.tags.as_deref()),
        ("origin", query.origin.as_deref()),
        ("source_prefix", query.source_prefix.as_deref()),
        ("expiring_days", query.expiring_days.as_deref()),
        ("include_archived", query.include_archived.as_deref()),
        ("sort", query.sort.as_deref()),
        ("limit", query.limit.as_deref()),
        ("offset", query.offset.as_deref()),
    ];
    for (key, value) in pairs {
        if let Some(val) = value.filter(|s| !s.is_empty()) {
            ser.append_pair(key, val);
        }
    }
    let qs = ser.finish();
    if qs.is_empty() {
        "/api/content/documents".to_string()
    } else {
        format!("/api/content/documents?{qs}")
    }
}

pub fn build_document_detail_path(id: Uuid, query: &DocumentDetailQuery) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    if let Some(focus) = query.focus_file {
        ser.append_pair("focus_file", &focus.to_string());
    }
    let pairs: [(&str, Option<&str>); 3] = [
        ("body_offset", query.body_offset.as_deref()),
        ("max_body_chars", query.max_body_chars.as_deref()),
        ("include_archived", query.include_archived.as_deref()),
    ];
    for (key, value) in pairs {
        if let Some(val) = value.filter(|s| !s.is_empty()) {
            ser.append_pair(key, val);
        }
    }
    let qs = ser.finish();
    if qs.is_empty() {
        format!("/api/content/documents/{id}")
    } else {
        format!("/api/content/documents/{id}?{qs}")
    }
}

pub fn build_files_path(query: &FilesQuery) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    let pairs: [(&str, Option<&str>); 4] = [
        ("q", query.q.as_deref()),
        ("kind", query.kind.as_deref()),
        ("space", query.space.as_deref()),
        ("before", query.before.as_deref()),
    ];
    for (key, value) in pairs {
        if let Some(val) = value.filter(|s| !s.is_empty()) {
            ser.append_pair(key, val);
        }
    }
    if let Some(limit) = query.limit {
        ser.append_pair("limit", &limit.to_string());
    }
    let qs = ser.finish();
    if qs.is_empty() {
        "/api/content/files".to_string()
    } else {
        format!("/api/content/files?{qs}")
    }
}

async fn decode_response<T: DeserializeOwned>(
    resp: gloo_net::http::Response,
) -> Result<T, ApiClientError> {
    let status = resp.status();
    let ok = resp.ok();
    let text = resp.text().await.map_err(|err| ApiClientError {
        status,
        code: None,
        message: format!("Failed reading response body ({status}): {err}"),
        reauth_url: None,
        details: None,
        ambiguous: true,
    })?;
    if !ok {
        return Err(parse_api_error(status, &text));
    }
    serde_json::from_str::<T>(&text).map_err(|err| ApiClientError {
        status,
        code: None,
        message: format!("Invalid JSON response ({status}): {err}"),
        reauth_url: None,
        details: None,
        ambiguous: true,
    })
}

pub fn parse_api_error(status: u16, body: &str) -> ApiClientError {
    if let Ok(env) = serde_json::from_str::<ApiErrorEnvelope>(body) {
        return ApiClientError {
            status,
            code: env.code.or(env.error.code),
            message: env.error.message,
            reauth_url: env.error.reauth_url,
            details: env.error.details,
            ambiguous: false,
        };
    }
    ApiClientError {
        status,
        code: None,
        message: format!("Request failed ({status})"),
        reauth_url: None,
        details: None,
        ambiguous: status >= 500,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_structured_api_error_envelope() {
        let raw = r#"{"error":{"message":"Version conflict","code":"version_conflict","details":{"current_version":7}},"code":"version_conflict"}"#;
        let err = parse_api_error(409, raw);
        assert_eq!(err.status, 409);
        assert_eq!(err.code.as_deref(), Some("version_conflict"));
        assert_eq!(err.message, "Version conflict");
        assert!(err.is_version_conflict());
        assert!(!err.ambiguous);
        assert!(err.details.is_some());
    }

    #[test]
    fn falls_back_for_non_json_error_bodies() {
        let err = parse_api_error(502, "Bad Gateway");
        assert_eq!(err.status, 502);
        assert_eq!(err.code, None);
        assert_eq!(err.message, "Request failed (502)");
        assert!(err.ambiguous);
    }

    #[test]
    fn query_builders_serialize_all_fields() {
        let docs = DocumentsQuery {
            q: Some("tax".to_string()),
            space: Some("family".to_string()),
            tag: Some("2026".to_string()),
            tags: Some("a,b".to_string()),
            origin: Some("email".to_string()),
            source_prefix: Some("imap:".to_string()),
            expiring_days: Some("30".to_string()),
            include_archived: Some("1".to_string()),
            sort: Some("updated_desc".to_string()),
            limit: Some("50".to_string()),
            offset: Some("100".to_string()),
        };
        let path = build_documents_path(&docs);
        for key in [
            "q=tax",
            "space=family",
            "tag=2026",
            "tags=a%2Cb",
            "origin=email",
            "source_prefix=imap%3A",
            "expiring_days=30",
            "include_archived=1",
            "sort=updated_desc",
            "limit=50",
            "offset=100",
        ] {
            assert!(path.contains(key), "missing {key} in {path}");
        }

        let files = FilesQuery {
            q: Some("invoice".to_string()),
            kind: Some("pdf".to_string()),
            space: Some("home".to_string()),
            before: Some("cursor-1".to_string()),
            limit: Some(25),
        };
        let files_path = build_files_path(&files);
        for key in [
            "q=invoice",
            "kind=pdf",
            "space=home",
            "before=cursor-1",
            "limit=25",
        ] {
            assert!(files_path.contains(key), "missing {key} in {files_path}");
        }

        let id = Uuid::now_v7();
        let detail_path = build_document_detail_path(
            id,
            &DocumentDetailQuery {
                focus_file: Some(id),
                body_offset: Some("50000".to_string()),
                max_body_chars: Some("50000".to_string()),
                include_archived: Some("1".to_string()),
            },
        );
        assert!(detail_path.contains("body_offset=50000"));
        assert!(detail_path.contains("max_body_chars=50000"));
        assert!(detail_path.contains("include_archived=1"));
        assert!(detail_path.contains(&format!("focus_file={id}")));
    }
}
