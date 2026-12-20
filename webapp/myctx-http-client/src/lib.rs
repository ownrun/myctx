use std::fmt;

use gloo_net::http::{Request, RequestBuilder};
use myctx_wire::auth::{AuthInfoResponse, LogoutResponse, MeResponse};
use myctx_wire::circles::{
    AddDocumentMemberRequest, CirclesListResponse, DocumentAclMutationResponse,
    LinkDocumentCircleRequest, MoveDocumentSpaceRequest, MoveDocumentSpaceResponse,
    OptionalReasonRequest, SetCircleAccessRequest, SetRoleRequest,
};
use myctx_wire::content::{
    ContentBulkArchiveRequest, ContentBulkArchiveResponse, ContentDocumentDetailResponse,
    ContentDocumentLinkMutationResponse, ContentDocumentMutationRequest,
    ContentDocumentMutationResponse, ContentDocumentRelationsResponse,
    ContentDocumentVersionsResponse, ContentDocumentsResponse, ContentFileTextResponse,
    ContentOverviewResponse, ContentVersionDetailResponse, CreateDocumentLinkRequest,
    DeleteDocumentLinkRequest, DeleteDocumentLinkResponse, DocumentDetailQuery, DocumentsQuery,
    FileProtectionRequest, FileVersionsResponse, FilesQuery, FilesResponse, PutSecretRequest,
    PutSecretResponse, RestoreFileVersionResponse, SecretRevealRequest, SecretRevealResponse,
    SecretVersionsResponse, UpdateContentDocumentRequest, VersionDetailQuery,
};
use myctx_wire::{ApiErrorEnvelope, OkResponse};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use url::form_urlencoded;
use uuid::Uuid;
use web_sys::{FormData, RequestCredentials};

const MAX_BODY_CHUNKS: usize = 32;
const MAX_VERSION_RESTARTS: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UploadedFileView {
    pub file_id: Uuid,
    pub document_id: Uuid,
    pub space: String,
    pub filename: String,
    pub description: String,
    pub mime_type: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub replaced_file_id: Option<Uuid>,
}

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

    pub fn requires_secret_share_confirm(&self) -> bool {
        self.status == 409 && self.code.as_deref() == Some("secret_share_confirmation_required")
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
        include_archived: bool,
    ) -> Result<ContentDocumentDetailResponse, ApiClientError> {
        let mut restarts = 0usize;
        let mut first_opt = initial;
        let mut include_arch = include_archived;

        loop {
            let mut full = match first_opt.take() {
                Some(doc) => doc,
                None => {
                    self.document(
                        id,
                        &DocumentDetailQuery {
                            include_archived: include_arch.then(|| "1".to_string()),
                            ..DocumentDetailQuery::default()
                        },
                    )
                    .await?
                }
            };
            if full.archived_at.is_some() {
                include_arch = true;
            }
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
                            include_archived: include_arch.then(|| "1".to_string()),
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

    pub async fn archive_document(
        &self,
        id: Uuid,
        req: &ContentDocumentMutationRequest,
    ) -> Result<ContentDocumentMutationResponse, ApiClientError> {
        self.send_json(
            Request::post(&format!("/api/content/documents/{id}/archive")),
            Some(req),
        )
        .await
    }

    pub async fn restore_document(
        &self,
        id: Uuid,
        req: &ContentDocumentMutationRequest,
    ) -> Result<ContentDocumentMutationResponse, ApiClientError> {
        self.send_json(
            Request::post(&format!("/api/content/documents/{id}/restore")),
            Some(req),
        )
        .await
    }

    pub async fn bulk_archive_documents(
        &self,
        req: &ContentBulkArchiveRequest,
    ) -> Result<ContentBulkArchiveResponse, ApiClientError> {
        self.send_json(
            Request::post("/api/content/documents/bulk-archive"),
            Some(req),
        )
        .await
    }

    pub async fn document_versions(
        &self,
        id: Uuid,
    ) -> Result<ContentDocumentVersionsResponse, ApiClientError> {
        self.get_json(&format!("/api/content/documents/{id}/versions"))
            .await
    }

    pub async fn document_version(
        &self,
        id: Uuid,
        version: i32,
        query: &VersionDetailQuery,
    ) -> Result<ContentVersionDetailResponse, ApiClientError> {
        self.get_json(&build_version_detail_path(id, version, query))
            .await
    }

    /// Load a complete historical version body across paginated chunks.
    pub async fn document_version_full(
        &self,
        id: Uuid,
        version: i32,
    ) -> Result<ContentVersionDetailResponse, ApiClientError> {
        let mut full = self
            .document_version(id, version, &VersionDetailQuery::default())
            .await?;
        if !full.body_truncated {
            return Ok(full);
        }
        let mut stitched = full.body.clone();
        let mut next_offset = full.next_body_offset;
        let mut chunks = 1usize;
        while let Some(offset) = next_offset {
            if chunks >= MAX_BODY_CHUNKS {
                return Err(ApiClientError {
                    status: 0,
                    code: None,
                    message: "Version body exceeded maximum pagination chunks.".to_string(),
                    reauth_url: None,
                    details: None,
                    ambiguous: false,
                });
            }
            let page = self
                .document_version(
                    id,
                    version,
                    &VersionDetailQuery {
                        body_offset: Some(offset.to_string()),
                        max_body_chars: None,
                    },
                )
                .await?;
            stitched.push_str(&page.body);
            if !page.body_truncated {
                full = page;
                break;
            }
            let Some(next) = page.next_body_offset else {
                return Err(ApiClientError {
                    status: 0,
                    code: None,
                    message: "Truncated version missing next_body_offset.".to_string(),
                    reauth_url: None,
                    details: None,
                    ambiguous: false,
                });
            };
            if next <= offset {
                return Err(ApiClientError {
                    status: 0,
                    code: None,
                    message: "Version body pagination failed to advance.".to_string(),
                    reauth_url: None,
                    details: None,
                    ambiguous: false,
                });
            }
            next_offset = Some(next);
            full = page;
            chunks += 1;
        }
        full.body = stitched;
        full.body_offset = 0;
        full.body_truncated = false;
        full.next_body_offset = None;
        Ok(full)
    }

    pub async fn document_relations(
        &self,
        id: Uuid,
    ) -> Result<ContentDocumentRelationsResponse, ApiClientError> {
        self.get_json(&format!("/api/content/documents/{id}/relations"))
            .await
    }

    pub async fn create_document_link(
        &self,
        id: Uuid,
        req: &CreateDocumentLinkRequest,
    ) -> Result<ContentDocumentLinkMutationResponse, ApiClientError> {
        self.send_json(
            Request::post(&format!("/api/content/documents/{id}/links")),
            Some(req),
        )
        .await
    }

    pub async fn delete_document_link(
        &self,
        id: Uuid,
        req: &DeleteDocumentLinkRequest,
    ) -> Result<DeleteDocumentLinkResponse, ApiClientError> {
        self.send_json(
            Request::delete(&format!("/api/content/documents/{id}/links")),
            Some(req),
        )
        .await
    }

    pub async fn move_document_space(
        &self,
        id: Uuid,
        req: &MoveDocumentSpaceRequest,
    ) -> Result<MoveDocumentSpaceResponse, ApiClientError> {
        self.send_json(
            Request::put(&format!("/api/content/documents/{id}/space")),
            Some(req),
        )
        .await
    }

    pub async fn add_document_member(
        &self,
        id: Uuid,
        req: &AddDocumentMemberRequest,
    ) -> Result<DocumentAclMutationResponse, ApiClientError> {
        self.send_json(
            Request::post(&format!("/api/content/documents/{id}/members")),
            Some(req),
        )
        .await
    }

    pub async fn set_document_member_role(
        &self,
        id: Uuid,
        member: &str,
        req: &SetRoleRequest,
    ) -> Result<DocumentAclMutationResponse, ApiClientError> {
        let seg = encode_path_segment(member);
        self.send_json(
            Request::put(&format!("/api/content/documents/{id}/members/{seg}")),
            Some(req),
        )
        .await
    }

    pub async fn remove_document_member(
        &self,
        id: Uuid,
        member: &str,
        req: &OptionalReasonRequest,
    ) -> Result<DocumentAclMutationResponse, ApiClientError> {
        let seg = encode_path_segment(member);
        self.send_json(
            Request::delete(&format!("/api/content/documents/{id}/members/{seg}")),
            Some(req),
        )
        .await
    }

    pub async fn link_document_circle(
        &self,
        id: Uuid,
        req: &LinkDocumentCircleRequest,
    ) -> Result<DocumentAclMutationResponse, ApiClientError> {
        self.send_json(
            Request::post(&format!("/api/content/documents/{id}/circles")),
            Some(req),
        )
        .await
    }

    pub async fn set_document_circle_access(
        &self,
        id: Uuid,
        circle: &str,
        req: &SetCircleAccessRequest,
    ) -> Result<DocumentAclMutationResponse, ApiClientError> {
        let seg = encode_path_segment(circle);
        self.send_json(
            Request::put(&format!("/api/content/documents/{id}/circles/{seg}")),
            Some(req),
        )
        .await
    }

    pub async fn unlink_document_circle(
        &self,
        id: Uuid,
        circle: &str,
        req: &OptionalReasonRequest,
    ) -> Result<DocumentAclMutationResponse, ApiClientError> {
        let seg = encode_path_segment(circle);
        self.send_json(
            Request::delete(&format!("/api/content/documents/{id}/circles/{seg}")),
            Some(req),
        )
        .await
    }

    pub async fn put_document_secret(
        &self,
        id: Uuid,
        req: &PutSecretRequest,
    ) -> Result<PutSecretResponse, ApiClientError> {
        self.send_json(
            Request::put(&format!("/api/content/documents/{id}/secret")),
            Some(req),
        )
        .await
    }

    pub async fn reveal_document_secret(
        &self,
        id: Uuid,
        req: &SecretRevealRequest,
    ) -> Result<SecretRevealResponse, ApiClientError> {
        self.send_json(
            Request::post(&format!("/api/content/documents/{id}/secret/reveal")),
            Some(req),
        )
        .await
    }

    pub async fn document_secret_versions(
        &self,
        id: Uuid,
    ) -> Result<SecretVersionsResponse, ApiClientError> {
        self.get_json(&format!("/api/content/documents/{id}/secret/versions"))
            .await
    }

    pub async fn files(&self, query: &FilesQuery) -> Result<FilesResponse, ApiClientError> {
        self.get_json(&build_files_path(query)).await
    }

    pub async fn file_text_preview(
        &self,
        file_id: Uuid,
        history_of: Option<Uuid>,
    ) -> Result<ContentFileTextResponse, ApiClientError> {
        let path = build_file_text_url(file_id, history_of);
        self.get_json(&path).await
    }

    pub async fn file_versions(
        &self,
        file_id: Uuid,
        before: Option<i32>,
    ) -> Result<FileVersionsResponse, ApiClientError> {
        let path = match before {
            Some(rev) => format!("/api/content/files/{file_id}/versions?before={rev}"),
            None => format!("/api/content/files/{file_id}/versions"),
        };
        self.get_json(&path).await
    }

    pub async fn restore_file_version(
        &self,
        file_id: Uuid,
        source_file_id: Uuid,
    ) -> Result<RestoreFileVersionResponse, ApiClientError> {
        self.send_json::<(), _>(
            Request::post(&format!(
                "/api/content/files/{file_id}/versions/{source_file_id}/restore"
            )),
            None,
        )
        .await
    }

    pub async fn set_file_protection(
        &self,
        file_id: Uuid,
        is_secret: bool,
    ) -> Result<OkResponse, ApiClientError> {
        self.send_json(
            Request::put(&format!("/api/content/files/{file_id}/protection")),
            Some(&FileProtectionRequest { is_secret }),
        )
        .await
    }

    pub async fn upload_document_file(
        &self,
        document_id: Uuid,
        file: &web_sys::File,
        description: Option<&str>,
        is_secret: bool,
        replace_file_id: Option<Uuid>,
    ) -> Result<UploadedFileView, ApiClientError> {
        let path = build_single_shot_upload_path(Some(document_id), is_secret, replace_file_id);
        self.upload_multipart(&path, file, description).await
    }

    pub async fn upload_private_file(
        &self,
        file: &web_sys::File,
        description: Option<&str>,
        is_secret: bool,
    ) -> Result<UploadedFileView, ApiClientError> {
        let path = build_single_shot_upload_path(None, is_secret, None);
        self.upload_multipart(&path, file, description).await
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

    async fn upload_multipart(
        &self,
        path: &str,
        file: &web_sys::File,
        description: Option<&str>,
    ) -> Result<UploadedFileView, ApiClientError> {
        let form = FormData::new().map_err(|_| ApiClientError {
            status: 0,
            code: None,
            message: "Failed to construct upload form.".to_string(),
            reauth_url: None,
            details: None,
            ambiguous: false,
        })?;
        if let Some(desc) = description.map(str::trim).filter(|s| !s.is_empty()) {
            let _ = form.append_with_str("description", desc);
        }
        form.append_with_blob_and_filename("file", file, &file.name())
            .map_err(|_| ApiClientError {
                status: 0,
                code: None,
                message: "Failed to attach file to upload request.".to_string(),
                reauth_url: None,
                details: None,
                ambiguous: false,
            })?;

        let req = Request::post(path)
            .credentials(RequestCredentials::SameOrigin)
            .header("X-CSRF-Token", &self.csrf_token)
            .body(form)
            .map_err(|err| ApiClientError {
                status: 0,
                code: None,
                message: format!("Failed preparing upload request: {err}"),
                reauth_url: None,
                details: None,
                ambiguous: false,
            })?;

        let resp = req.send().await.map_err(|err| ApiClientError {
            status: 0,
            code: None,
            message: format!("Network error during upload: {err}"),
            reauth_url: None,
            details: None,
            ambiguous: true,
        })?;
        decode_response(resp).await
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

/// Percent-encode an arbitrary single URL path segment (RFC 3986 unreserved characters kept).
pub fn encode_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.as_bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn build_file_download_url(file_id: Uuid, inline: bool, history_of: Option<Uuid>) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    if inline {
        ser.append_pair("inline", "1");
    }
    if let Some(root) = history_of {
        ser.append_pair("history_of", &root.to_string());
    }
    let qs = ser.finish();
    if qs.is_empty() {
        format!("/api/content/files/{file_id}")
    } else {
        format!("/api/content/files/{file_id}?{qs}")
    }
}

pub fn build_file_text_url(file_id: Uuid, history_of: Option<Uuid>) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    if let Some(root) = history_of {
        ser.append_pair("history_of", &root.to_string());
    }
    let qs = ser.finish();
    if qs.is_empty() {
        format!("/api/content/files/{file_id}/text")
    } else {
        format!("/api/content/files/{file_id}/text?{qs}")
    }
}

pub fn build_single_shot_upload_path(
    document_id: Option<Uuid>,
    is_secret: bool,
    replace_file_id: Option<Uuid>,
) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    if is_secret {
        ser.append_pair("is_secret", "true");
    }
    if let Some(replace_id) = replace_file_id {
        ser.append_pair("replace_file_id", &replace_id.to_string());
    }
    let qs = ser.finish();
    let base = match document_id {
        Some(id) => format!("/api/content/documents/{id}/files"),
        None => "/api/content/files".to_string(),
    };
    if qs.is_empty() {
        base
    } else {
        format!("{base}?{qs}")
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

pub fn build_version_detail_path(id: Uuid, version: i32, query: &VersionDetailQuery) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    if let Some(offset) = query.body_offset.as_deref().filter(|s| !s.is_empty()) {
        ser.append_pair("body_offset", offset);
    }
    if let Some(max_chars) = query.max_body_chars.as_deref().filter(|s| !s.is_empty()) {
        ser.append_pair("max_body_chars", max_chars);
    }
    let qs = ser.finish();
    if qs.is_empty() {
        format!("/api/content/documents/{id}/versions/{version}")
    } else {
        format!("/api/content/documents/{id}/versions/{version}?{qs}")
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
        assert!(!err.requires_secret_share_confirm());
        assert!(!err.ambiguous);
        assert!(err.details.is_some());

        let share_raw = r#"{"error":{"message":"Confirm sharing secret","code":"secret_share_confirmation_required"},"code":"secret_share_confirmation_required"}"#;
        let share_err = parse_api_error(409, share_raw);
        assert!(share_err.requires_secret_share_confirm());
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

    #[test]
    fn encodes_path_segments_and_file_urls() {
        assert_eq!(encode_path_segment("alice"), "alice");
        assert_eq!(encode_path_segment("a/b c?d"), "a%2Fb%20c%3Fd");

        let file_id = Uuid::now_v7();
        let root_id = Uuid::now_v7();
        assert_eq!(
            build_file_download_url(file_id, true, Some(root_id)),
            format!("/api/content/files/{file_id}?inline=1&history_of={root_id}")
        );
        assert_eq!(
            build_single_shot_upload_path(Some(root_id), true, Some(file_id)),
            format!(
                "/api/content/documents/{root_id}/files?is_secret=true&replace_file_id={file_id}"
            )
        );
    }
}
