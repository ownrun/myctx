pub mod upload;

use std::fmt;

use gloo_net::http::{Request, RequestBuilder};
use myctx_wire::auth::{AuthInfoResponse, LogoutResponse, MeResponse};
use myctx_wire::circles::{
    AddDocumentMemberRequest, CircleEnvelope, CirclesListResponse, CreateCircleRequest,
    DocumentAclMutationResponse, InviteCircleMemberRequest, LinkDocumentCircleRequest,
    MoveDocumentSpaceRequest, MoveDocumentSpaceResponse, OptionalReasonRequest,
    RemoveCircleMemberResponse, SetCircleAccessRequest, SetRoleRequest, UpdateCircleRequest,
};
use myctx_wire::content::{
    ContentBulkArchiveRequest, ContentBulkArchiveResponse, ContentDocumentDetailResponse,
    ContentDocumentLinkMutationResponse, ContentDocumentMutationRequest,
    ContentDocumentMutationResponse, ContentDocumentRelationsResponse,
    ContentDocumentVersionsResponse, ContentDocumentsResponse, ContentFileTextResponse,
    ContentOverviewResponse, ContentVersionDetailResponse, CreateDocumentLinkRequest,
    DeleteDocumentLinkRequest, DeleteDocumentLinkResponse, DocumentDetailQuery, DocumentsQuery,
    FileProtectionRequest, FileVersionsResponse, FilesQuery, FilesResponse, MultipartInitRequest,
    MultipartInitResponse, MultipartPartResponse, MultipartStatusResponse, PutSecretRequest,
    PutSecretResponse, RestoreFileVersionResponse, SecretRevealRequest, SecretRevealResponse,
    SecretVersionsResponse, UpdateContentDocumentRequest, UploadedFileView, VersionDetailQuery,
};
use myctx_wire::{ApiErrorEnvelope, OkResponse};
use serde::Serialize;
use serde::de::DeserializeOwned;
use url::form_urlencoded;
use uuid::Uuid;
use web_sys::{AbortSignal, Blob, FormData, RequestCredentials};

const MAX_BODY_CHUNKS: usize = 32;
const MAX_VERSION_RESTARTS: usize = 3;

#[derive(Debug, Clone, PartialEq)]
pub struct ApiClientError {
    pub status: u16,
    pub code: Option<String>,
    pub message: String,
    pub reauth_url: Option<String>,
    pub details: Option<Box<serde_json::Value>>,
    pub retry_after: Option<Box<str>>,
    /// True when the request was explicitly aborted via an `AbortSignal`.
    pub aborted: bool,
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

    pub fn next_part_number(&self) -> Option<u32> {
        self.details
            .as_ref()
            .and_then(|d| d.get("next_part_number"))
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n >= 1)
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
                        retry_after: None,
                        aborted: false,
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
                            retry_after: None,
                            aborted: false,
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
                        retry_after: None,
                        aborted: false,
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
                        retry_after: None,
                        aborted: false,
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
                    retry_after: None,
                    aborted: false,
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
                    retry_after: None,
                    aborted: false,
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
                    retry_after: None,
                    aborted: false,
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
        self.upload_document_file_with_signal(
            document_id,
            file,
            description,
            is_secret,
            replace_file_id,
            None,
        )
        .await
    }

    pub async fn upload_document_file_with_signal(
        &self,
        document_id: Uuid,
        file: &web_sys::File,
        description: Option<&str>,
        is_secret: bool,
        replace_file_id: Option<Uuid>,
        signal: Option<&AbortSignal>,
    ) -> Result<UploadedFileView, ApiClientError> {
        let path = build_single_shot_upload_path(Some(document_id), is_secret, replace_file_id);
        self.upload_multipart(&path, file, description, Some(document_id), signal)
            .await
    }

    pub async fn upload_private_file(
        &self,
        file: &web_sys::File,
        description: Option<&str>,
        is_secret: bool,
    ) -> Result<UploadedFileView, ApiClientError> {
        self.upload_private_file_with_signal(file, description, is_secret, None)
            .await
    }

    pub async fn upload_private_file_with_signal(
        &self,
        file: &web_sys::File,
        description: Option<&str>,
        is_secret: bool,
        signal: Option<&AbortSignal>,
    ) -> Result<UploadedFileView, ApiClientError> {
        let path = build_single_shot_upload_path(None, is_secret, None);
        self.upload_multipart(&path, file, description, None, signal)
            .await
    }

    pub async fn multipart_init(
        &self,
        document_id: Uuid,
        req: &MultipartInitRequest,
        signal: Option<&AbortSignal>,
    ) -> Result<MultipartInitResponse, ApiClientError> {
        let path = format!("/api/content/documents/{document_id}/files/multipart/init");
        self.send_json_with_signal(Request::post(&path), Some(req), signal)
            .await
    }

    pub async fn multipart_status(
        &self,
        document_id: Uuid,
        upload_id: Uuid,
        signal: Option<&AbortSignal>,
    ) -> Result<MultipartStatusResponse, ApiClientError> {
        let path =
            format!("/api/content/documents/{document_id}/files/multipart/{upload_id}/status");
        self.get_json_with_signal(&path, signal).await
    }

    pub async fn multipart_part(
        &self,
        document_id: Uuid,
        upload_id: Uuid,
        part_number: u32,
        chunk: &Blob,
        signal: Option<&AbortSignal>,
    ) -> Result<MultipartPartResponse, ApiClientError> {
        let path = format!(
            "/api/content/documents/{document_id}/files/multipart/{upload_id}/parts/{part_number}"
        );
        let req = Request::put(&path)
            .credentials(RequestCredentials::SameOrigin)
            .header("Content-Type", "application/octet-stream")
            .header("X-CSRF-Token", &self.csrf_token)
            .abort_signal(signal)
            .body(chunk)
            .map_err(|err| ApiClientError {
                status: 0,
                code: None,
                message: format!("Failed building part upload request: {err}"),
                reauth_url: None,
                details: None,
                retry_after: None,
                aborted: false,
                ambiguous: false,
            })?;
        let resp = req
            .send()
            .await
            .map_err(|err| network_error("Network error during part upload", err, signal))?;
        decode_response(resp, signal).await
    }

    pub async fn multipart_complete(
        &self,
        document_id: Uuid,
        upload_id: Uuid,
        signal: Option<&AbortSignal>,
    ) -> Result<UploadedFileView, ApiClientError> {
        let path =
            format!("/api/content/documents/{document_id}/files/multipart/{upload_id}/complete");
        let req = Request::post(&path)
            .credentials(RequestCredentials::SameOrigin)
            .header("X-CSRF-Token", &self.csrf_token)
            .header("Content-Type", "application/json")
            .abort_signal(signal)
            .body("{}")
            .map_err(|err| ApiClientError {
                status: 0,
                code: None,
                message: format!("Failed building completion request: {err}"),
                reauth_url: None,
                details: None,
                retry_after: None,
                aborted: false,
                ambiguous: false,
            })?;
        let resp = req
            .send()
            .await
            .map_err(|err| network_error("Network error while finalizing upload", err, signal))?;
        decode_uploaded_file(resp, signal, &[200, 201], Some(document_id)).await
    }

    pub async fn multipart_abort(
        &self,
        document_id: Uuid,
        upload_id: Uuid,
    ) -> Result<(), ApiClientError> {
        let path = format!("/api/content/documents/{document_id}/files/multipart/{upload_id}");
        let resp = Request::delete(&path)
            .credentials(RequestCredentials::SameOrigin)
            .header("X-CSRF-Token", &self.csrf_token)
            .send()
            .await
            .map_err(|err| network_error("Network error aborting upload", err, None))?;
        if resp.ok() {
            return Ok(());
        }
        let status = resp.status();
        let retry_after = resp.headers().get("Retry-After");
        let text = resp.text().await.unwrap_or_default();
        Err(parse_api_error_with_retry_after(status, &text, retry_after))
    }

    pub async fn circles(
        &self,
        include_archived: bool,
    ) -> Result<CirclesListResponse, ApiClientError> {
        let path = build_circles_path(include_archived);
        self.get_json(&path).await
    }

    pub async fn create_circle(
        &self,
        req: &CreateCircleRequest,
    ) -> Result<CircleEnvelope, ApiClientError> {
        self.send_json(Request::post("/api/circles"), Some(req))
            .await
    }

    pub async fn update_circle(
        &self,
        name: &str,
        req: &UpdateCircleRequest,
    ) -> Result<CircleEnvelope, ApiClientError> {
        let encoded = encode_path_segment(name);
        self.send_json(Request::put(&format!("/api/circles/{encoded}")), Some(req))
            .await
    }

    pub async fn archive_circle(
        &self,
        name: &str,
        reason: Option<String>,
    ) -> Result<CircleEnvelope, ApiClientError> {
        let encoded = encode_path_segment(name);
        self.send_json(
            Request::post(&format!("/api/circles/{encoded}/archive")),
            Some(&OptionalReasonRequest { reason }),
        )
        .await
    }

    pub async fn restore_circle(
        &self,
        name: &str,
        reason: Option<String>,
    ) -> Result<CircleEnvelope, ApiClientError> {
        let encoded = encode_path_segment(name);
        self.send_json(
            Request::post(&format!("/api/circles/{encoded}/restore")),
            Some(&OptionalReasonRequest { reason }),
        )
        .await
    }

    pub async fn invite_circle_member(
        &self,
        name: &str,
        req: &InviteCircleMemberRequest,
    ) -> Result<CircleEnvelope, ApiClientError> {
        let encoded = encode_path_segment(name);
        self.send_json(
            Request::post(&format!("/api/circles/{encoded}/members")),
            Some(req),
        )
        .await
    }

    pub async fn set_circle_member_role(
        &self,
        name: &str,
        member: &str,
        req: &SetRoleRequest,
    ) -> Result<CircleEnvelope, ApiClientError> {
        let encoded_circle = encode_path_segment(name);
        let encoded_member = encode_path_segment(member);
        self.send_json(
            Request::put(&format!(
                "/api/circles/{encoded_circle}/members/{encoded_member}"
            )),
            Some(req),
        )
        .await
    }

    pub async fn remove_circle_member(
        &self,
        name: &str,
        member: &str,
        reason: Option<String>,
    ) -> Result<RemoveCircleMemberResponse, ApiClientError> {
        let encoded_circle = encode_path_segment(name);
        let encoded_member = encode_path_segment(member);
        self.send_json(
            Request::delete(&format!(
                "/api/circles/{encoded_circle}/members/{encoded_member}"
            )),
            Some(&OptionalReasonRequest { reason }),
        )
        .await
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
        expected_document_id: Option<Uuid>,
        signal: Option<&AbortSignal>,
    ) -> Result<UploadedFileView, ApiClientError> {
        let form = FormData::new().map_err(|_| ApiClientError {
            status: 0,
            code: None,
            message: "Failed to construct upload form.".to_string(),
            reauth_url: None,
            details: None,
            retry_after: None,
            aborted: false,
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
                retry_after: None,
                aborted: false,
                ambiguous: false,
            })?;

        let req = Request::post(path)
            .credentials(RequestCredentials::SameOrigin)
            .header("X-CSRF-Token", &self.csrf_token)
            .abort_signal(signal)
            .body(form)
            .map_err(|err| ApiClientError {
                status: 0,
                code: None,
                message: format!("Failed preparing upload request: {err}"),
                reauth_url: None,
                details: None,
                retry_after: None,
                aborted: false,
                ambiguous: false,
            })?;

        let resp = req
            .send()
            .await
            .map_err(|err| network_error("Network error during upload", err, signal))?;
        decode_uploaded_file(resp, signal, &[201], expected_document_id).await
    }

    async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, ApiClientError> {
        self.get_json_with_signal(path, None).await
    }

    async fn get_json_with_signal<T: DeserializeOwned>(
        &self,
        path: &str,
        signal: Option<&AbortSignal>,
    ) -> Result<T, ApiClientError> {
        let resp = Request::get(path)
            .credentials(RequestCredentials::SameOrigin)
            .abort_signal(signal)
            .send()
            .await
            .map_err(|err| network_error("Network error", err, signal))?;
        decode_response(resp, signal).await
    }

    async fn send_json<B: Serialize, T: DeserializeOwned>(
        &self,
        builder: RequestBuilder,
        body: Option<&B>,
    ) -> Result<T, ApiClientError> {
        self.send_json_with_signal(builder, body, None).await
    }

    async fn send_json_with_signal<B: Serialize, T: DeserializeOwned>(
        &self,
        builder: RequestBuilder,
        body: Option<&B>,
        signal: Option<&AbortSignal>,
    ) -> Result<T, ApiClientError> {
        let builder = builder
            .credentials(RequestCredentials::SameOrigin)
            .header("X-CSRF-Token", &self.csrf_token)
            .abort_signal(signal);
        let req = match body {
            Some(payload) => builder.json(payload).map_err(|err| ApiClientError {
                status: 0,
                code: None,
                message: format!("Failed serializing request: {err}"),
                reauth_url: None,
                details: None,
                retry_after: None,
                aborted: false,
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
                    retry_after: None,
                    aborted: false,
                    ambiguous: false,
                })?,
        };
        let resp = req
            .send()
            .await
            .map_err(|err| network_error("Network error (save outcome uncertain)", err, signal))?;
        decode_response(resp, signal).await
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

pub fn build_circles_path(include_archived: bool) -> String {
    if include_archived {
        "/api/circles?include_archived=1".to_string()
    } else {
        "/api/circles".to_string()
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

fn is_abort_err(err: &gloo_net::Error, signal: Option<&AbortSignal>) -> bool {
    if signal.is_some_and(AbortSignal::aborted) {
        return true;
    }
    matches!(err, gloo_net::Error::JsError(js) if js.name == "AbortError")
}

fn network_error(
    prefix: &str,
    err: gloo_net::Error,
    signal: Option<&AbortSignal>,
) -> ApiClientError {
    let aborted = is_abort_err(&err, signal);
    ApiClientError {
        status: 0,
        code: None,
        message: if aborted {
            "Request aborted.".to_string()
        } else {
            format!("{prefix}: {err}")
        },
        reauth_url: None,
        details: None,
        retry_after: None,
        aborted,
        ambiguous: !aborted,
    }
}

async fn decode_uploaded_file(
    resp: gloo_net::http::Response,
    signal: Option<&AbortSignal>,
    allowed_statuses: &[u16],
    expected_document_id: Option<Uuid>,
) -> Result<UploadedFileView, ApiClientError> {
    let status = resp.status();
    let ok = resp.ok();
    let retry_after = resp.headers().get("Retry-After");
    let text = resp.text().await.map_err(|err| {
        let aborted = is_abort_err(&err, signal);
        ApiClientError {
            status,
            code: None,
            message: if aborted {
                "Request aborted.".to_string()
            } else {
                format!("Failed reading upload response body ({status}): {err}")
            },
            reauth_url: None,
            details: None,
            retry_after: retry_after.as_deref().map(Box::from),
            aborted,
            ambiguous: !aborted,
        }
    })?;
    if !ok {
        return Err(parse_api_error_with_retry_after(status, &text, retry_after));
    }
    parse_and_validate_uploaded_file(
        status,
        &text,
        allowed_statuses,
        expected_document_id,
        retry_after,
    )
}

pub fn parse_and_validate_uploaded_file(
    status: u16,
    body: &str,
    allowed_statuses: &[u16],
    expected_document_id: Option<Uuid>,
    retry_after: Option<String>,
) -> Result<UploadedFileView, ApiClientError> {
    let retry_after = retry_after.map(String::into_boxed_str);
    if !allowed_statuses.contains(&status) {
        return Err(ApiClientError {
            status,
            code: None,
            message: format!("Unexpected HTTP status ({status}) from upload endpoint."),
            reauth_url: None,
            details: None,
            retry_after,
            aborted: false,
            ambiguous: true,
        });
    }
    let parsed = serde_json::from_str::<UploadedFileView>(body).map_err(|err| ApiClientError {
        status,
        code: None,
        message: format!("Unexpected malformed response from upload endpoint ({status}): {err}"),
        reauth_url: None,
        details: None,
        retry_after: retry_after.clone(),
        aborted: false,
        ambiguous: true,
    })?;
    if let Err(reason) = parsed.validate(expected_document_id) {
        return Err(ApiClientError {
            status,
            code: None,
            message: reason.to_string(),
            reauth_url: None,
            details: None,
            retry_after,
            aborted: false,
            ambiguous: true,
        });
    }
    Ok(parsed)
}

async fn decode_response<T: DeserializeOwned>(
    resp: gloo_net::http::Response,
    signal: Option<&AbortSignal>,
) -> Result<T, ApiClientError> {
    let status = resp.status();
    let ok = resp.ok();
    let retry_after = resp.headers().get("Retry-After");
    let text = resp.text().await.map_err(|err| {
        let aborted = is_abort_err(&err, signal);
        ApiClientError {
            status,
            code: None,
            message: if aborted {
                "Request aborted.".to_string()
            } else {
                format!("Failed reading response body ({status}): {err}")
            },
            reauth_url: None,
            details: None,
            retry_after: retry_after.as_deref().map(Box::from),
            aborted,
            ambiguous: !aborted,
        }
    })?;
    if !ok {
        return Err(parse_api_error_with_retry_after(status, &text, retry_after));
    }
    serde_json::from_str::<T>(&text).map_err(|err| ApiClientError {
        status,
        code: None,
        message: format!("Invalid JSON response ({status}): {err}"),
        reauth_url: None,
        details: None,
        retry_after: retry_after.map(String::into_boxed_str),
        aborted: false,
        ambiguous: true,
    })
}

pub fn parse_api_error(status: u16, body: &str) -> ApiClientError {
    parse_api_error_with_retry_after(status, body, None)
}

pub fn parse_api_error_with_retry_after(
    status: u16,
    body: &str,
    retry_after: Option<String>,
) -> ApiClientError {
    let retry_after = retry_after.map(String::into_boxed_str);
    if let Ok(env) = serde_json::from_str::<ApiErrorEnvelope>(body) {
        let mut details = env.error.details;
        // Multipart conflict responses can also carry top-level `next_part_number`.
        if details
            .as_ref()
            .and_then(|d| d.get("next_part_number"))
            .is_none()
            && let Ok(serde_json::Value::Object(top)) =
                serde_json::from_str::<serde_json::Value>(body)
            && let Some(npn) = top.get("next_part_number").cloned()
        {
            let mut map = details
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default();
            map.insert("next_part_number".to_string(), npn);
            details = Some(serde_json::Value::Object(map));
        }
        return ApiClientError {
            status,
            code: env.code.or(env.error.code),
            message: env.error.message,
            reauth_url: env.error.reauth_url,
            details: details.map(Box::new),
            retry_after,
            aborted: false,
            ambiguous: status == 408 || status >= 500,
        };
    }
    ApiClientError {
        status,
        code: None,
        message: format!("Request failed ({status})"),
        reauth_url: None,
        details: None,
        retry_after,
        aborted: false,
        ambiguous: status == 408 || status >= 500,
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
    }

    #[test]
    fn parses_multipart_conflict_next_part_and_retry_after() {
        let raw = r#"{"error":{"message":"Part already uploaded","code":"PART_ALREADY_UPLOADED"},"next_part_number":4}"#;
        let err = parse_api_error_with_retry_after(409, raw, Some("5".to_string()));
        assert_eq!(err.code.as_deref(), Some("PART_ALREADY_UPLOADED"));
        assert_eq!(err.next_part_number(), Some(4));
        assert_eq!(err.retry_after.as_deref(), Some("5"));
        assert!(!err.aborted);
    }

    #[test]
    fn validates_uploaded_file_status_storage_checksum_and_document_id() {
        let doc_id = Uuid::from_u128(77);
        let file_id = Uuid::from_u128(88);
        let valid_body = format!(
            r#"{{"file_id":"{file_id}","document_id":"{doc_id}","space":"personal","filename":"doc.pdf","description":"","mime_type":"application/pdf","size_bytes":100,"checksum":"abc123","storage":"blob","created_by":"alice","created_at":"2026-12-20T00:00:00Z"}}"#
        );

        assert!(
            parse_and_validate_uploaded_file(201, &valid_body, &[201], Some(doc_id), None).is_ok()
        );
        // Single-shot requires 201, rejects 200.
        assert!(matches!(
            parse_and_validate_uploaded_file(200, &valid_body, &[201], Some(doc_id), None),
            Err(err) if err.ambiguous
        ));

        // Multipart complete accepts both 200 and 201.
        assert!(
            parse_and_validate_uploaded_file(200, &valid_body, &[200, 201], Some(doc_id), None)
                .is_ok()
        );

        // Mismatched document_id rejected.
        assert!(matches!(
            parse_and_validate_uploaded_file(
                201,
                &valid_body,
                &[201],
                Some(Uuid::from_u128(99)),
                None,
            ),
            Err(err) if err.ambiguous
        ));

        // Invalid storage kind rejected.
        let bad_storage_body = valid_body.replace(r#""storage":"blob""#, r#""storage":"unknown""#);
        assert!(
            parse_and_validate_uploaded_file(201, &bad_storage_body, &[201], Some(doc_id), None)
                .is_err()
        );

        // Missing checksum rejected.
        let missing_checksum = valid_body.replace(r#""checksum":"abc123","#, "");
        assert!(
            parse_and_validate_uploaded_file(201, &missing_checksum, &[201], Some(doc_id), None)
                .is_err()
        );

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
        assert_eq!(build_circles_path(false), "/api/circles");
        assert_eq!(build_circles_path(true), "/api/circles?include_archived=1");
    }
}
