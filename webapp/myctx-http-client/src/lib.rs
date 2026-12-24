pub mod error;
pub mod request;
mod transport;
pub mod upload;

use std::future::{Future, IntoFuture};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use myctx_types::{AgentId, AgentName, CircleName, OidcProviderId, Username};
use myctx_wire::agents::{
    AgentDocumentsPage, AgentDocumentsQuery, AgentLimitsRequest, AgentView, InactiveAgentView,
    SecretApprovalView,
};
use myctx_wire::auth::{
    AuthActivityResponse, AuthIdentitiesResponse, AuthInfoResponse, AuthProvidersResponse,
    AuthSessionsResponse, LinkIdentityPayload, LinkIdentityResponse, LogoutAllResponse,
    LogoutResponse, MeResponse,
};
use myctx_wire::circles::{
    AddDocumentMemberRequest, CircleEnvelope, CirclesListResponse, CreateCircleRequest,
    DocumentAclMutationResponse, InviteCircleMemberRequest, LinkDocumentCircleRequest,
    MoveDocumentSpaceRequest, MoveDocumentSpaceResponse, OptionalReasonRequest,
    RemoveCircleMemberResponse, SetCircleAccessRequest, SetRoleRequest, UpdateCircleRequest,
};
use myctx_wire::content::{
    AgentNameRequest, ApprovalDecisionRequest, ContentBulkArchiveRequest,
    ContentBulkArchiveResponse, ContentDocumentDetailResponse, ContentDocumentLinkMutationResponse,
    ContentDocumentMutationRequest, ContentDocumentMutationResponse,
    ContentDocumentRelationsResponse, ContentDocumentVersionsResponse, ContentDocumentsResponse,
    ContentFileTextResponse, ContentOverviewResponse, ContentVersionDetailResponse,
    CreateDocumentLinkRequest, DeleteDocumentLinkRequest, DeleteDocumentLinkResponse,
    DocumentDetailQuery, DocumentsQuery, FileProtectionRequest, FileVersionsResponse, FilesQuery,
    FilesResponse, MultipartInitRequest, MultipartInitResponse, MultipartPartResponse,
    MultipartStatusResponse, PutSecretRequest, PutSecretResponse, RestoreFileVersionResponse,
    SecretRevealRequest, SecretRevealResponse, SecretVersionsResponse,
    UpdateContentDocumentRequest, UploadedFileView, VersionDetailQuery,
};
use myctx_wire::sources::{
    DraftEnvelope, EmailFeedPayload, EmailFeedResponse, EmailImportPayload, EmailPreviewPayload,
    EmailThreadImportPayload, EmailTriagePayload, EmailTriageResponse, GetEmailOutcomeView,
    ImportEmailOutcomeView, PaperlessImportPayload, PaperlessPreviewOutcomeView,
    PaperlessPreviewPayload, PaperlessTriagePayload, PaperlessTriageResponse, SourceEnvelope,
    SourcePayload, SourceTestResponse, SourceToggleResponse, SourcesListEnvelope, SyncResponse,
};
use myctx_wire::{DeletedResponse, OkResponse};
use url::form_urlencoded;
use uuid::Uuid;
use web_sys::{AbortSignal, Blob};

pub use crate::error::{
    ApiClientError, Effect, parse_and_validate_uploaded_file, parse_api_error,
    parse_api_error_for_effect, parse_api_error_with_retry_after,
};
pub use crate::request::{ApiRequest, HttpMethod, RouteGroup, Timeout, TimeoutPolicy};

const MAX_BODY_CHUNKS: usize = 32;
const MAX_VERSION_RESTARTS: usize = 3;

/// Owned, fluent per-request execution handle returned by `ConsoleApi` methods.
///
/// Implements `IntoFuture` so callers with default options simply `.await` it, while callers
/// needing custom deadlines or cancellation chain `.timeout(...)` / `.signal(...)`.
/// Because `ApiCall<T>` owns a cheap `ConsoleApi` handle and cloned `AbortSignal`, it can be
/// constructed outside `spawn_local` and moved directly into an `async move` block.
#[must_use = "HTTP calls do nothing unless awaited"]
pub struct ApiCall<T> {
    client: ConsoleApi,
    request: ApiRequest<T>,
    timeout: Timeout,
    signal: Option<AbortSignal>,
}

impl<T> ApiCall<T> {
    pub fn timeout(mut self, timeout: impl Into<Timeout>) -> Self {
        self.timeout = timeout.into();
        self
    }

    pub fn no_timeout(mut self) -> Self {
        self.timeout = Timeout::Never;
        self
    }

    pub fn signal(mut self, signal: &AbortSignal) -> Self {
        self.signal = Some(signal.clone());
        self
    }

    pub fn signal_opt(mut self, signal: Option<&AbortSignal>) -> Self {
        self.signal = signal.cloned();
        self
    }

    /// Inspect the underlying pure `ApiRequest<T>` (useful in host unit tests).
    pub fn request(&self) -> &ApiRequest<T> {
        &self.request
    }

    /// Resolve the effective client timeout that will be enforced for this call.
    pub fn effective_timeout(&self) -> Option<Duration> {
        self.client.timeouts.resolve(
            self.request.group(),
            self.request.effect_kind(),
            self.timeout,
        )
    }
}

impl<T: 'static> IntoFuture for ApiCall<T> {
    type Output = Result<T, ApiClientError>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output>>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(async move {
            transport::execute(
                &self.client.csrf_token,
                &self.client.timeouts,
                self.request,
                self.timeout,
                self.signal.as_ref(),
            )
            .await
        })
    }
}

/// Target metadata for a document attachment upload (supports replacing an existing file).
pub struct DocumentUpload {
    document_id: Uuid,
    replace_file_id: Option<Uuid>,
}

/// Target marker for a private file upload (replacement is not supported by the server).
pub struct PrivateUpload;

#[doc(hidden)]
pub trait UploadTarget {
    fn upload_target(&self) -> (Option<Uuid>, Option<Uuid>);
}

impl UploadTarget for DocumentUpload {
    fn upload_target(&self) -> (Option<Uuid>, Option<Uuid>) {
        (Some(self.document_id), self.replace_file_id)
    }
}

impl UploadTarget for PrivateUpload {
    fn upload_target(&self) -> (Option<Uuid>, Option<Uuid>) {
        (None, None)
    }
}

/// Owned fluent builder for single-shot multipart file uploads (document attachment or private file).
#[must_use = "upload calls do nothing unless awaited"]
pub struct UploadCall<K = DocumentUpload> {
    client: ConsoleApi,
    target: K,
    file: web_sys::File,
    filename: Option<String>,
    description: Option<String>,
    is_secret: bool,
    timeout: Timeout,
    signal: Option<AbortSignal>,
}

impl UploadCall<DocumentUpload> {
    pub fn replace(mut self, replace_file_id: Option<Uuid>) -> Self {
        self.target.replace_file_id = replace_file_id;
        self
    }
}

impl<K: UploadTarget> UploadCall<K> {
    pub fn filename(mut self, filename: Option<&str>) -> Self {
        self.filename = filename
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        self
    }

    pub fn description(mut self, description: Option<&str>) -> Self {
        self.description = description
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        self
    }

    pub fn secret(mut self, is_secret: bool) -> Self {
        self.is_secret = is_secret;
        self
    }

    pub fn timeout(mut self, timeout: impl Into<Timeout>) -> Self {
        self.timeout = timeout.into();
        self
    }

    pub fn no_timeout(mut self) -> Self {
        self.timeout = Timeout::Never;
        self
    }

    pub fn signal(mut self, signal: &AbortSignal) -> Self {
        self.signal = Some(signal.clone());
        self
    }

    pub fn signal_opt(mut self, signal: Option<&AbortSignal>) -> Self {
        self.signal = signal.cloned();
        self
    }

    pub fn into_call(self) -> ApiCall<UploadedFileView> {
        let (document_id, replace_file_id) = self.target.upload_target();
        let path = build_single_shot_upload_path(document_id, self.is_secret, replace_file_id);
        let req = ApiRequest::post(path)
            .multipart_file(
                &self.file,
                self.filename.as_deref(),
                self.description.as_deref(),
            )
            .route_group(RouteGroup::File)
            .expect_uploaded_file(&[201], document_id);
        ApiCall {
            client: self.client,
            request: req,
            timeout: self.timeout,
            signal: self.signal,
        }
    }
}

impl<K: UploadTarget> IntoFuture for UploadCall<K> {
    type Output = Result<UploadedFileView, ApiClientError>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output>>>;

    fn into_future(self) -> Self::IntoFuture {
        self.into_call().into_future()
    }
}

#[derive(Debug, Clone)]
pub struct ConsoleApi {
    csrf_token: Arc<str>,
    timeouts: TimeoutPolicy,
}

impl Default for ConsoleApi {
    fn default() -> Self {
        Self {
            csrf_token: Arc::from(""),
            timeouts: TimeoutPolicy::default(),
        }
    }
}

impl ConsoleApi {
    pub fn new(csrf_token: impl Into<String>) -> Self {
        Self {
            csrf_token: Arc::from(csrf_token.into()),
            timeouts: TimeoutPolicy::default(),
        }
    }

    pub fn with_timeouts(mut self, timeouts: TimeoutPolicy) -> Self {
        self.timeouts = timeouts;
        self
    }

    pub fn timeouts(&self) -> &TimeoutPolicy {
        &self.timeouts
    }

    /// Execute any pure `ApiRequest<T>` constructed in a domain or state layer.
    pub fn call<T>(&self, request: ApiRequest<T>) -> ApiCall<T> {
        ApiCall {
            client: self.clone(),
            request,
            timeout: Timeout::Default,
            signal: None,
        }
    }

    pub fn me(&self) -> ApiCall<MeResponse> {
        self.call(ApiRequest::get("/api/me"))
    }

    pub fn overview(&self, space: Option<&str>) -> ApiCall<ContentOverviewResponse> {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        if let Some(sp) = space.map(str::trim).filter(|s| !s.is_empty()) {
            ser.append_pair("space", sp);
        }
        let qs = ser.finish();
        let path = if qs.is_empty() {
            "/api/content/overview".to_string()
        } else {
            format!("/api/content/overview?{qs}")
        };
        self.call(ApiRequest::get(path))
    }

    pub fn documents(&self, query: &DocumentsQuery) -> ApiCall<ContentDocumentsResponse> {
        self.call(ApiRequest::get(build_documents_path(query)))
    }

    pub fn document(
        &self,
        id: Uuid,
        query: &DocumentDetailQuery,
    ) -> ApiCall<ContentDocumentDetailResponse> {
        self.call(ApiRequest::get(build_document_detail_path(id, query)))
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
                    return Err(ApiClientError::local(
                        "Document body exceeded maximum pagination chunks.",
                    ));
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
                        return Err(ApiClientError::version_conflict(
                            "Document changed repeatedly while loading full content.",
                        ));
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
                    return Err(ApiClientError::local(
                        "Truncated document missing next_body_offset.",
                    ));
                };
                if next <= offset {
                    return Err(ApiClientError::local(
                        "Document body pagination failed to advance.",
                    ));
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

    pub fn patch_document(
        &self,
        id: Uuid,
        req: &UpdateContentDocumentRequest,
    ) -> ApiCall<ContentDocumentDetailResponse> {
        self.call(ApiRequest::patch(format!("/api/content/documents/{id}")).json(req))
    }

    pub fn archive_document(
        &self,
        id: Uuid,
        req: &ContentDocumentMutationRequest,
    ) -> ApiCall<ContentDocumentMutationResponse> {
        self.call(ApiRequest::post(format!("/api/content/documents/{id}/archive")).json(req))
    }

    pub fn restore_document(
        &self,
        id: Uuid,
        req: &ContentDocumentMutationRequest,
    ) -> ApiCall<ContentDocumentMutationResponse> {
        self.call(ApiRequest::post(format!("/api/content/documents/{id}/restore")).json(req))
    }

    pub fn bulk_archive_documents(
        &self,
        req: &ContentBulkArchiveRequest,
    ) -> ApiCall<ContentBulkArchiveResponse> {
        self.call(ApiRequest::post("/api/content/documents/bulk-archive").json(req))
    }

    pub fn document_versions(&self, id: Uuid) -> ApiCall<ContentDocumentVersionsResponse> {
        self.call(ApiRequest::get(format!(
            "/api/content/documents/{id}/versions"
        )))
    }

    pub fn document_version(
        &self,
        id: Uuid,
        version: i32,
        query: &VersionDetailQuery,
    ) -> ApiCall<ContentVersionDetailResponse> {
        self.call(ApiRequest::get(build_version_detail_path(
            id, version, query,
        )))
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
                return Err(ApiClientError::local(
                    "Version body exceeded maximum pagination chunks.",
                ));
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
                return Err(ApiClientError::local(
                    "Truncated version missing next_body_offset.",
                ));
            };
            if next <= offset {
                return Err(ApiClientError::local(
                    "Version body pagination failed to advance.",
                ));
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

    pub fn document_relations(&self, id: Uuid) -> ApiCall<ContentDocumentRelationsResponse> {
        self.call(ApiRequest::get(format!(
            "/api/content/documents/{id}/relations"
        )))
    }

    pub fn create_document_link(
        &self,
        id: Uuid,
        req: &CreateDocumentLinkRequest,
    ) -> ApiCall<ContentDocumentLinkMutationResponse> {
        self.call(ApiRequest::post(format!("/api/content/documents/{id}/links")).json(req))
    }

    pub fn delete_document_link(
        &self,
        id: Uuid,
        req: &DeleteDocumentLinkRequest,
    ) -> ApiCall<DeleteDocumentLinkResponse> {
        self.call(ApiRequest::delete(format!("/api/content/documents/{id}/links")).json(req))
    }

    pub fn move_document_space(
        &self,
        id: Uuid,
        req: &MoveDocumentSpaceRequest,
    ) -> ApiCall<MoveDocumentSpaceResponse> {
        self.call(ApiRequest::put(format!("/api/content/documents/{id}/space")).json(req))
    }

    pub fn add_document_member(
        &self,
        id: Uuid,
        req: &AddDocumentMemberRequest,
    ) -> ApiCall<DocumentAclMutationResponse> {
        self.call(ApiRequest::post(format!("/api/content/documents/{id}/members")).json(req))
    }

    pub fn set_document_member_role(
        &self,
        id: Uuid,
        member: &Username,
        req: &SetRoleRequest,
    ) -> ApiCall<DocumentAclMutationResponse> {
        let seg = encode_path_segment(member.as_str());
        self.call(ApiRequest::put(format!("/api/content/documents/{id}/members/{seg}")).json(req))
    }

    pub fn remove_document_member(
        &self,
        id: Uuid,
        member: &Username,
        req: &OptionalReasonRequest,
    ) -> ApiCall<DocumentAclMutationResponse> {
        let seg = encode_path_segment(member.as_str());
        self.call(
            ApiRequest::delete(format!("/api/content/documents/{id}/members/{seg}")).json(req),
        )
    }

    pub fn link_document_circle(
        &self,
        id: Uuid,
        req: &LinkDocumentCircleRequest,
    ) -> ApiCall<DocumentAclMutationResponse> {
        self.call(ApiRequest::post(format!("/api/content/documents/{id}/circles")).json(req))
    }

    pub fn set_document_circle_access(
        &self,
        id: Uuid,
        circle: &CircleName,
        req: &SetCircleAccessRequest,
    ) -> ApiCall<DocumentAclMutationResponse> {
        let seg = encode_path_segment(circle.as_str());
        self.call(ApiRequest::put(format!("/api/content/documents/{id}/circles/{seg}")).json(req))
    }

    pub fn unlink_document_circle(
        &self,
        id: Uuid,
        circle: &CircleName,
        req: &OptionalReasonRequest,
    ) -> ApiCall<DocumentAclMutationResponse> {
        let seg = encode_path_segment(circle.as_str());
        self.call(
            ApiRequest::delete(format!("/api/content/documents/{id}/circles/{seg}")).json(req),
        )
    }

    pub fn put_document_secret(
        &self,
        id: Uuid,
        req: &PutSecretRequest,
    ) -> ApiCall<PutSecretResponse> {
        self.call(ApiRequest::put(format!("/api/content/documents/{id}/secret")).json(req))
    }

    pub fn reveal_document_secret(
        &self,
        id: Uuid,
        req: &SecretRevealRequest,
    ) -> ApiCall<SecretRevealResponse> {
        self.call(ApiRequest::post(format!("/api/content/documents/{id}/secret/reveal")).json(req))
    }

    pub fn document_secret_versions(&self, id: Uuid) -> ApiCall<SecretVersionsResponse> {
        self.call(ApiRequest::get(format!(
            "/api/content/documents/{id}/secret/versions"
        )))
    }

    pub fn files(&self, query: &FilesQuery) -> ApiCall<FilesResponse> {
        self.call(ApiRequest::get(build_files_path(query)))
    }

    pub fn file_text_preview(
        &self,
        file_id: Uuid,
        history_of: Option<Uuid>,
    ) -> ApiCall<ContentFileTextResponse> {
        self.call(
            ApiRequest::get(build_file_text_url(file_id, history_of)).route_group(RouteGroup::File),
        )
    }

    pub fn file_versions(
        &self,
        file_id: Uuid,
        before: Option<i32>,
    ) -> ApiCall<FileVersionsResponse> {
        let path = match before {
            Some(rev) => format!("/api/content/files/{file_id}/versions?before={rev}"),
            None => format!("/api/content/files/{file_id}/versions"),
        };
        self.call(ApiRequest::get(path))
    }

    pub fn restore_file_version(
        &self,
        file_id: Uuid,
        source_file_id: Uuid,
    ) -> ApiCall<RestoreFileVersionResponse> {
        self.call(ApiRequest::post(format!(
            "/api/content/files/{file_id}/versions/{source_file_id}/restore"
        )))
    }

    pub fn set_file_protection(&self, file_id: Uuid, is_secret: bool) -> ApiCall<OkResponse> {
        self.call(
            ApiRequest::put(format!("/api/content/files/{file_id}/protection"))
                .json(&FileProtectionRequest { is_secret }),
        )
    }

    pub fn upload_document_file(
        &self,
        document_id: Uuid,
        file: &web_sys::File,
    ) -> UploadCall<DocumentUpload> {
        UploadCall {
            client: self.clone(),
            target: DocumentUpload {
                document_id,
                replace_file_id: None,
            },
            file: file.clone(),
            filename: None,
            description: None,
            is_secret: false,
            timeout: Timeout::Default,
            signal: None,
        }
    }

    pub fn upload_private_file(&self, file: &web_sys::File) -> UploadCall<PrivateUpload> {
        UploadCall {
            client: self.clone(),
            target: PrivateUpload,
            file: file.clone(),
            filename: None,
            description: None,
            is_secret: false,
            timeout: Timeout::Default,
            signal: None,
        }
    }

    pub fn multipart_init(
        &self,
        document_id: Uuid,
        req: &MultipartInitRequest,
    ) -> ApiCall<MultipartInitResponse> {
        self.call(
            ApiRequest::post(format!(
                "/api/content/documents/{document_id}/files/multipart/init"
            ))
            .json(req)
            .route_group(RouteGroup::File),
        )
    }

    pub fn multipart_status(
        &self,
        document_id: Uuid,
        upload_id: Uuid,
    ) -> ApiCall<MultipartStatusResponse> {
        self.call(
            ApiRequest::get(format!(
                "/api/content/documents/{document_id}/files/multipart/{upload_id}/status"
            ))
            .route_group(RouteGroup::File),
        )
    }

    pub fn multipart_part(
        &self,
        document_id: Uuid,
        upload_id: Uuid,
        part_number: u32,
        chunk: &Blob,
    ) -> ApiCall<MultipartPartResponse> {
        self.call(
            ApiRequest::put(format!(
                "/api/content/documents/{document_id}/files/multipart/{upload_id}/parts/{part_number}"
            ))
            .blob(chunk)
            .route_group(RouteGroup::File),
        )
    }

    pub fn multipart_complete(
        &self,
        document_id: Uuid,
        upload_id: Uuid,
    ) -> ApiCall<UploadedFileView> {
        self.call(
            ApiRequest::post(format!(
                "/api/content/documents/{document_id}/files/multipart/{upload_id}/complete"
            ))
            .route_group(RouteGroup::File)
            .expect_uploaded_file(&[200, 201], Some(document_id)),
        )
    }

    pub fn multipart_abort(&self, document_id: Uuid, upload_id: Uuid) -> ApiCall<()> {
        self.call(
            ApiRequest::delete_empty(format!(
                "/api/content/documents/{document_id}/files/multipart/{upload_id}"
            ))
            .route_group(RouteGroup::File),
        )
    }

    pub fn circles(&self, include_archived: bool) -> ApiCall<CirclesListResponse> {
        self.call(ApiRequest::get(build_circles_path(include_archived)))
    }

    pub fn create_circle(&self, req: &CreateCircleRequest) -> ApiCall<CircleEnvelope> {
        self.call(ApiRequest::post("/api/circles").json(req))
    }

    pub fn update_circle(
        &self,
        name: &CircleName,
        req: &UpdateCircleRequest,
    ) -> ApiCall<CircleEnvelope> {
        let encoded = encode_path_segment(name.as_str());
        self.call(ApiRequest::put(format!("/api/circles/{encoded}")).json(req))
    }

    pub fn archive_circle(
        &self,
        name: &CircleName,
        reason: Option<String>,
    ) -> ApiCall<CircleEnvelope> {
        let encoded = encode_path_segment(name.as_str());
        self.call(
            ApiRequest::post(format!("/api/circles/{encoded}/archive"))
                .json(&OptionalReasonRequest { reason }),
        )
    }

    pub fn restore_circle(
        &self,
        name: &CircleName,
        reason: Option<String>,
    ) -> ApiCall<CircleEnvelope> {
        let encoded = encode_path_segment(name.as_str());
        self.call(
            ApiRequest::post(format!("/api/circles/{encoded}/restore"))
                .json(&OptionalReasonRequest { reason }),
        )
    }

    pub fn invite_circle_member(
        &self,
        name: &CircleName,
        req: &InviteCircleMemberRequest,
    ) -> ApiCall<CircleEnvelope> {
        let encoded = encode_path_segment(name.as_str());
        self.call(ApiRequest::post(format!("/api/circles/{encoded}/members")).json(req))
    }

    pub fn set_circle_member_role(
        &self,
        name: &CircleName,
        member: &Username,
        req: &SetRoleRequest,
    ) -> ApiCall<CircleEnvelope> {
        let encoded_circle = encode_path_segment(name.as_str());
        let encoded_member = encode_path_segment(member.as_str());
        self.call(
            ApiRequest::put(format!(
                "/api/circles/{encoded_circle}/members/{encoded_member}"
            ))
            .json(req),
        )
    }

    pub fn remove_circle_member(
        &self,
        name: &CircleName,
        member: &Username,
        reason: Option<String>,
    ) -> ApiCall<RemoveCircleMemberResponse> {
        let encoded_circle = encode_path_segment(name.as_str());
        let encoded_member = encode_path_segment(member.as_str());
        self.call(
            ApiRequest::delete(format!(
                "/api/circles/{encoded_circle}/members/{encoded_member}"
            ))
            .json(&OptionalReasonRequest { reason }),
        )
    }

    pub fn auth_info(&self) -> ApiCall<AuthInfoResponse> {
        self.call(ApiRequest::get("/api/auth"))
    }

    pub fn auth_providers(&self) -> ApiCall<AuthProvidersResponse> {
        self.call(ApiRequest::get("/api/auth/providers"))
    }

    pub fn auth_sessions(&self) -> ApiCall<AuthSessionsResponse> {
        self.call(ApiRequest::get("/api/auth/sessions"))
    }

    pub fn revoke_auth_session(&self, session_id: Uuid) -> ApiCall<OkResponse> {
        self.call(ApiRequest::delete(format!(
            "/api/auth/sessions/{session_id}"
        )))
    }

    pub fn logout_all_sessions(&self) -> ApiCall<LogoutAllResponse> {
        self.call(ApiRequest::post("/api/auth/logout-all"))
    }

    pub fn auth_identities(&self) -> ApiCall<AuthIdentitiesResponse> {
        self.call(ApiRequest::get("/api/auth/identities"))
    }

    pub fn link_auth_identity(
        &self,
        provider_id: &OidcProviderId,
    ) -> ApiCall<LinkIdentityResponse> {
        self.call(
            ApiRequest::post("/api/auth/identities/link").json(&LinkIdentityPayload {
                provider_id: provider_id.clone(),
            }),
        )
    }

    pub fn unlink_auth_identity(&self, identity_id: &str) -> ApiCall<OkResponse> {
        let encoded = encode_path_segment(identity_id);
        self.call(ApiRequest::delete(format!(
            "/api/auth/identities/{encoded}"
        )))
    }

    pub fn auth_activity(&self) -> ApiCall<AuthActivityResponse> {
        self.call(ApiRequest::get("/api/auth/activity"))
    }

    pub fn logout(&self) -> ApiCall<LogoutResponse> {
        self.call(ApiRequest::post("/api/auth/logout"))
    }

    pub fn agents(&self) -> ApiCall<Vec<AgentView>> {
        self.call(ApiRequest::get("/api/agents"))
    }

    pub fn agent_documents(
        &self,
        agent_id: &AgentId,
        query: &AgentDocumentsQuery,
    ) -> ApiCall<AgentDocumentsPage> {
        self.call(ApiRequest::get(build_agent_documents_path(agent_id, query)))
    }

    pub fn update_agent_access(
        &self,
        agent_id: &AgentId,
        req: &AgentLimitsRequest,
    ) -> ApiCall<OkResponse> {
        let encoded = encode_path_segment(agent_id.as_str());
        self.call(ApiRequest::put(format!("/api/agents/{encoded}")).json(req))
    }

    pub fn rename_agent(&self, agent_id: &AgentId, name: &AgentName) -> ApiCall<OkResponse> {
        let encoded = encode_path_segment(agent_id.as_str());
        self.call(
            ApiRequest::put(format!("/api/agents/{encoded}/name"))
                .json(&AgentNameRequest { name: name.clone() }),
        )
    }

    pub fn inactive_agents(&self) -> ApiCall<Vec<InactiveAgentView>> {
        self.call(ApiRequest::get("/api/secret-agents/inactive"))
    }

    pub fn forget_agent(&self, agent_id: &AgentId) -> ApiCall<OkResponse> {
        let encoded = encode_path_segment(agent_id.as_str());
        self.call(ApiRequest::post(format!(
            "/api/secret-agents/{encoded}/forget"
        )))
    }

    pub fn secret_approvals(&self, document_id: Option<Uuid>) -> ApiCall<Vec<SecretApprovalView>> {
        self.call(ApiRequest::get(build_secret_approvals_path(document_id)))
    }

    pub fn decide_secret_approval(
        &self,
        id: Uuid,
        req: &ApprovalDecisionRequest,
    ) -> ApiCall<OkResponse> {
        self.call(ApiRequest::post(format!("/api/secret-approvals/{id}")).json(req))
    }

    // ========================================================================
    // External Sources, IMAP Email Feed & Paperless-ngx
    // ========================================================================

    pub fn consume_source_draft(&self, token: &str) -> ApiCall<DraftEnvelope> {
        let encoded = encode_path_segment(token);
        self.call(ApiRequest::get(format!("/api/draft/{encoded}")).effect(Effect::Mutation))
    }

    pub fn sources(&self) -> ApiCall<SourcesListEnvelope> {
        self.call(ApiRequest::get("/api/sources"))
    }

    pub fn create_source(&self, payload: &SourcePayload) -> ApiCall<SourceEnvelope> {
        self.call(ApiRequest::post("/api/sources").json(payload))
    }

    pub fn update_source(
        &self,
        source_id: Uuid,
        payload: &SourcePayload,
    ) -> ApiCall<SourceEnvelope> {
        self.call(ApiRequest::put(format!("/api/sources/{source_id}")).json(payload))
    }

    pub fn delete_source(&self, source_id: Uuid) -> ApiCall<DeletedResponse> {
        self.call(ApiRequest::delete(format!("/api/sources/{source_id}")))
    }

    pub fn toggle_source(&self, source_id: Uuid) -> ApiCall<SourceToggleResponse> {
        self.call(ApiRequest::post(format!("/api/sources/{source_id}/toggle")))
    }

    pub fn test_source(&self, source_id: Uuid) -> ApiCall<SourceTestResponse> {
        self.call(
            ApiRequest::post(format!("/api/sources/{source_id}/test"))
                .route_group(RouteGroup::Slow)
                .effect(Effect::Read),
        )
    }

    pub fn sync_source(&self, source_id: Uuid) -> ApiCall<SyncResponse> {
        self.call(
            ApiRequest::post(format!("/api/sources/{source_id}/sync"))
                .route_group(RouteGroup::Slow),
        )
    }

    pub fn sources_feed(&self, req: &EmailFeedPayload) -> ApiCall<EmailFeedResponse> {
        self.call(
            ApiRequest::post("/api/sources/feed")
                .route_group(RouteGroup::Slow)
                .effect(Effect::Read)
                .json(req),
        )
    }

    pub fn preview_source_email(
        &self,
        source_id: Uuid,
        req: &EmailPreviewPayload,
    ) -> ApiCall<GetEmailOutcomeView> {
        self.call(
            ApiRequest::post(format!("/api/sources/{source_id}/emails/preview"))
                .route_group(RouteGroup::Slow)
                .effect(Effect::Read)
                .json(req),
        )
    }

    pub fn import_source_email(
        &self,
        source_id: Uuid,
        req: &EmailImportPayload,
    ) -> ApiCall<ImportEmailOutcomeView> {
        self.call(
            ApiRequest::post(format!("/api/sources/{source_id}/emails/import"))
                .route_group(RouteGroup::Slow)
                .json(req),
        )
    }

    pub fn import_source_email_thread(
        &self,
        source_id: Uuid,
        req: &EmailThreadImportPayload,
    ) -> ApiCall<ImportEmailOutcomeView> {
        self.call(
            ApiRequest::post(format!("/api/sources/{source_id}/emails/import-thread"))
                .route_group(RouteGroup::Slow)
                .json(req),
        )
    }

    pub fn dismiss_source_email(
        &self,
        source_id: Uuid,
        req: &EmailTriagePayload,
    ) -> ApiCall<EmailTriageResponse> {
        self.call(ApiRequest::post(format!("/api/sources/{source_id}/emails/dismiss")).json(req))
    }

    pub fn undismiss_source_email(
        &self,
        source_id: Uuid,
        req: &EmailTriagePayload,
    ) -> ApiCall<EmailTriageResponse> {
        self.call(ApiRequest::post(format!("/api/sources/{source_id}/emails/undismiss")).json(req))
    }

    pub fn preview_paperless(
        &self,
        source_id: Uuid,
        req: &PaperlessPreviewPayload,
    ) -> ApiCall<PaperlessPreviewOutcomeView> {
        self.call(
            ApiRequest::post(format!("/api/sources/{source_id}/paperless/preview"))
                .route_group(RouteGroup::Slow)
                .effect(Effect::Read)
                .json(req),
        )
    }

    pub fn import_paperless(
        &self,
        source_id: Uuid,
        req: &PaperlessImportPayload,
    ) -> ApiCall<ImportEmailOutcomeView> {
        self.call(
            ApiRequest::post(format!("/api/sources/{source_id}/paperless/import"))
                .route_group(RouteGroup::Slow)
                .json(req),
        )
    }

    pub fn dismiss_paperless(
        &self,
        source_id: Uuid,
        req: &PaperlessTriagePayload,
    ) -> ApiCall<PaperlessTriageResponse> {
        self.call(ApiRequest::post(format!("/api/sources/{source_id}/paperless/dismiss")).json(req))
    }

    pub fn undismiss_paperless(
        &self,
        source_id: Uuid,
        req: &PaperlessTriagePayload,
    ) -> ApiCall<PaperlessTriageResponse> {
        self.call(
            ApiRequest::post(format!("/api/sources/{source_id}/paperless/undismiss")).json(req),
        )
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

pub fn build_agent_documents_path(agent_id: &AgentId, query: &AgentDocumentsQuery) -> String {
    let encoded = encode_path_segment(agent_id.as_str());
    let mut ser = form_urlencoded::Serializer::new(String::new());
    ser.append_pair("q", &query.q);
    ser.append_pair("offset", &query.offset.to_string());
    ser.append_pair("edit", if query.edit { "true" } else { "false" });
    format!("/api/agents/{encoded}?{}", ser.finish())
}

pub fn build_secret_approvals_path(document_id: Option<Uuid>) -> String {
    match document_id {
        Some(id) => format!("/api/secret-approvals?document_id={id}"),
        None => "/api/secret-approvals".to_string(),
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

#[cfg(test)]
mod tests {
    use super::*;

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
        [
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
        ]
        .into_iter()
        .for_each(|key| {
            assert!(path.contains(key), "missing {key} in {path}");
        });

        let files = FilesQuery {
            q: Some("invoice".to_string()),
            kind: Some("pdf".to_string()),
            space: Some("home".to_string()),
            before: Some("cursor-1".to_string()),
            limit: Some(25),
        };
        let files_path = build_files_path(&files);
        [
            "q=invoice",
            "kind=pdf",
            "space=home",
            "before=cursor-1",
            "limit=25",
        ]
        .into_iter()
        .for_each(|key| {
            assert!(files_path.contains(key), "missing {key} in {files_path}");
        });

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

    #[test]
    fn console_api_builds_typed_calls_with_route_groups_and_effects()
    -> Result<(), Box<dyn std::error::Error>> {
        let api = ConsoleApi::new("csrf-123");
        let doc_id = Uuid::from_u128(1);
        let upload_id = Uuid::from_u128(2);

        let circles_call = api.circles(true);
        assert_eq!(circles_call.request().method(), HttpMethod::Get);
        assert_eq!(
            circles_call.request().path(),
            "/api/circles?include_archived=1"
        );
        assert_eq!(circles_call.request().effect_kind(), Effect::Read);
        assert_eq!(circles_call.request().group(), RouteGroup::Api);
        assert!(!circles_call.request().requires_csrf());

        let circle_name = CircleName::try_new("my-circle")?;
        let archive_call = api.archive_circle(&circle_name, Some("done".to_string()));
        assert_eq!(archive_call.request().method(), HttpMethod::Post);
        assert_eq!(
            archive_call.request().path(),
            "/api/circles/my-circle/archive"
        );
        assert_eq!(archive_call.request().effect_kind(), Effect::Mutation);
        assert_eq!(archive_call.request().group(), RouteGroup::Api);
        assert!(archive_call.request().requires_csrf());

        let status_call = api.multipart_status(doc_id, upload_id);
        assert_eq!(status_call.request().group(), RouteGroup::File);
        assert_eq!(status_call.request().effect_kind(), Effect::Read);

        let complete_call = api.multipart_complete(doc_id, upload_id);
        assert_eq!(complete_call.request().group(), RouteGroup::File);
        assert_eq!(complete_call.request().effect_kind(), Effect::Mutation);

        let abort_call = api.multipart_abort(doc_id, upload_id);
        assert_eq!(abort_call.request().method(), HttpMethod::Delete);
        assert_eq!(abort_call.request().group(), RouteGroup::File);
        assert!(abort_call.request().json_body().is_none());

        let agent_id = AgentId::try_new("0123456789abcdef".repeat(4))?;
        let agent_docs_call = api.agent_documents(
            &agent_id,
            &AgentDocumentsQuery {
                q: "tax 2026".to_string(),
                offset: 50,
                edit: true,
            },
        );
        assert_eq!(
            agent_docs_call.request().path(),
            format!("/api/agents/{agent_id}?q=tax+2026&offset=50&edit=true")
        );
        assert_eq!(agent_docs_call.request().effect_kind(), Effect::Read);

        let approval_call = api.secret_approvals(Some(doc_id));
        assert_eq!(
            approval_call.request().path(),
            format!("/api/secret-approvals?document_id={doc_id}")
        );

        let unlink_call = api.unlink_auth_identity("id/abc");
        assert_eq!(unlink_call.request().method(), HttpMethod::Delete);
        assert_eq!(
            unlink_call.request().path(),
            "/api/auth/identities/id%2Fabc"
        );
        assert!(unlink_call.request().requires_csrf());

        // External sources & feed calls: verify all 18 endpoints' methods, paths, route groups, effects, and CSRF.
        let src_id = Uuid::from_u128(0xABCD);
        let draft_call = api.consume_source_draft("tok/123");
        assert_eq!(draft_call.request().method(), HttpMethod::Get);
        assert_eq!(draft_call.request().path(), "/api/draft/tok%2F123");
        assert_eq!(draft_call.request().group(), RouteGroup::Api);
        assert_eq!(draft_call.request().effect_kind(), Effect::Mutation);
        assert!(!draft_call.request().requires_csrf());

        let list_sources = api.sources();
        assert_eq!(list_sources.request().method(), HttpMethod::Get);
        assert_eq!(list_sources.request().path(), "/api/sources");
        assert_eq!(list_sources.request().group(), RouteGroup::Api);
        assert_eq!(list_sources.request().effect_kind(), Effect::Read);
        assert!(!list_sources.request().requires_csrf());

        let payload = SourcePayload::default();
        let create_src = api.create_source(&payload);
        assert_eq!(create_src.request().method(), HttpMethod::Post);
        assert_eq!(create_src.request().path(), "/api/sources");
        assert_eq!(create_src.request().group(), RouteGroup::Api);
        assert_eq!(create_src.request().effect_kind(), Effect::Mutation);
        assert!(create_src.request().requires_csrf());

        let update_src = api.update_source(src_id, &payload);
        assert_eq!(update_src.request().method(), HttpMethod::Put);
        assert_eq!(
            update_src.request().path(),
            format!("/api/sources/{src_id}")
        );
        assert_eq!(update_src.request().group(), RouteGroup::Api);
        assert!(update_src.request().requires_csrf());

        let delete_src = api.delete_source(src_id);
        assert_eq!(delete_src.request().method(), HttpMethod::Delete);
        assert_eq!(
            delete_src.request().path(),
            format!("/api/sources/{src_id}")
        );
        assert_eq!(delete_src.request().group(), RouteGroup::Api);
        assert!(delete_src.request().requires_csrf());

        let toggle_src = api.toggle_source(src_id);
        assert_eq!(toggle_src.request().method(), HttpMethod::Post);
        assert_eq!(
            toggle_src.request().path(),
            format!("/api/sources/{src_id}/toggle")
        );
        assert_eq!(toggle_src.request().group(), RouteGroup::Api);
        assert!(toggle_src.request().requires_csrf());

        let feed_call = api.sources_feed(&EmailFeedPayload::default());
        assert_eq!(feed_call.request().method(), HttpMethod::Post);
        assert_eq!(feed_call.request().path(), "/api/sources/feed");
        assert_eq!(feed_call.request().group(), RouteGroup::Slow);
        assert_eq!(feed_call.request().effect_kind(), Effect::Read);
        assert!(feed_call.request().requires_csrf());

        let test_call = api.test_source(src_id);
        assert_eq!(
            test_call.request().path(),
            format!("/api/sources/{src_id}/test")
        );
        assert_eq!(test_call.request().group(), RouteGroup::Slow);
        assert_eq!(test_call.request().effect_kind(), Effect::Read);

        let sync_call = api.sync_source(src_id);
        assert_eq!(
            sync_call.request().path(),
            format!("/api/sources/{src_id}/sync")
        );
        assert_eq!(sync_call.request().group(), RouteGroup::Slow);
        assert_eq!(sync_call.request().effect_kind(), Effect::Mutation);

        let email_prev = api.preview_source_email(
            src_id,
            &EmailPreviewPayload {
                folder: "INBOX".to_string(),
                uid: 1,
                uidvalidity: 2,
                max_body_chars: None,
            },
        );
        assert_eq!(
            email_prev.request().path(),
            format!("/api/sources/{src_id}/emails/preview")
        );
        assert_eq!(email_prev.request().group(), RouteGroup::Slow);
        assert_eq!(email_prev.request().effect_kind(), Effect::Read);

        let email_imp = api.import_source_email(
            src_id,
            &EmailImportPayload {
                folder: "INBOX".to_string(),
                uid: 1,
                uidvalidity: 2,
                space: None,
                title: None,
                tags: Vec::new(),
                save_attachments: None,
                attachment_indices: None,
                link_to_id: None,
                link_relation: None,
                link_note: None,
                reason: None,
            },
        );
        assert_eq!(
            email_imp.request().path(),
            format!("/api/sources/{src_id}/emails/import")
        );
        assert_eq!(email_imp.request().group(), RouteGroup::Slow);
        assert_eq!(email_imp.request().effect_kind(), Effect::Mutation);

        let thread_imp = api.import_source_email_thread(
            src_id,
            &EmailThreadImportPayload {
                messages: Vec::new(),
                space: None,
                title: None,
                tags: Vec::new(),
                save_attachments: None,
                link_to_id: None,
                link_relation: None,
                link_note: None,
                reason: None,
            },
        );
        assert_eq!(
            thread_imp.request().path(),
            format!("/api/sources/{src_id}/emails/import-thread")
        );
        assert_eq!(thread_imp.request().group(), RouteGroup::Slow);

        let email_dismiss = api.dismiss_source_email(
            src_id,
            &EmailTriagePayload {
                external_key: myctx_types::ExternalKey::try_new("email:1")?,
            },
        );
        assert_eq!(
            email_dismiss.request().path(),
            format!("/api/sources/{src_id}/emails/dismiss")
        );
        assert_eq!(email_dismiss.request().group(), RouteGroup::Api);

        let email_undismiss = api.undismiss_source_email(
            src_id,
            &EmailTriagePayload {
                external_key: myctx_types::ExternalKey::try_new("email:1")?,
            },
        );
        assert_eq!(
            email_undismiss.request().path(),
            format!("/api/sources/{src_id}/emails/undismiss")
        );
        assert_eq!(email_undismiss.request().group(), RouteGroup::Api);

        let pl_prev = api.preview_paperless(
            src_id,
            &PaperlessPreviewPayload {
                doc_id: 7,
                max_body_chars: None,
            },
        );
        assert_eq!(
            pl_prev.request().path(),
            format!("/api/sources/{src_id}/paperless/preview")
        );
        assert_eq!(pl_prev.request().group(), RouteGroup::Slow);
        assert_eq!(pl_prev.request().effect_kind(), Effect::Read);

        let pl_imp = api.import_paperless(
            src_id,
            &PaperlessImportPayload {
                doc_id: 7,
                space: None,
                title: None,
                tags: Vec::new(),
                save_pdf: None,
                link_to_id: None,
                link_relation: None,
                link_note: None,
                reason: None,
            },
        );
        assert_eq!(
            pl_imp.request().path(),
            format!("/api/sources/{src_id}/paperless/import")
        );
        assert_eq!(pl_imp.request().group(), RouteGroup::Slow);

        let pl_dismiss = api.dismiss_paperless(src_id, &PaperlessTriagePayload { doc_id: 7 });
        assert_eq!(
            pl_dismiss.request().path(),
            format!("/api/sources/{src_id}/paperless/dismiss")
        );
        assert_eq!(pl_dismiss.request().group(), RouteGroup::Api);
        assert_eq!(pl_dismiss.request().effect_kind(), Effect::Mutation);

        let pl_undismiss = api.undismiss_paperless(src_id, &PaperlessTriagePayload { doc_id: 7 });
        assert_eq!(
            pl_undismiss.request().path(),
            format!("/api/sources/{src_id}/paperless/undismiss")
        );
        assert_eq!(pl_undismiss.request().group(), RouteGroup::Api);
        Ok(())
    }

    #[test]
    fn owned_api_call_propagates_timeout_policy_and_supports_overrides()
    -> Result<(), Box<dyn std::error::Error>> {
        let policy = TimeoutPolicy::default()
            .api_read(Some(Duration::from_secs(15)))
            .api_mutation(Some(Duration::from_secs(50)))
            .file(Some(Duration::from_secs(300)));

        // Construct an owned ApiCall and drop the originating ConsoleApi to verify `'static` ownership.
        let owned_read: ApiCall<CirclesListResponse> = {
            let api = ConsoleApi::new("csrf").with_timeouts(policy);
            api.circles(false)
        };
        assert_eq!(
            owned_read.effective_timeout(),
            Some(Duration::from_secs(15))
        );

        let overridden = owned_read.timeout(Duration::from_secs(5));
        assert_eq!(overridden.effective_timeout(), Some(Duration::from_secs(5)));

        let disabled = overridden.timeout(None);
        assert_eq!(disabled.effective_timeout(), None);

        let api = ConsoleApi::new("csrf").with_timeouts(policy);
        let family = CircleName::try_new("family")?;
        let mutation = api.archive_circle(&family, None);
        assert_eq!(mutation.effective_timeout(), Some(Duration::from_secs(50)));
        assert_eq!(mutation.no_timeout().effective_timeout(), None);

        let file_call = api.multipart_abort(Uuid::from_u128(1), Uuid::from_u128(2));
        assert_eq!(
            file_call.effective_timeout(),
            Some(Duration::from_secs(300))
        );
        Ok(())
    }
}
