mod error;
mod request;
mod transport;
pub(crate) mod upload;

use std::future::{Future, IntoFuture};
use std::pin::Pin;
use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;

use myctx_types::{
    AgentId, AgentName, AuditReason, CircleName, OidcProviderId, QuestionUuid, RecordKind,
    RecordPrefix, RecordUuid, SessionUuid, SourceUuid, SpaceName, UploadFilename,
    UploadUuid, Username,
};
use myctx_wire::agents::{
    AgentApprovalsQuery, AgentApprovalsResponse, AgentLimitsRequest, AgentRecordsQuery,
    AgentRecordsView, AgentView, AnswerQuestionRequest, AnswerQuestionResponse,
    EndedApprovalsResponse, InactiveAgentView, NewAgentDefaults, OpenQuestionView, QuestionView,
};
use myctx_wire::auth::{
    AuthInfoResponse, AuthProvidersResponse, LinkIdentityPayload, LinkIdentityResponse,
    LogoutAllResponse, LogoutResponse, MeResponse,
};
use myctx_wire::circles::{
    AddDocumentMemberRequest, CircleEnvelope, CirclesListResponse, CreateCircleRequest,
    DocumentAclMutationResponse, InviteCircleMemberRequest, LinkDocumentCircleRequest,
    MoveDocumentSpaceRequest, MoveDocumentSpaceResponse, OptionalReasonRequest,
    RemoveCircleMemberResponse, RestoreCircleRequest, SetCircleAccessRequest, SetRoleRequest,
    UpdateCircleRequest,
};
use myctx_wire::content::{
    AgentNameRequest, AttachedRecordView, ContentBulkArchiveRequest, ContentBulkArchiveResponse,
    ContentDocumentDetailResponse, ContentDocumentLinkMutationResponse,
    ContentDocumentMutationRequest, ContentDocumentMutationResponse,
    ContentDocumentRelationsResponse, ContentDocumentVersionsResponse, ContentDocumentsResponse,
    ContentFileTextResponse, ContentOverviewResponse, ContentVersionDetailResponse,
    CreateDocumentLinkRequest, DeleteDocumentLinkRequest, DeleteDocumentLinkResponse,
    DeleteRecordRequest, DeleteRecordResponse, DocumentDetailQuery, DocumentsQuery, FilesQuery,
    FilesResponse, MultipartInitRequest, MultipartInitResponse, MultipartPartResponse,
    MultipartStatusResponse, PrefixesResponse, RecordAgentView, RecordReadView,
    SetSensitiveRequest, ShareRecordsRequest, SharedRecordsQuery, SharedRecordsResponse,
    TrashItemRequest, TrashResponse, UnshareRecordsRequest, UnsharedFilesQuery,
    UnsharedFilesResponse, UpdateContentDocumentRequest, UploadedFileView, VersionDetailQuery,
    VersionMutationRequest,
};
use myctx_wire::sources::{
    DraftEnvelope, EmailFeedPayload, EmailFeedResponse, EmailImportPayload, EmailPreviewPayload,
    EmailThreadImportPayload, EmailTriagePayload, EmailTriageResponse, GetEmailOutcomeView,
    ImportEmailOutcomeView, PaperlessImportPayload, PaperlessPreviewOutcomeView,
    PaperlessPreviewPayload, PaperlessTriagePayload, PaperlessTriageResponse, SourceEnvelope,
    SourcePayload, SourceTestResponse, SourceToggleResponse, SyncResponse,
};
use myctx_wire::{DeletedResponse, OkResponse};
use url::form_urlencoded;
use web_sys::{AbortSignal, Blob};

pub(crate) use crate::api::error::{ApiClientError, Effect};
#[cfg(test)]
use crate::api::request::HttpMethod;
use crate::api::request::{ApiRequest, RouteGroup, TimeoutPolicy};
use crate::api::upload::UploadTarget;

const MAX_BODY_CHUNKS: usize = 32;
const MAX_VERSION_RESTARTS: usize = 3;

/// Owned, fluent per-request execution handle returned by `ConsoleApi` methods.
///
/// Implements `IntoFuture` so callers with default options simply `.await` it, while callers
/// needing cancellation chain `.signal(...)`.
/// Because `ApiCall<T>` owns a cheap `ConsoleApi` handle and cloned `AbortSignal`, it can be
/// constructed outside `spawn_local` and moved directly into an `async move` block.
#[must_use = "HTTP calls do nothing unless awaited"]
pub struct ApiCall<T> {
    client: ConsoleApi,
    request: ApiRequest<T>,
    signal: Option<AbortSignal>,
}

impl<T> ApiCall<T> {
    pub fn signal(mut self, signal: &AbortSignal) -> Self {
        self.signal = Some(signal.clone());
        self
    }

    pub fn signal_opt(mut self, signal: Option<&AbortSignal>) -> Self {
        self.signal = signal.cloned();
        self
    }

    /// Inspect the underlying pure `ApiRequest<T>`.
    #[cfg(test)]
    pub fn request(&self) -> &ApiRequest<T> {
        &self.request
    }

    /// Resolve the effective client timeout that will be enforced for this call.
    #[cfg(test)]
    pub(crate) fn effective_timeout(&self) -> Option<Duration> {
        self.client
            .timeouts
            .resolve(self.request.group(), self.request.effect_kind())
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
                self.signal.as_ref(),
            )
            .await
        })
    }
}

/// Owned fluent builder for a file upload in one request.
#[must_use = "upload calls do nothing unless awaited"]
pub struct UploadCall {
    client: ConsoleApi,
    target: UploadTarget,
    file: web_sys::File,
    description: Option<String>,
    signal: Option<AbortSignal>,
}

impl UploadCall {
    pub fn description(mut self, description: Option<&str>) -> Self {
        self.description = description
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        self
    }

    pub fn signal(mut self, signal: &AbortSignal) -> Self {
        self.signal = Some(signal.clone());
        self
    }

    pub fn into_call(self) -> ApiCall<UploadedFileView> {
        let req = ApiRequest::post(build_single_shot_upload_path(&self.target))
            .multipart_file(
                &self.file,
                self.target.filename().map(UploadFilename::as_str),
                self.description.as_deref(),
            )
            .route_group(RouteGroup::File)
            .expect_uploaded_file(&[201], self.target.attach_to());
        ApiCall {
            client: self.client,
            request: req,
            signal: self.signal,
        }
    }
}

impl IntoFuture for UploadCall {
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

#[allow(
    dead_code,
    reason = "shortcut: some calls wait for their pages, remove this when all pages are built"
)]
impl ConsoleApi {
    pub fn new(csrf_token: impl Into<String>) -> Self {
        Self {
            csrf_token: Arc::from(csrf_token.into()),
            timeouts: TimeoutPolicy::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_timeouts(mut self, timeouts: TimeoutPolicy) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// Execute any pure `ApiRequest<T>` constructed in a domain or state layer.
    pub fn call<T>(&self, request: ApiRequest<T>) -> ApiCall<T> {
        ApiCall {
            client: self.clone(),
            request,
            signal: None,
        }
    }

    pub fn me(&self) -> ApiCall<MeResponse> {
        self.call(ApiRequest::get("/api/me"))
    }

    pub fn overview(&self, space: Option<&SpaceName>) -> ApiCall<ContentOverviewResponse> {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        if let Some(sp) = space {
            ser.append_pair("space", sp.as_str());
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

    /// Documents and files by words and meaning. Needs `q`. `kind` leaves out the other kind.
    pub fn search(&self, query: &DocumentsQuery) -> ApiCall<ContentDocumentsResponse> {
        self.call(ApiRequest::get(build_search_path(query)))
    }

    pub fn prefixes(&self, space: Option<&SpaceName>) -> ApiCall<PrefixesResponse> {
        let mut path = "/api/content/prefixes".to_string();
        if let Some(space) = space {
            path.push_str(&format!("?space={}", encode_path_segment(space.as_str())));
        }
        self.call(ApiRequest::get(path))
    }

    /// Everything that one person or circle can see.
    pub fn shared_records(&self, query: &SharedRecordsQuery) -> ApiCall<SharedRecordsResponse> {
        self.call(ApiRequest::get(build_shared_records_path(query)))
    }

    /// Share several records with one person or circle, all or none.
    pub fn share_records(&self, req: &ShareRecordsRequest) -> ApiCall<OkResponse> {
        self.call(ApiRequest::post("/api/content/records/access").json(req))
    }

    pub fn unshare_records(&self, req: &UnshareRecordsRequest) -> ApiCall<OkResponse> {
        self.call(ApiRequest::delete("/api/content/records/access").json(req))
    }

    /// The attached files that the person may share, and whether the member or circle sees them already.
    pub fn unshared_files(
        &self,
        id: RecordUuid,
        query: &UnsharedFilesQuery,
    ) -> ApiCall<UnsharedFilesResponse> {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        append_non_empty(
            &mut ser,
            &[
                ("member", query.member.as_ref().map(Username::as_str)),
                ("circle", query.circle.as_ref().map(CircleName::as_str)),
            ],
        );
        self.call(ApiRequest::get(format!(
            "/api/content/records/{id}/unshared-files?{}",
            ser.finish()
        )))
    }

    /// What the person owns of a document and can change together with it.
    pub fn attached(&self, id: RecordUuid) -> ApiCall<Vec<AttachedRecordView>> {
        self.call(ApiRequest::get(format!(
            "/api/content/records/{id}/attached"
        )))
    }

    /// Who opened a sensitive record, for its owners.
    pub fn record_reads(&self, id: RecordUuid) -> ApiCall<Vec<RecordReadView>> {
        self.call(ApiRequest::get(format!("/api/content/records/{id}/reads")))
    }

    /// Which assistants of the person can open a record, and how.
    pub fn record_agents(&self, id: RecordUuid) -> ApiCall<Vec<RecordAgentView>> {
        self.call(ApiRequest::get(format!("/api/content/records/{id}/agents")))
    }

    pub fn set_sensitive(
        &self,
        id: RecordUuid,
        req: &SetSensitiveRequest,
    ) -> ApiCall<ContentDocumentMutationResponse> {
        self.call(ApiRequest::put(format!("/api/content/records/{id}/sensitive")).json(req))
    }

    /// Move a record to the trash.
    pub fn delete_record(
        &self,
        id: RecordUuid,
        req: &DeleteRecordRequest,
    ) -> ApiCall<DeleteRecordResponse> {
        self.call(ApiRequest::post(format!("/api/content/records/{id}/delete")).json(req))
    }

    pub fn restore_version(
        &self,
        id: RecordUuid,
        version: i32,
        req: &VersionMutationRequest,
    ) -> ApiCall<ContentDocumentMutationResponse> {
        self.call(
            ApiRequest::post(format!(
                "/api/content/records/{id}/versions/{version}/restore"
            ))
            .json(req),
        )
    }

    /// Move an earlier version to the trash.
    pub fn delete_version(
        &self,
        id: RecordUuid,
        version: i32,
        req: &VersionMutationRequest,
    ) -> ApiCall<DeleteRecordResponse> {
        self.call(
            ApiRequest::post(format!(
                "/api/content/records/{id}/versions/{version}/delete"
            ))
            .json(req),
        )
    }

    pub fn trash(&self) -> ApiCall<TrashResponse> {
        self.call(ApiRequest::get("/api/trash"))
    }

    pub fn restore_from_trash(
        &self,
        id: RecordUuid,
        req: &TrashItemRequest,
    ) -> ApiCall<OkResponse> {
        self.call(ApiRequest::post(format!("/api/trash/{id}/restore")).json(req))
    }

    /// Delete for good what is in the trash.
    pub fn delete_now(&self, id: RecordUuid, req: &TrashItemRequest) -> ApiCall<OkResponse> {
        self.call(ApiRequest::post(format!("/api/trash/{id}/delete-now")).json(req))
    }

    /// Questions of assistants that wait for an answer.
    pub fn open_questions(&self) -> ApiCall<Vec<OpenQuestionView>> {
        self.call(ApiRequest::get("/api/questions"))
    }

    pub fn question(&self, id: QuestionUuid) -> ApiCall<QuestionView> {
        self.call(ApiRequest::get(format!("/api/questions/{id}")))
    }

    pub fn answer_question(
        &self,
        id: QuestionUuid,
        req: &AnswerQuestionRequest,
    ) -> ApiCall<AnswerQuestionResponse> {
        self.call(ApiRequest::post(format!("/api/questions/{id}")).json(req))
    }

    pub fn document(
        &self,
        id: RecordUuid,
        query: &DocumentDetailQuery,
    ) -> ApiCall<ContentDocumentDetailResponse> {
        self.call(ApiRequest::get(build_document_detail_path(id, query)))
    }

    /// Load a complete, version-consistent document body across paginated chunks.
    /// Restarts from offset 0 if the document version advances mid-fetch, and fails closed
    /// if the server does not advance `next_body_offset`.
    pub async fn document_full(
        &self,
        id: RecordUuid,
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
                            include_archived: include_arch.then_some(true),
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

            let expected_revision = full.revision;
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
                            body_offset: Some(offset),
                            include_archived: include_arch.then_some(true),
                            ..DocumentDetailQuery::default()
                        },
                    )
                    .await?;
                if page.revision != expected_revision {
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
        id: RecordUuid,
        req: &UpdateContentDocumentRequest,
    ) -> ApiCall<ContentDocumentDetailResponse> {
        self.call(ApiRequest::patch(format!("/api/content/records/{id}")).json(req))
    }

    pub fn archive_document(
        &self,
        id: RecordUuid,
        req: &ContentDocumentMutationRequest,
    ) -> ApiCall<ContentDocumentMutationResponse> {
        self.call(ApiRequest::post(format!("/api/content/records/{id}/archive")).json(req))
    }

    pub fn restore_document(
        &self,
        id: RecordUuid,
        req: &ContentDocumentMutationRequest,
    ) -> ApiCall<ContentDocumentMutationResponse> {
        self.call(ApiRequest::post(format!("/api/content/records/{id}/restore")).json(req))
    }

    pub fn bulk_archive_documents(
        &self,
        req: &ContentBulkArchiveRequest,
    ) -> ApiCall<ContentBulkArchiveResponse> {
        self.call(ApiRequest::post("/api/content/records/bulk-archive").json(req))
    }

    pub fn document_versions(&self, id: RecordUuid) -> ApiCall<ContentDocumentVersionsResponse> {
        self.call(ApiRequest::get(format!(
            "/api/content/records/{id}/versions"
        )))
    }

    pub fn document_version(
        &self,
        id: RecordUuid,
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
        id: RecordUuid,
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
                        body_offset: Some(offset),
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

    pub fn document_relations(
        &self,
        id: RecordUuid,
    ) -> ApiCall<ContentDocumentRelationsResponse> {
        self.call(ApiRequest::get(format!(
            "/api/content/records/{id}/relations"
        )))
    }

    pub fn create_document_link(
        &self,
        id: RecordUuid,
        req: &CreateDocumentLinkRequest,
    ) -> ApiCall<ContentDocumentLinkMutationResponse> {
        self.call(ApiRequest::post(format!("/api/content/records/{id}/links")).json(req))
    }

    pub fn delete_document_link(
        &self,
        id: RecordUuid,
        req: &DeleteDocumentLinkRequest,
    ) -> ApiCall<DeleteDocumentLinkResponse> {
        self.call(ApiRequest::delete(format!("/api/content/records/{id}/links")).json(req))
    }

    pub fn move_document_space(
        &self,
        id: RecordUuid,
        req: &MoveDocumentSpaceRequest,
    ) -> ApiCall<MoveDocumentSpaceResponse> {
        self.call(ApiRequest::put(format!("/api/content/records/{id}/space")).json(req))
    }

    pub fn add_document_member(
        &self,
        id: RecordUuid,
        req: &AddDocumentMemberRequest,
    ) -> ApiCall<DocumentAclMutationResponse> {
        self.call(ApiRequest::post(format!("/api/content/records/{id}/members")).json(req))
    }

    pub fn set_document_member_role(
        &self,
        id: RecordUuid,
        member: &Username,
        req: &SetRoleRequest,
    ) -> ApiCall<DocumentAclMutationResponse> {
        let seg = encode_path_segment(member.as_str());
        self.call(ApiRequest::put(format!("/api/content/records/{id}/members/{seg}")).json(req))
    }

    pub fn remove_document_member(
        &self,
        id: RecordUuid,
        member: &Username,
        req: &OptionalReasonRequest,
    ) -> ApiCall<DocumentAclMutationResponse> {
        let seg = encode_path_segment(member.as_str());
        self.call(
            ApiRequest::delete(format!("/api/content/records/{id}/members/{seg}")).json(req),
        )
    }

    pub fn link_document_circle(
        &self,
        id: RecordUuid,
        req: &LinkDocumentCircleRequest,
    ) -> ApiCall<DocumentAclMutationResponse> {
        self.call(ApiRequest::post(format!("/api/content/records/{id}/circles")).json(req))
    }

    pub fn set_document_circle_access(
        &self,
        id: RecordUuid,
        circle: &CircleName,
        req: &SetCircleAccessRequest,
    ) -> ApiCall<DocumentAclMutationResponse> {
        let seg = encode_path_segment(circle.as_str());
        self.call(ApiRequest::put(format!("/api/content/records/{id}/circles/{seg}")).json(req))
    }

    pub fn unlink_document_circle(
        &self,
        id: RecordUuid,
        circle: &CircleName,
        req: &OptionalReasonRequest,
    ) -> ApiCall<DocumentAclMutationResponse> {
        let seg = encode_path_segment(circle.as_str());
        self.call(
            ApiRequest::delete(format!("/api/content/records/{id}/circles/{seg}")).json(req),
        )
    }

    pub fn files(&self, query: &FilesQuery) -> ApiCall<FilesResponse> {
        self.call(ApiRequest::get(build_files_path(query)))
    }

    pub fn file_text_preview(
        &self,
        file_id: RecordUuid,
        version: Option<i32>,
    ) -> ApiCall<ContentFileTextResponse> {
        self.call(
            ApiRequest::get(build_file_text_url(file_id, version)).route_group(RouteGroup::File),
        )
    }

    pub fn upload_file(&self, target: UploadTarget, file: &web_sys::File) -> UploadCall {
        UploadCall {
            client: self.clone(),
            target,
            file: file.clone(),
            description: None,
            signal: None,
        }
    }

    pub fn multipart_init(&self, req: &MultipartInitRequest) -> ApiCall<MultipartInitResponse> {
        self.call(
            ApiRequest::post("/api/content/files/multipart/init")
                .json(req)
                .route_group(RouteGroup::File),
        )
    }

    pub fn multipart_status(&self, upload_id: UploadUuid) -> ApiCall<MultipartStatusResponse> {
        self.call(
            ApiRequest::get(format!("/api/content/files/multipart/{upload_id}/status"))
                .route_group(RouteGroup::File),
        )
    }

    pub fn multipart_part(
        &self,
        upload_id: UploadUuid,
        part_number: u32,
        chunk: &Blob,
    ) -> ApiCall<MultipartPartResponse> {
        self.call(
            ApiRequest::put(format!(
                "/api/content/files/multipart/{upload_id}/parts/{part_number}"
            ))
            .blob(chunk)
            .route_group(RouteGroup::File),
        )
    }

    pub fn multipart_complete(
        &self,
        upload_id: UploadUuid,
        attach_to: Option<RecordUuid>,
    ) -> ApiCall<UploadedFileView> {
        self.call(
            ApiRequest::post(format!("/api/content/files/multipart/{upload_id}/complete"))
                .route_group(RouteGroup::File)
                .expect_uploaded_file(&[200, 201], attach_to),
        )
    }

    pub fn multipart_abort(&self, upload_id: UploadUuid) -> ApiCall<()> {
        self.call(
            ApiRequest::delete_empty(format!("/api/content/files/multipart/{upload_id}"))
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
        reason: Option<AuditReason>,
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
        req: &RestoreCircleRequest,
    ) -> ApiCall<CircleEnvelope> {
        let encoded = encode_path_segment(name.as_str());
        self.call(ApiRequest::post(format!("/api/circles/{encoded}/restore")).json(req))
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
        reason: Option<AuditReason>,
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

    pub fn revoke_auth_session(&self, session_id: SessionUuid) -> ApiCall<OkResponse> {
        self.call(ApiRequest::delete(format!(
            "/api/auth/sessions/{session_id}"
        )))
    }

    pub fn logout_all_sessions(&self) -> ApiCall<LogoutAllResponse> {
        self.call(ApiRequest::post("/api/auth/logout-all"))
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

    pub fn logout(&self) -> ApiCall<LogoutResponse> {
        self.call(ApiRequest::post("/api/auth/logout"))
    }

    pub fn agents(&self) -> ApiCall<Vec<AgentView>> {
        self.call(ApiRequest::get("/api/agents"))
    }

    pub fn agent_defaults(&self) -> ApiCall<NewAgentDefaults> {
        self.call(ApiRequest::get("/api/agent-defaults"))
    }

    pub fn set_agent_defaults(&self, req: &NewAgentDefaults) -> ApiCall<NewAgentDefaults> {
        self.call(ApiRequest::put("/api/agent-defaults").json(req))
    }

    pub fn agent_records(
        &self,
        agent_id: &AgentId,
        query: &AgentRecordsQuery,
    ) -> ApiCall<AgentRecordsView> {
        self.call(ApiRequest::get(build_agent_records_path(agent_id, query)))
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
        self.call(ApiRequest::get("/api/agents/inactive"))
    }

    pub fn forget_agent(&self, agent_id: &AgentId) -> ApiCall<OkResponse> {
        let encoded = encode_path_segment(agent_id.as_str());
        self.call(ApiRequest::post(format!("/api/agents/{encoded}/forget")))
    }

    /// What the person allowed and denied an assistant.
    pub fn agent_approvals(
        &self,
        agent_id: &AgentId,
        query: AgentApprovalsQuery,
    ) -> ApiCall<AgentApprovalsResponse> {
        let encoded = encode_path_segment(agent_id.as_str());
        let limit = query.limit.map(|n| format!("?limit={n}"));
        self.call(ApiRequest::get(format!(
            "/api/agents/{encoded}/approvals{}",
            limit.unwrap_or_default()
        )))
    }

    pub fn end_all_approvals(&self, agent_id: &AgentId) -> ApiCall<EndedApprovalsResponse> {
        let encoded = encode_path_segment(agent_id.as_str());
        self.call(ApiRequest::delete(format!(
            "/api/agents/{encoded}/approvals"
        )))
    }

    pub fn end_approval(
        &self,
        agent_id: &AgentId,
        record: RecordUuid,
    ) -> ApiCall<EndedApprovalsResponse> {
        let encoded = encode_path_segment(agent_id.as_str());
        self.call(ApiRequest::delete(format!(
            "/api/agents/{encoded}/approvals/{record}"
        )))
    }

    /// Remove a denial, so that the assistant may ask for the record again.
    pub fn let_ask_again(
        &self,
        agent_id: &AgentId,
        record: RecordUuid,
    ) -> ApiCall<EndedApprovalsResponse> {
        let encoded = encode_path_segment(agent_id.as_str());
        self.call(ApiRequest::delete(format!(
            "/api/agents/{encoded}/denials/{record}"
        )))
    }

    // ========================================================================
    // External Sources, IMAP Email Feed & Paperless-ngx
    // ========================================================================

    pub fn consume_source_draft(&self, token: &str) -> ApiCall<DraftEnvelope> {
        let encoded = encode_path_segment(token);
        self.call(ApiRequest::get(format!("/api/draft/{encoded}")).effect(Effect::Mutation))
    }

    pub fn create_source(&self, payload: &SourcePayload) -> ApiCall<SourceEnvelope> {
        self.call(ApiRequest::post("/api/sources").json(payload))
    }

    pub fn update_source(
        &self,
        source_id: SourceUuid,
        payload: &SourcePayload,
    ) -> ApiCall<SourceEnvelope> {
        self.call(ApiRequest::put(format!("/api/sources/{source_id}")).json(payload))
    }

    pub fn delete_source(&self, source_id: SourceUuid) -> ApiCall<DeletedResponse> {
        self.call(ApiRequest::delete(format!("/api/sources/{source_id}")))
    }

    pub fn toggle_source(&self, source_id: SourceUuid) -> ApiCall<SourceToggleResponse> {
        self.call(ApiRequest::post(format!("/api/sources/{source_id}/toggle")))
    }

    pub fn test_source(&self, source_id: SourceUuid) -> ApiCall<SourceTestResponse> {
        self.call(
            ApiRequest::post(format!("/api/sources/{source_id}/test"))
                .route_group(RouteGroup::Slow)
                .effect(Effect::Read),
        )
    }

    pub fn sync_source(&self, source_id: SourceUuid) -> ApiCall<SyncResponse> {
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
        source_id: SourceUuid,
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
        source_id: SourceUuid,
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
        source_id: SourceUuid,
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
        source_id: SourceUuid,
        req: &EmailTriagePayload,
    ) -> ApiCall<EmailTriageResponse> {
        self.call(ApiRequest::post(format!("/api/sources/{source_id}/emails/dismiss")).json(req))
    }

    pub fn undismiss_source_email(
        &self,
        source_id: SourceUuid,
        req: &EmailTriagePayload,
    ) -> ApiCall<EmailTriageResponse> {
        self.call(ApiRequest::post(format!("/api/sources/{source_id}/emails/undismiss")).json(req))
    }

    pub fn preview_paperless(
        &self,
        source_id: SourceUuid,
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
        source_id: SourceUuid,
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
        source_id: SourceUuid,
        req: &PaperlessTriagePayload,
    ) -> ApiCall<PaperlessTriageResponse> {
        self.call(ApiRequest::post(format!("/api/sources/{source_id}/paperless/dismiss")).json(req))
    }

    pub fn undismiss_paperless(
        &self,
        source_id: SourceUuid,
        req: &PaperlessTriagePayload,
    ) -> ApiCall<PaperlessTriageResponse> {
        self.call(
            ApiRequest::post(format!("/api/sources/{source_id}/paperless/undismiss")).json(req),
        )
    }
}

fn append_non_empty(
    ser: &mut form_urlencoded::Serializer<'_, String>,
    pairs: &[(&str, Option<&str>)],
) {
    ser.extend_pairs(
        pairs
            .iter()
            .filter_map(|(key, value)| Some((key, value.filter(|s| !s.is_empty())?))),
    );
}

/// Percent-encode an arbitrary single URL path segment (RFC 3986 unreserved characters kept).
pub fn encode_path_segment(segment: &str) -> String {
    segment
        .bytes()
        .map(|byte| match byte {
            b'-' | b'.' | b'_' | b'~' => char::from(byte).to_string(),
            _ if byte.is_ascii_alphanumeric() => char::from(byte).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

/// `version` names an earlier one. Without it, the current contents.
pub fn build_file_download_url(file_id: RecordUuid, inline: bool, version: Option<i32>) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    if inline {
        ser.append_pair("inline", "1");
    }
    if let Some(version) = version {
        ser.append_pair("version", &version.to_string());
    }
    let qs = ser.finish();
    if qs.is_empty() {
        format!("/api/content/files/{file_id}")
    } else {
        format!("/api/content/files/{file_id}?{qs}")
    }
}

pub fn build_file_text_url(file_id: RecordUuid, version: Option<i32>) -> String {
    match version {
        Some(version) => format!("/api/content/files/{file_id}/text?version={version}"),
        None => format!("/api/content/files/{file_id}/text"),
    }
}

pub fn build_single_shot_upload_path(target: &UploadTarget) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    match target {
        UploadTarget::New {
            space,
            prefix,
            attach_to,
            sensitive,
            ..
        } => {
            // An empty prefix is sent too. Without one, the server takes that of the document.
            ser.append_pair("space", space.as_str())
                .append_pair("prefix", prefix.as_str());
            if let Some(document) = attach_to {
                ser.append_pair("attach_to", &document.to_string());
            }
            if *sensitive {
                ser.append_pair("sensitive", "true");
            }
        }
        UploadTarget::Replace { file_id, revision } => {
            ser.append_pair("replace_file_id", &file_id.to_string());
            ser.append_pair("expected_revision", &revision.to_string());
        }
    }
    let qs = ser.finish();
    if qs.is_empty() {
        "/api/content/files".to_string()
    } else {
        format!("/api/content/files?{qs}")
    }
}

pub fn build_documents_path(query: &DocumentsQuery) -> String {
    append_listing_query("/api/content/documents", query)
}

pub fn build_search_path(query: &DocumentsQuery) -> String {
    append_listing_query("/api/content/search", query)
}

fn append_listing_query(path: &str, query: &DocumentsQuery) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    let pairs: [(&str, Option<&str>); 9] = [
        ("q", query.q.as_deref()),
        ("kind", query.kind.map(RecordKind::as_str)),
        (
            "space",
            query.space.as_ref().map(myctx_types::SpaceName::as_str),
        ),
        ("prefix", query.prefix.as_ref().map(RecordPrefix::as_str)),
        ("tag", query.tag.as_deref()),
        ("tags", query.tags.as_deref()),
        ("origin", query.origin.map(|o| o.as_str())),
        (
            "source_prefix",
            query
                .source_prefix
                .as_ref()
                .map(myctx_types::SourcePrefix::as_str),
        ),
        ("sort", query.sort.map(|s| s.as_str())),
    ];
    append_non_empty(&mut ser, &pairs);
    if let Some(days) = query.expiring_days {
        ser.append_pair("expiring_days", &days.to_string());
    }
    if let Some(archived) = query.include_archived {
        ser.append_pair("include_archived", if archived { "1" } else { "0" });
    }
    if let Some(limit) = query.limit {
        ser.append_pair("limit", &limit.to_string());
    }
    if let Some(offset) = query.offset {
        ser.append_pair("offset", &offset.to_string());
    }
    let qs = ser.finish();
    if qs.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{qs}")
    }
}

pub fn build_shared_records_path(query: &SharedRecordsQuery) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    if let Some(with) = &query.with {
        ser.append_pair("with", with.as_str());
    }
    if let Some(limit) = query.limit {
        ser.append_pair("limit", &limit.to_string());
    }
    if let Some(offset) = query.offset {
        ser.append_pair("offset", &offset.to_string());
    }
    format!("/api/content/records?{}", ser.finish())
}

pub fn build_document_detail_path(id: RecordUuid, query: &DocumentDetailQuery) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    if let Some(offset) = query.body_offset {
        ser.append_pair("body_offset", &offset.to_string());
    }
    if let Some(max_chars) = query.max_body_chars {
        ser.append_pair("max_body_chars", &max_chars.to_string());
    }
    if let Some(archived) = query.include_archived {
        ser.append_pair("include_archived", if archived { "1" } else { "0" });
    }
    let qs = ser.finish();
    if qs.is_empty() {
        format!("/api/content/records/{id}")
    } else {
        format!("/api/content/records/{id}?{qs}")
    }
}

pub fn build_version_detail_path(
    id: RecordUuid,
    version: i32,
    query: &VersionDetailQuery,
) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    if let Some(offset) = query.body_offset {
        ser.append_pair("body_offset", &offset.to_string());
    }
    if let Some(max_chars) = query.max_body_chars {
        ser.append_pair("max_body_chars", &max_chars.to_string());
    }
    let qs = ser.finish();
    if qs.is_empty() {
        format!("/api/content/records/{id}/versions/{version}")
    } else {
        format!("/api/content/records/{id}/versions/{version}?{qs}")
    }
}

pub fn build_circles_path(include_archived: bool) -> String {
    if include_archived {
        "/api/circles?include_archived=1".to_string()
    } else {
        "/api/circles".to_string()
    }
}

pub fn build_agent_records_path(agent_id: &AgentId, query: &AgentRecordsQuery) -> String {
    let encoded = encode_path_segment(agent_id.as_str());
    let mut ser = form_urlencoded::Serializer::new(String::new());
    ser.append_pair("q", &query.q);
    ser.append_pair("offset", &query.offset.to_string());
    ser.append_pair("edit", if query.edit { "true" } else { "false" });
    format!("/api/agents/{encoded}?{}", ser.finish())
}

pub fn build_files_path(query: &FilesQuery) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    let pairs: [(&str, Option<&str>); 5] = [
        ("q", query.q.as_deref()),
        ("kind", query.kind.map(|k| k.as_str())),
        (
            "space",
            query.space.as_ref().map(myctx_types::SpaceName::as_str),
        ),
        ("prefix", query.prefix.as_ref().map(RecordPrefix::as_str)),
        ("before", query.before.as_deref()),
    ];
    append_non_empty(&mut ser, &pairs);
    [
        ("attached", query.attached),
        ("sensitive", query.sensitive),
        ("archived", query.archived),
    ]
    .into_iter()
    .for_each(|(name, value)| {
        if let Some(value) = value {
            ser.append_pair(name, if value { "1" } else { "0" });
        }
    });
    if let Some(document) = query.document {
        ser.append_pair("document", &document.to_string());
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
    use myctx_types::{
        DocumentSortOrder, FileKind, ImapFolder, OriginFilter, SourceName, SourcePrefix, SpaceName,
    };

    use super::*;

    #[test]
    fn query_builders_serialize_all_fields() -> anyhow::Result<()> {
        let docs = DocumentsQuery {
            q: Some("tax".to_string()),
            kind: Some(RecordKind::File),
            prefix: Some(RecordPrefix::try_new("taxes/2026")?),
            space: Some(SpaceName::try_new("family")?),
            tag: Some("2026".to_string()),
            tags: Some("a,b".to_string()),
            origin: Some(OriginFilter::Email),
            source_prefix: Some(SourcePrefix::try_new("deadbeef")?),
            expiring_days: Some(30),
            include_archived: Some(true),
            sort: Some(DocumentSortOrder::Updated),
            limit: Some(50),
            offset: Some(100),
        };
        let path = build_documents_path(&docs);
        [
            "q=tax",
            "kind=file",
            "prefix=taxes%2F2026",
            "space=family",
            "tag=2026",
            "tags=a%2Cb",
            "origin=email",
            "source_prefix=deadbeef",
            "expiring_days=30",
            "include_archived=1",
            "sort=updated",
            "limit=50",
            "offset=100",
        ]
        .into_iter()
        .for_each(|key| {
            assert!(path.contains(key), "missing {key} in {path}");
        });

        let files = FilesQuery {
            q: Some("invoice".to_string()),
            kind: Some(FileKind::Pdf),
            space: Some(SpaceName::try_new("home")?),
            prefix: Some(RecordPrefix::try_new("house")?),
            attached: Some(false),
            document: None,
            before: Some("cursor-1".to_string()),
            sensitive: Some(true),
            archived: Some(true),
            limit: Some(25),
        };
        let files_path = build_files_path(&files);
        [
            "q=invoice",
            "kind=pdf",
            "space=home",
            "prefix=house",
            "attached=0",
            "sensitive=1",
            "archived=1",
            "before=cursor-1",
            "limit=25",
        ]
        .into_iter()
        .for_each(|key| {
            assert!(files_path.contains(key), "missing {key} in {files_path}");
        });

        let doc_id = RecordUuid::now_v7();
        let detail_path = build_document_detail_path(
            doc_id,
            &DocumentDetailQuery {
                body_offset: Some(50000),
                max_body_chars: Some(50000),
                include_archived: Some(true),
            },
        );
        assert!(detail_path.contains("body_offset=50000"));
        assert!(detail_path.contains("max_body_chars=50000"));
        assert!(detail_path.contains("include_archived=1"));
        Ok(())
    }

    #[test]
    fn encodes_path_segments_and_file_urls() -> anyhow::Result<()> {
        assert_eq!(encode_path_segment("alice"), "alice");
        assert_eq!(encode_path_segment("a/b c?d"), "a%2Fb%20c%3Fd");

        let file_id = RecordUuid::now_v7();
        let doc_id = RecordUuid::now_v7();
        assert_eq!(
            build_file_download_url(file_id, true, Some(2)),
            format!("/api/content/files/{file_id}?inline=1&version=2")
        );
        assert_eq!(
            build_single_shot_upload_path(&UploadTarget::New {
                filename: None,
                space: SpaceName::try_new("family")?,
                prefix: RecordPrefix::try_new("house/boiler")?,
                attach_to: Some(doc_id),
                sensitive: true,
            }),
            format!(
                "/api/content/files?space=family&prefix=house%2Fboiler&attach_to={doc_id}&sensitive=true"
            )
        );
        assert_eq!(
            build_single_shot_upload_path(&UploadTarget::Replace {
                file_id,
                revision: 4,
            }),
            format!("/api/content/files?replace_file_id={file_id}&expected_revision=4")
        );
        assert_eq!(build_circles_path(false), "/api/circles");
        assert_eq!(build_circles_path(true), "/api/circles?include_archived=1");
        Ok(())
    }

    #[test]
    fn console_api_builds_typed_calls_with_route_groups_and_effects() -> anyhow::Result<()> {
        let api = ConsoleApi::new("csrf-123");
        let doc_id = RecordUuid::from_non_nil(uuid::Uuid::from_u128(1))?;
        let upload_id = UploadUuid::from_non_nil(uuid::Uuid::from_u128(2))?;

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
        let archive_call = api.archive_circle(&circle_name, Some(AuditReason::try_new("done")?));
        assert_eq!(archive_call.request().method(), HttpMethod::Post);
        assert_eq!(
            archive_call.request().path(),
            "/api/circles/my-circle/archive"
        );
        assert_eq!(archive_call.request().effect_kind(), Effect::Mutation);
        assert_eq!(archive_call.request().group(), RouteGroup::Api);
        assert!(archive_call.request().requires_csrf());

        let status_call = api.multipart_status(upload_id);
        assert_eq!(status_call.request().group(), RouteGroup::File);
        assert_eq!(status_call.request().effect_kind(), Effect::Read);

        let complete_call = api.multipart_complete(upload_id, Some(doc_id));
        assert_eq!(complete_call.request().group(), RouteGroup::File);
        assert_eq!(complete_call.request().effect_kind(), Effect::Mutation);

        let abort_call = api.multipart_abort(upload_id);
        assert_eq!(abort_call.request().method(), HttpMethod::Delete);
        assert_eq!(abort_call.request().group(), RouteGroup::File);
        assert!(abort_call.request().json_body().is_none());

        let agent_id = AgentId::try_new("0123456789abcdef".repeat(4))?;
        let agent_docs_call = api.agent_records(
            &agent_id,
            &AgentRecordsQuery {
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

        let approval_call = api.end_approval(&agent_id, doc_id);
        assert_eq!(approval_call.request().method(), HttpMethod::Delete);
        assert_eq!(
            approval_call.request().path(),
            format!("/api/agents/{agent_id}/approvals/{doc_id}")
        );

        let unlink_call = api.unlink_auth_identity("id/abc");
        assert_eq!(unlink_call.request().method(), HttpMethod::Delete);
        assert_eq!(
            unlink_call.request().path(),
            "/api/auth/identities/id%2Fabc"
        );
        assert!(unlink_call.request().requires_csrf());

        // External sources & feed calls: verify all 18 endpoints' methods, paths, route groups, effects, and CSRF.
        let src_id = SourceUuid::from_non_nil(uuid::Uuid::from_u128(0xABCD))?;
        let draft_call = api.consume_source_draft("tok/123");
        assert_eq!(draft_call.request().method(), HttpMethod::Get);
        assert_eq!(draft_call.request().path(), "/api/draft/tok%2F123");
        assert_eq!(draft_call.request().group(), RouteGroup::Api);
        assert_eq!(draft_call.request().effect_kind(), Effect::Mutation);
        assert!(!draft_call.request().requires_csrf());

        let payload = SourcePayload::new(SourceName::try_new("Inbox")?);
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
                folder: ImapFolder::try_new("INBOX")?,
                uid: myctx_types::ImapUid::try_new(1)?,
                uidvalidity: myctx_types::ImapUidValidity::try_new(2)?,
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
                folder: ImapFolder::try_new("INBOX")?,
                uid: myctx_types::ImapUid::try_new(1)?,
                uidvalidity: myctx_types::ImapUidValidity::try_new(2)?,
                space: None,
                prefix: None,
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
                prefix: None,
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

        let pl_doc_id = myctx_types::PaperlessDocId::try_new(7)?;
        let pl_prev = api.preview_paperless(
            src_id,
            &PaperlessPreviewPayload {
                doc_id: pl_doc_id,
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
                doc_id: pl_doc_id,
                space: None,
                prefix: None,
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

        let pl_dismiss =
            api.dismiss_paperless(src_id, &PaperlessTriagePayload { doc_id: pl_doc_id });
        assert_eq!(
            pl_dismiss.request().path(),
            format!("/api/sources/{src_id}/paperless/dismiss")
        );
        assert_eq!(pl_dismiss.request().group(), RouteGroup::Api);
        assert_eq!(pl_dismiss.request().effect_kind(), Effect::Mutation);

        let pl_undismiss =
            api.undismiss_paperless(src_id, &PaperlessTriagePayload { doc_id: pl_doc_id });
        assert_eq!(
            pl_undismiss.request().path(),
            format!("/api/sources/{src_id}/paperless/undismiss")
        );
        assert_eq!(pl_undismiss.request().group(), RouteGroup::Api);
        Ok(())
    }

    #[test]
    fn owned_api_call_propagates_timeout_policy() -> anyhow::Result<()> {
        let policy = TimeoutPolicy {
            api_read: Some(Duration::from_secs(15)),
            api_mutation: Some(Duration::from_secs(50)),
            file: Some(Duration::from_secs(300)),
            ..TimeoutPolicy::default()
        };

        // Construct an owned ApiCall and drop the originating ConsoleApi to verify `'static` ownership.
        let owned_read: ApiCall<CirclesListResponse> = {
            let api = ConsoleApi::new("csrf").with_timeouts(policy);
            api.circles(false)
        };
        assert_eq!(
            owned_read.effective_timeout(),
            Some(Duration::from_secs(15))
        );

        let api = ConsoleApi::new("csrf").with_timeouts(policy);
        let family = CircleName::try_new("family")?;
        let mutation = api.archive_circle(&family, None);
        assert_eq!(mutation.effective_timeout(), Some(Duration::from_secs(50)));

        let file_call =
            api.multipart_abort(UploadUuid::from_non_nil(uuid::Uuid::from_u128(2))?);
        assert_eq!(
            file_call.effective_timeout(),
            Some(Duration::from_secs(300))
        );
        Ok(())
    }
}
