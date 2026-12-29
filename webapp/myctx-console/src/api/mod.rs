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
    AgentId, AgentName, AuditReason, CircleName, OidcProviderId, QuestionUuid, RecordUuid,
    SessionUuid, SourceUuid, SpaceName, UploadFilename, UploadUuid, Username,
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
    AddDocumentMemberRequest, CircleEnvelope, CirclesListQuery, CirclesListResponse,
    CreateCircleRequest, DocumentAclMutationResponse, InviteCircleMemberRequest,
    LinkDocumentCircleRequest, MoveDocumentSpaceRequest, MoveDocumentSpaceResponse,
    OptionalReasonRequest, RemoveCircleMemberResponse, RestoreCircleRequest,
    SetCircleAccessRequest, SetRoleRequest, UpdateCircleRequest,
};
use myctx_wire::content::{
    AgentNameRequest, AttachedRecordView, ContentBulkArchiveRequest, ContentBulkArchiveResponse,
    ContentDocumentDetailResponse, ContentDocumentLinkMutationResponse,
    ContentDocumentMutationRequest, ContentDocumentMutationResponse,
    ContentDocumentRelationsResponse, ContentDocumentVersionsResponse, ContentDocumentsResponse,
    ContentFileTextResponse, ContentOverviewResponse, ContentVersionDetailResponse,
    CreateDocumentLinkRequest, DeleteDocumentLinkRequest, DeleteDocumentLinkResponse,
    DeleteNowRequest, DeleteRecordRequest, DeleteRecordResponse, DocumentDetailQuery,
    DocumentsQuery, FileDownloadQuery, FilesQuery, FilesResponse, MultipartInitRequest,
    MultipartInitResponse, MultipartPartResponse, MultipartStatusResponse, OverviewQuery,
    PrefixesQuery, PrefixesResponse, RecordAgentView, RecordReadView, RestoreFromTrashRequest,
    SetSensitiveRequest, ShareRecordsRequest, SharedRecordsQuery, SharedRecordsResponse,
    TrashResponse, UnshareRecordsRequest, UnsharedFilesQuery, UnsharedFilesResponse,
    UpdateContentDocumentRequest, UploadFileQuery, UploadedFileView, VersionDetailQuery,
    VersionMutationRequest,
};
use myctx_wire::endpoint::EmptyJson;
use myctx_wire::endpoints;
use myctx_wire::sources::{
    DraftEnvelope, EmailFeedPayload, EmailFeedResponse, EmailImportPayload, EmailPreviewPayload,
    EmailThreadImportPayload, EmailTriagePayload, EmailTriageResponse, GetEmailOutcomeView,
    ImportEmailOutcomeView, PaperlessImportPayload, PaperlessPreviewOutcomeView,
    PaperlessPreviewPayload, PaperlessTriagePayload, PaperlessTriageResponse, SourceEnvelope,
    SourcePayload, SourceTestResponse, SourceToggleResponse, SyncResponse,
};
use myctx_wire::{DeletedResponse, OkResponse};
use web_sys::{AbortSignal, Blob};

pub(crate) use crate::api::error::{ApiClientError, Effect};
use crate::api::request::{ApiRequest, RequestBody, RouteGroup, TimeoutPolicy};
use crate::api::upload::UploadTarget;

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
        let form = RequestBody::multipart_file(
            &self.file,
            self.target.filename().map(UploadFilename::as_str),
            self.description.as_deref(),
        );
        let req = ApiRequest::send_bytes(
            endpoints::UPLOAD_FILE,
            (),
            &upload_query(&self.target),
            form,
        )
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
        self.call(ApiRequest::get(endpoints::GET_ME, (), &()))
    }

    pub fn overview(&self, space: Option<&SpaceName>) -> ApiCall<ContentOverviewResponse> {
        self.call(ApiRequest::get(
            endpoints::GET_OVERVIEW,
            (),
            &OverviewQuery {
                space: space.cloned(),
                ..OverviewQuery::default()
            },
        ))
    }

    pub fn documents(&self, query: &DocumentsQuery) -> ApiCall<ContentDocumentsResponse> {
        self.call(ApiRequest::get(endpoints::LIST_DOCUMENTS, (), query))
    }

    /// Documents and files by words and meaning. Needs `q`. `kind` leaves out the other kind.
    pub fn search(&self, query: &DocumentsQuery) -> ApiCall<ContentDocumentsResponse> {
        self.call(ApiRequest::get(endpoints::SEARCH_RECORDS, (), query))
    }

    pub fn prefixes(&self, space: Option<&SpaceName>) -> ApiCall<PrefixesResponse> {
        self.call(ApiRequest::get(
            endpoints::LIST_PREFIXES,
            (),
            &PrefixesQuery {
                space: space.cloned(),
            },
        ))
    }

    /// What one person or circle can see of the records that the caller can see, or what others share
    /// with the caller.
    pub fn shared_records(&self, query: &SharedRecordsQuery) -> ApiCall<SharedRecordsResponse> {
        self.call(ApiRequest::get(endpoints::LIST_SHARED_RECORDS, (), query))
    }

    /// Share several records with one person or circle, all or none.
    pub fn share_records(&self, req: &ShareRecordsRequest) -> ApiCall<OkResponse> {
        self.call(ApiRequest::send(endpoints::SHARE_RECORDS, (), req))
    }

    pub fn unshare_records(&self, req: &UnshareRecordsRequest) -> ApiCall<OkResponse> {
        self.call(ApiRequest::send(endpoints::UNSHARE_RECORDS, (), req))
    }

    /// The attached files that the person may share, and whether the member or circle sees them already.
    pub fn unshared_files(
        &self,
        id: RecordUuid,
        query: &UnsharedFilesQuery,
    ) -> ApiCall<UnsharedFilesResponse> {
        self.call(ApiRequest::get(endpoints::LIST_UNSHARED_FILES, id, query))
    }

    /// What the person owns of a document and can change together with it.
    pub fn attached(&self, id: RecordUuid) -> ApiCall<Vec<AttachedRecordView>> {
        self.call(ApiRequest::get(endpoints::LIST_ATTACHED, id, &()))
    }

    /// Who opened a sensitive record, for its owners.
    pub fn record_reads(&self, id: RecordUuid) -> ApiCall<Vec<RecordReadView>> {
        self.call(ApiRequest::get(endpoints::LIST_RECORD_READS, id, &()))
    }

    /// Which assistants of the person can open a record, and how.
    pub fn record_agents(&self, id: RecordUuid) -> ApiCall<Vec<RecordAgentView>> {
        self.call(ApiRequest::get(endpoints::LIST_RECORD_AGENTS, id, &()))
    }

    pub fn set_sensitive(
        &self,
        id: RecordUuid,
        req: &SetSensitiveRequest,
    ) -> ApiCall<ContentDocumentMutationResponse> {
        self.call(ApiRequest::send(endpoints::SET_SENSITIVE, id, req))
    }

    /// Move a record to the trash.
    pub fn delete_record(
        &self,
        id: RecordUuid,
        req: &DeleteRecordRequest,
    ) -> ApiCall<DeleteRecordResponse> {
        self.call(ApiRequest::send(endpoints::DELETE_RECORD, id, req))
    }

    pub fn restore_version(
        &self,
        id: RecordUuid,
        version: i32,
        req: &VersionMutationRequest,
    ) -> ApiCall<ContentDocumentMutationResponse> {
        self.call(ApiRequest::send(
            endpoints::RESTORE_VERSION,
            (id, version),
            req,
        ))
    }

    /// Move an earlier version to the trash.
    pub fn delete_version(
        &self,
        id: RecordUuid,
        version: i32,
        req: &VersionMutationRequest,
    ) -> ApiCall<DeleteRecordResponse> {
        self.call(ApiRequest::send(
            endpoints::DELETE_VERSION,
            (id, version),
            req,
        ))
    }

    pub fn trash(&self) -> ApiCall<TrashResponse> {
        self.call(ApiRequest::get(endpoints::LIST_TRASH, (), &()))
    }

    pub fn restore_from_trash(
        &self,
        id: RecordUuid,
        req: &RestoreFromTrashRequest,
    ) -> ApiCall<OkResponse> {
        self.call(ApiRequest::send(endpoints::RESTORE_FROM_TRASH, id, req))
    }

    /// Delete for good what is in the trash.
    pub fn delete_now(&self, id: RecordUuid, req: &DeleteNowRequest) -> ApiCall<OkResponse> {
        self.call(ApiRequest::send(endpoints::DELETE_NOW, id, req))
    }

    /// Questions of assistants that wait for an answer.
    pub fn open_questions(&self) -> ApiCall<Vec<OpenQuestionView>> {
        self.call(ApiRequest::get(endpoints::LIST_QUESTIONS, (), &()))
    }

    pub fn question(&self, id: QuestionUuid) -> ApiCall<QuestionView> {
        self.call(ApiRequest::get(endpoints::GET_QUESTION, id, &()))
    }

    pub fn answer_question(
        &self,
        id: QuestionUuid,
        req: &AnswerQuestionRequest,
    ) -> ApiCall<AnswerQuestionResponse> {
        self.call(ApiRequest::send(endpoints::ANSWER_QUESTION, id, req))
    }

    pub fn document(
        &self,
        id: RecordUuid,
        query: &DocumentDetailQuery,
    ) -> ApiCall<ContentDocumentDetailResponse> {
        self.call(ApiRequest::get(endpoints::GET_RECORD, id, query))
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
            let mut restarted = false;

            while let Some(offset) = next_offset {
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
        self.call(ApiRequest::send(endpoints::UPDATE_RECORD, id, req))
    }

    pub fn archive_document(
        &self,
        id: RecordUuid,
        req: &ContentDocumentMutationRequest,
    ) -> ApiCall<ContentDocumentMutationResponse> {
        self.call(ApiRequest::send(endpoints::ARCHIVE_RECORD, id, req))
    }

    pub fn restore_document(
        &self,
        id: RecordUuid,
        req: &ContentDocumentMutationRequest,
    ) -> ApiCall<ContentDocumentMutationResponse> {
        self.call(ApiRequest::send(endpoints::RESTORE_RECORD, id, req))
    }

    pub fn bulk_archive_documents(
        &self,
        req: &ContentBulkArchiveRequest,
    ) -> ApiCall<ContentBulkArchiveResponse> {
        self.call(ApiRequest::send(endpoints::ARCHIVE_RECORDS, (), req))
    }

    pub fn document_versions(&self, id: RecordUuid) -> ApiCall<ContentDocumentVersionsResponse> {
        self.call(ApiRequest::get(endpoints::LIST_VERSIONS, id, &()))
    }

    pub fn document_version(
        &self,
        id: RecordUuid,
        version: i32,
        query: &VersionDetailQuery,
    ) -> ApiCall<ContentVersionDetailResponse> {
        self.call(ApiRequest::get(
            endpoints::GET_VERSION,
            (id, version),
            query,
        ))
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
        while let Some(offset) = next_offset {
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
        }
        full.body = stitched;
        full.body_offset = 0;
        full.body_truncated = false;
        full.next_body_offset = None;
        Ok(full)
    }

    pub fn document_relations(&self, id: RecordUuid) -> ApiCall<ContentDocumentRelationsResponse> {
        self.call(ApiRequest::get(endpoints::LIST_RELATIONS, id, &()))
    }

    pub fn create_document_link(
        &self,
        id: RecordUuid,
        req: &CreateDocumentLinkRequest,
    ) -> ApiCall<ContentDocumentLinkMutationResponse> {
        self.call(ApiRequest::send(endpoints::LINK_RECORD, id, req))
    }

    pub fn delete_document_link(
        &self,
        id: RecordUuid,
        req: &DeleteDocumentLinkRequest,
    ) -> ApiCall<DeleteDocumentLinkResponse> {
        self.call(ApiRequest::send(endpoints::UNLINK_RECORD, id, req))
    }

    pub fn move_document_space(
        &self,
        id: RecordUuid,
        req: &MoveDocumentSpaceRequest,
    ) -> ApiCall<MoveDocumentSpaceResponse> {
        self.call(ApiRequest::send(endpoints::MOVE_RECORD, id, req))
    }

    pub fn add_document_member(
        &self,
        id: RecordUuid,
        req: &AddDocumentMemberRequest,
    ) -> ApiCall<DocumentAclMutationResponse> {
        self.call(ApiRequest::send(endpoints::ADD_RECORD_MEMBER, id, req))
    }

    pub fn set_document_member_role(
        &self,
        id: RecordUuid,
        member: &Username,
        req: &SetRoleRequest,
    ) -> ApiCall<DocumentAclMutationResponse> {
        self.call(ApiRequest::send(
            endpoints::SET_RECORD_MEMBER_ROLE,
            (id, member.clone()),
            req,
        ))
    }

    pub fn remove_document_member(
        &self,
        id: RecordUuid,
        member: &Username,
        req: &OptionalReasonRequest,
    ) -> ApiCall<DocumentAclMutationResponse> {
        self.call(ApiRequest::send(
            endpoints::REMOVE_RECORD_MEMBER,
            (id, member.clone()),
            req,
        ))
    }

    pub fn link_document_circle(
        &self,
        id: RecordUuid,
        req: &LinkDocumentCircleRequest,
    ) -> ApiCall<DocumentAclMutationResponse> {
        self.call(ApiRequest::send(endpoints::LINK_RECORD_CIRCLE, id, req))
    }

    pub fn set_document_circle_access(
        &self,
        id: RecordUuid,
        circle: &CircleName,
        req: &SetCircleAccessRequest,
    ) -> ApiCall<DocumentAclMutationResponse> {
        self.call(ApiRequest::send(
            endpoints::SET_RECORD_CIRCLE_ACCESS,
            (id, circle.clone()),
            req,
        ))
    }

    pub fn unlink_document_circle(
        &self,
        id: RecordUuid,
        circle: &CircleName,
        req: &OptionalReasonRequest,
    ) -> ApiCall<DocumentAclMutationResponse> {
        self.call(ApiRequest::send(
            endpoints::UNLINK_RECORD_CIRCLE,
            (id, circle.clone()),
            req,
        ))
    }

    pub fn files(&self, query: &FilesQuery) -> ApiCall<FilesResponse> {
        self.call(ApiRequest::get(endpoints::LIST_FILES, (), query))
    }

    pub fn file_text_preview(
        &self,
        file_id: RecordUuid,
        version: Option<i32>,
    ) -> ApiCall<ContentFileTextResponse> {
        let query = FileDownloadQuery {
            version,
            inline: None,
        };
        self.call(
            ApiRequest::get(endpoints::GET_FILE_TEXT, file_id.into(), &query)
                .route_group(RouteGroup::File),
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
        self.call(ApiRequest::send(endpoints::START_UPLOAD, (), req).route_group(RouteGroup::File))
    }

    pub fn multipart_status(&self, upload_id: UploadUuid) -> ApiCall<MultipartStatusResponse> {
        self.call(
            ApiRequest::get(endpoints::GET_UPLOAD, upload_id, &()).route_group(RouteGroup::File),
        )
    }

    pub fn multipart_part(
        &self,
        upload_id: UploadUuid,
        part_number: u32,
        chunk: &Blob,
    ) -> ApiCall<MultipartPartResponse> {
        self.call(ApiRequest::send_bytes(
            endpoints::UPLOAD_PART,
            (upload_id, part_number),
            &(),
            RequestBody::Blob(chunk.clone()),
        ))
    }

    pub fn multipart_complete(
        &self,
        upload_id: UploadUuid,
        attach_to: Option<RecordUuid>,
    ) -> ApiCall<UploadedFileView> {
        self.call(
            ApiRequest::send(endpoints::COMPLETE_UPLOAD, upload_id, &EmptyJson {})
                .route_group(RouteGroup::File)
                .expect_uploaded_file(&[200, 201], attach_to),
        )
    }

    pub fn multipart_abort(&self, upload_id: UploadUuid) -> ApiCall<()> {
        self.call(
            ApiRequest::send_nothing(endpoints::ABORT_UPLOAD, upload_id)
                .route_group(RouteGroup::File),
        )
    }

    pub fn circles(&self, include_archived: bool) -> ApiCall<CirclesListResponse> {
        let query = CirclesListQuery {
            include_archived: include_archived.then_some(true),
        };
        self.call(ApiRequest::get(endpoints::LIST_CIRCLES, (), &query))
    }

    pub fn create_circle(&self, req: &CreateCircleRequest) -> ApiCall<CircleEnvelope> {
        self.call(ApiRequest::send(endpoints::CREATE_CIRCLE, (), req))
    }

    pub fn update_circle(
        &self,
        name: &CircleName,
        req: &UpdateCircleRequest,
    ) -> ApiCall<CircleEnvelope> {
        self.call(ApiRequest::send(
            endpoints::UPDATE_CIRCLE,
            name.clone(),
            req,
        ))
    }

    pub fn archive_circle(
        &self,
        name: &CircleName,
        reason: Option<AuditReason>,
    ) -> ApiCall<CircleEnvelope> {
        self.call(ApiRequest::send(
            endpoints::ARCHIVE_CIRCLE,
            name.clone(),
            &OptionalReasonRequest { reason },
        ))
    }

    pub fn restore_circle(
        &self,
        name: &CircleName,
        req: &RestoreCircleRequest,
    ) -> ApiCall<CircleEnvelope> {
        self.call(ApiRequest::send(
            endpoints::RESTORE_CIRCLE,
            name.clone(),
            req,
        ))
    }

    pub fn invite_circle_member(
        &self,
        name: &CircleName,
        req: &InviteCircleMemberRequest,
    ) -> ApiCall<CircleEnvelope> {
        self.call(ApiRequest::send(
            endpoints::INVITE_CIRCLE_MEMBER,
            name.clone(),
            req,
        ))
    }

    pub fn set_circle_member_role(
        &self,
        name: &CircleName,
        member: &Username,
        req: &SetRoleRequest,
    ) -> ApiCall<CircleEnvelope> {
        self.call(ApiRequest::send(
            endpoints::SET_CIRCLE_MEMBER_ROLE,
            (name.clone(), member.clone()),
            req,
        ))
    }

    pub fn remove_circle_member(
        &self,
        name: &CircleName,
        member: &Username,
        reason: Option<AuditReason>,
    ) -> ApiCall<RemoveCircleMemberResponse> {
        self.call(ApiRequest::send(
            endpoints::REMOVE_CIRCLE_MEMBER,
            (name.clone(), member.clone()),
            &OptionalReasonRequest { reason },
        ))
    }

    pub fn auth_info(&self) -> ApiCall<AuthInfoResponse> {
        self.call(ApiRequest::get(endpoints::GET_AUTH, (), &()))
    }

    pub fn auth_providers(&self) -> ApiCall<AuthProvidersResponse> {
        self.call(ApiRequest::get(endpoints::LIST_AUTH_PROVIDERS, (), &()))
    }

    pub fn revoke_auth_session(&self, session_id: SessionUuid) -> ApiCall<OkResponse> {
        self.call(ApiRequest::send(
            endpoints::REVOKE_SESSION,
            session_id,
            &EmptyJson {},
        ))
    }

    pub fn logout_all_sessions(&self) -> ApiCall<LogoutAllResponse> {
        self.call(ApiRequest::send(endpoints::LOG_OUT_ALL, (), &EmptyJson {}))
    }

    pub fn link_auth_identity(
        &self,
        provider_id: &OidcProviderId,
    ) -> ApiCall<LinkIdentityResponse> {
        let req = LinkIdentityPayload {
            provider_id: provider_id.clone(),
        };
        self.call(ApiRequest::send(endpoints::LINK_IDENTITY, (), &req))
    }

    pub fn unlink_auth_identity(&self, identity_id: &str) -> ApiCall<OkResponse> {
        self.call(ApiRequest::send(
            endpoints::UNLINK_IDENTITY,
            identity_id.to_string(),
            &EmptyJson {},
        ))
    }

    pub fn logout(&self) -> ApiCall<LogoutResponse> {
        self.call(ApiRequest::send(endpoints::LOG_OUT, (), &EmptyJson {}))
    }

    pub fn agents(&self) -> ApiCall<Vec<AgentView>> {
        self.call(ApiRequest::get(endpoints::LIST_AGENTS, (), &()))
    }

    pub fn agent_defaults(&self) -> ApiCall<NewAgentDefaults> {
        self.call(ApiRequest::get(endpoints::GET_AGENT_DEFAULTS, (), &()))
    }

    pub fn set_agent_defaults(&self, req: &NewAgentDefaults) -> ApiCall<NewAgentDefaults> {
        self.call(ApiRequest::send(endpoints::SET_AGENT_DEFAULTS, (), req))
    }

    pub fn agent_records(
        &self,
        agent_id: &AgentId,
        query: &AgentRecordsQuery,
    ) -> ApiCall<AgentRecordsView> {
        self.call(ApiRequest::get(
            endpoints::LIST_AGENT_RECORDS,
            agent_id.clone(),
            query,
        ))
    }

    pub fn update_agent_access(
        &self,
        agent_id: &AgentId,
        req: &AgentLimitsRequest,
    ) -> ApiCall<OkResponse> {
        self.call(ApiRequest::send(
            endpoints::LIMIT_AGENT,
            agent_id.clone(),
            req,
        ))
    }

    pub fn rename_agent(&self, agent_id: &AgentId, name: &AgentName) -> ApiCall<OkResponse> {
        self.call(ApiRequest::send(
            endpoints::RENAME_AGENT,
            agent_id.clone(),
            &AgentNameRequest { name: name.clone() },
        ))
    }

    pub fn inactive_agents(&self) -> ApiCall<Vec<InactiveAgentView>> {
        self.call(ApiRequest::get(endpoints::LIST_INACTIVE_AGENTS, (), &()))
    }

    pub fn forget_agent(&self, agent_id: &AgentId) -> ApiCall<OkResponse> {
        self.call(ApiRequest::send(
            endpoints::FORGET_AGENT,
            agent_id.clone(),
            &EmptyJson {},
        ))
    }

    /// What the person allowed and denied an assistant.
    pub fn agent_approvals(
        &self,
        agent_id: &AgentId,
        query: AgentApprovalsQuery,
    ) -> ApiCall<AgentApprovalsResponse> {
        self.call(ApiRequest::get(
            endpoints::LIST_AGENT_APPROVALS,
            agent_id.clone(),
            &query,
        ))
    }

    pub fn end_all_approvals(&self, agent_id: &AgentId) -> ApiCall<EndedApprovalsResponse> {
        self.call(ApiRequest::send(
            endpoints::END_ALL_APPROVALS,
            agent_id.clone(),
            &EmptyJson {},
        ))
    }

    pub fn end_approval(
        &self,
        agent_id: &AgentId,
        record: RecordUuid,
    ) -> ApiCall<EndedApprovalsResponse> {
        self.call(ApiRequest::send(
            endpoints::END_APPROVAL,
            (agent_id.clone(), record),
            &EmptyJson {},
        ))
    }

    /// Remove a denial, so that the assistant may ask for the record again.
    pub fn let_ask_again(
        &self,
        agent_id: &AgentId,
        record: RecordUuid,
    ) -> ApiCall<EndedApprovalsResponse> {
        self.call(ApiRequest::send(
            endpoints::END_DENIAL,
            (agent_id.clone(), record),
            &EmptyJson {},
        ))
    }

    // ========================================================================
    // External Sources, IMAP Email Feed & Paperless-ngx
    // ========================================================================

    pub fn consume_source_draft(&self, token: &str) -> ApiCall<DraftEnvelope> {
        self.call(
            ApiRequest::get(endpoints::TAKE_SOURCE_DRAFT, token.to_string(), &())
                .effect(Effect::Mutation),
        )
    }

    pub fn create_source(&self, payload: &SourcePayload) -> ApiCall<SourceEnvelope> {
        self.call(ApiRequest::send(endpoints::CREATE_SOURCE, (), payload))
    }

    pub fn update_source(
        &self,
        source_id: SourceUuid,
        payload: &SourcePayload,
    ) -> ApiCall<SourceEnvelope> {
        self.call(ApiRequest::send(
            endpoints::UPDATE_SOURCE,
            source_id,
            payload,
        ))
    }

    pub fn delete_source(&self, source_id: SourceUuid) -> ApiCall<DeletedResponse> {
        self.call(ApiRequest::send(
            endpoints::DELETE_SOURCE,
            source_id,
            &EmptyJson {},
        ))
    }

    pub fn toggle_source(&self, source_id: SourceUuid) -> ApiCall<SourceToggleResponse> {
        self.call(ApiRequest::send(
            endpoints::TOGGLE_SOURCE,
            source_id,
            &EmptyJson {},
        ))
    }

    pub fn test_source(&self, source_id: SourceUuid) -> ApiCall<SourceTestResponse> {
        self.call(
            ApiRequest::send(endpoints::TEST_SOURCE, source_id, &EmptyJson {})
                .route_group(RouteGroup::Slow)
                .effect(Effect::Read),
        )
    }

    pub fn sync_source(&self, source_id: SourceUuid) -> ApiCall<SyncResponse> {
        self.call(
            ApiRequest::send(endpoints::SYNC_SOURCE, source_id, &EmptyJson {})
                .route_group(RouteGroup::Slow),
        )
    }

    pub fn sources_feed(&self, req: &EmailFeedPayload) -> ApiCall<EmailFeedResponse> {
        self.call(
            ApiRequest::send(endpoints::BROWSE_EMAILS, (), req)
                .route_group(RouteGroup::Slow)
                .effect(Effect::Read),
        )
    }

    pub fn preview_source_email(
        &self,
        source_id: SourceUuid,
        req: &EmailPreviewPayload,
    ) -> ApiCall<GetEmailOutcomeView> {
        self.call(
            ApiRequest::send(endpoints::PREVIEW_EMAIL, source_id, req)
                .route_group(RouteGroup::Slow)
                .effect(Effect::Read),
        )
    }

    pub fn import_source_email(
        &self,
        source_id: SourceUuid,
        req: &EmailImportPayload,
    ) -> ApiCall<ImportEmailOutcomeView> {
        self.call(
            ApiRequest::send(endpoints::IMPORT_EMAIL, source_id, req).route_group(RouteGroup::Slow),
        )
    }

    pub fn import_source_email_thread(
        &self,
        source_id: SourceUuid,
        req: &EmailThreadImportPayload,
    ) -> ApiCall<ImportEmailOutcomeView> {
        self.call(
            ApiRequest::send(endpoints::IMPORT_EMAIL_THREAD, source_id, req)
                .route_group(RouteGroup::Slow),
        )
    }

    pub fn dismiss_source_email(
        &self,
        source_id: SourceUuid,
        req: &EmailTriagePayload,
    ) -> ApiCall<EmailTriageResponse> {
        self.call(ApiRequest::send(endpoints::DISMISS_EMAIL, source_id, req))
    }

    pub fn undismiss_source_email(
        &self,
        source_id: SourceUuid,
        req: &EmailTriagePayload,
    ) -> ApiCall<EmailTriageResponse> {
        self.call(ApiRequest::send(endpoints::UNDISMISS_EMAIL, source_id, req))
    }

    pub fn preview_paperless(
        &self,
        source_id: SourceUuid,
        req: &PaperlessPreviewPayload,
    ) -> ApiCall<PaperlessPreviewOutcomeView> {
        self.call(
            ApiRequest::send(endpoints::PREVIEW_PAPERLESS, source_id, req)
                .route_group(RouteGroup::Slow)
                .effect(Effect::Read),
        )
    }

    pub fn import_paperless(
        &self,
        source_id: SourceUuid,
        req: &PaperlessImportPayload,
    ) -> ApiCall<ImportEmailOutcomeView> {
        self.call(
            ApiRequest::send(endpoints::IMPORT_PAPERLESS, source_id, req)
                .route_group(RouteGroup::Slow),
        )
    }

    pub fn dismiss_paperless(
        &self,
        source_id: SourceUuid,
        req: &PaperlessTriagePayload,
    ) -> ApiCall<PaperlessTriageResponse> {
        self.call(ApiRequest::send(
            endpoints::DISMISS_PAPERLESS,
            source_id,
            req,
        ))
    }

    pub fn undismiss_paperless(
        &self,
        source_id: SourceUuid,
        req: &PaperlessTriagePayload,
    ) -> ApiCall<PaperlessTriageResponse> {
        self.call(ApiRequest::send(
            endpoints::UNDISMISS_PAPERLESS,
            source_id,
            req,
        ))
    }
}

/// `version` names an earlier one. Without it, the current contents.
pub fn build_file_download_url(file_id: RecordUuid, inline: bool, version: Option<i32>) -> String {
    let query = FileDownloadQuery {
        version,
        inline: inline.then_some(true),
    };
    endpoints::DOWNLOAD_FILE.url(&file_id.into(), &query)
}

fn upload_query(target: &UploadTarget) -> UploadFileQuery {
    match target {
        UploadTarget::New {
            space,
            prefix,
            attach_to,
            sensitive,
            ..
        } => UploadFileQuery {
            space: Some(space.clone()),
            prefix: Some(prefix.clone()),
            attach_to: *attach_to,
            sensitive: *sensitive,
            ..UploadFileQuery::default()
        },
        UploadTarget::Replace { file_id, revision } => UploadFileQuery {
            replace_file_id: Some(*file_id),
            expected_revision: Some(*revision),
            ..UploadFileQuery::default()
        },
    }
}

#[cfg(test)]
mod tests {
    use myctx_types::{
        DocumentSortOrder, FileKind, ImapFolder, OriginFilter, RecordKind, RecordPrefix,
        SourceName, SourcePrefix, SpaceName,
    };
    use myctx_wire::endpoint::Method;

    use super::*;

    #[test]
    fn lists_and_documents_send_all_fields() -> anyhow::Result<()> {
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
        let api = ConsoleApi::default();
        let documents = api.documents(&docs);
        let path = documents.request().path();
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
        let files = api.files(&files);
        let files_path = files.request().path();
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
        let detail = api.document(
            doc_id,
            &DocumentDetailQuery {
                body_offset: Some(50000),
                max_body_chars: Some(50000),
                include_archived: Some(true),
            },
        );
        let detail_path = detail.request().path();
        assert!(detail_path.contains("body_offset=50000"));
        assert!(detail_path.contains("max_body_chars=50000"));
        assert!(detail_path.contains("include_archived=1"));
        Ok(())
    }

    #[test]
    fn builds_the_addresses_of_files_and_uploads() -> anyhow::Result<()> {
        let upload_url =
            |target: UploadTarget| endpoints::UPLOAD_FILE.url(&(), &upload_query(&target));
        let file_id = RecordUuid::now_v7();
        let doc_id = RecordUuid::now_v7();
        assert_eq!(
            build_file_download_url(file_id, true, Some(2)),
            format!("/api/content/files/{file_id}?inline=1&version=2")
        );
        assert_eq!(
            upload_url(UploadTarget::New {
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
            upload_url(UploadTarget::Replace {
                file_id,
                revision: 4,
            }),
            format!("/api/content/files?replace_file_id={file_id}&expected_revision=4")
        );
        assert_eq!(
            ConsoleApi::default().circles(false).request().path(),
            "/api/circles"
        );
        Ok(())
    }

    #[test]
    fn console_api_builds_typed_calls_with_route_groups_and_effects() -> anyhow::Result<()> {
        let api = ConsoleApi::new("csrf-123");
        let doc_id = RecordUuid::from_non_nil(uuid::Uuid::from_u128(1))?;
        let upload_id = UploadUuid::from_non_nil(uuid::Uuid::from_u128(2))?;

        let circles_call = api.circles(true);
        assert_eq!(circles_call.request().method(), Method::Get);
        assert_eq!(
            circles_call.request().path(),
            "/api/circles?include_archived=1"
        );
        assert_eq!(circles_call.request().effect_kind(), Effect::Read);
        assert_eq!(circles_call.request().group(), RouteGroup::Api);
        assert!(!circles_call.request().requires_csrf());

        let circle_name = CircleName::try_new("my-circle")?;
        let archive_call = api.archive_circle(&circle_name, Some(AuditReason::try_new("done")?));
        assert_eq!(archive_call.request().method(), Method::Post);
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
        assert_eq!(abort_call.request().method(), Method::Delete);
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
        assert_eq!(approval_call.request().method(), Method::Delete);
        assert_eq!(
            approval_call.request().path(),
            format!("/api/agents/{agent_id}/approvals/{doc_id}")
        );

        let unlink_call = api.unlink_auth_identity("id/abc");
        assert_eq!(unlink_call.request().method(), Method::Delete);
        assert_eq!(
            unlink_call.request().path(),
            "/api/auth/identities/id%2Fabc"
        );
        assert!(unlink_call.request().requires_csrf());

        // External sources & feed calls: verify all 18 endpoints' methods, paths, route groups, effects, and CSRF.
        let src_id = SourceUuid::from_non_nil(uuid::Uuid::from_u128(0xABCD))?;
        let draft_call = api.consume_source_draft("tok/123");
        assert_eq!(draft_call.request().method(), Method::Get);
        assert_eq!(draft_call.request().path(), "/api/draft/tok%2F123");
        assert_eq!(draft_call.request().group(), RouteGroup::Api);
        assert_eq!(draft_call.request().effect_kind(), Effect::Mutation);
        assert!(!draft_call.request().requires_csrf());

        let payload = SourcePayload::new(SourceName::try_new("Inbox")?);
        let create_src = api.create_source(&payload);
        assert_eq!(create_src.request().method(), Method::Post);
        assert_eq!(create_src.request().path(), "/api/sources");
        assert_eq!(create_src.request().group(), RouteGroup::Api);
        assert_eq!(create_src.request().effect_kind(), Effect::Mutation);
        assert!(create_src.request().requires_csrf());

        let update_src = api.update_source(src_id, &payload);
        assert_eq!(update_src.request().method(), Method::Put);
        assert_eq!(
            update_src.request().path(),
            format!("/api/sources/{src_id}")
        );
        assert_eq!(update_src.request().group(), RouteGroup::Api);
        assert!(update_src.request().requires_csrf());

        let delete_src = api.delete_source(src_id);
        assert_eq!(delete_src.request().method(), Method::Delete);
        assert_eq!(
            delete_src.request().path(),
            format!("/api/sources/{src_id}")
        );
        assert_eq!(delete_src.request().group(), RouteGroup::Api);
        assert!(delete_src.request().requires_csrf());

        let toggle_src = api.toggle_source(src_id);
        assert_eq!(toggle_src.request().method(), Method::Post);
        assert_eq!(
            toggle_src.request().path(),
            format!("/api/sources/{src_id}/toggle")
        );
        assert_eq!(toggle_src.request().group(), RouteGroup::Api);
        assert!(toggle_src.request().requires_csrf());

        let feed_call = api.sources_feed(&EmailFeedPayload::default());
        assert_eq!(feed_call.request().method(), Method::Post);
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

        let file_call = api.multipart_abort(UploadUuid::from_non_nil(uuid::Uuid::from_u128(2))?);
        assert_eq!(
            file_call.effective_timeout(),
            Some(Duration::from_secs(300))
        );
        Ok(())
    }
}
