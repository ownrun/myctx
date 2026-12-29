use myctx_console_api::records::{
    AttachedRecordView, ChangeRecordsRequest, ChangedRecordsResponse,
    ContentDocumentDetailResponse, ContentDocumentLinkMutationResponse,
    ContentDocumentMutationResponse, ContentDocumentVersionsResponse, ContentVersionDetailResponse,
    CreateDocumentLinkRequest, DeleteDocumentLinkRequest, DeleteDocumentLinkResponse,
    DeleteNowRequest, DeleteRecordResponse, DocumentDetailQuery, RestoreFromTrashRequest,
    SetSensitiveRequest, TrashResponse, UpdateContentDocumentRequest, VersionDetailQuery,
    VersionMutationRequest,
};
use myctx_console_api::{OkResponse, endpoints};
use myctx_types::RecordUuid;

use super::error::ApiClientError;
use super::request::ApiRequest;
use super::{ApiCall, ConsoleApi};

const MAX_VERSION_RESTARTS: usize = 3;

impl ConsoleApi {
    /// The files on a document that the person owns.
    pub fn attached(&self, id: RecordUuid) -> ApiCall<Vec<AttachedRecordView>> {
        self.call(ApiRequest::get(endpoints::LIST_ATTACHED, id, &()))
    }

    pub fn set_sensitive(&self, req: &SetSensitiveRequest) -> ApiCall<ChangedRecordsResponse> {
        self.call(ApiRequest::send(endpoints::SET_SENSITIVE, (), req))
    }

    /// Move records to the trash.
    pub fn delete_records(&self, req: &ChangeRecordsRequest) -> ApiCall<DeleteRecordResponse> {
        self.call(ApiRequest::send(endpoints::DELETE_RECORDS, (), req))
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

    pub fn archive_records(&self, req: &ChangeRecordsRequest) -> ApiCall<ChangedRecordsResponse> {
        self.call(ApiRequest::send(endpoints::ARCHIVE_RECORDS, (), req))
    }

    pub fn restore_records(&self, req: &ChangeRecordsRequest) -> ApiCall<ChangedRecordsResponse> {
        self.call(ApiRequest::send(endpoints::RESTORE_RECORDS, (), req))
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
}
