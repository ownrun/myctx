use myctx_console_api::records::{
    AttachedRecordView, ChangeRecordsRequest, ChangedRecordsResponse,
    ContentDocumentDetailResponse, ContentDocumentLinkMutationResponse,
    ContentDocumentMutationResponse, ContentDocumentVersionsResponse, CreateDocumentLinkRequest,
    CreateDocumentRequest, DeleteDocumentLinkRequest, DeleteNowRequest, DeleteRecordResponse,
    DeleteRecordsRequest, DeleteVersionRequest, DocumentDetailQuery, RestoreFromTrashRequest,
    SetSensitiveRequest, TrashResponse, UpdateContentDocumentRequest, VersionMutationRequest,
    WhoCanOpenResponse,
};
use myctx_console_api::{DeletedResponse, OkResponse, endpoints};
use myctx_types::{RecordUuid, TextOf};

use crate::api::error::ApiClientError;
use crate::api::request::ApiRequest;
use crate::api::{ApiCall, ConsoleApi};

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
    pub fn delete_records(&self, req: &DeleteRecordsRequest) -> ApiCall<DeleteRecordResponse> {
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
        req: &DeleteVersionRequest,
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

    pub fn who_can_open_restored(
        &self,
        id: RecordUuid,
        restore: &RestoreFromTrashRequest,
    ) -> ApiCall<WhoCanOpenResponse> {
        self.call(ApiRequest::get(
            endpoints::WHO_CAN_OPEN_RESTORED,
            id,
            restore,
        ))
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

    /// The first page of the text in a file.
    pub fn file_contents(
        &self,
        id: RecordUuid,
        version: i32,
    ) -> ApiCall<ContentDocumentDetailResponse> {
        let query = DocumentDetailQuery {
            version: Some(version),
            text_of: Some(TextOf::Contents),
            // Of a file that is too large, the server sends as many bytes.
            max_text_chars: Some(65_536),
            ..DocumentDetailQuery::default()
        };
        self.document(id, &query)
    }

    /// Load the whole text of a document or the whole description of a file, now or in an earlier version.
    /// Starts again if the record changes in between, and stops with an error if the server does not go on.
    pub async fn document_full(
        &self,
        id: RecordUuid,
        version: Option<i32>,
        initial: Option<ContentDocumentDetailResponse>,
    ) -> Result<ContentDocumentDetailResponse, ApiClientError> {
        let page = |text_offset: Option<i32>| {
            let query = DocumentDetailQuery {
                version,
                text_of: Some(TextOf::Description),
                text_offset: text_offset.map(i64::from),
                max_text_chars: None,
            };
            self.document(id, &query)
        };
        let mut restarts = 0usize;
        let mut first_opt = initial;

        loop {
            let mut full = match first_opt.take() {
                Some(doc) => doc,
                None => page(None).await?,
            };
            if !full.text_truncated {
                return Ok(full);
            }

            let expected_revision = full.revision;
            let mut stitched = full.text.clone();
            let mut next_offset = full.next_text_offset;
            let mut restarted = false;

            while let Some(offset) = next_offset {
                let page = page(Some(offset)).await?;
                // An earlier version stays as it is.
                if version.is_none() && page.revision != expected_revision {
                    restarts += 1;
                    if restarts > MAX_VERSION_RESTARTS {
                        return Err(ApiClientError::version_conflict(
                            "Document changed repeatedly while loading full content.",
                        ));
                    }
                    restarted = true;
                    break;
                }
                stitched.push_str(&page.text);
                if !page.text_truncated {
                    full = page;
                    break;
                }
                let Some(next) = page.next_text_offset else {
                    return Err(ApiClientError::local(
                        "Truncated document missing next_text_offset.",
                    ));
                };
                if next <= offset {
                    return Err(ApiClientError::local(
                        "Document text pagination failed to advance.",
                    ));
                }
                next_offset = Some(next);
                full = page;
            }

            if restarted {
                continue;
            }

            full.text = stitched;
            full.text_truncated = false;
            full.next_text_offset = None;
            return Ok(full);
        }
    }

    pub fn create_document(
        &self,
        req: &CreateDocumentRequest,
    ) -> ApiCall<ContentDocumentMutationResponse> {
        self.call(ApiRequest::send(endpoints::CREATE_DOCUMENT, (), req))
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
    ) -> ApiCall<DeletedResponse> {
        self.call(ApiRequest::send(endpoints::UNLINK_RECORD, id, req))
    }
}
