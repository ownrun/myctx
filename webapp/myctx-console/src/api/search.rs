use myctx_console_api::endpoints;
use myctx_console_api::search::{
    ContentDocumentRelationsResponse, ContentDocumentsResponse, ContentOverviewResponse,
    DocumentsQuery, FilesQuery, FilesResponse, OverviewQuery, PrefixesQuery, PrefixesResponse,
    SharedRecordsQuery, SharedRecordsResponse,
};
use myctx_types::{RecordUuid, SpaceName};

use super::request::ApiRequest;
use super::{ApiCall, ConsoleApi};

impl ConsoleApi {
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

    pub fn document_relations(&self, id: RecordUuid) -> ApiCall<ContentDocumentRelationsResponse> {
        self.call(ApiRequest::get(endpoints::LIST_RELATIONS, id, &()))
    }

    pub fn files(&self, query: &FilesQuery) -> ApiCall<FilesResponse> {
        self.call(ApiRequest::get(endpoints::LIST_FILES, (), query))
    }
}
