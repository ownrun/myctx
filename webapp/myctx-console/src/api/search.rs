use myctx_console_api::endpoints;
use myctx_console_api::search::{
    ContentDocumentRelationsResponse, ContentOverviewResponse, OverviewQuery, PrefixesQuery,
    PrefixesResponse, RecordsQuery, RecordsResponse,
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

    /// Documents and files, with `query` by their words and meaning.
    pub fn records(&self, query: &RecordsQuery) -> ApiCall<RecordsResponse> {
        self.call(ApiRequest::get(endpoints::LIST_RECORDS, (), query))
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

    pub fn document_relations(&self, id: RecordUuid) -> ApiCall<ContentDocumentRelationsResponse> {
        self.call(ApiRequest::get(endpoints::LIST_RELATIONS, id, &()))
    }
}
