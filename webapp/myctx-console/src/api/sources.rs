use myctx_console_api::endpoint::EmptyJson;
use myctx_console_api::sources::{
    DraftEnvelope, EmailFeedPayload, EmailFeedResponse, EmailImportPayload, EmailPreviewPayload,
    EmailThreadImportPayload, EmailTriagePayload, EmailTriageResponse, GetEmailOutcomeView,
    ImportEmailOutcomeView, PaperlessImportPayload, PaperlessPreviewOutcomeView,
    PaperlessPreviewPayload, PaperlessTriagePayload, PaperlessTriageResponse, SourceEnvelope,
    SourcePayload, SourceTestResponse, SourceToggleResponse, SyncResponse,
};
use myctx_console_api::{DeletedResponse, endpoints};
use myctx_types::SourceUuid;

use super::error::Effect;
use super::request::{ApiRequest, RouteGroup};
use super::{ApiCall, ConsoleApi};

impl ConsoleApi {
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
