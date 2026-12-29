use myctx_console_api::endpoint::EmptyJson;
use myctx_console_api::plugins::{
    DraftEnvelope, EmailFeedPayload, EmailFeedResponse, EmailImportPayload, EmailPreviewPayload,
    EmailThreadImportPayload, EmailTriagePayload, EmailTriageResponse, GetEmailOutcomeView,
    ImportEmailOutcomeView, PaperlessImportPayload, PaperlessPreviewOutcomeView,
    PaperlessPreviewPayload, PaperlessTriagePayload, PaperlessTriageResponse, PluginEnvelope,
    PluginPayload, PluginTestResponse, PluginToggleResponse, SyncResponse,
};
use myctx_console_api::{DeletedResponse, endpoints};
use myctx_types::PluginUuid;

use super::error::Effect;
use super::request::{ApiRequest, RouteGroup};
use super::{ApiCall, ConsoleApi};

impl ConsoleApi {
    pub fn consume_plugin_draft(&self, token: &str) -> ApiCall<DraftEnvelope> {
        self.call(
            ApiRequest::get(endpoints::TAKE_PLUGIN_DRAFT, token.to_string(), &())
                .effect(Effect::Mutation),
        )
    }

    pub fn create_plugin(&self, payload: &PluginPayload) -> ApiCall<PluginEnvelope> {
        self.call(ApiRequest::send(endpoints::CREATE_PLUGIN, (), payload))
    }

    pub fn update_plugin(
        &self,
        plugin_id: PluginUuid,
        payload: &PluginPayload,
    ) -> ApiCall<PluginEnvelope> {
        self.call(ApiRequest::send(
            endpoints::UPDATE_PLUGIN,
            plugin_id,
            payload,
        ))
    }

    pub fn delete_plugin(&self, plugin_id: PluginUuid) -> ApiCall<DeletedResponse> {
        self.call(ApiRequest::send(
            endpoints::DELETE_PLUGIN,
            plugin_id,
            &EmptyJson {},
        ))
    }

    pub fn toggle_plugin(&self, plugin_id: PluginUuid) -> ApiCall<PluginToggleResponse> {
        self.call(ApiRequest::send(
            endpoints::TOGGLE_PLUGIN,
            plugin_id,
            &EmptyJson {},
        ))
    }

    pub fn test_plugin(&self, plugin_id: PluginUuid) -> ApiCall<PluginTestResponse> {
        self.call(
            ApiRequest::send(endpoints::TEST_PLUGIN, plugin_id, &EmptyJson {})
                .route_group(RouteGroup::Slow)
                .effect(Effect::Read),
        )
    }

    pub fn sync_plugin(&self, plugin_id: PluginUuid) -> ApiCall<SyncResponse> {
        self.call(
            ApiRequest::send(endpoints::SYNC_PLUGIN, plugin_id, &EmptyJson {})
                .route_group(RouteGroup::Slow),
        )
    }

    pub fn plugins_feed(&self, req: &EmailFeedPayload) -> ApiCall<EmailFeedResponse> {
        self.call(
            ApiRequest::send(endpoints::BROWSE_EMAILS, (), req)
                .route_group(RouteGroup::Slow)
                .effect(Effect::Read),
        )
    }

    pub fn preview_plugin_email(
        &self,
        plugin_id: PluginUuid,
        req: &EmailPreviewPayload,
    ) -> ApiCall<GetEmailOutcomeView> {
        self.call(
            ApiRequest::send(endpoints::PREVIEW_EMAIL, plugin_id, req)
                .route_group(RouteGroup::Slow)
                .effect(Effect::Read),
        )
    }

    pub fn import_plugin_email(
        &self,
        plugin_id: PluginUuid,
        req: &EmailImportPayload,
    ) -> ApiCall<ImportEmailOutcomeView> {
        self.call(
            ApiRequest::send(endpoints::IMPORT_EMAIL, plugin_id, req).route_group(RouteGroup::Slow),
        )
    }

    pub fn import_plugin_email_thread(
        &self,
        plugin_id: PluginUuid,
        req: &EmailThreadImportPayload,
    ) -> ApiCall<ImportEmailOutcomeView> {
        self.call(
            ApiRequest::send(endpoints::IMPORT_EMAIL_THREAD, plugin_id, req)
                .route_group(RouteGroup::Slow),
        )
    }

    pub fn dismiss_plugin_email(
        &self,
        plugin_id: PluginUuid,
        req: &EmailTriagePayload,
    ) -> ApiCall<EmailTriageResponse> {
        self.call(ApiRequest::send(endpoints::DISMISS_EMAIL, plugin_id, req))
    }

    pub fn undismiss_plugin_email(
        &self,
        plugin_id: PluginUuid,
        req: &EmailTriagePayload,
    ) -> ApiCall<EmailTriageResponse> {
        self.call(ApiRequest::send(endpoints::UNDISMISS_EMAIL, plugin_id, req))
    }

    pub fn preview_paperless(
        &self,
        plugin_id: PluginUuid,
        req: &PaperlessPreviewPayload,
    ) -> ApiCall<PaperlessPreviewOutcomeView> {
        self.call(
            ApiRequest::send(endpoints::PREVIEW_PAPERLESS, plugin_id, req)
                .route_group(RouteGroup::Slow)
                .effect(Effect::Read),
        )
    }

    pub fn import_paperless(
        &self,
        plugin_id: PluginUuid,
        req: &PaperlessImportPayload,
    ) -> ApiCall<ImportEmailOutcomeView> {
        self.call(
            ApiRequest::send(endpoints::IMPORT_PAPERLESS, plugin_id, req)
                .route_group(RouteGroup::Slow),
        )
    }

    pub fn dismiss_paperless(
        &self,
        plugin_id: PluginUuid,
        req: &PaperlessTriagePayload,
    ) -> ApiCall<PaperlessTriageResponse> {
        self.call(ApiRequest::send(
            endpoints::DISMISS_PAPERLESS,
            plugin_id,
            req,
        ))
    }

    pub fn undismiss_paperless(
        &self,
        plugin_id: PluginUuid,
        req: &PaperlessTriagePayload,
    ) -> ApiCall<PaperlessTriageResponse> {
        self.call(ApiRequest::send(
            endpoints::UNDISMISS_PAPERLESS,
            plugin_id,
            req,
        ))
    }
}
