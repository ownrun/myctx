use myctx_console_api::endpoint::EmptyJson;
use myctx_console_api::plugins::{
    DraftEnvelope, EmailFeedResponse, ImportEmailOutcomeView, ItemImportPayload,
    ItemPreviewPayload, ItemPreviewView, ItemSearchPayload, ItemsPayload, ItemsStatusResponse,
    PasswordAnswerView, PasswordListResponse, PasswordRequestView, PluginEnvelope, PluginPayload,
    PluginTestResponse, PluginToggleResponse, SyncResponse,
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

    pub fn password_list(&self, plugin_id: PluginUuid) -> ApiCall<PasswordListResponse> {
        self.call(ApiRequest::get(
            endpoints::GET_PASSWORD_LIST,
            plugin_id,
            &(),
        ))
    }

    pub fn request_password_list(&self, plugin_id: PluginUuid) -> ApiCall<PasswordRequestView> {
        self.call(
            ApiRequest::send(endpoints::REQUEST_PASSWORD_LIST, plugin_id, &EmptyJson {})
                .route_group(RouteGroup::Slow),
        )
    }

    pub fn check_password_request(&self, plugin_id: PluginUuid) -> ApiCall<PasswordAnswerView> {
        self.call(
            ApiRequest::send(endpoints::CHECK_PASSWORD_REQUEST, plugin_id, &EmptyJson {})
                .route_group(RouteGroup::Slow),
        )
    }

    pub fn search_plugin_items(&self, req: &ItemSearchPayload) -> ApiCall<EmailFeedResponse> {
        self.call(
            ApiRequest::send(endpoints::SEARCH_PLUGIN_ITEMS, (), req)
                .route_group(RouteGroup::Slow)
                .effect(Effect::Read),
        )
    }

    pub fn preview_plugin_item(&self, req: &ItemPreviewPayload) -> ApiCall<ItemPreviewView> {
        self.call(
            ApiRequest::send(endpoints::PREVIEW_PLUGIN_ITEM, (), req)
                .route_group(RouteGroup::Slow)
                .effect(Effect::Read),
        )
    }

    pub fn import_plugin_items(&self, req: &ItemImportPayload) -> ApiCall<ImportEmailOutcomeView> {
        self.call(
            ApiRequest::send(endpoints::IMPORT_PLUGIN_ITEMS, (), req).route_group(RouteGroup::Slow),
        )
    }

    pub fn dismiss_plugin_items(&self, req: &ItemsPayload) -> ApiCall<ItemsStatusResponse> {
        self.call(
            ApiRequest::send(endpoints::DISMISS_PLUGIN_ITEMS, (), req)
                .route_group(RouteGroup::Slow),
        )
    }

    pub fn undismiss_plugin_items(&self, req: &ItemsPayload) -> ApiCall<ItemsStatusResponse> {
        self.call(
            ApiRequest::send(endpoints::UNDISMISS_PLUGIN_ITEMS, (), req)
                .route_group(RouteGroup::Slow),
        )
    }
}
