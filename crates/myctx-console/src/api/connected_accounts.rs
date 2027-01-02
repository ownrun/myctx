use myctx_console_api::connected_accounts::{
    AccountAccessRequest, AssistantAccountRequest, ConnectedAccountEnvelope,
    ConnectedAccountPayload, ConnectedAccountTestResponse, ConnectedAccountToggleResponse,
    ConnectedAccountsListEnvelope, DraftEnvelope, EmailFeedResponse, ImportEmailOutcomeView,
    ItemImportPayload, ItemPreviewPayload, ItemPreviewView, ItemSearchPayload, ItemsPayload,
    ItemsStatusResponse, PasswordAnswerView, PasswordListResponse, PasswordRequestView,
    SyncResponse,
};
use myctx_console_api::endpoint::EmptyJson;
use myctx_console_api::{DeletedResponse, endpoints};
use myctx_types::{AccountAccess, AgentId, ConnectedAccountUuid};

use crate::api::error::Effect;
use crate::api::request::{ApiRequest, RouteGroup};
use crate::api::{ApiCall, ConsoleApi};

impl ConsoleApi {
    pub fn consume_connected_account_draft(&self, token: &str) -> ApiCall<DraftEnvelope> {
        self.call(
            ApiRequest::get(
                endpoints::TAKE_CONNECTED_ACCOUNT_DRAFT,
                token.to_string(),
                &(),
            )
            .effect(Effect::Mutation),
        )
    }

    pub fn list_connected_accounts(&self) -> ApiCall<ConnectedAccountsListEnvelope> {
        self.call(ApiRequest::get(endpoints::LIST_CONNECTED_ACCOUNTS, (), &()))
    }

    pub fn create_connected_account(
        &self,
        payload: &ConnectedAccountPayload,
    ) -> ApiCall<ConnectedAccountEnvelope> {
        self.call(ApiRequest::send(
            endpoints::CREATE_CONNECTED_ACCOUNT,
            (),
            payload,
        ))
    }

    pub fn update_connected_account(
        &self,
        connected_account_id: ConnectedAccountUuid,
        payload: &ConnectedAccountPayload,
    ) -> ApiCall<ConnectedAccountEnvelope> {
        self.call(ApiRequest::send(
            endpoints::UPDATE_CONNECTED_ACCOUNT,
            connected_account_id,
            payload,
        ))
    }

    pub fn delete_connected_account(
        &self,
        connected_account_id: ConnectedAccountUuid,
    ) -> ApiCall<DeletedResponse> {
        self.call(ApiRequest::send(
            endpoints::DELETE_CONNECTED_ACCOUNT,
            connected_account_id,
            &EmptyJson {},
        ))
    }

    pub fn toggle_connected_account(
        &self,
        connected_account_id: ConnectedAccountUuid,
    ) -> ApiCall<ConnectedAccountToggleResponse> {
        self.call(ApiRequest::send(
            endpoints::TOGGLE_CONNECTED_ACCOUNT,
            connected_account_id,
            &EmptyJson {},
        ))
    }

    pub fn set_account_access(
        &self,
        connected_account_id: ConnectedAccountUuid,
        access: AccountAccess,
    ) -> ApiCall<ConnectedAccountEnvelope> {
        self.call(ApiRequest::send(
            endpoints::SET_ACCOUNT_ACCESS,
            connected_account_id,
            &AccountAccessRequest { access },
        ))
    }

    pub(crate) fn explain_account_changes(
        &self,
        connected_account_id: ConnectedAccountUuid,
    ) -> ApiCall<ConnectedAccountEnvelope> {
        self.call(ApiRequest::send(
            endpoints::EXPLAIN_ACCOUNT_CHANGES,
            connected_account_id,
            &EmptyJson {},
        ))
    }

    /// Without `access` the setting of the account counts for this assistant again.
    pub fn set_assistant_account(
        &self,
        connected_account_id: ConnectedAccountUuid,
        assistant: AgentId,
        access: Option<AccountAccess>,
    ) -> ApiCall<ConnectedAccountEnvelope> {
        self.call(ApiRequest::send(
            endpoints::SET_ASSISTANT_ACCOUNT,
            (connected_account_id, assistant),
            &AssistantAccountRequest { access },
        ))
    }

    pub fn test_connected_account(
        &self,
        connected_account_id: ConnectedAccountUuid,
    ) -> ApiCall<ConnectedAccountTestResponse> {
        self.call(
            ApiRequest::send(
                endpoints::TEST_CONNECTED_ACCOUNT,
                connected_account_id,
                &EmptyJson {},
            )
            .route_group(RouteGroup::Slow)
            .effect(Effect::Read),
        )
    }

    pub fn sync_connected_account(
        &self,
        connected_account_id: ConnectedAccountUuid,
    ) -> ApiCall<SyncResponse> {
        self.call(
            ApiRequest::send(
                endpoints::SYNC_CONNECTED_ACCOUNT,
                connected_account_id,
                &EmptyJson {},
            )
            .route_group(RouteGroup::Slow),
        )
    }

    pub fn password_list(
        &self,
        connected_account_id: ConnectedAccountUuid,
    ) -> ApiCall<PasswordListResponse> {
        self.call(ApiRequest::get(
            endpoints::GET_PASSWORD_LIST,
            connected_account_id,
            &(),
        ))
    }

    pub fn request_password_list(
        &self,
        connected_account_id: ConnectedAccountUuid,
    ) -> ApiCall<PasswordRequestView> {
        self.call(
            ApiRequest::send(
                endpoints::REQUEST_PASSWORD_LIST,
                connected_account_id,
                &EmptyJson {},
            )
            .route_group(RouteGroup::Slow),
        )
    }

    pub fn check_password_request(
        &self,
        connected_account_id: ConnectedAccountUuid,
    ) -> ApiCall<PasswordAnswerView> {
        self.call(
            ApiRequest::send(
                endpoints::CHECK_PASSWORD_REQUEST,
                connected_account_id,
                &EmptyJson {},
            )
            .route_group(RouteGroup::Slow),
        )
    }

    pub fn search_account_items(&self, req: &ItemSearchPayload) -> ApiCall<EmailFeedResponse> {
        self.call(
            ApiRequest::send(endpoints::SEARCH_CONNECTED_ACCOUNT_ITEMS, (), req)
                .route_group(RouteGroup::Slow)
                .effect(Effect::Read),
        )
    }

    pub fn preview_connected_account_item(
        &self,
        req: &ItemPreviewPayload,
    ) -> ApiCall<ItemPreviewView> {
        self.call(
            ApiRequest::send(endpoints::PREVIEW_CONNECTED_ACCOUNT_ITEM, (), req)
                .route_group(RouteGroup::Slow)
                .effect(Effect::Read),
        )
    }

    pub fn import_account_items(&self, req: &ItemImportPayload) -> ApiCall<ImportEmailOutcomeView> {
        self.call(
            ApiRequest::send(endpoints::IMPORT_CONNECTED_ACCOUNT_ITEMS, (), req)
                .route_group(RouteGroup::Slow),
        )
    }

    pub fn dismiss_connected_account_items(
        &self,
        req: &ItemsPayload,
    ) -> ApiCall<ItemsStatusResponse> {
        self.call(
            ApiRequest::send(endpoints::DISMISS_CONNECTED_ACCOUNT_ITEMS, (), req)
                .route_group(RouteGroup::Slow),
        )
    }

    pub fn undismiss_connected_account_items(
        &self,
        req: &ItemsPayload,
    ) -> ApiCall<ItemsStatusResponse> {
        self.call(
            ApiRequest::send(endpoints::UNDISMISS_CONNECTED_ACCOUNT_ITEMS, (), req)
                .route_group(RouteGroup::Slow),
        )
    }
}
