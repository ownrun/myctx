use myctx_console_api::auth::{
    AuthInfoResponse, AuthProvidersResponse, LinkIdentityPayload, LinkIdentityResponse,
    LogoutAllResponse, LogoutResponse, MeResponse,
};
use myctx_console_api::endpoint::EmptyJson;
use myctx_console_api::{OkResponse, endpoints};
use myctx_types::{OidcProviderId, SessionUuid};

use super::request::ApiRequest;
use super::{ApiCall, ConsoleApi};

impl ConsoleApi {
    pub fn me(&self) -> ApiCall<MeResponse> {
        self.call(ApiRequest::get(endpoints::GET_ME, (), &()))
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
}
