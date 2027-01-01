use std::time::Duration;

use myctx_console_api::QueryValues;
use myctx_console_api::endpoint::{Address, Endpoint, Method, NoBody, PathValues, RawBytes};
use myctx_console_api::transfers::{NewFileDetails, UploadedFileView};
use myctx_types::RecordUuid;
use serde::Serialize;
use serde::de::DeserializeOwned;
use web_sys::Blob;

use crate::api::error::{ApiClientError, Effect, parse_and_validate_uploaded_file_for_effect};

/// Server route timeout groups (mirroring `crates/myctx-web-server/src/`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteGroup {
    /// Standard console API routes (server timeout in `crates/myctx-web-server/src/console.rs`).
    Api,
    /// Slow connected account routes (server timeout in `crates/myctx-web-server/src/connected_accounts.rs`).
    Slow,
    /// File transfers and multipart uploads (configurable server `file_request_timeout`).
    File,
}

/// Client-level default HTTP deadlines by route group and effect.
///
/// Defaults intentionally sit slightly above the server-side timeouts so the server's
/// structured `408` normally arrives first and post-timeout reconciliation GETs do not
/// race active server writes. `file` defaults to `None` because `file_request_timeout`
/// is deployment-configurable on the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeoutPolicy {
    pub api_read: Option<Duration>,
    pub api_mutation: Option<Duration>,
    pub slow: Option<Duration>,
    pub file: Option<Duration>,
}

impl Default for TimeoutPolicy {
    fn default() -> Self {
        Self {
            api_read: Some(Duration::from_secs(35)),
            api_mutation: Some(Duration::from_secs(40)),
            slow: Some(Duration::from_secs(130)),
            file: None,
        }
    }
}

impl TimeoutPolicy {
    pub fn resolve(&self, group: RouteGroup, effect: Effect) -> Option<Duration> {
        match group {
            RouteGroup::Api => match effect {
                Effect::Read => self.api_read,
                Effect::Mutation => self.api_mutation,
            },
            RouteGroup::Slow => self.slow,
            RouteGroup::File => self.file,
        }
    }
}

pub(crate) enum RequestBody {
    None,
    Json(serde_json::Result<String>),
    Blob(Blob),
    MultipartForm {
        file: web_sys::File,
        filename: Option<String>,
        description: Option<String>,
        details: Option<serde_json::Result<String>>,
    },
}

impl RequestBody {
    pub fn multipart_file(
        file: &web_sys::File,
        filename: Option<&str>,
        description: Option<&str>,
        details: Option<&NewFileDetails>,
    ) -> Self {
        let given = |text: Option<&str>| {
            text.map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        Self::MultipartForm {
            file: file.clone(),
            filename: given(filename),
            description: given(description),
            details: details.map(serde_json::to_string),
        }
    }
}

pub(crate) enum ResponseDecoder<T> {
    Json(fn(Effect, u16, &str, Option<String>) -> Result<T, ApiClientError>),
    UploadedFile {
        allowed_statuses: &'static [u16],
        expected_document_id: Option<RecordUuid>,
        map: fn(UploadedFileView) -> T,
    },
    Empty(fn() -> T),
}

impl<T> ResponseDecoder<T> {
    pub(crate) fn decode(
        self,
        effect: Effect,
        status: u16,
        body: &str,
        retry_after: Option<String>,
    ) -> Result<T, ApiClientError> {
        match self {
            Self::Json(decode_fn) => decode_fn(effect, status, body, retry_after),
            Self::UploadedFile {
                allowed_statuses,
                expected_document_id,
                map,
            } => parse_and_validate_uploaded_file_for_effect(
                effect,
                status,
                body,
                allowed_statuses,
                expected_document_id,
                retry_after,
            )
            .map(map),
            Self::Empty(make) => Ok(make()),
        }
    }
}

fn decode_json_response<T: DeserializeOwned>(
    effect: Effect,
    status: u16,
    body: &str,
    retry_after: Option<String>,
) -> Result<T, ApiClientError> {
    serde_json::from_str::<T>(body).map_err(|err| {
        ApiClientError::decode(
            effect,
            status,
            retry_after,
            format!("Invalid JSON response ({status}): {err}"),
        )
    })
}

/// Typed, pure HTTP request specification decoupled from browser execution.
///
/// Built from an endpoint of [`myctx_console_api::endpoints`], so its address and types always fit. Can be
/// inspected in host unit tests, then executed via `ConsoleApi::call(req)`.
pub struct ApiRequest<T> {
    pub(crate) method: Method,
    pub(crate) path: String,
    pub(crate) body: RequestBody,
    pub(crate) effect: Effect,
    pub(crate) route_group: RouteGroup,
    pub(crate) decoder: ResponseDecoder<T>,
}

impl<T: DeserializeOwned> ApiRequest<T> {
    pub fn get<P: PathValues, Q: QueryValues>(
        endpoint: Endpoint<P, Q, NoBody, T>,
        path: P,
        query: &Q,
    ) -> Self {
        let url = endpoint.url(&path, query);
        Self::json_answer(endpoint.address(), url, RequestBody::None)
    }

    pub fn send<P: PathValues, B: Serialize>(
        endpoint: Endpoint<P, (), B, T>,
        path: P,
        body: &B,
    ) -> Self {
        let url = endpoint.url(&path, &());
        let body = RequestBody::Json(serde_json::to_string(body));
        Self::json_answer(endpoint.address(), url, body)
    }

    /// Send the contents of a file.
    pub fn send_bytes<P: PathValues, Q: QueryValues>(
        endpoint: Endpoint<P, Q, RawBytes, T>,
        path: P,
        query: &Q,
        body: RequestBody,
    ) -> Self {
        let url = endpoint.url(&path, query);
        Self::json_answer(endpoint.address(), url, body).route_group(RouteGroup::File)
    }

    fn json_answer(address: Address, path: String, body: RequestBody) -> Self {
        Self::new(
            address,
            path,
            body,
            ResponseDecoder::Json(decode_json_response::<T>),
        )
    }
}

impl ApiRequest<()> {
    /// Neither the request nor the answer has a body.
    pub fn send_nothing<P: PathValues>(endpoint: Endpoint<P, (), NoBody, ()>, path: P) -> Self {
        let url = endpoint.url(&path, &());
        Self::new(
            endpoint.address(),
            url,
            RequestBody::None,
            ResponseDecoder::Empty(|| ()),
        )
    }
}

impl ApiRequest<UploadedFileView> {
    pub fn expect_uploaded_file(
        mut self,
        allowed_statuses: &'static [u16],
        expected_document_id: Option<RecordUuid>,
    ) -> Self {
        self.decoder = ResponseDecoder::UploadedFile {
            allowed_statuses,
            expected_document_id,
            map: |v| v,
        };
        self
    }
}

impl<T> ApiRequest<T> {
    fn new(address: Address, path: String, body: RequestBody, decoder: ResponseDecoder<T>) -> Self {
        let effect = match address.method {
            Method::Get => Effect::Read,
            Method::Post | Method::Put | Method::Patch | Method::Delete => Effect::Mutation,
        };
        Self {
            method: address.method,
            path,
            body,
            effect,
            route_group: RouteGroup::Api,
            decoder,
        }
    }

    pub fn route_group(mut self, group: RouteGroup) -> Self {
        self.route_group = group;
        self
    }

    pub fn effect(mut self, effect: Effect) -> Self {
        self.effect = effect;
        self
    }

    #[cfg(test)]
    pub fn method(&self) -> Method {
        self.method
    }

    #[cfg(test)]
    pub fn path(&self) -> &str {
        &self.path
    }

    #[cfg(test)]
    pub fn effect_kind(&self) -> Effect {
        self.effect
    }

    #[cfg(test)]
    pub fn group(&self) -> RouteGroup {
        self.route_group
    }

    pub fn requires_csrf(&self) -> bool {
        !matches!(self.method, Method::Get)
    }

    #[cfg(test)]
    pub(crate) fn json_body(&self) -> Option<Result<&str, &serde_json::Error>> {
        match &self.body {
            RequestBody::Json(body) => Some(body.as_deref()),
            RequestBody::None | RequestBody::Blob(_) | RequestBody::MultipartForm { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use myctx_console_api::access::{CirclesListQuery, UpdateCircleRequest};
    use myctx_console_api::endpoint::EmptyJson;
    use myctx_console_api::endpoints;
    use myctx_types::{CircleName, ShortDescription, UploadUuid};

    use super::*;

    #[test]
    fn timeout_policy_resolves_by_route_and_effect() {
        let policy = TimeoutPolicy::default();
        assert_eq!(
            policy.resolve(RouteGroup::Api, Effect::Read),
            Some(Duration::from_secs(35))
        );
        assert_eq!(
            policy.resolve(RouteGroup::Api, Effect::Mutation),
            Some(Duration::from_secs(40))
        );
        assert_eq!(
            policy.resolve(RouteGroup::Slow, Effect::Mutation),
            Some(Duration::from_secs(130))
        );
        assert_eq!(policy.resolve(RouteGroup::File, Effect::Mutation), None);
    }

    #[test]
    fn api_request_builder_exposes_pure_inspectable_contract() -> anyhow::Result<()> {
        let get_req = ApiRequest::get(endpoints::LIST_CIRCLES, (), &CirclesListQuery::default());
        assert_eq!(get_req.method(), Method::Get);
        assert_eq!(get_req.path(), "/api/circles");
        assert_eq!(get_req.effect_kind(), Effect::Read);
        assert_eq!(get_req.group(), RouteGroup::Api);
        assert!(!get_req.requires_csrf());
        assert!(get_req.json_body().is_none());

        let desc = ShortDescription::try_new("Home")?;
        let put_req = ApiRequest::send(
            endpoints::UPDATE_CIRCLE,
            CircleName::try_new("family")?,
            &UpdateCircleRequest {
                description: Some(desc),
                joint_ownership: None,
                seen: None,
                reason: None,
            },
        )
        .route_group(RouteGroup::Slow);
        assert_eq!(put_req.path(), "/api/circles/family");
        assert_eq!(put_req.method(), Method::Put);
        assert_eq!(put_req.effect_kind(), Effect::Mutation);
        assert_eq!(put_req.group(), RouteGroup::Slow);
        assert!(put_req.requires_csrf());
        assert!(matches!(
            put_req.json_body(),
            Some(Ok(
                r#"{"description":"Home","joint_ownership":null,"seen":null,"reason":null}"#
            ))
        ));

        let empty = ApiRequest::send(endpoints::LOG_OUT, (), &EmptyJson {});
        assert!(matches!(empty.json_body(), Some(Ok("{}"))));

        let del = ApiRequest::send_nothing(endpoints::ABORT_UPLOAD, UploadUuid::now_v7());
        assert_eq!(del.method(), Method::Delete);
        assert!(del.requires_csrf());
        assert!(del.json_body().is_none());
        Ok(())
    }
}
