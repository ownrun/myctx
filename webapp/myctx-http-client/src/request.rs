use std::time::Duration;

use myctx_wire::content::UploadedFileView;
use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;
use web_sys::Blob;

use crate::error::{ApiClientError, Effect, parse_and_validate_uploaded_file_for_effect};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

/// Server route timeout groups (mirroring `server/myctx-http/src/routes/`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteGroup {
    /// Standard console API routes (server timeout in `server/myctx-http/src/routes/mod.rs`).
    Api,
    /// Slow external-source routes (server timeout in `server/myctx-http/src/routes/sources.rs`).
    Slow,
    /// File transfers and multipart uploads (configurable server `file_request_timeout_secs`).
    File,
}

/// Per-request timeout override.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Timeout {
    /// Inherit the client's `TimeoutPolicy` for this request's `(RouteGroup, Effect)`.
    #[default]
    Default,
    /// Enforce this exact total client deadline (headers + response body).
    After(Duration),
    /// Disable the client deadline for this request (caller `AbortSignal` still applies).
    Never,
}

impl From<Duration> for Timeout {
    fn from(duration: Duration) -> Self {
        Self::After(duration)
    }
}

impl From<Option<Duration>> for Timeout {
    fn from(duration: Option<Duration>) -> Self {
        match duration {
            Some(d) => Self::After(d),
            None => Self::Never,
        }
    }
}

/// Client-level default HTTP deadlines by route group and effect.
///
/// Defaults intentionally sit slightly above the server-side timeouts so the server's
/// structured `408` normally arrives first and post-timeout reconciliation GETs do not
/// race active server writes. `file` defaults to `None` because `file_request_timeout_secs`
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
    pub fn api_read(mut self, timeout: Option<Duration>) -> Self {
        self.api_read = timeout;
        self
    }

    pub fn api_mutation(mut self, timeout: Option<Duration>) -> Self {
        self.api_mutation = timeout;
        self
    }

    pub fn slow(mut self, timeout: Option<Duration>) -> Self {
        self.slow = timeout;
        self
    }

    pub fn file(mut self, timeout: Option<Duration>) -> Self {
        self.file = timeout;
        self
    }

    pub fn resolve(
        &self,
        group: RouteGroup,
        effect: Effect,
        override_timeout: Timeout,
    ) -> Option<Duration> {
        match override_timeout {
            Timeout::After(duration) => Some(duration),
            Timeout::Never => None,
            Timeout::Default => match group {
                RouteGroup::Api => match effect {
                    Effect::Read => self.api_read,
                    Effect::Mutation => self.api_mutation,
                },
                RouteGroup::Slow => self.slow,
                RouteGroup::File => self.file,
            },
        }
    }
}

pub(crate) enum RequestBody {
    None,
    EmptyJson,
    Json(serde_json::Result<String>),
    Blob(Blob),
    MultipartForm {
        file: web_sys::File,
        filename: Option<String>,
        description: Option<String>,
    },
}

pub(crate) enum ResponseDecoder<T> {
    Json(fn(Effect, u16, &str, Option<String>) -> Result<T, ApiClientError>),
    UploadedFile {
        allowed_statuses: &'static [u16],
        expected_document_id: Option<Uuid>,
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
/// Constructible and inspectable in pure Rust layers and host unit tests, then executed
/// via `ConsoleApi::call(req)`.
pub struct ApiRequest<T> {
    pub(crate) method: HttpMethod,
    pub(crate) path: String,
    pub(crate) body: RequestBody,
    pub(crate) effect: Effect,
    pub(crate) route_group: RouteGroup,
    pub(crate) decoder: ResponseDecoder<T>,
}

impl<T: DeserializeOwned> ApiRequest<T> {
    pub fn get(path: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Get,
            path: path.into(),
            body: RequestBody::None,
            effect: Effect::Read,
            route_group: RouteGroup::Api,
            decoder: ResponseDecoder::Json(decode_json_response::<T>),
        }
    }

    pub fn post(path: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Post,
            path: path.into(),
            body: RequestBody::EmptyJson,
            effect: Effect::Mutation,
            route_group: RouteGroup::Api,
            decoder: ResponseDecoder::Json(decode_json_response::<T>),
        }
    }

    pub fn put(path: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Put,
            path: path.into(),
            body: RequestBody::EmptyJson,
            effect: Effect::Mutation,
            route_group: RouteGroup::Api,
            decoder: ResponseDecoder::Json(decode_json_response::<T>),
        }
    }

    pub fn patch(path: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Patch,
            path: path.into(),
            body: RequestBody::EmptyJson,
            effect: Effect::Mutation,
            route_group: RouteGroup::Api,
            decoder: ResponseDecoder::Json(decode_json_response::<T>),
        }
    }

    pub fn delete(path: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Delete,
            path: path.into(),
            body: RequestBody::EmptyJson,
            effect: Effect::Mutation,
            route_group: RouteGroup::Api,
            decoder: ResponseDecoder::Json(decode_json_response::<T>),
        }
    }
}

impl ApiRequest<()> {
    pub fn delete_empty(path: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Delete,
            path: path.into(),
            body: RequestBody::None,
            effect: Effect::Mutation,
            route_group: RouteGroup::Api,
            decoder: ResponseDecoder::Empty(|| ()),
        }
    }
}

impl ApiRequest<UploadedFileView> {
    pub fn expect_uploaded_file(
        mut self,
        allowed_statuses: &'static [u16],
        expected_document_id: Option<Uuid>,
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
    pub fn json<B: Serialize>(mut self, payload: &B) -> Self {
        self.body = RequestBody::Json(serde_json::to_string(payload));
        self
    }

    pub fn blob(mut self, blob: &Blob) -> Self {
        self.body = RequestBody::Blob(blob.clone());
        self
    }

    pub fn multipart_file(
        mut self,
        file: &web_sys::File,
        filename: Option<&str>,
        description: Option<&str>,
    ) -> Self {
        self.body = RequestBody::MultipartForm {
            file: file.clone(),
            filename: filename
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            description: description
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        };
        self
    }

    pub fn route_group(mut self, group: RouteGroup) -> Self {
        self.route_group = group;
        self
    }

    pub fn effect(mut self, effect: Effect) -> Self {
        self.effect = effect;
        self
    }

    pub fn method(&self) -> HttpMethod {
        self.method
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn effect_kind(&self) -> Effect {
        self.effect
    }

    pub fn group(&self) -> RouteGroup {
        self.route_group
    }

    pub fn requires_csrf(&self) -> bool {
        !matches!(self.method, HttpMethod::Get)
    }

    #[cfg(test)]
    pub(crate) fn json_body(&self) -> Option<Result<&str, &serde_json::Error>> {
        match &self.body {
            RequestBody::Json(body) => Some(body.as_deref()),
            RequestBody::EmptyJson => Some(Ok("{}")),
            RequestBody::None | RequestBody::Blob(_) | RequestBody::MultipartForm { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use myctx_types::ShortDescription;
    use myctx_wire::circles::{CircleEnvelope, UpdateCircleRequest};

    use super::*;

    #[test]
    fn timeout_policy_resolves_defaults_and_overrides() {
        let policy = TimeoutPolicy::default();
        assert_eq!(
            policy.resolve(RouteGroup::Api, Effect::Read, Timeout::Default),
            Some(Duration::from_secs(35))
        );
        assert_eq!(
            policy.resolve(RouteGroup::Api, Effect::Mutation, Timeout::Default),
            Some(Duration::from_secs(40))
        );
        assert_eq!(
            policy.resolve(RouteGroup::Slow, Effect::Mutation, Timeout::Default),
            Some(Duration::from_secs(130))
        );
        assert_eq!(
            policy.resolve(RouteGroup::File, Effect::Mutation, Timeout::Default),
            None
        );

        // Explicit per-request override wins over policy (including File group).
        assert_eq!(
            policy.resolve(
                RouteGroup::File,
                Effect::Mutation,
                Timeout::After(Duration::from_secs(90)),
            ),
            Some(Duration::from_secs(90))
        );
        // Timeout::Never disables even when policy has a default.
        assert_eq!(
            policy.resolve(RouteGroup::Api, Effect::Mutation, Timeout::Never),
            None
        );

        let custom = policy
            .api_read(Some(Duration::from_secs(12)))
            .file(Some(Duration::from_secs(300)));
        assert_eq!(
            custom.resolve(RouteGroup::Api, Effect::Read, Timeout::Default),
            Some(Duration::from_secs(12))
        );
        assert_eq!(
            custom.resolve(RouteGroup::File, Effect::Mutation, Timeout::Default),
            Some(Duration::from_secs(300))
        );

        assert_eq!(
            Timeout::from(Duration::from_secs(7)),
            Timeout::After(Duration::from_secs(7))
        );
        assert_eq!(
            Timeout::from(Some(Duration::from_secs(7))),
            Timeout::After(Duration::from_secs(7))
        );
        assert_eq!(Timeout::from(None), Timeout::Never);
    }

    #[test]
    fn api_request_builder_exposes_pure_inspectable_contract()
    -> Result<(), Box<dyn std::error::Error>> {
        let get_req: ApiRequest<CircleEnvelope> = ApiRequest::get("/api/circles");
        assert_eq!(get_req.method(), HttpMethod::Get);
        assert_eq!(get_req.path(), "/api/circles");
        assert_eq!(get_req.effect_kind(), Effect::Read);
        assert_eq!(get_req.group(), RouteGroup::Api);
        assert!(!get_req.requires_csrf());
        assert!(get_req.json_body().is_none());

        let desc = ShortDescription::try_new("Home")?;
        let put_req: ApiRequest<CircleEnvelope> = ApiRequest::put("/api/circles/family")
            .json(&UpdateCircleRequest {
                description: Some(desc),
                auto_co_own: None,
                reason: None,
            })
            .route_group(RouteGroup::Slow);
        assert_eq!(put_req.method(), HttpMethod::Put);
        assert_eq!(put_req.effect_kind(), Effect::Mutation);
        assert_eq!(put_req.group(), RouteGroup::Slow);
        assert!(put_req.requires_csrf());
        assert!(matches!(
            put_req.json_body(),
            Some(Ok(
                r#"{"description":"Home","auto_co_own":null,"reason":null}"#
            ))
        ));

        let del = ApiRequest::delete_empty("/api/content/documents/1/files/multipart/2");
        assert_eq!(del.method(), HttpMethod::Delete);
        assert!(del.requires_csrf());
        assert!(del.json_body().is_none());
        Ok(())
    }
}
