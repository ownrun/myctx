mod access;
mod app_version;
mod auth;
mod connected_accounts;
mod error;
mod records;
mod request;
mod search;
#[cfg(test)]
mod tests;
pub(crate) mod transfers;
mod transport;

use std::fmt;
use std::future::{Future, IntoFuture};
use std::pin::Pin;
use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;

use web_sys::AbortSignal;

pub(crate) use self::app_version::{UPDATED, was_updated};
pub(crate) use self::error::ApiClientError;
use self::request::{ApiRequest, TimeoutPolicy};

/// Owned, fluent per-request execution handle returned by `ConsoleApi` methods.
///
/// Implements `IntoFuture` so callers with default options simply `.await` it, while callers
/// needing cancellation chain `.signal(...)`.
/// Because `ApiCall<T>` owns a cheap `ConsoleApi` handle and cloned `AbortSignal`, it can be
/// constructed outside `spawn_local` and moved directly into an `async move` block.
#[must_use = "HTTP calls do nothing unless awaited"]
pub struct ApiCall<T> {
    client: ConsoleApi,
    request: ApiRequest<T>,
    signal: Option<AbortSignal>,
}

impl<T> ApiCall<T> {
    pub fn signal(mut self, signal: &AbortSignal) -> Self {
        self.signal = Some(signal.clone());
        self
    }

    pub fn signal_opt(mut self, signal: Option<&AbortSignal>) -> Self {
        self.signal = signal.cloned();
        self
    }

    /// Inspect the underlying pure `ApiRequest<T>`.
    #[cfg(test)]
    pub fn request(&self) -> &ApiRequest<T> {
        &self.request
    }

    /// Resolve the effective client timeout that will be enforced for this call.
    #[cfg(test)]
    pub(crate) fn effective_timeout(&self) -> Option<Duration> {
        self.client
            .timeouts
            .resolve(self.request.group(), self.request.effect_kind())
    }
}

impl<T: 'static> IntoFuture for ApiCall<T> {
    type Output = Result<T, ApiClientError>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output>>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(async move {
            transport::execute(
                &self.client.csrf_token,
                &self.client.timeouts,
                self.request,
                self.signal.as_ref(),
            )
            .await
        })
    }
}

#[derive(Clone)]
pub struct ConsoleApi {
    csrf_token: Arc<str>,
    timeouts: TimeoutPolicy,
}

/// Leaves out the token against forged requests.
impl fmt::Debug for ConsoleApi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsoleApi")
            .field("timeouts", &self.timeouts)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for ConsoleApi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl Default for ConsoleApi {
    fn default() -> Self {
        Self {
            csrf_token: Arc::from(""),
            timeouts: TimeoutPolicy::default(),
        }
    }
}

impl ConsoleApi {
    pub fn new(csrf_token: impl Into<String>) -> Self {
        Self {
            csrf_token: Arc::from(csrf_token.into()),
            timeouts: TimeoutPolicy::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_timeouts(mut self, timeouts: TimeoutPolicy) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// Execute any pure `ApiRequest<T>` constructed in a domain or state layer.
    pub fn call<T>(&self, request: ApiRequest<T>) -> ApiCall<T> {
        ApiCall {
            client: self.clone(),
            request,
            signal: None,
        }
    }
}
