use std::fmt;

use jiff::Timestamp;
pub use myctx_types::ProviderRegistrationMode;
use myctx_types::{
    DisplayName, OidcIssuer, OidcProviderId, OidcSubject, SessionUuid, SpaceName, StoredOidcIssuer,
    UserId, Username,
};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use strum::{AsRefStr, Display, EnumString, IntoStaticStr, VariantArray};

use crate::connected_accounts::{ConnectedAccountDefaultsView, ConnectedAccountView};
use crate::deserialize_opt_blank_as_none;

/// Closed set of URL flash error codes emitted by server redirects (`?err=<code>`)
/// and mapped to fixed messages in the web console. Unknown query values are ignored
/// so links cannot inject arbitrary banner text.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    AsRefStr,
    IntoStaticStr,
    Display,
    EnumString,
    VariantArray,
)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum ConsoleFlashError {
    SignInStartFailed,
    SignInCanceled,
    SignInFailed,
    MissingAuthCode,
    ProviderUnreachable,
    ProviderConfigError,
    ProviderAuthError,
    TokenExchangeFailed,
    MissingIdToken,
    IdTokenInvalid,
    SignInInterrupted,
    UserLookupFailed,
    SessionCreateFailed,
}

impl ConsoleFlashError {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }

    pub fn from_code(raw: &str) -> Option<Self> {
        raw.parse().ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebSessionView {
    pub id: SessionUuid,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub provider_id: Option<OidcProviderId>,
    pub issuer: StoredOidcIssuer,
    pub user_agent: String,
    pub created_at: Timestamp,
    pub last_seen_at: Timestamp,
    pub idle_expires_at: Timestamp,
    pub absolute_expires_at: Timestamp,
    pub is_current: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserIdentityView {
    pub id: String,
    pub provider_id: Option<OidcProviderId>,
    pub issuer: StoredOidcIssuer,
    pub subject: OidcSubject,
    pub email: String,
    pub email_verified: bool,
    pub created_at: Timestamp,
    pub last_login_at: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthAuditEntryView {
    pub id: i64,
    pub occurred_at: Timestamp,
    pub action: String,
    pub actor: String,
    pub provider_id: Option<String>,
    pub session_id: Option<SessionUuid>,
    pub details: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthInfoResponse {
    pub user: Username,
    pub user_id: UserId,
    pub target_space: SpaceName,
    pub mcp_url: String,
    pub external_as_issuer: OidcIssuer,
    pub current_session_id: SessionUuid,
    pub authenticated_at: Timestamp,
    pub fresh_auth_until: Timestamp,
    pub sessions: Vec<WebSessionView>,
    pub identities: Vec<UserIdentityView>,
    pub audit_log: Vec<AuthAuditEntryView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkIdentityPayload {
    pub provider_id: OidcProviderId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkIdentityResponse {
    pub authorize_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoutResponse {
    pub ok: bool,
    pub logout_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthProviderView {
    pub id: OidcProviderId,
    pub display_name: String,
    pub registration: ProviderRegistrationMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthProvidersResponse {
    pub providers: Vec<AuthProviderView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadCapabilitiesView {
    pub multipart_enabled: bool,
    pub upload_cutoff_bytes: u64,
    pub max_blob_bytes: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MeResponse {
    SignedIn {
        authenticated: bool,
        connectors_enabled: bool,
        user_id: UserId,
        user: Username,
        display_name: DisplayName,
        target_space: SpaceName,
        csrf_token: String,
        oidc_display_name: String,
        uploads: UploadCapabilitiesView,
        /// How long something deleted can be restored. Zero deletes it for good at once.
        trash_days: u16,
        defaults: Option<ConnectedAccountDefaultsView>,
        connected_accounts: Vec<ConnectedAccountView>,
    },
    SignedOut {
        #[serde(deserialize_with = "only_false")]
        authenticated: bool,
        connectors_enabled: bool,
        oidc_display_name: String,
    },
}

/// Otherwise the answer for a signed-in person that cannot be read would be taken as [`MeResponse::SignedOut`].
fn only_false<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    if bool::deserialize(deserializer)? {
        return Err(D::Error::custom("the person is signed in"));
    }
    Ok(false)
}

/// Leaves out the token against forged requests.
impl fmt::Debug for MeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SignedIn { user_id, .. } => f
                .debug_struct("SignedIn")
                .field("user_id", user_id)
                .finish_non_exhaustive(),
            Self::SignedOut { .. } => f.debug_struct("SignedOut").finish_non_exhaustive(),
        }
    }
}

impl fmt::Display for MeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}
