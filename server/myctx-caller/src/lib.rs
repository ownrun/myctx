//! Who asks, and why was it refused?
//!
//! Never knows: The database, HTTP or MCP.

mod conflict;
mod error;
mod rule;

pub use conflict::VersionConflictDetails;
pub use error::{ErrorCode, ServiceError};
use myctx_secret::SecretText;
use myctx_types::{DbRole, EffectiveScopes, UserId, Username};
use nutype::nutype;
pub use rule::BrokenRule;

/// The verified app and its sign-in as JSON. It has no token, only a code that is made from one.
#[nutype(derive(Debug, Clone, AsRef))]
pub struct SecretClient(SecretText);

/// Who asks: a person, or an assistant, a link or background work for them. The database applies the access rules to
/// this, so nobody outside can change the person or the scopes. A service decides itself whether it only reads.
#[derive(Debug, Clone)]
pub struct Caller {
    user_id: UserId,
    scopes: EffectiveScopes,
    actor: String,
    reason: Option<String>,
    credential_id: Option<String>,
    secret_client: Option<SecretClient>,
}

impl Caller {
    /// `actor` is the app, as the history shows it. Clippy refuses this without a reason,
    /// because the caller gets all the scopes that are given here.
    pub fn new(user_id: UserId, scopes: EffectiveScopes, actor: impl Into<String>) -> Self {
        Self {
            user_id,
            scopes,
            actor: actor.into(),
            reason: None,
            credential_id: None,
            secret_client: None,
        }
    }

    /// The same caller with the reason for a change. The history shows it.
    #[must_use]
    pub fn with_reason(&self, reason: impl Into<String>) -> Self {
        Self {
            reason: Some(reason.into()),
            ..self.clone()
        }
    }

    /// The same caller under the name of another app. The history shows it, and some operations are only for the
    /// background worker with that name. So Clippy refuses this too, except where the server knows the name.
    #[must_use]
    pub fn with_actor(&self, actor: impl Into<String>) -> Self {
        Self {
            actor: actor.into(),
            ..self.clone()
        }
    }

    /// The token or browser session of the caller.
    #[must_use]
    pub fn with_credential_id(mut self, credential_id: Option<String>) -> Self {
        self.credential_id = credential_id;
        self
    }

    /// An approval for an app that cannot be identified holds only for that sign-in.
    #[must_use]
    pub fn with_secret_client(mut self, secret_client: Option<SecretClient>) -> Self {
        self.secret_client = secret_client;
        self
    }

    pub fn user_id(&self) -> UserId {
        self.user_id
    }

    pub fn scopes(&self) -> &EffectiveScopes {
        &self.scopes
    }

    pub fn actor(&self) -> &str {
        &self.actor
    }

    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    pub fn credential_id(&self) -> Option<&str> {
        self.credential_id.as_deref()
    }

    pub fn secret_client(&self) -> Option<&SecretClient> {
        self.secret_client.as_ref()
    }
}

/// A signed-in caller whose username is known. Background work knows only the ID.
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub caller: Caller,
    pub db_role: DbRole,
}

impl AuthUser {
    pub fn username(&self) -> &Username {
        &self.db_role
    }
}
