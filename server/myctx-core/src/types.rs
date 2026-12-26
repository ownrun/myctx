use myctx_types::{DbRole, EffectiveScopes, OidcSubject, StoredOidcIssuer, UserId, Username};

/// Authenticated caller extracted from a verified external-AS Bearer JWT on `/mcp`.
#[derive(Debug, Clone)]
pub struct AuthUser {
    /// Immutable user UUID (`context.users.id`), bound as `myctx.user_id` GUC.
    pub user_id: UserId,
    /// Immutable external OIDC subject (`sub`).
    pub subject: OidcSubject,
    /// Canonical external OIDC issuer URL (`iss`, without trailing slash).
    pub issuer: StoredOidcIssuer,
    /// Current live username (`context.users.username`, synced on verification).
    pub db_role: DbRole,
    pub client_id: String,
    /// Verified identity and optional token binding exclusively for secret approval transactions.
    pub secret_client: Option<secrecy::SecretString>,
    pub actor: String,
    /// Validated effective capability scopes (enforcing the write-requires-read lattice).
    pub scopes: EffectiveScopes,
    /// Optional JWT `jti` bound to `myctx.credential_id`.
    pub credential_id: Option<String>,
}

impl AuthUser {
    pub fn username(&self) -> &Username {
        &self.db_role
    }
}
