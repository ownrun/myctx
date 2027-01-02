use std::collections::HashSet;
use std::fmt;
use std::hash::Hash;
use std::marker::PhantomData;
use std::time::Duration;

use anyhow::{Context, Result};
use jiff::Timestamp;
use myctx_secret::SecretText;
use myctx_types::{
    AuthScope, EffectiveScopes, OidcIssuer, OidcProviderId, ProviderRegistrationMode,
};
use nutype::nutype;
use serde::de::{IgnoredAny, IntoDeserializer, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use url::Url;

use crate::entered::{
    AddressRefused, https_or_this_machine, no_login, no_path, no_query_or_fragment, none_if_empty,
    url, web_address, without_repeats,
};
use crate::limits::{
    EligibilityRecheckTtl, FreshAuthTtl, SessionAbsoluteTtl, SessionIdleTtl, readable,
    unwrap_in_const,
};
use crate::secrets::SecretSetting;

/// Default OIDC provider identifier used for single-provider `[auth.provider]` configs.
pub const DEFAULT_OIDC_PROVIDER_ID: &str = "default";

/// OIDC token-endpoint client authentication method for Console RP flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMethod {
    /// Public PKCE S256 client (`client_secret` forbidden).
    #[default]
    None,
    /// Confidential client authenticating via HTTP Basic header (`client_secret` required).
    ClientSecretBasic,
    /// Confidential client authenticating via form body (`client_secret` required).
    ClientSecretPost,
}

// The texts of these errors end with a full stop, because `nutype` puts another sentence after them.

/// The name of the provider on the button for the sign-in.
#[nutype(
    sanitize(trim, with = sso_without_a_name),
    validate(with = a_name::<64>, error = NameRefused),
    derive(Debug, Clone, AsRef, Deserialize, Default),
    default = ""
)]
pub struct ProviderLabel(String);

const MAX_GROUP_CHARS: usize = 128;

#[nutype(
    sanitize(trim),
    validate(with = a_name::<MAX_GROUP_CHARS>, error = NameRefused),
    derive(Debug, Clone, PartialEq, Eq, Hash, AsRef, Deserialize)
)]
pub struct GroupName(String);

#[derive(Debug, thiserror::Error)]
#[error("must have 1 to {max} characters, and no control characters.")]
pub struct NameRefused {
    max: usize,
}

fn a_name<const MAX: usize>(name: &str) -> Result<(), NameRefused> {
    if name.is_empty() || name.chars().count() > MAX || name.chars().any(char::is_control) {
        return Err(NameRefused { max: MAX });
    }
    Ok(())
}

fn sso_without_a_name(name: String) -> String {
    if name.is_empty() {
        "SSO".to_owned()
    } else {
        name
    }
}

#[nutype(
    sanitize(trim),
    validate(not_empty),
    derive(Debug, Clone, PartialEq, Eq, AsRef, Deserialize)
)]
#[serde(transparent)]
pub struct ClientId(String);

/// A scope that the sign-in asks for.
#[nutype(
    sanitize(trim),
    validate(with = a_scope, error = ScopeRefused),
    derive(Debug, Clone, PartialEq, Eq, Hash, AsRef, TryFrom, Deserialize)
)]
#[serde(transparent)]
pub struct SignInScope(String);

/// A scope that an app can show or that it needs: one of ours, or one of the protocol for the sign-in.
#[nutype(
    sanitize(trim),
    validate(with = an_external_scope, error = ScopeRefused),
    derive(Debug, Clone, PartialEq, Eq, Hash, AsRef, TryFrom, Deserialize)
)]
#[serde(transparent)]
pub struct ExternalScope(String);

/// A scope that gives a right, or the old name of one.
#[nutype(
    sanitize(trim),
    validate(with = a_right, error = ScopeRefused),
    derive(Debug, Clone, PartialEq, Eq, Hash, AsRef, TryFrom, Deserialize)
)]
#[serde(transparent)]
struct RightScope(String);

#[derive(Debug, thiserror::Error)]
pub enum ScopeRefused {
    #[error("must be one scope of at most 64 characters, without spaces, quotes and backslashes.")]
    NoScope,
    #[error(
        "must be one of context:read, context:write, sharing:write, vault:read, vault:write, or openid, profile, email, groups, offline_access."
    )]
    NotExternal,
    #[error("must be one of context:read, context:write, sharing:write, vault:read, vault:write.")]
    NoRight,
}

fn a_scope(scope: &str) -> Result<(), ScopeRefused> {
    let fits = (1..=64).contains(&scope.len())
        && scope
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\');
    fits.then_some(()).ok_or(ScopeRefused::NoScope)
}

fn an_external_scope(scope: &str) -> Result<(), ScopeRefused> {
    (a_right(scope).is_ok() || AuthScope::is_oidc_protocol_scope(scope))
        .then_some(())
        .ok_or(ScopeRefused::NotExternal)
}

fn a_right(scope: &str) -> Result<(), ScopeRefused> {
    (AuthScope::parse_external(scope).is_some() || AuthScope::is_old_connected_account_scope(scope))
        .then_some(())
        .ok_or(ScopeRefused::NoRight)
}

/// A list, or one text with spaces between the entries. Keeps the first of equal entries.
#[derive(Debug, Clone)]
struct Words<T>(Vec<T>);

impl<T> Words<T> {
    /// What was entered, or else `usual`.
    fn or<E>(entered: Option<Self>, usual: &[&str]) -> Result<Vec<T>, E>
    where
        T: for<'a> TryFrom<&'a str, Error = E>,
    {
        match entered {
            Some(Self(words)) => Ok(words),
            None => usual.iter().map(|word| T::try_from(word)).collect(),
        }
    }
}

impl<'de, T: Deserialize<'de> + Clone + Eq + Hash> Deserialize<'de> for Words<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OneOrMany<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for OneOrMany<T> {
            type Value = Vec<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a list of texts, or one text with spaces")
            }

            fn visit_str<E: serde::de::Error>(self, entered: &str) -> Result<Vec<T>, E> {
                entered
                    .split_whitespace()
                    .enumerate()
                    .map(|(index, word)| {
                        T::deserialize(word.into_deserializer()).map_err(|refused: E| {
                            E::custom(format_args!("entry {}: {refused}", index + 1))
                        })
                    })
                    .collect()
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Vec<T>, A::Error> {
                std::iter::from_fn(|| list.next_element().transpose()).collect()
            }
        }

        let words = deserializer.deserialize_any(OneOrMany(PhantomData))?;
        Ok(Self(without_repeats(words)))
    }
}

/// The claim of a token that lists the groups of a person. Dots lead into a claim, as in `realm_access.roles`.
#[nutype(
    sanitize(trim),
    validate(with = a_claim, error = ClaimRefused),
    derive(Debug, Clone, AsRef, Deserialize, Default),
    default = "groups"
)]
pub struct GroupsClaim(String);

#[derive(Debug, thiserror::Error)]
#[error(
    "must be the name of a claim such as groups, or a path such as realm_access.roles, with at most {MAX_GROUP_CHARS} characters."
)]
pub struct ClaimRefused;

fn a_claim(claim: &str) -> Result<(), ClaimRefused> {
    let fits = claim.chars().count() <= MAX_GROUP_CHARS
        && !claim.contains(|c: char| c.is_control() || c.is_whitespace())
        && claim.split('.').all(|part| !part.is_empty());
    fits.then_some(()).ok_or(ClaimRefused)
}

/// Where the server itself reaches the provider.
#[nutype(
    validate(with = only_a_host, error = AddressRefused),
    derive(Debug, Clone, AsRef, Deserialize)
)]
#[serde(transparent)]
pub struct InternalUrl(#[serde(deserialize_with = "url")] Url);

fn only_a_host(url: &Url) -> Result<(), AddressRefused> {
    web_address(url)?;
    no_login(url)?;
    no_path(url)?;
    no_query_or_fragment(url)
}

#[nutype(
    validate(with = encrypted_or_local, error = AddressRefused),
    derive(Debug, Clone, PartialEq, Eq, AsRef, Deserialize)
)]
#[serde(transparent)]
pub struct IntrospectionUrl(#[serde(deserialize_with = "url")] Url);

fn encrypted_or_local(url: &Url) -> Result<(), AddressRefused> {
    web_address(url)?;
    no_login(url)?;
    if url.fragment().is_some() {
        return Err(AddressRefused::Has("a fragment"));
    }
    https_or_this_machine(url)
}

/// OIDC identity provider configuration (from `[auth.provider]` or `[[auth.providers]]`).
#[derive(Debug, Clone)]
pub struct OidcProviderConfig {
    /// Stable provider identifier (`^[a-z0-9][a-z0-9_-]{0,31}$`).
    pub id: OidcProviderId,
    /// Human-readable IdP label shown on sign-in & invite buttons (e.g. `"Rauthy"`, `"Keycloak"`).
    pub display_name: ProviderLabel,
    /// Canonical public OIDC issuer URL (without trailing slash).
    pub issuer: OidcIssuer,
    /// OIDC client ID registered with the upstream identity provider for Web Console RP flows.
    pub client_id: ClientId,
    /// OIDC token-endpoint client authentication method (`none`, `client_secret_basic`, `client_secret_post`).
    pub client_auth: ClientAuthMethod,
    /// Set exactly if `client_auth` is not `None`.
    pub client_secret: Option<SecretText>,
    /// OIDC scopes requested during browser authorization (must include `openid`).
    pub scopes: Vec<SignInScope>,
    /// Explicit provider-level registration policy (`invite_only` | `group` | `anyone`).
    pub registration: ProviderRegistrationMode,
    /// JWT claim name or dot-separated path (e.g. `"groups"` or `"realm_access.roles"`)
    /// checked when `registration = "group"`. Defaults to `"groups"`.
    pub groups_claim: GroupsClaim,
    /// Allowed group names required when `registration = "group"`.
    pub allowed_groups: Vec<GroupName>,
    /// Mount `POST /oauth/backchannel-logout/{provider_id}` for OIDC Back-Channel Logout 1.0.
    pub backchannel_logout: bool,
    /// Include `logout_url` (from discovered `end_session_endpoint`) on Console `POST /api/auth/logout`.
    pub rp_initiated_logout: bool,
    /// Optional private/loopback URL origin for server-to-IdP calls (discovery, JWKS, token exchange).
    pub internal_url: Option<InternalUrl>,
    /// Forward `Host`, `X-Forwarded-Proto`, and `X-Forwarded-For` from `issuer` onto `internal_url`.
    pub forward_public_host: bool,
}

impl OidcProviderConfig {
    /// Stable lowercase provider ID string.
    pub fn id_str(&self) -> &str {
        self.id.as_str()
    }

    /// Canonical public OIDC issuer URL without trailing slash.
    pub fn issuer_trimmed(&self) -> &str {
        self.issuer.as_str()
    }

    /// Optional private/loopback origin URL without trailing slash.
    pub fn internal_url_trimmed(&self) -> Option<&str> {
        self.internal_url
            .as_ref()
            .map(|url| url.as_ref().as_str().trim_end_matches('/'))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOidcProviderConfig {
    #[serde(default)]
    id: Option<OidcProviderId>,
    #[serde(default)]
    display_name: ProviderLabel,
    issuer: OidcIssuer,
    client_id: ClientId,
    #[serde(default)]
    client_auth: ClientAuthMethod,
    client_secret: Option<SecretSetting>,
    /// Only to say what replaced it.
    client_secret_env: Option<IgnoredAny>,
    scopes: Option<Words<SignInScope>>,
    #[serde(default)]
    registration: ProviderRegistrationMode,
    #[serde(default)]
    groups_claim: GroupsClaim,
    #[serde(default)]
    allowed_groups: Vec<GroupName>,
    #[serde(default)]
    backchannel_logout: bool,
    #[serde(default)]
    rp_initiated_logout: bool,
    #[serde(default, deserialize_with = "none_if_empty")]
    internal_url: Option<InternalUrl>,
    #[serde(default)]
    forward_public_host: bool,
}

/// External MCP-capable OAuth 2.1 Authorization Server configuration (`[auth.external_as]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalAsConfig {
    /// Configured OIDC provider ID acting as the external MCP OAuth 2.1 Authorization Server.
    pub provider_id: OidcProviderId,
    /// Canonical external AS issuer URL without trailing slash (resolved from `provider_id`).
    pub issuer: OidcIssuer,
    /// Scopes advertised in RFC 9728 `scopes_supported`.
    pub scopes_supported: Vec<ExternalScope>,
    /// Initial scopes advertised in `401 WWW-Authenticate` challenges and required on every `/mcp` token.
    pub required_scopes: Vec<ExternalScope>,
    /// Optional fallback canonical capability scopes granted to valid external-AS `/mcp` tokens
    /// that carry no explicit canonical `myctx` scopes (for stock OIDC IdPs without custom scopes).
    /// Never escalates tokens that already carry explicit canonical scopes.
    pub default_scopes: EffectiveScopes,
    /// Optional RFC 7662 token introspection toggle for real-time revocation checks.
    pub introspect: bool,
    /// Optional explicit RFC 7662 introspection URL (otherwise discovered from AS metadata).
    pub introspection_url: Option<IntrospectionUrl>,
    /// Client ID used for RFC 7662 introspection (required when `introspect = true`).
    pub introspection_client_id: Option<ClientId>,
    /// Set exactly if `introspect` is on.
    pub introspection_client_secret: Option<SecretText>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExternalAsConfig {
    #[serde(default)]
    provider: Option<OidcProviderId>,
    scopes_supported: Option<Words<ExternalScope>>,
    required_scopes: Option<Words<ExternalScope>>,
    default_scopes: Option<Words<RightScope>>,
    #[serde(default)]
    introspect: bool,
    #[serde(default, deserialize_with = "none_if_empty")]
    introspection_url: Option<IntrospectionUrl>,
    #[serde(default, deserialize_with = "none_if_empty")]
    introspection_client_id: Option<ClientId>,
    introspection_client_secret: Option<SecretSetting>,
    /// Only to say what replaced it.
    introspection_client_secret_env: Option<IgnoredAny>,
}

/// Sliding durable Web Console session lifetime & freshness policy (`[auth.sessions]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SessionsConfig {
    pub idle_ttl: SessionIdleTtl,
    pub absolute_ttl: SessionAbsoluteTtl,
    pub eligibility_recheck_ttl: EligibilityRecheckTtl,
    pub fresh_auth_ttl: FreshAuthTtl,
}

impl Default for SessionsConfig {
    fn default() -> Self {
        Self {
            idle_ttl: const { unwrap_in_const(&SessionIdleTtl::try_new(Duration::from_secs(604_800))) },
            absolute_ttl: const {
                unwrap_in_const(&SessionAbsoluteTtl::try_new(Duration::from_secs(2_592_000)))
            },
            eligibility_recheck_ttl: const {
                unwrap_in_const(&EligibilityRecheckTtl::try_new(Duration::from_secs(86_400)))
            },
            fresh_auth_ttl: const { unwrap_in_const(&FreshAuthTtl::try_new(Duration::from_secs(600))) },
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawAuthConfig {
    #[serde(default)]
    provider: Option<RawOidcProviderConfig>,
    #[serde(default)]
    providers: Option<Vec<RawOidcProviderConfig>>,
    #[serde(default)]
    external_as: RawExternalAsConfig,
    #[serde(default)]
    sessions: SessionsConfig,
}

impl RawAuthConfig {
    pub(crate) fn visit_secrets(&mut self, visit: &mut impl FnMut(String, &mut SecretSetting)) {
        if let Some(secret) = &mut self.external_as.introspection_client_secret {
            visit(
                "auth.external_as.introspection_client_secret".into(),
                secret,
            );
        }
        if let Some(secret) = self
            .provider
            .as_mut()
            .and_then(|provider| provider.client_secret.as_mut())
        {
            visit("auth.provider.client_secret".into(), secret);
        }
        self.providers.iter_mut().flatten().for_each(|provider| {
            if let Some(secret) = &mut provider.client_secret {
                let id = provider
                    .id
                    .as_ref()
                    .map_or(DEFAULT_OIDC_PROVIDER_ID, |id| id.as_str());
                visit(format!("auth.providers.{id}.client_secret"), secret);
            }
        });
    }
}

#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// All configured OIDC providers (non-empty, unique `id`, unique canonical `issuer`).
    pub providers: Vec<OidcProviderConfig>,
    /// External MCP OAuth 2.1 Authorization Server configuration.
    pub external_as: ExternalAsConfig,
    /// Sliding durable Web Console session policy.
    pub sessions: SessionsConfig,
}

impl AuthConfig {
    /// All configured OIDC identity providers.
    pub fn providers(&self) -> &[OidcProviderConfig] {
        &self.providers
    }

    /// Look up an OIDC provider by its canonical lowercase `id`.
    fn provider(&self, id: &str) -> Option<&OidcProviderConfig> {
        let needle = id.trim().to_ascii_lowercase();
        self.providers.iter().find(|p| p.id.as_str() == needle)
    }

    /// Return the configured external-AS `OidcProviderConfig`.
    pub fn external_as_provider(&self) -> &OidcProviderConfig {
        self.provider(self.external_as.provider_id.as_str())
            .unwrap_or(&self.providers[0])
    }
}

fn client_secret(
    secret: Option<SecretSetting>,
    old: Option<IgnoredAny>,
    setting: &str,
) -> Result<Option<SecretText>> {
    anyhow::ensure!(
        old.is_none(),
        "{setting}_env is no longer read. Put the secret itself into {setting} and remove {setting}_env and its variable or its file"
    );
    secret
        .map(SecretSetting::into_text)
        .transpose()
        .with_context(|| format!("invalid {setting}"))
}

fn validate_and_build_oidc_provider(
    raw: RawOidcProviderConfig,
    label: &str,
    require_explicit_id: bool,
) -> Result<OidcProviderConfig> {
    let id = match raw.id {
        Some(id) => id,
        None if require_explicit_id => {
            anyhow::bail!("{label}.id is required when configuring multiple OIDC providers");
        }
        None => OidcProviderId::try_new(DEFAULT_OIDC_PROVIDER_ID)?,
    };

    let client_secret = client_secret(
        raw.client_secret,
        raw.client_secret_env,
        &format!("{label}.client_secret"),
    )?;

    match raw.client_auth {
        ClientAuthMethod::None => {
            if client_secret.is_some() {
                anyhow::bail!("{label}.client_secret is forbidden when client_auth = \"none\"");
            }
        }
        ClientAuthMethod::ClientSecretBasic | ClientAuthMethod::ClientSecretPost => {
            if client_secret.is_none() {
                anyhow::bail!("{label}.client_secret is required when client_auth != \"none\"");
            }
        }
    }

    let scopes = Words::or(raw.scopes, &["openid", "profile", "email"])?;
    if !scopes
        .iter()
        .any(|scope: &SignInScope| scope.as_ref() == "openid")
    {
        anyhow::bail!("{label}.scopes must include \"openid\"");
    }
    let allowed_groups = without_repeats(raw.allowed_groups);

    match raw.registration {
        ProviderRegistrationMode::Group => {
            if allowed_groups.is_empty() {
                anyhow::bail!(
                    "{label}.allowed_groups must be non-empty when registration = \"group\""
                );
            }
        }
        ProviderRegistrationMode::Anyone => {
            if !allowed_groups.is_empty() {
                anyhow::bail!(
                    "{label} has allowed_groups, but registration = \"anyone\" lets everybody in. Write registration = \"group\" to let in only these groups, or remove allowed_groups"
                );
            }
            if is_public_consumer_issuer(raw.issuer.as_str()) {
                anyhow::bail!(
                    "{label}: registration = \"anyone\" is forbidden for an issuer where everybody can get an account; use registration = \"invite_only\" or \"group\""
                );
            }
        }
        ProviderRegistrationMode::InviteOnly => {
            if !allowed_groups.is_empty() {
                tracing::warn!(
                    "{label}.allowed_groups is ignored, because without registration = \"group\" a new person needs an invite"
                );
            }
        }
    }

    Ok(OidcProviderConfig {
        id,
        display_name: raw.display_name,
        issuer: raw.issuer,
        client_id: raw.client_id,
        client_auth: raw.client_auth,
        client_secret,
        scopes,
        registration: raw.registration,
        groups_claim: raw.groups_claim,
        allowed_groups,
        backchannel_logout: raw.backchannel_logout,
        rp_initiated_logout: raw.rp_initiated_logout,
        internal_url: raw.internal_url,
        forward_public_host: raw.forward_public_host,
    })
}

/// The tenant that Microsoft names as the issuer of every personal account. `/consumers` is only another name for it.
const PERSONAL_ACCOUNTS: &str = "/9188040d-6c67-4c5b-b112-36a304b66dad";

fn is_public_consumer_issuer(canonical_issuer: &str) -> bool {
    let Ok(parsed) = Url::parse(canonical_issuer) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_lower = host.to_ascii_lowercase();
    if matches!(
        host_lower.as_str(),
        "accounts.google.com" | "appleid.apple.com" | "github.com"
    ) {
        return true;
    }
    if host_lower == "login.microsoftonline.com" {
        let path_lower = parsed.path().trim_end_matches('/').to_ascii_lowercase();
        return ["/common", "/consumers", "/organizations", PERSONAL_ACCOUNTS]
            .into_iter()
            .any(|blocked| {
                path_lower == blocked || path_lower.starts_with(&format!("{blocked}/"))
            });
    }
    false
}

fn external_scopes(
    entered: Option<Words<ExternalScope>>,
    usual: &[&str],
    label: &str,
) -> Result<Vec<ExternalScope>> {
    let scopes = Words::or(entered, usual)?;
    anyhow::ensure!(
        !scopes.is_empty(),
        "{label} must contain at least one scope"
    );
    Ok(scopes)
}

fn with_spaces(scopes: &[ExternalScope]) -> String {
    let scopes: Vec<_> = scopes.iter().map(|scope| scope.as_ref()).collect();
    scopes.join(" ")
}

fn validate_external_as_default_scopes(scopes: &[RightScope]) -> Result<EffectiveScopes> {
    if scopes
        .iter()
        .any(|scope| AuthScope::is_old_connected_account_scope(scope.as_ref()))
    {
        tracing::warn!(
            "auth.external_as.default_scopes: sources:read and sources:write are ignored. A person decides on the page of a connected account what assistants may do with it"
        );
    }
    let rights = scopes
        .iter()
        .filter_map(|scope| AuthScope::parse_external(scope.as_ref()));
    EffectiveScopes::from_scopes(rights)
        .context("invalid auth.external_as.default_scopes combination")
}

fn validate_and_build_external_as(
    raw: RawExternalAsConfig,
    providers: &[OidcProviderConfig],
) -> Result<ExternalAsConfig> {
    let provider = match raw.provider {
        Some(id) => providers.iter().find(|p| p.id == id).context(
            "auth.external_as.provider does not match the id of any configured OIDC provider",
        )?,
        None => {
            if providers.len() == 1 {
                &providers[0]
            } else {
                anyhow::bail!(
                    "auth.external_as.provider is required when multiple OIDC providers are configured"
                );
            }
        }
    };

    let scopes_supported = external_scopes(
        raw.scopes_supported,
        &["context:read", "context:write"],
        "auth.external_as.scopes_supported",
    )?;
    let required_scopes = external_scopes(
        raw.required_scopes,
        &["context:read"],
        "auth.external_as.required_scopes",
    )?;

    required_scopes.iter().try_for_each(|req| {
        if !scopes_supported.contains(req) {
            anyhow::bail!(
                "auth.external_as.required_scopes entry {:?} must also be listed in auth.external_as.scopes_supported",
                req.as_ref()
            );
        }
        anyhow::Ok(())
    })?;

    // Ensure canonical scopes in required_scopes satisfy the write-requires-read lattice.
    let _ = EffectiveScopes::from_external_scope_str(&with_spaces(&required_scopes))
        .context("invalid auth.external_as.required_scopes combination")?;

    let default_scopes = validate_external_as_default_scopes(&Words::or(raw.default_scopes, &[])?)?;

    let introspection_client_secret = client_secret(
        raw.introspection_client_secret,
        raw.introspection_client_secret_env,
        "auth.external_as.introspection_client_secret",
    )?;

    if raw.introspect {
        if raw.introspection_client_id.is_none() {
            anyhow::bail!(
                "auth.external_as.introspection_client_id is required when introspect = true"
            );
        }
        if introspection_client_secret.is_none() {
            anyhow::bail!(
                "auth.external_as.introspection_client_secret is required when introspect = true"
            );
        }
    } else if raw.introspection_url.is_some()
        || raw.introspection_client_id.is_some()
        || introspection_client_secret.is_some()
    {
        anyhow::bail!(
            "auth.external_as.introspection_* fields require auth.external_as.introspect = true"
        );
    }

    Ok(ExternalAsConfig {
        provider_id: provider.id.clone(),
        issuer: provider.issuer.clone(),
        scopes_supported,
        required_scopes,
        default_scopes,
        introspect: raw.introspect,
        introspection_url: raw.introspection_url,
        introspection_client_id: raw.introspection_client_id,
        introspection_client_secret,
    })
}

fn validate_sessions_config(sessions: SessionsConfig, now: Timestamp) -> Result<SessionsConfig> {
    let absolute_ttl = sessions.absolute_ttl.into_inner();
    anyhow::ensure!(
        now.checked_add(absolute_ttl).is_ok(),
        "auth.sessions.absolute_ttl of {} would end a session after {}. Choose a shorter duration.",
        readable(&absolute_ttl),
        Timestamp::MAX
    );
    [
        ("idle_ttl", sessions.idle_ttl.into_inner()),
        ("fresh_auth_ttl", sessions.fresh_auth_ttl.into_inner()),
        (
            "eligibility_recheck_ttl",
            sessions.eligibility_recheck_ttl.into_inner(),
        ),
    ]
    .into_iter()
    .try_for_each(|(name, ttl)| {
        anyhow::ensure!(
            ttl <= absolute_ttl,
            "auth.sessions.{name} must be at most absolute_ttl, which is {}, not {}",
            readable(&absolute_ttl),
            readable(&ttl)
        );
        Ok(())
    })?;
    Ok(sessions)
}

pub(crate) fn resolve_raw_auth(raw: RawAuthConfig) -> Result<AuthConfig> {
    let providers = match (raw.provider, raw.providers) {
        (Some(_), Some(_)) => {
            anyhow::bail!(
                "conflicting OIDC configuration: [auth.provider] cannot be combined with [[auth.providers]]"
            );
        }
        (None, None) => {
            anyhow::bail!(
                "missing OIDC provider configuration: configure [auth.provider] or [[auth.providers]]"
            );
        }
        (Some(single), None) => {
            vec![validate_and_build_oidc_provider(
                single,
                "auth.provider",
                false,
            )?]
        }
        (None, Some(list)) => {
            if list.is_empty() {
                anyhow::bail!("[[auth.providers]] must configure at least one OIDC provider");
            }
            let require_explicit_id = list.len() > 1;

            list.into_iter()
                .enumerate()
                .map(|(idx, item)| {
                    let label = format!("auth.providers[{idx}]");
                    validate_and_build_oidc_provider(item, &label, require_explicit_id)
                })
                .collect::<Result<Vec<_>>>()?
        }
    };

    let mut seen_ids = HashSet::with_capacity(providers.len());
    let mut seen_issuers = HashSet::with_capacity(providers.len());
    providers
        .iter()
        .enumerate()
        .try_for_each(|(index, provider)| {
            if !seen_ids.insert(provider.id.clone()) {
                anyhow::bail!("auth.providers[{index}] has the id of an earlier provider");
            }
            if !seen_issuers.insert(provider.issuer_trimmed().to_string()) {
                anyhow::bail!("auth.providers[{index}] has the issuer of an earlier provider");
            }
            anyhow::Ok(())
        })?;

    let external_as = validate_and_build_external_as(raw.external_as, &providers)?;
    let sessions = validate_sessions_config(raw.sessions, Timestamp::now())?;

    Ok(AuthConfig {
        providers,
        external_as,
        sessions,
    })
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::fixtures::{base_toml, texts};
    use crate::{Config, RuntimeSecrets};

    #[test]
    fn a_session_must_have_a_representable_expiry() -> Result<()> {
        let sessions = SessionsConfig::default();
        let latest = Timestamp::MAX.checked_sub(sessions.absolute_ttl.into_inner())?;
        validate_sessions_config(sessions, latest)?;
        let later = latest.checked_add(Duration::from_nanos(1))?;
        assert!(validate_sessions_config(sessions, later).is_err());

        let file = base_toml("[auth.sessions]\nabsolute_ttl = \"3000000d\"");
        let err = Config::from_toml_and_secrets(&file, RuntimeSecrets::default())
            .err()
            .context("accepted an expiry outside the range of timestamps")?;
        let message = format!("{err:#}");
        assert!(
            message.contains("auth.sessions.absolute_ttl of 3000000d"),
            "{message}"
        );
        assert!(message.contains(&Timestamp::MAX.to_string()), "{message}");
        Ok(())
    }

    #[test]
    fn registration_external_as_scopes_and_sessions_fail_closed() -> Result<()> {
        let make = |issuer: &str, provider_extra: &str, extra: &str| -> String {
            format!(
                r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "idp"
issuer = "{issuer}"
client_id = "lc"
{provider_extra}

{extra}
"#
            )
        };

        // registration = "group" requires non-empty allowed_groups.
        assert!(
            Config::from_toml_and_secrets(
                &make(
                    "https://auth.example.com/auth/v1",
                    r#"registration = "group""#,
                    ""
                ),
                RuntimeSecrets::default()
            )
            .is_err()
        );

        // registration = "anyone" rejects all well-known public consumer issuers.
        [
            "https://accounts.google.com",
            "https://appleid.apple.com",
            "https://github.com",
            "https://login.microsoftonline.com/common",
            "https://login.microsoftonline.com/consumers/v2.0",
            "https://login.microsoftonline.com/organizations/v2.0",
            "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0",
        ]
        .into_iter()
        .try_for_each(|bad_issuer| -> Result<()> {
            let error = Config::from_toml_and_secrets(
                &make(bad_issuer, r#"registration = "anyone""#, ""),
                RuntimeSecrets::default(),
            )
            .err()
            .context("accepted a public issuer with open registration")?;
            assert_eq!(
                format!("{error:#}"),
                r#"auth.provider: registration = "anyone" is forbidden for an issuer where everybody can get an account; use registration = "invite_only" or "group""#
            );
            Ok(())
        })?;
        // A provider of your own, or one company at Microsoft.
        [
            "https://auth.example.com/auth/v1",
            "https://login.microsoftonline.com/01234567-89ab-cdef-0123-456789abcdef/v2.0",
        ]
        .into_iter()
        .flat_map(|issuer| [(issuer, ""), (issuer, "allowed_groups = []")])
        .try_for_each(|(issuer, groups)| {
            let provider = format!("registration = \"anyone\"\n{groups}");
            let toml = make(issuer, &provider, "");
            Config::from_toml_and_secrets(&toml, RuntimeSecrets::default()).map(drop)
        })?;

        // Everybody in is the opposite of only some groups.
        let groups = "allowed_groups = [\"family\"]";
        let load = |registration: &str| {
            let provider = format!("registration = \"{registration}\"\n{groups}");
            let toml = make("https://auth.example.com/auth/v1", &provider, "");
            Config::from_toml_and_secrets(&toml, RuntimeSecrets::default())
        };
        let error = format!("{:#}", load("anyone").err().context("accepted")?);
        assert_eq!(
            error,
            "auth.provider has allowed_groups, but registration = \"anyone\" lets everybody in. Write registration = \"group\" to let in only these groups, or remove allowed_groups"
        );
        load("group")?;
        load("invite_only")?;

        // console:full forbidden in scopes_supported and required_scopes.
        assert!(
            Config::from_toml_and_secrets(
                &make(
                    "https://auth.example.com/auth/v1",
                    "",
                    r#"
[auth.external_as]
scopes_supported = ["context:read", "console:full"]
required_scopes = ["context:read"]
"#
                ),
                RuntimeSecrets::default()
            )
            .is_err()
        );

        // Legacy/unknown scope name rejected in external_as.
        assert!(
            Config::from_toml_and_secrets(
                &make(
                    "https://auth.example.com/auth/v1",
                    "",
                    r#"
[auth.external_as]
scopes_supported = ["myctx"]
required_scopes = ["myctx"]
"#
                ),
                RuntimeSecrets::default()
            )
            .is_err()
        );

        // Bare write-only required_scopes rejected.
        assert!(
            Config::from_toml_and_secrets(
                &make(
                    "https://auth.example.com/auth/v1",
                    "",
                    r#"
[auth.external_as]
scopes_supported = ["context:read", "context:write"]
required_scopes = ["context:write"]
"#
                ),
                RuntimeSecrets::default()
            )
            .is_err()
        );

        // required_scopes must be subset of scopes_supported.
        assert!(
            Config::from_toml_and_secrets(
                &make(
                    "https://auth.example.com/auth/v1",
                    "",
                    r#"
[auth.external_as]
scopes_supported = ["context:read"]
required_scopes = ["context:read", "context:write"]
"#
                ),
                RuntimeSecrets::default()
            )
            .is_err()
        );

        // Session TTL invariants fail closed.
        [
            "[auth.sessions]\nidle_ttl = \"0s\"",
            "[auth.sessions]\nidle_ttl = \"100s\"\nabsolute_ttl = \"50s\"",
            "[auth.sessions]\nfresh_auth_ttl = \"0s\"",
            "[auth.sessions]\neligibility_recheck_ttl = \"120d\"",
        ]
        .into_iter()
        .for_each(|bad_sessions| {
            assert!(
                Config::from_toml_and_secrets(
                    &make("https://auth.example.com/auth/v1", "", bad_sessions),
                    RuntimeSecrets::default()
                )
                .is_err(),
                "expected {bad_sessions} to fail"
            );
        });

        // Valid multi-provider selecting provider #2 as external_as.
        let multi = r#"
[server]
public_base_url = "https://ctx.example.com"

[[auth.providers]]
id = "google"
issuer = "https://accounts.google.com"
client_id = "lc-google"
registration = "invite_only"

[[auth.providers]]
id = "rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "lc-rauthy"
registration = "group"
groups_claim = "realm_access.roles"
allowed_groups = ["myctx"]
backchannel_logout = true
rp_initiated_logout = true

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "profile", "email", "groups", "context:read", "context:write", "vault:read", "vault:write", "offline_access"]
required_scopes = ["context:read", "context:write"]
"#;
        let cfg = Config::from_toml_and_secrets(multi, RuntimeSecrets::default())?;
        assert_eq!(cfg.auth.providers.len(), 2);
        assert_eq!(cfg.auth.external_as_provider().id_str(), "rauthy");
        assert!(cfg.auth.external_as_provider().backchannel_logout);
        assert!(cfg.auth.external_as_provider().rp_initiated_logout);
        Ok(())
    }

    #[test]
    fn external_as_default_scopes_validation() -> Result<()> {
        // Stock OIDC IdP mode: OIDC-only scopes_supported/required_scopes + canonical default_scopes.
        let valid_toml = r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
issuer = "https://id.example.com/auth/v1"
client_id = "myctx-console"
registration = "group"
allowed_groups = ["family"]

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "email", "groups", "sources:read", "sources:write"]
required_scopes = ["openid", "email", "groups", "sources:read"]
default_scopes = [
  "context:read",
  "context:write",
  "vault:read",
  "vault:write",
  "sharing:write",
  "sources:read",
  "sources:write",
]
"#;
        let cfg = Config::from_toml_and_secrets(valid_toml, RuntimeSecrets::default())?;
        assert_eq!(
            texts(&cfg.auth.external_as.scopes_supported),
            ["openid", "email", "groups", "sources:read", "sources:write"]
        );
        assert_eq!(
            texts(&cfg.auth.external_as.required_scopes),
            ["openid", "email", "groups", "sources:read"]
        );
        assert!(
            cfg.auth
                .external_as
                .default_scopes
                .has(AuthScope::ContextRead)
        );
        assert!(
            cfg.auth
                .external_as
                .default_scopes
                .has(AuthScope::VaultWrite)
        );
        // The old scopes for connected accounts are only names.
        assert_eq!(cfg.auth.external_as.default_scopes.to_strings().len(), 5);
        assert!(!cfg.auth.external_as.default_scopes.is_console_full());

        // Reject console:full, OIDC protocol scopes, unknown scopes, and write-without-read.
        [
            r#"default_scopes = ["console:full"]"#,
            r#"default_scopes = ["openid"]"#,
            r#"default_scopes = ["unknown:scope"]"#,
            r#"default_scopes = ["context:write"]"#,
            r#"default_scopes = ["vault:write"]"#,
            r#"default_scopes = ["sharing:write"]"#,
        ]
        .into_iter()
        .for_each(|bad| {
            let toml = format!(
                r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
issuer = "https://id.example.com/auth/v1"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "email", "groups"]
required_scopes = ["openid"]
{bad}
"#
            );
            assert!(
                Config::from_toml_and_secrets(&toml, RuntimeSecrets::default()).is_err(),
                "expected config error for {bad}"
            );
        });

        Ok(())
    }

    #[rstest]
    #[case(
        "https://one.example.com",
        "auth.providers[1] has the id of an earlier provider"
    )]
    #[case(
        "https://two.example.com/DEMO",
        "auth.providers[1] has the issuer of an earlier provider"
    )]
    fn two_equal_providers_are_named_by_their_place(
        #[case] first: &str,
        #[case] reason: &str,
    ) -> Result<()> {
        let id = if first.contains("one") {
            "demo7341"
        } else {
            "other"
        };
        let toml = format!(
            r#"
[server]
public_base_url = "https://ctx.example.com"
[[auth.providers]]
id = "{id}"
issuer = "{first}"
client_id = "myctx"
[[auth.providers]]
id = "demo7341"
issuer = "https://two.example.com/DEMO"
client_id = "myctx"
"#
        );
        let error = Config::from_toml_and_secrets(&toml, RuntimeSecrets::default())
            .err()
            .context("accepted a repeated provider")?;
        assert_eq!(format!("{error:#}"), reason);
        Ok(())
    }
}
