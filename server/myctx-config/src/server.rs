use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_secret::SecretText;
use nutype::nutype;
use serde::Deserialize;
use url::Url;

use crate::entered::{
    AddressRefused, https_or_this_machine, no_login, no_path, no_query_or_fragment, url,
    web_address, without_repeats, without_slashes_at_the_end,
};
use crate::limits::{
    ConcurrentRequests, PoolConnections, RequestTimeout, StatementTimeout, unwrap_in_const,
};
use crate::secrets::SecretSetting;

/// Built-in browser origins allowed for `/mcp` CORS and `rmcp` Origin validation when
/// `[server.origins].base = "bundled"` (the default).
pub const DEFAULT_ALLOWED_ORIGINS: &[&str] = &[
    "https://claude.ai",
    "https://claude.com",
    "https://grok.com",
    "https://www.grok.com",
    "https://console.x.ai",
    "https://chatgpt.com",
    "https://chat.openai.com",
    "https://gemini.google.com",
    "https://antigravity.google",
];

/// The address that people open and that assistants connect to.
#[nutype(
    sanitize(with = without_slashes_at_the_end),
    validate(with = a_host_of_its_own, error = AddressRefused),
    derive(Debug, Clone, AsRef, Deserialize)
)]
pub struct PublicBaseUrl(#[serde(deserialize_with = "url")] Url);

/// The console calls `/api/` at the root of the host, so it cannot work below a path.
fn a_host_of_its_own(url: &Url) -> Result<(), AddressRefused> {
    web_address(url)?;
    no_login(url)?;
    no_path(url).map_err(|_has_a_path| AddressRefused::BelowAPath)?;
    no_query_or_fragment(url)?;
    https_or_this_machine(url)
}

/// What a browser sends as `Origin`.
#[nutype(
    validate(with = an_origin, error = AddressRefused),
    derive(Debug, Clone, PartialEq, Eq, AsRef, Deserialize)
)]
pub struct BrowserOrigin(#[serde(deserialize_with = "url")] Url);

/// A login has no effect, because it is not part of an origin.
fn an_origin(url: &Url) -> Result<(), AddressRefused> {
    web_address(url)?;
    no_path(url)?;
    no_query_or_fragment(url)
}

impl BrowserOrigin {
    /// Without the port that is usual for the scheme.
    fn canonical(&self) -> String {
        self.as_ref().origin().ascii_serialization()
    }
}

/// Base browser origin list mode for `[server.origins]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginsBase {
    #[default]
    Bundled,
    None,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerOriginsConfig {
    #[serde(default)]
    pub base: OriginsBase,
    #[serde(default)]
    pub additional: Vec<BrowserOrigin>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawServerConfig {
    db_url: Option<SecretSetting>,
    #[serde(default = "default_bind_addr")]
    bind_addr: SocketAddr,
    public_base_url: PublicBaseUrl,
    #[serde(default)]
    public_tool_list: bool,
    #[serde(default)]
    origins: ServerOriginsConfig,
    #[serde(default = "default_db_max_connections")]
    db_max_connections: PoolConnections,
    #[serde(default = "default_db_file_pool_connections")]
    db_file_pool_connections: PoolConnections,
    #[serde(default = "default_db_statement_timeout")]
    db_statement_timeout: StatementTimeout,
    #[serde(default = "default_db_file_statement_timeout")]
    db_file_statement_timeout: StatementTimeout,
    #[serde(default = "default_mcp_max_concurrent")]
    mcp_max_concurrent: ConcurrentRequests,
    #[serde(default = "default_mcp_max_request_body_bytes")]
    mcp_max_request_body_bytes: usize,
    #[serde(default = "default_mcp_request_timeout")]
    mcp_request_timeout: RequestTimeout,
    #[serde(default = "default_file_request_timeout")]
    file_request_timeout: RequestTimeout,
    #[serde(default = "default_trash_days")]
    trash_days: u16,
}

fn default_bind_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8090))
}

fn default_db_max_connections() -> PoolConnections {
    const { unwrap_in_const(&PoolConnections::try_new(8)) }
}

fn default_db_file_pool_connections() -> PoolConnections {
    const { unwrap_in_const(&PoolConnections::try_new(2)) }
}

fn default_db_statement_timeout() -> StatementTimeout {
    const { unwrap_in_const(&StatementTimeout::try_new(Duration::from_secs(10))) }
}

fn default_db_file_statement_timeout() -> StatementTimeout {
    const { unwrap_in_const(&StatementTimeout::try_new(Duration::from_secs(30))) }
}

fn default_mcp_max_concurrent() -> ConcurrentRequests {
    const { unwrap_in_const(&ConcurrentRequests::try_new(16)) }
}

fn default_mcp_max_request_body_bytes() -> usize {
    2 * 1024 * 1024
}

fn default_mcp_request_timeout() -> RequestTimeout {
    const { unwrap_in_const(&RequestTimeout::try_new(Duration::from_secs(30))) }
}

fn default_file_request_timeout() -> RequestTimeout {
    const { unwrap_in_const(&RequestTimeout::try_new(Duration::from_secs(120))) }
}

fn default_trash_days() -> u16 {
    30
}

impl RawServerConfig {
    pub(crate) fn has_secret(&self) -> bool {
        self.db_url.is_some()
    }
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// As the administrator entered it. `DatabaseUrl` of `myctx-database` makes it fit for `sqlx`. The commands of the
    /// database owner have an address of their own and do without this one.
    pub db_url: Option<SecretText>,
    pub bind_addr: SocketAddr,
    pub public_base_url: PublicBaseUrl,
    /// Answer MCP `initialize` and `tools/list` without a token. Tool calls still require one.
    pub public_tool_list: bool,
    pub origins: ServerOriginsConfig,
    /// Normalized canonical browser origins (`base` + `additional`, deduplicated without `:443`).
    pub allowed_origins: Vec<String>,
    pub db_max_connections: PoolConnections,
    pub db_file_pool_connections: PoolConnections,
    pub db_statement_timeout: StatementTimeout,
    pub db_file_statement_timeout: StatementTimeout,
    pub mcp_max_concurrent: ConcurrentRequests,
    pub mcp_max_request_body_bytes: usize,
    pub mcp_request_timeout: RequestTimeout,
    pub file_request_timeout: RequestTimeout,
    /// How long a deleted document, file or version can be restored. 0 deletes it for good at once.
    pub trash_days: u16,
}

impl ServerConfig {
    /// Canonical base URL without trailing slash (e.g. `https://ctx.example.com`).
    pub fn public_base_url_trimmed(&self) -> &str {
        self.public_base_url.as_ref().as_str().trim_end_matches('/')
    }

    /// Host header value for `rmcp`'s `with_allowed_hosts` (e.g. `ctx.example.com` or `127.0.0.1:8090`).
    pub fn public_host(&self) -> Result<String> {
        let url = self.public_base_url.as_ref();
        let host = url
            .host_str()
            .context("server.public_base_url missing host")?;
        Ok(match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        })
    }

    /// RFC 8707 MCP resource identifier (`https://ctx.example.com/mcp`).
    pub fn mcp_resource_uri(&self) -> String {
        format!("{}/mcp", self.public_base_url_trimmed())
    }

    /// Canonical browser origins without default ports (used by `tower-http` CORS).
    pub fn canonical_allowed_origins(&self) -> &[String] {
        &self.allowed_origins
    }

    /// Origins with explicit default ports (`:443` / `:80`) appended for `rmcp 3.13`'s `with_allowed_origins`.
    pub fn rmcp_allowed_origins(&self) -> Result<Vec<String>> {
        let out = self
            .allowed_origins
            .iter()
            .map(|raw| origin_with_explicit_port(raw))
            .collect::<Result<Vec<_>>>()?;
        Ok(out)
    }
}

pub(crate) fn resolve_raw_server(raw: RawServerConfig) -> Result<ServerConfig> {
    let bundled = match raw.origins.base {
        OriginsBase::Bundled => DEFAULT_ALLOWED_ORIGINS,
        OriginsBase::None => &[],
    };
    let allowed_origins = without_repeats(
        bundled
            .iter()
            .map(|origin| (*origin).to_owned())
            .chain(raw.origins.additional.iter().map(BrowserOrigin::canonical)),
    );

    let db_url = raw
        .db_url
        .map(SecretSetting::into_text)
        .transpose()
        .context("invalid server.db_url")?;

    Ok(ServerConfig {
        db_url,
        bind_addr: raw.bind_addr,
        public_base_url: raw.public_base_url,
        public_tool_list: raw.public_tool_list,
        origins: raw.origins,
        allowed_origins,
        db_max_connections: raw.db_max_connections,
        db_file_pool_connections: raw.db_file_pool_connections,
        db_statement_timeout: raw.db_statement_timeout,
        db_file_statement_timeout: raw.db_file_statement_timeout,
        mcp_max_concurrent: raw.mcp_max_concurrent,
        mcp_max_request_body_bytes: raw.mcp_max_request_body_bytes,
        mcp_request_timeout: raw.mcp_request_timeout,
        file_request_timeout: raw.file_request_timeout,
        trash_days: raw.trash_days,
    })
}

fn origin_with_explicit_port(raw: &str) -> Result<String> {
    let parsed = Url::parse(raw).context("invalid origin")?;
    let host = parsed.host_str().context("origin missing host")?;
    let scheme = parsed.scheme();
    let port = parsed
        .port_or_known_default()
        .context("origin missing port")?;
    Ok(format!("{scheme}://{host}:{port}"))
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::fixtures::refused_without_the_secret;
    use crate::{Config, RuntimeSecrets};

    /// Everything after the address would land behind it, as in `https://ctx.example.com/?a/mcp`.
    #[rstest]
    #[case(
        "https://ctx.example.com/?a=DEMO",
        "must not have a query or a fragment."
    )]
    #[case("https://ctx.example.com/?", "must not have a query or a fragment.")]
    #[case(
        "https://ctx.example.com/#DEMO",
        "must not have a query or a fragment."
    )]
    #[case("https://DEMO@ctx.example.com", "must not have a login.")]
    #[case("https://:DEMO@ctx.example.com", "must not have a login.")]
    #[case(
        "https://ctx.example.com/DEMO",
        "must not have a path, because myctx needs a host name of its own."
    )]
    #[case("http://demo.example.com", "must start with https://")]
    #[case("DEMO", "must be an address that starts with https://")]
    fn the_public_address_is_only_an_address(
        #[case] address: &str,
        #[case] reason: &str,
    ) -> Result<()> {
        let toml = format!(
            "[server]\npublic_base_url = \"{address}\"\n[auth.provider]\nissuer = \"https://id.example.com\"\nclient_id = \"myctx\"\n"
        );
        let loaded = Config::from_toml_and_secrets(&toml, RuntimeSecrets::default());
        let reason = format!("line 2, column 19: server.public_base_url: {reason}");
        refused_without_the_secret(loaded, &reason)
    }
}
