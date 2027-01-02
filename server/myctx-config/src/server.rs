use std::collections::HashSet;
use std::net::SocketAddr;

use anyhow::{Context, Result};
use myctx_secret::SecretText;
use myctx_types::is_loopback_url;
use serde::Deserialize;
use url::Url;

use crate::defaults::{
    default_bind_addr, default_db_file_pool_connections, default_db_file_statement_timeout,
    default_db_max_connections, default_db_statement_timeout, default_file_request_timeout,
    default_mcp_max_concurrent, default_mcp_max_request_body_bytes, default_mcp_request_timeout,
    default_trash_days,
};
use crate::limits::{ConcurrentRequests, PoolConnections, RequestTimeout, StatementTimeout};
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
    pub additional: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawServerConfig {
    db_url: Option<SecretSetting>,
    #[serde(default = "default_bind_addr")]
    bind_addr: SocketAddr,
    public_base_url: String,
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
    pub public_base_url: Url,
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
        self.public_base_url.as_str().trim_end_matches('/')
    }

    /// Host header value for `rmcp`'s `with_allowed_hosts` (e.g. `ctx.example.com` or `127.0.0.1:8090`).
    pub fn public_host(&self) -> Result<String> {
        let host = self
            .public_base_url
            .host_str()
            .context("server.public_base_url missing host")?;
        Ok(match self.public_base_url.port() {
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

pub fn resolve_raw_server(raw: RawServerConfig) -> Result<ServerConfig> {
    let public_url = Url::parse(&raw.public_base_url).context("invalid server.public_base_url")?;
    if !matches!(public_url.scheme(), "https" | "http") || public_url.host_str().is_none() {
        anyhow::bail!("server.public_base_url must be http(s) with a host");
    }
    if public_url.scheme() == "http" && !is_loopback_url(&public_url) {
        anyhow::bail!("server.public_base_url must use https:// for non-loopback hosts");
    }
    if !public_url.username().is_empty()
        || public_url.password().is_some()
        || public_url.query().is_some()
        || public_url.fragment().is_some()
    {
        anyhow::bail!("server.public_base_url must not have a login, a query or a fragment");
    }
    let mut public_base_url = public_url;
    let trimmed_path = public_base_url.path().trim_end_matches('/').to_string();
    public_base_url.set_path(&trimmed_path);

    let mut allowed_origins = Vec::new();
    let mut seen_origins = HashSet::new();
    if raw.origins.base == OriginsBase::Bundled {
        DEFAULT_ALLOWED_ORIGINS.iter().try_for_each(|origin| {
            let canonical = canonicalize_origin(origin)?;
            if seen_origins.insert(canonical.clone()) {
                allowed_origins.push(canonical);
            }
            anyhow::Ok(())
        })?;
    }
    let mut additional = raw.origins.additional.iter().enumerate();
    additional.try_for_each(|(index, origin)| {
        let canonical = canonicalize_origin(origin)
            .with_context(|| format!("server.origins.additional, entry {}", index + 1))?;
        if seen_origins.insert(canonical.clone()) {
            allowed_origins.push(canonical);
        }
        anyhow::Ok(())
    })?;

    let db_url = raw
        .db_url
        .map(SecretSetting::into_text)
        .transpose()
        .context("invalid server.db_url")?;

    Ok(ServerConfig {
        db_url,
        bind_addr: raw.bind_addr,
        public_base_url,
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

fn canonicalize_origin(raw: &str) -> Result<String> {
    let parsed = Url::parse(raw).context("invalid origin")?;
    if !matches!(parsed.scheme(), "https" | "http") {
        anyhow::bail!("origin must use http or https scheme");
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        anyhow::bail!("origin must not include a path");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        anyhow::bail!("origin must not include query or fragment");
    }
    let host = parsed.host_str().context("origin missing host")?;
    let scheme = parsed.scheme();
    Ok(match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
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
