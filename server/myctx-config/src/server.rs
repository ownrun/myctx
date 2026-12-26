use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_types::is_loopback_url;
use serde::Deserialize;
use serde::de::IgnoredAny;
use url::Url;

use crate::defaults::{
    default_bind_addr, default_db_file_pool_connections, default_db_file_statement_timeout,
    default_db_max_connections, default_db_statement_timeout, default_file_request_timeout,
    default_mcp_max_concurrent, default_mcp_max_request_body_bytes, default_mcp_request_timeout,
};
use crate::duration::deserialize_duration;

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
    #[serde(default = "default_bind_addr")]
    bind_addr: SocketAddr,
    public_base_url: String,
    /// Removed. Accepted so that an old file still loads.
    #[serde(default)]
    allow_secrets: Option<IgnoredAny>,
    #[serde(default)]
    public_tool_list: bool,
    #[serde(default)]
    origins: ServerOriginsConfig,
    #[serde(default = "default_db_max_connections")]
    db_max_connections: u32,
    #[serde(default = "default_db_file_pool_connections")]
    db_file_pool_connections: u32,
    #[serde(
        default = "default_db_statement_timeout",
        deserialize_with = "deserialize_duration"
    )]
    db_statement_timeout: Duration,
    #[serde(
        default = "default_db_file_statement_timeout",
        deserialize_with = "deserialize_duration"
    )]
    db_file_statement_timeout: Duration,
    #[serde(default = "default_mcp_max_concurrent")]
    mcp_max_concurrent: usize,
    #[serde(default = "default_mcp_max_request_body_bytes")]
    mcp_max_request_body_bytes: usize,
    #[serde(
        default = "default_mcp_request_timeout",
        deserialize_with = "deserialize_duration"
    )]
    mcp_request_timeout: Duration,
    #[serde(
        default = "default_file_request_timeout",
        deserialize_with = "deserialize_duration"
    )]
    file_request_timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_addr: SocketAddr,
    pub public_base_url: Url,
    /// Answer MCP `initialize` and `tools/list` without a token. Tool calls still require one.
    pub public_tool_list: bool,
    pub origins: ServerOriginsConfig,
    /// Normalized canonical browser origins (`base` + `additional`, deduplicated without `:443`).
    pub allowed_origins: Vec<String>,
    pub db_max_connections: u32,
    pub db_file_pool_connections: u32,
    pub db_statement_timeout: Duration,
    pub db_file_statement_timeout: Duration,
    pub mcp_max_concurrent: usize,
    pub mcp_max_request_body_bytes: usize,
    pub mcp_request_timeout: Duration,
    pub file_request_timeout: Duration,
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
    let public_url = Url::parse(&raw.public_base_url)
        .with_context(|| format!("invalid server.public_base_url: {}", raw.public_base_url))?;
    if !matches!(public_url.scheme(), "https" | "http") || public_url.host_str().is_none() {
        anyhow::bail!(
            "server.public_base_url must be http(s) with a host: {}",
            raw.public_base_url
        );
    }
    if public_url.scheme() == "http" && !is_loopback_url(&public_url) {
        anyhow::bail!(
            "server.public_base_url must use https:// for non-loopback hosts: {}",
            raw.public_base_url
        );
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
    raw.origins.additional.iter().try_for_each(|origin| {
        let canonical = canonicalize_origin(origin)?;
        if seen_origins.insert(canonical.clone()) {
            allowed_origins.push(canonical);
        }
        anyhow::Ok(())
    })?;

    if !raw.db_statement_timeout.is_zero() && raw.db_statement_timeout.as_millis() == 0 {
        anyhow::bail!("server.db_statement_timeout must be at least 1ms (or 0s)");
    }
    if !raw.db_file_statement_timeout.is_zero() && raw.db_file_statement_timeout.as_millis() == 0 {
        anyhow::bail!("server.db_file_statement_timeout must be at least 1ms (or 0s)");
    }

    if raw.allow_secrets.is_some() {
        tracing::warn!(
            "server.allow_secrets is ignored: secret files always work, and secret fields work when the server has a key"
        );
    }

    Ok(ServerConfig {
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
    })
}

/// Sanitize an OAuth actor string to `[a-z0-9._-]`, max 48 chars, fallback `"mcp-remote"`.
pub fn sanitize_actor(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "mcp-remote".to_string()
    } else {
        cleaned
    }
}

fn canonicalize_origin(raw: &str) -> Result<String> {
    let parsed = Url::parse(raw).with_context(|| format!("invalid origin {raw:?}"))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        anyhow::bail!("origin must use http or https scheme: {raw:?}");
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        anyhow::bail!("origin must not include a path: {raw:?}");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        anyhow::bail!("origin must not include query or fragment: {raw:?}");
    }
    let host = parsed.host_str().context("origin missing host")?;
    let scheme = parsed.scheme();
    Ok(match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    })
}

fn origin_with_explicit_port(raw: &str) -> Result<String> {
    let parsed = Url::parse(raw).with_context(|| format!("invalid origin {raw:?}"))?;
    let host = parsed.host_str().context("origin missing host")?;
    let scheme = parsed.scheme();
    let port = parsed
        .port_or_known_default()
        .context("origin missing port")?;
    Ok(format!("{scheme}://{host}:{port}"))
}
