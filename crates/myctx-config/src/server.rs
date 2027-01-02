use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_secret::SecretText;
use myctx_types::DatabaseKey;
use nutype::nutype;
use serde::Deserialize;
use url::{Origin, Url};

use crate::encrypted::KeySource;
use crate::entered::{
    AddressRefused, https_or_this_machine, no_login, no_path, no_query_or_fragment, url,
    web_address, without_repeats, without_slashes_at_the_end,
};
use crate::limits::{
    ConcurrentRequests, PoolConnections, RequestTimeout, StatementTimeout, unwrap_in_const,
};
use crate::secrets::SecretSetting;

/// Browser origins included unless the administrator sets the base to "none".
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
struct BrowserOrigin(#[serde(deserialize_with = "url")] Url);

/// A login has no effect, because it is not part of an origin.
fn an_origin(url: &Url) -> Result<(), AddressRefused> {
    web_address(url)?;
    no_path(url)?;
    no_query_or_fragment(url)
}

/// Base browser origin list mode for `[server.origins]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OriginsBase {
    #[default]
    Bundled,
    None,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerOriginsConfig {
    #[serde(default)]
    base: OriginsBase,
    #[serde(default)]
    additional: Vec<BrowserOrigin>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawServerConfig {
    pub(crate) db_url: Option<SecretSetting>,
    pub(crate) database_key: Option<KeySource>,
    #[serde(default = "default_bind_addr")]
    pub(crate) bind_addr: SocketAddr,
    pub(crate) public_base_url: Option<PublicBaseUrl>,
    #[serde(default)]
    public_tool_list: bool,
    #[serde(default)]
    origins: ServerOriginsConfig,
    #[serde(default = "default_db_max_connections")]
    pub(crate) db_max_connections: PoolConnections,
    #[serde(default = "default_db_file_pool_connections")]
    pub(crate) db_file_pool_connections: PoolConnections,
    #[serde(default = "default_db_statement_timeout")]
    db_statement_timeout: StatementTimeout,
    #[serde(default = "default_db_file_statement_timeout")]
    db_file_statement_timeout: StatementTimeout,
    #[serde(default = "default_mcp_max_concurrent")]
    mcp_max_concurrent: ConcurrentRequests,
    #[serde(default = "default_mcp_max_request_body_bytes")]
    pub(crate) mcp_max_request_body_bytes: usize,
    #[serde(default = "default_mcp_request_timeout")]
    mcp_request_timeout: RequestTimeout,
    #[serde(default = "default_file_request_timeout")]
    file_request_timeout: RequestTimeout,
    #[serde(default = "default_trash_days")]
    trash_days: u16,
}

pub(crate) fn default_bind_addr() -> SocketAddr {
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

#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// The commands of the database owner have an address of their own and do without this one.
    pub db_url: Option<SecretText>,
    pub database_key: Option<Arc<DatabaseKey>>,
    pub bind_addr: SocketAddr,
    pub public_base_url: PublicBaseUrl,
    /// Answer MCP `initialize` and `tools/list` without a token. Tool calls still require one.
    pub public_tool_list: bool,
    /// The selected origins, each once, with the bundled ones first.
    pub allowed_origins: Vec<Origin>,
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

    /// The public host, including the port if it differs from the default for the scheme.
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
}

impl crate::Config {
    /// During the move, the database key is next to the old main key. Never interpret a key as a path.
    pub fn old_main_key_file() -> Result<Option<PathBuf>> {
        let Some(file) = std::env::var_os("MYCTX_MAIN_KEY_FILE").filter(|v| !v.is_empty()) else {
            return Ok(None);
        };
        let path = PathBuf::from(file);
        anyhow::ensure!(
            path.is_absolute() && path.file_name().is_some(),
            "MYCTX_MAIN_KEY_FILE must name an absolute path"
        );
        Ok(Some(path))
    }

    /// Commands that inspect both lines during a replacement use the same source as startup.
    pub fn active_database_key_source() -> Result<Option<KeySource>> {
        let (source, encrypted) = Self::database_key_source()?.unwrap_or_default();
        resolve_key_source(source, encrypted, Self::old_main_key_file()?)
    }

    /// Read the key as at startup, without requiring settings for unrelated services.
    pub fn load_database_key() -> Result<Option<DatabaseKey>> {
        read_database_key(Self::active_database_key_source()?)
    }
}

fn resolve_key_source(
    source: Option<KeySource>,
    encrypted: bool,
    old: Option<PathBuf>,
) -> Result<Option<KeySource>> {
    let Some(old) = old else { return Ok(source) };
    let file = old.with_file_name("database_key");
    anyhow::ensure!(
        !encrypted
            && source.as_ref().is_none_or(|key| {
                key.file_path()
                    .is_some_and(|path| path.as_os_str() == file.as_os_str())
            }),
        "unset MYCTX_MAIN_KEY_FILE and use server.database_key"
    );
    tracing::warn!(
        "set server.database_key to the database_key file beside the old main key and unset MYCTX_MAIN_KEY_FILE"
    );
    Ok(Some(KeySource::File { file }))
}

fn read_database_key(source: Option<KeySource>) -> Result<Option<DatabaseKey>> {
    let Some(source) = source else {
        return Ok(None);
    };
    let text = source.read().context("cannot read server.database_key")?;
    Ok(Some(
        DatabaseKey::parse(&text).context("invalid server.database_key")?,
    ))
}

pub(crate) fn resolve_raw_server(raw: RawServerConfig, encrypted: bool) -> Result<ServerConfig> {
    let bundled = match raw.origins.base {
        OriginsBase::Bundled => DEFAULT_ALLOWED_ORIGINS,
        OriginsBase::None => &[],
    };
    let bundled = bundled
        .iter()
        .map(|entry| Url::parse(entry).map(|url| url.origin()))
        .collect::<Result<Vec<_>, _>>()
        .context("invalid bundled origin")?;
    let additional = raw
        .origins
        .additional
        .iter()
        .map(|entry| entry.as_ref().origin());
    let allowed_origins = without_repeats(bundled.into_iter().chain(additional));

    let db_url = raw
        .db_url
        .map(SecretSetting::into_text)
        .transpose()
        .context("invalid server.db_url")?;

    let source = resolve_key_source(
        raw.database_key,
        encrypted,
        crate::Config::old_main_key_file()?,
    )?;
    Ok(ServerConfig {
        db_url,
        database_key: read_database_key(source)?.map(Arc::new),
        bind_addr: raw.bind_addr,
        public_base_url: raw
            .public_base_url
            .context("missing server.public_base_url")?,
        public_tool_list: raw.public_tool_list,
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

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::fixtures::refused_without_the_secret;
    use crate::{Config, RuntimeSecrets};

    #[test]
    fn the_old_variable_only_allows_its_adjacent_file_in_plain_settings() -> Result<()> {
        let resolve = |source, encrypted| {
            resolve_key_source(source, encrypted, Some(PathBuf::from("/keys/main_key")))
        };
        let named = |path: &str| Some(KeySource::File { file: path.into() });
        let adjacent = "/keys/database_key";
        [None, named(adjacent)].into_iter().try_for_each(|source| {
            assert!(resolve(source.clone(), true).is_err());
            let key = resolve(source, false)?.context("missing adjacent file")?;
            assert_eq!(key.file_path(), Some(std::path::Path::new(adjacent)));
            anyhow::Ok(())
        })?;
        assert!(
            ["/keys/other", "/other/database_key", "/keys/./database_key"]
                .into_iter()
                .all(|other| resolve(named(other), false).is_err())
        );
        assert!(resolve(Some(KeySource::Text("DEMO".into())), false).is_err());
        Ok(())
    }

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
