pub mod schema;
mod tools;

use std::sync::Arc;

use anyhow::Result;
use http::request::Parts;
use lifecontext_console::SourcesState;
use lifecontext_core::config::Config;
use lifecontext_core::db::DbPools;
use lifecontext_core::error::AppError;
use lifecontext_core::types::{AuthUser, BlobStore, CapabilityStore};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::Extension;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolResult, ContentBlock, Icon, Implementation, ServerCapabilities, ServerConfig,
};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData as McpError, ServerHandler, tool, tool_handler, tool_router};

use crate::schema::{
    CreateUploadLinkInput, GetFileInput, GetItemInput, GetSecretInput, GetSourceItemInput,
    ImportSourceItemInput, ManageCircleInput, ManageItemAccessInput, ManageItemInput,
    ManageItemLinksInput, ManageSourceInput, OrientInput, SaveItemInput, SearchItemsInput,
    SearchSourcesInput, SetSecretInput, UploadFileInput,
};
use crate::tools::ToolDeps;

trait AppErrorMcpExt {
    fn to_mcp_call_result(&self) -> CallToolResult;
}

impl AppErrorMcpExt for AppError {
    fn to_mcp_call_result(&self) -> CallToolResult {
        CallToolResult::error(vec![ContentBlock::text(self.mcp_error_json())])
    }
}

/// Concise server-level instructions injected into MCP clients via `InitializeResult.instructions`.
pub const SERVER_INSTRUCTIONS: &str = "\
You are connected to lifecontext, a personal & family context vault on PostgreSQL 18 with per-user RLS.

Workflow (Orient -> Search -> Inspect):
1. Call `orient` once at start for spaces, circles, tags, recent items, expirations, and connected `sources`.
2. Use `search_items` (EN/RU FTS, \"phrase\", OR, -exclude, typos, `expiring_within_days`) before `get_item`; page long bodies with `body_offset=next_body_offset`.

Writing & Lifecycle:
- Lead `body` with a 1-2 line summary + EN/RU aliases; reuse tags from `orient`; use lowercase `external_key` slugs for `save_item` upserts.
- NEVER write raw SSNs, passport/visa/policy numbers, or PINs in `title`/`body` (masked metadata only; use `get_secret`/`set_secret` only when raw values are needed).
- Pass `expected_version` + `reason` on `save_item` updates and single-item `manage_item` (`archive`, `restore`, `move_space`). Use `manage_item_links` for dossiers & renewed docs.

Access, Files & Sources:
- Only call `manage_circle`/`manage_item_access` when asked; confirm before adding an `owner`, `move_space`, or sharing `has_secret: true`.
- Files: `get_file`, `upload_file` (<= 1 MiB), `create_upload_link` (`raw_upload_url` PUT or mobile `upload_url`).
- Sources (IMAP + Paperless): `search_sources`, `get_source_item`, `import_source_item`, `manage_source` (never ask for passwords/tokens in chat).";

/// Stateless `rmcp 3.13` server handler exposing the typed lifecontext tools.
#[derive(Clone)]
pub struct LifecontextMcpServer {
    deps: ToolDeps,
    tool_router: ToolRouter<Self>,
}

impl LifecontextMcpServer {
    pub fn new(
        config: Arc<Config>,
        pools: DbPools,
        caps: Arc<dyn CapabilityStore>,
        blobs: Arc<dyn BlobStore>,
        sources: Option<Arc<SourcesState>>,
    ) -> Self {
        let mut tool_router = Self::tool_router();
        if !config.server.allow_secrets {
            tool_router.remove_route("get_secret");
            tool_router.remove_route("set_secret");
        }
        if !sources.as_ref().is_some_and(|s| s.sources_enabled()) {
            tool_router.remove_route("search_sources");
            tool_router.remove_route("get_source_item");
            tool_router.remove_route("import_source_item");
            tool_router.remove_route("manage_source");
        }
        Self {
            deps: ToolDeps {
                config,
                pools,
                caps,
                blobs,
                sources,
            },
            tool_router,
        }
    }

    fn extract_auth(parts: &Parts) -> Result<&AuthUser, AppError> {
        parts.extensions.get::<AuthUser>().ok_or_else(|| {
            AppError::Unauthorized("Missing authenticated user context on MCP request.".to_string())
        })
    }

    fn map_result(res: Result<CallToolResult, AppError>) -> Result<CallToolResult, McpError> {
        match res {
            Ok(ok) => Ok(ok),
            Err(err) => Ok(err.to_mcp_call_result()),
        }
    }
}

#[tool_router]
impl LifecontextMcpServer {
    #[tool(
        name = "orient",
        description = "Call once at start to list spaces, circles, tag catalog, recent items, expirations, and connected external sources.",
        annotations(
            title = "Orient",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn orient(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<OrientInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::orient(&self.deps, auth, input).await)
    }

    #[tool(
        name = "search_items",
        description = "Search items (EN/RU FTS + fuzzy), browse by space/tags, or list items expiring within N days.",
        annotations(
            title = "Search Items",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn search_items(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<SearchItemsInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::search_items(&self.deps, auth, input).await)
    }

    #[tool(
        name = "get_item",
        description = "Read an item's metadata, ACLs, links, chunked Markdown body, files, and secret presence (never raw secrets). Optional `version` reads history.",
        annotations(
            title = "Get Item",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_item(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<GetItemInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::get_item(&self.deps, auth, input).await)
    }

    #[tool(
        name = "save_item",
        description = "Create/upsert an item (omit `id`; optional `external_key`) or update an existing item (`id` + `expected_version`). Never put raw secrets in title/body.",
        annotations(
            title = "Save Item",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn save_item(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<SaveItemInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::save_item(&self.deps, auth, input).await)
    }

    #[tool(
        name = "manage_item",
        description = "Soft-archive (`archive`: single item, bulk `ids`, or `file_id`), restore (`restore`: item or `file_id`), or move an item across spaces (`move_space`; needs `confirm_share_secret` if secret attached).",
        annotations(
            title = "Manage Item",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn manage_item(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<ManageItemInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::manage_item(&self.deps, auth, input).await)
    }

    #[tool(
        name = "get_file",
        description = "Get file metadata and a short-lived download link (/f/<tok>). Set `inline_image: true` to inspect small raster images.",
        annotations(
            title = "Get File Link",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_file(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<GetFileInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::get_file(&self.deps, auth, input).await)
    }

    #[tool(
        name = "create_upload_link",
        description = "Create a short-lived upload link (`upload_url` browser form + `raw_upload_url` HTTP PUT for files > 1 MiB).",
        annotations(
            title = "Create Upload Link",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn create_upload_link(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<CreateUploadLinkInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::create_upload_link(&self.deps, auth, input).await)
    }

    #[tool(
        name = "upload_file",
        description = "Directly attach a small text or base64 file (<= 1 MiB) to an active item, optionally replacing `replace_file_id`.",
        annotations(
            title = "Upload File",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn upload_file(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<UploadFileInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::upload_file(&self.deps, auth, input).await)
    }

    #[tool(
        name = "get_secret",
        description = "Read raw sensitive JSON from `vault.secrets` (or historical `version`) only when full ID/policy numbers are needed.",
        annotations(
            title = "Get Vault Secret",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_secret(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<GetSecretInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::get_secret(&self.deps, auth, input).await)
    }

    #[tool(
        name = "set_secret",
        description = "Store or merge raw sensitive key-value pairs in `vault.secrets` (audited by key names only).",
        annotations(
            title = "Set Vault Secret",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn set_secret(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<SetSecretInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::set_secret(&self.deps, auth, input).await)
    }

    #[tool(
        name = "search_sources",
        description = "Read-only live search across connected IMAP mailboxes (with thread grouping) and Paperless-ngx sources.",
        annotations(
            title = "Search Sources",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn search_sources(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<SearchSourcesInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::search_sources(&self.deps, auth, input).await)
    }

    #[tool(
        name = "get_source_item",
        description = "Read-only preview of an IMAP email (`folder`+`uid`+`uidvalidity`) or Paperless document (`document_id`). Zero DB writes.",
        annotations(
            title = "Get Source Item",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_source_item(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<GetSourceItemInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::get_source_item(&self.deps, auth, input).await)
    }

    #[tool(
        name = "import_source_item",
        description = "Idempotently import an IMAP email, IMAP `thread_messages`, or Paperless `document_id` with optional tags, attachments, and item link.",
        annotations(
            title = "Import Source Item",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn import_source_item(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<ImportSourceItemInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::import_source_item(&self.deps, auth, input).await)
    }

    #[tool(
        name = "manage_source",
        description = "Manage connected sources: `setup_link` (15-min passkey link; never ask for passwords/tokens), `sync` (`auto` IMAP), `update` (name/sync_mode/enabled), or `dismiss`/`undismiss` feed items.",
        annotations(
            title = "Manage Source",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn manage_source(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<ManageSourceInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::manage_source(&self.deps, auth, input).await)
    }

    #[tool(
        name = "manage_circle",
        description = "List circles (incl. archived) + `known_users` (`list`), or mutate circles/membership (`create`, `update`, `archive`, `restore`, `invite`, `set_role`, `remove`, `leave`) when asked.",
        annotations(
            title = "Manage Circle",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn manage_circle(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<ManageCircleInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::manage_circle(&self.deps, auth, input).await)
    }

    #[tool(
        name = "manage_item_access",
        description = "Manage direct user ACLs or circle links on a document when asked. Requires `confirm_share_secret: true` if a vault secret is attached.",
        annotations(
            title = "Manage Item Access",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn manage_item_access(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<ManageItemAccessInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::manage_item_access(&self.deps, auth, input).await)
    }

    #[tool(
        name = "manage_item_links",
        description = "Upsert (`link`) or remove (`unlink`) a typed directional link between two items (requires write on `from_id`, read on `to_id`).",
        annotations(
            title = "Manage Item Links",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn manage_item_links(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<ManageItemLinksInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::manage_item_links(&self.deps, auth, input).await)
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for LifecontextMcpServer {
    fn get_info(&self) -> ServerConfig {
        let base = self.deps.config.server.public_base_url_trimmed();
        let icons = vec![
            Icon::new(format!("{base}/icon.png"))
                .with_mime_type("image/png")
                .with_sizes(vec!["128x128".to_string()]),
            Icon::new(format!("{base}/icon.svg"))
                .with_mime_type("image/svg+xml")
                .with_sizes(vec!["any".to_string()]),
        ];
        let mut info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions(SERVER_INSTRUCTIONS);
        info.server_info = Implementation::new("lifecontext-mcp", env!("CARGO_PKG_VERSION"))
            .with_title("lifecontext")
            .with_description("Personal & family context vault on PostgreSQL 18")
            .with_website_url(base)
            .with_icons(icons);
        info
    }
}

/// Build the stateless JSON Streamable HTTP MCP service (`rmcp 3.13`) configured per RFC Sec 4.2.
pub fn streamable_http_service(
    config: Arc<Config>,
    pools: DbPools,
    caps: Arc<dyn CapabilityStore>,
    blobs: Arc<dyn BlobStore>,
    sources: Option<Arc<SourcesState>>,
) -> Result<StreamableHttpService<LifecontextMcpServer, NeverSessionManager>> {
    let public_host = config.server.public_host()?;
    let rmcp_origins = config.auth.rmcp_allowed_origins()?;
    let max_body = config.server.mcp_max_request_body_bytes;

    let http_config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_allowed_hosts([public_host])
        .with_allowed_origins(rmcp_origins)
        .with_max_request_body_bytes(max_body);

    let server = LifecontextMcpServer::new(config, pools, caps, blobs, sources);

    Ok(StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(NeverSessionManager::default()),
        http_config,
    ))
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;

    use super::*;

    #[test]
    fn server_instructions_cover_core_rules_and_stay_concise() {
        assert!(SERVER_INSTRUCTIONS.contains("orient"));
        assert!(SERVER_INSTRUCTIONS.contains("search_items"));
        assert!(SERVER_INSTRUCTIONS.contains("get_item"));
        assert!(SERVER_INSTRUCTIONS.contains("EN/RU"));
        assert!(SERVER_INSTRUCTIONS.contains("external_key"));
        assert!(SERVER_INSTRUCTIONS.contains("NEVER write raw SSNs"));
        assert!(SERVER_INSTRUCTIONS.contains("get_secret"));
        assert!(SERVER_INSTRUCTIONS.contains("set_secret"));
        assert!(SERVER_INSTRUCTIONS.contains("expected_version"));
        assert!(SERVER_INSTRUCTIONS.contains("manage_item"));
        assert!(SERVER_INSTRUCTIONS.contains("move_space"));
        assert!(SERVER_INSTRUCTIONS.contains("create_upload_link"));
        assert!(SERVER_INSTRUCTIONS.contains("upload_file"));
        assert!(SERVER_INSTRUCTIONS.contains("raw_upload_url"));
        assert!(SERVER_INSTRUCTIONS.contains("get_file"));
        assert!(SERVER_INSTRUCTIONS.contains("manage_circle"));
        assert!(SERVER_INSTRUCTIONS.contains("manage_item_access"));
        assert!(SERVER_INSTRUCTIONS.contains("manage_item_links"));
        assert!(SERVER_INSTRUCTIONS.contains("search_sources"));
        assert!(SERVER_INSTRUCTIONS.contains("get_source_item"));
        assert!(SERVER_INSTRUCTIONS.contains("import_source_item"));
        assert!(SERVER_INSTRUCTIONS.contains("manage_source"));
        assert!(
            SERVER_INSTRUCTIONS.len() < 1600,
            "instructions should stay compact for mobile context windows (actual: {} bytes)",
            SERVER_INSTRUCTIONS.len()
        );
    }

    #[test]
    fn tool_router_registers_all_seventeen_tools_with_expected_annotations_and_budget()
    -> anyhow::Result<()> {
        let router = LifecontextMcpServer::tool_router();
        let tools = router.list_all();
        assert_eq!(tools.len(), 17);

        let mut names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
        names.sort_unstable();
        let mut expected = vec![
            "create_upload_link",
            "get_file",
            "get_item",
            "get_secret",
            "get_source_item",
            "import_source_item",
            "manage_circle",
            "manage_item",
            "manage_item_access",
            "manage_item_links",
            "manage_source",
            "orient",
            "save_item",
            "search_items",
            "search_sources",
            "set_secret",
            "upload_file",
        ];
        expected.sort_unstable();
        assert_eq!(names, expected);

        let mut per_tool: Vec<(&str, usize)> = tools
            .iter()
            .map(|t| {
                (
                    t.name.as_ref(),
                    serde_json::to_string(t).unwrap_or_default().len(),
                )
            })
            .collect();
        per_tool.sort_by_key(|(_, sz)| std::cmp::Reverse(*sz));
        let serialized_bytes = serde_json::to_string(&tools)?.len();
        assert!(
            serialized_bytes < 18_000,
            "serialized tools/list JSON must stay < 18,000 bytes (actual: {serialized_bytes} bytes; breakdown: {per_tool:?})"
        );

        let by_name = |name: &str| {
            tools
                .iter()
                .find(|t| t.name.as_ref() == name)
                .with_context(|| format!("missing tool {name}"))
        };

        for ro in [
            "orient",
            "search_items",
            "get_item",
            "get_file",
            "get_secret",
        ] {
            let ann = by_name(ro)?.annotations.as_ref().context("annotations")?;
            assert_eq!(ann.read_only_hint, Some(true), "{ro} read_only_hint");
            assert_eq!(ann.destructive_hint, Some(false), "{ro} destructive_hint");
            assert_eq!(ann.idempotent_hint, Some(true), "{ro} idempotent_hint");
            assert_eq!(ann.open_world_hint, Some(false), "{ro} open_world_hint");
        }

        for destructive in ["manage_item", "manage_circle", "manage_item_access"] {
            let ann = by_name(destructive)?
                .annotations
                .as_ref()
                .context("annotations")?;
            assert_eq!(
                ann.read_only_hint,
                Some(false),
                "{destructive} read_only_hint"
            );
            assert_eq!(
                ann.destructive_hint,
                Some(true),
                "{destructive} destructive_hint"
            );
            assert_eq!(
                ann.open_world_hint,
                Some(false),
                "{destructive} open_world_hint"
            );
        }

        let manage_item_ann = by_name("manage_item")?
            .annotations
            .as_ref()
            .context("annotations")?;
        assert_eq!(manage_item_ann.idempotent_hint, Some(true));

        for non_idempotent_acl in ["manage_circle", "manage_item_access"] {
            let ann = by_name(non_idempotent_acl)?
                .annotations
                .as_ref()
                .context("annotations")?;
            assert_eq!(
                ann.idempotent_hint,
                Some(false),
                "{non_idempotent_acl} idempotent_hint"
            );
        }

        for non_destructive_write in [
            "save_item",
            "create_upload_link",
            "upload_file",
            "set_secret",
            "manage_item_links",
        ] {
            let ann = by_name(non_destructive_write)?
                .annotations
                .as_ref()
                .context("annotations")?;
            assert_eq!(
                ann.read_only_hint,
                Some(false),
                "{non_destructive_write} read_only_hint"
            );
            assert_eq!(
                ann.destructive_hint,
                Some(false),
                "{non_destructive_write} destructive_hint"
            );
            assert_eq!(
                ann.open_world_hint,
                Some(false),
                "{non_destructive_write} open_world_hint"
            );
        }

        for ro_open_world in ["search_sources", "get_source_item"] {
            let ann = by_name(ro_open_world)?
                .annotations
                .as_ref()
                .context("annotations")?;
            assert_eq!(
                ann.read_only_hint,
                Some(true),
                "{ro_open_world} read_only_hint"
            );
            assert_eq!(
                ann.destructive_hint,
                Some(false),
                "{ro_open_world} destructive_hint"
            );
            assert_eq!(
                ann.idempotent_hint,
                Some(true),
                "{ro_open_world} idempotent_hint"
            );
            assert_eq!(
                ann.open_world_hint,
                Some(true),
                "{ro_open_world} open_world_hint"
            );
        }

        let import_ann = by_name("import_source_item")?
            .annotations
            .as_ref()
            .context("annotations")?;
        assert_eq!(import_ann.read_only_hint, Some(false));
        assert_eq!(import_ann.destructive_hint, Some(false));
        assert_eq!(import_ann.idempotent_hint, Some(true));
        assert_eq!(import_ann.open_world_hint, Some(true));

        let manage_source_ann = by_name("manage_source")?
            .annotations
            .as_ref()
            .context("annotations")?;
        assert_eq!(manage_source_ann.read_only_hint, Some(false));
        assert_eq!(manage_source_ann.destructive_hint, Some(false));
        assert_eq!(manage_source_ann.idempotent_hint, Some(false));
        assert_eq!(manage_source_ann.open_world_hint, Some(true));

        let set_secret_ann = by_name("set_secret")?
            .annotations
            .as_ref()
            .context("annotations")?;
        assert_eq!(set_secret_ann.idempotent_hint, Some(true));

        let upload_file_ann = by_name("upload_file")?
            .annotations
            .as_ref()
            .context("annotations")?;
        assert_eq!(upload_file_ann.idempotent_hint, Some(false));

        let links_ann = by_name("manage_item_links")?
            .annotations
            .as_ref()
            .context("annotations")?;
        assert_eq!(links_ann.idempotent_hint, Some(true));

        Ok(())
    }

    #[test]
    fn extract_auth_fails_closed_when_missing_from_http_parts() -> anyhow::Result<()> {
        let req = http::Request::builder().uri("/mcp").body(())?;
        let (parts, _) = req.into_parts();
        let Err(err) = LifecontextMcpServer::extract_auth(&parts) else {
            anyhow::bail!("expected UNAUTHORIZED error");
        };
        assert_eq!(err.status_code(), http::StatusCode::UNAUTHORIZED);
        Ok(())
    }

    #[tokio::test]
    async fn server_info_exposes_brand_title_and_png_svg_icons() -> anyhow::Result<()> {
        use base64::Engine as _;
        use secrecy::SecretString;
        use sqlx::postgres::PgPoolOptions;

        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let mut der = [0u8; 48];
        der[..16].copy_from_slice(&[
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ]);
        der[16..].copy_from_slice(&key.to_bytes());
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(der)
        );
        let toml = r#"
[server]
public_base_url = "https://ctx.example.com/"

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
rauthy_internal_url = "http://127.0.0.1:8085"
"#;
        let secrets = lifecontext_core::config::RuntimeSecrets {
            db_url: SecretString::from(
                "postgres://lifecontext_mcp:pw@127.0.0.1/context".to_string(),
            ),
            oauth_signing_key_pem: SecretString::from(pem.clone()),
            oauth_signing_key_path: None,
            oidc_client_secret: None,
            oidc_client_secret_path: None,
            oidc_client_secrets: Default::default(),
            oidc_client_secret_paths: Default::default(),
            sources_key: None,
            sources_key_path: None,
            store_secrets: Default::default(),
        };
        let config = Arc::new(Config::from_toml_and_secrets(toml, secrets)?);
        let main_pool =
            PgPoolOptions::new().connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1/context")?;
        let file_pool =
            PgPoolOptions::new().connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1/context")?;
        let pools = DbPools::from_pools(main_pool, file_pool, 10_000, 30_000);
        let blob_dir = std::env::temp_dir().join(format!("lc-mcp-info-{}", uuid::Uuid::now_v7()));
        let blobs: Arc<dyn BlobStore> =
            Arc::new(lifecontext_files::LocalFsBlobStore::open(blob_dir.clone())?);
        let caps: Arc<dyn CapabilityStore> = Arc::new(
            lifecontext_files::InMemoryCapabilityStore::from_config(&config.files),
        );
        let server = LifecontextMcpServer::new(
            config.clone(),
            pools.clone(),
            caps.clone(),
            blobs.clone(),
            None,
        );
        // With allow_secrets = true (default) and sources disabled -> 13 tools.
        assert_eq!(server.tool_router.list_all().len(), 13);

        // With allow_secrets = false and sources enabled -> 15 tools; with both enabled -> 17 tools.
        let toml_no_secrets = format!(
            r#"
[server]
public_base_url = "https://ctx.example.com/"
allow_secrets = false

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
rauthy_internal_url = "http://127.0.0.1:8085"

[files]
blob_dir = "{blob_dir}"

[sources]
enabled = true
"#,
            blob_dir = blob_dir.display()
        );
        let secrets_with_sources = lifecontext_core::config::RuntimeSecrets {
            db_url: SecretString::from(
                "postgres://lifecontext_mcp:pw@127.0.0.1/context".to_string(),
            ),
            oauth_signing_key_pem: SecretString::from(pem),
            oauth_signing_key_path: None,
            oidc_client_secret: None,
            oidc_client_secret_path: None,
            oidc_client_secrets: Default::default(),
            oidc_client_secret_paths: Default::default(),
            sources_key: Some(SecretString::from("a5".repeat(32))),
            sources_key_path: None,
            store_secrets: Default::default(),
        };
        let cfg_no_secrets = Arc::new(Config::from_toml_and_secrets(
            &toml_no_secrets,
            secrets_with_sources,
        )?);
        let verified_key = cfg_no_secrets.verify_runtime_prereqs()?;
        let oauth = Arc::new(lifecontext_oauth::OAuthState::new(
            cfg_no_secrets.clone(),
            pools.clone(),
            verified_key,
        )?);
        let cipher = Arc::new(lifecontext_sources::SourceCipher::new(
            &*cfg_no_secrets
                .secrets
                .parse_sources_key()?
                .context("expected sources key")?,
        )?);
        let sync = Arc::new(lifecontext_sources::SourceSyncEngine::new(
            cfg_no_secrets.clone(),
            pools.clone(),
            blobs.clone(),
            cipher,
        ));
        let sem = Arc::new(tokio::sync::Semaphore::new(2));
        let sources_state = Arc::new(SourcesState {
            config: cfg_no_secrets.clone(),
            pools: pools.clone(),
            oauth,
            sync: Some(sync),
            drafts: Some(Arc::new(lifecontext_sources::SourceDraftStore::new())),
            blobs: blobs.clone(),
            transfer_semaphore: sem.clone(),
            multipart: Arc::new(lifecontext_files::MultipartUploadService::new(
                cfg_no_secrets.clone(),
                pools.clone(),
                None,
                sem,
            )),
        });

        let server_no_secrets = LifecontextMcpServer::new(
            cfg_no_secrets.clone(),
            pools.clone(),
            caps.clone(),
            blobs.clone(),
            Some(sources_state.clone()),
        );
        assert_eq!(server_no_secrets.tool_router.list_all().len(), 15);
        assert!(
            !server_no_secrets
                .tool_router
                .list_all()
                .iter()
                .any(|t| matches!(t.name.as_ref(), "get_secret" | "set_secret"))
        );

        let server_all = LifecontextMcpServer::new(config, pools, caps, blobs, Some(sources_state));
        assert_eq!(server_all.tool_router.list_all().len(), 17);

        let info = server.get_info();
        assert_eq!(info.server_info.name, "lifecontext-mcp");
        assert_eq!(info.server_info.title.as_deref(), Some("lifecontext"));
        assert_eq!(
            info.server_info.website_url.as_deref(),
            Some("https://ctx.example.com")
        );
        let icons = info.server_info.icons.context("server_info.icons")?;
        assert_eq!(icons.len(), 2);
        assert_eq!(icons[0].src, "https://ctx.example.com/icon.png");
        assert_eq!(icons[0].mime_type.as_deref(), Some("image/png"));
        assert_eq!(icons[1].src, "https://ctx.example.com/icon.svg");
        assert_eq!(icons[1].mime_type.as_deref(), Some("image/svg+xml"));

        let _ = std::fs::remove_dir_all(&blob_dir);
        Ok(())
    }
}
