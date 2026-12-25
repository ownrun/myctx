mod schema;
mod tools;

use std::sync::Arc;

use anyhow::Result;
use http::request::Parts;
use myctx_blobs::{BlobStore, StoreRegistry};
use myctx_core::config::Config;
use myctx_core::db::DbPools;
use myctx_core::error::AppError;
use myctx_core::types::AuthUser;
use myctx_sources::SourcesHandle;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::Extension;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CacheScope, CallToolResult, ContentBlock, Icon, Implementation, InitializeRequestParams,
    InitializeResult, ListToolsResult, PaginatedRequestParams, ProtocolVersion, ServerCapabilities,
    ServerConfig,
};
use rmcp::service::RequestContext;
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler, tool, tool_handler, tool_router};

use crate::schema::documents::{
    GetDocumentInput, ManageDocumentInput, OrientInput, SaveDocumentInput, SearchDocumentsInput,
};
use crate::schema::files::{
    CreateUploadLinkInput, GetFileInput, SearchFilesInput, UploadFileInput,
};
use crate::schema::secrets::GetSecretInput;
use crate::schema::sharing::{
    ManageCircleInput, ManageDocumentAccessInput, ManageDocumentLinksInput,
};
use crate::schema::sources::{
    GetSourceDocumentInput, ImportSourceDocumentInput, ManageSourceInput, SearchSourcesInput,
};
use crate::tools::ToolDeps;

trait AppErrorMcpExt {
    fn to_mcp_call_result(&self) -> CallToolResult;
}

impl AppErrorMcpExt for AppError {
    fn to_mcp_call_result(&self) -> CallToolResult {
        self.log_hidden_cause();
        CallToolResult::error(vec![ContentBlock::text(self.mcp_error_json())])
    }
}

/// Concise server-level instructions injected into MCP clients via `InitializeResult.instructions`.
pub const SERVER_INSTRUCTIONS: &str = "\
myctx stores private and shared documents.

Workflow:
1. Start with `orient` for spaces, circles, recent documents, tags and sources.
2. Use `search_documents` (stemmed FTS, \"phrase\", OR, -exclude, typos, `expiring_within_days`) before `get_document`. See `matches` for files, pages and secret fields. Page bodies with `body_offset=next_body_offset`.

Writing & Lifecycle:
- Lead `body` with a short summary. Reuse tags from `orient` and lowercase `external_key` slugs for `save_document` upserts.
- On create or title/body edits, derive `search_aliases` only from the document. Use requested languages or infer them from the document and conversation. All readers can search aliases. Exclude secrets and private chat details.
- NEVER write raw SSNs, passport/visa/policy numbers, or PINs in `title`/`body` (masked metadata only).
- Pass `expected_version` + `reason` on `save_document` updates and single-document `manage_document` (`archive`, `restore`, `move_space`). Link renewals with `manage_document_links`.

Access, Files & Sources:
- Use `get_secret` only on explicit request. Confirm the document and field or file. Never ask for the value.
- Use `manage_circle`/`manage_document_access` only if asked. Confirm before adding an `owner`, `move_space`, or sharing `has_secret: true`.
- Files: `search_files`, `get_file`, `upload_file` (small direct uploads), `create_upload_link` (`raw_upload_url` PUT or mobile `upload_url`).
- Sources (IMAP + Paperless): `search_sources`, `get_source_document`, `import_source_document`, `manage_source` (never ask for passwords/tokens in chat).";

/// Stateless `rmcp 3.13` server handler exposing the typed myctx tools.
#[derive(Clone)]
pub struct MyctxMcpServer {
    deps: ToolDeps,
    tool_router: ToolRouter<Self>,
}

impl MyctxMcpServer {
    pub fn new(
        config: Arc<Config>,
        pools: DbPools,
        blobs: Arc<dyn BlobStore>,
        sources: Option<SourcesHandle>,
    ) -> Self {
        let mut tool_router = Self::tool_router();
        if !config.server.allow_secrets {
            tool_router.remove_route("get_secret");
        }
        if sources.is_none() {
            tool_router.remove_route("search_sources");
            tool_router.remove_route("get_source_document");
            tool_router.remove_route("import_source_document");
            tool_router.remove_route("manage_source");
        }
        Self {
            deps: ToolDeps {
                config,
                pools,
                blobs,
                registry: None,
                sources,
            },
            tool_router,
        }
    }

    /// Attach a [`StoreRegistry`] so direct MCP `upload_file` holds per-operation `.maintenance.lock`
    /// shared write locks on `LocalEncrypted` stores from staging through PostgreSQL commit.
    pub fn with_registry(mut self, registry: Arc<StoreRegistry>) -> Self {
        self.deps.registry = Some(registry);
        self
    }

    // Keep rmcp's unpaginated response and version-dependent cache hints.
    fn tool_list(
        &self,
        request: Option<&PaginatedRequestParams>,
        version: Option<ProtocolVersion>,
    ) -> Result<ListToolsResult, McpError> {
        rmcp::handler::server::common::reject_cursor(request)?;
        let result = ListToolsResult::with_all_items(self.tool_router.list_all());
        if version.is_some_and(|v| v >= ProtocolVersion::V_2026_07_28) {
            return Ok(result.with_ttl_ms(0).with_cache_scope(CacheScope::Public));
        }
        Ok(result)
    }

    fn extract_auth(parts: &Parts) -> Result<&AuthUser, AppError> {
        parts.extensions.get::<AuthUser>().ok_or_else(|| {
            AppError::Unauthorized("Missing authenticated user context on MCP request.".to_string())
        })
    }

    /// Resolve the authenticated caller and run one tool, mapping [`AppError`] into an MCP
    /// tool-level error result (never a protocol error).
    async fn dispatch<'a, Fut>(
        parts: &'a Parts,
        call: impl FnOnce(&'a AuthUser) -> Fut,
    ) -> Result<CallToolResult, McpError>
    where
        Fut: Future<Output = Result<CallToolResult, AppError>>,
    {
        let auth = match Self::extract_auth(parts) {
            Ok(auth) => auth,
            Err(err) => return Ok(err.to_mcp_call_result()),
        };
        Ok(call(auth)
            .await
            .unwrap_or_else(|err| err.to_mcp_call_result()))
    }
}

#[tool_router]
impl MyctxMcpServer {
    #[tool(
        name = "orient",
        description = "Call once at start to list spaces, circles, tag catalog, recent documents, expirations, and connected external sources.",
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
        Self::dispatch(&parts, |auth| tools::orient(&self.deps, auth, input)).await
    }

    #[tool(
        name = "search_documents",
        description = "Search notes, filenames, indexed text and secret names. Protected text matches require Always allow. No secret values or protected excerpts. Browse by space/tags or expiry.",
        annotations(
            title = "Search Documents",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn search_documents(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<SearchDocumentsInput>,
    ) -> Result<CallToolResult, McpError> {
        Self::dispatch(&parts, |auth| {
            tools::search_documents(&self.deps, auth, input)
        })
        .await
    }

    #[tool(
        name = "get_document",
        description = "Read a document's metadata, ACLs, links, chunked Markdown body, files, and secret presence (never raw secrets). Optional `version` reads history.",
        annotations(
            title = "Get Document",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_document(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<GetDocumentInput>,
    ) -> Result<CallToolResult, McpError> {
        Self::dispatch(&parts, |auth| tools::get_document(&self.deps, auth, input)).await
    }

    #[tool(
        name = "save_document",
        description = "Create/upsert a document (omit `id`; optional `external_key`) or update an existing document (`id` + `expected_version`). Never put raw secrets in title/body.",
        annotations(
            title = "Save Document",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn save_document(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<SaveDocumentInput>,
    ) -> Result<CallToolResult, McpError> {
        Self::dispatch(&parts, |auth| tools::save_document(&self.deps, auth, input)).await
    }

    #[tool(
        name = "manage_document",
        description = "Soft-archive (`archive`: single document, bulk `ids`, or `file_id`), restore (`restore`: document or `file_id`), or move a document across spaces (`move_space`; needs `confirm_share_secret` if secret attached).",
        annotations(
            title = "Manage Document",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn manage_document(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<ManageDocumentInput>,
    ) -> Result<CallToolResult, McpError> {
        Self::dispatch(&parts, |auth| {
            tools::manage_document(&self.deps, auth, input)
        })
        .await
    }

    #[tool(
        name = "search_files",
        description = "Browse attachments or find names, descriptions, titles and indexed file text. kind: pdf/image/text/other. Use next_cursor to page.",
        annotations(
            idempotent_hint = true,
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn search_files(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<SearchFilesInput>,
    ) -> Result<CallToolResult, McpError> {
        Self::dispatch(&parts, |auth| tools::search_files(&self.deps, auth, input)).await
    }

    #[tool(
        name = "get_file",
        description = "Get file metadata and a download link that needs sign-in (programs use `raw_download_url`). Set `inline_image: true` to inspect small raster images.",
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
        Self::dispatch(&parts, |auth| tools::get_file(&self.deps, auth, input)).await
    }

    #[tool(
        name = "create_upload_link",
        description = "Create a short-lived upload link (`upload_url` browser form + `raw_upload_url` HTTP PUT for files above the direct-upload limit).",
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
        Self::dispatch(&parts, |auth| {
            tools::create_upload_link(&self.deps, auth, input)
        })
        .await
    }

    #[tool(
        name = "upload_file",
        description = "Directly attach a small text or base64 file within the configured direct-upload limit to an active document, optionally replacing `replace_file_id`.",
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
        Self::dispatch(&parts, |auth| tools::upload_file(&self.deps, auth, input)).await
    }

    #[tool(
        name = "get_secret",
        description = "Read one secret on explicit request. Use id and either key or file_id from search_documents.matches or get_document.secret_files. Never ask for the value. If pending, show approval_url and ask the user to review it and reply here. Keep request_id private. Never poll. After approval, retry once with the same target and request_id. For files POST once to download_url privately, never share the link. Stop on denied or rate_limited. Reads are audited.",
        annotations(
            title = "Get Vault Secret",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn get_secret(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<GetSecretInput>,
    ) -> Result<CallToolResult, McpError> {
        Self::dispatch(&parts, |auth| tools::get_secret(&self.deps, auth, input)).await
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
        Self::dispatch(&parts, |auth| {
            tools::search_sources(&self.deps, auth, input)
        })
        .await
    }

    #[tool(
        name = "get_source_document",
        description = "Read-only preview of an IMAP email (`folder`+`uid`+`uidvalidity`) or Paperless document (`paperless_document_id`). Zero DB writes.",
        annotations(
            title = "Get Source Document",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_source_document(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<GetSourceDocumentInput>,
    ) -> Result<CallToolResult, McpError> {
        Self::dispatch(&parts, |auth| {
            tools::get_source_document(&self.deps, auth, input)
        })
        .await
    }

    #[tool(
        name = "import_source_document",
        description = "Idempotently import an IMAP email, IMAP `thread_messages`, or Paperless `paperless_document_id` with optional tags, attachments, and document link.",
        annotations(
            title = "Import Source Document",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn import_source_document(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<ImportSourceDocumentInput>,
    ) -> Result<CallToolResult, McpError> {
        Self::dispatch(&parts, |auth| {
            tools::import_source_document(&self.deps, auth, input)
        })
        .await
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
        Self::dispatch(&parts, |auth| tools::manage_source(&self.deps, auth, input)).await
    }

    #[tool(
        name = "manage_circle",
        description = "List circles (incl. archived) + `known_users` (`list`), or change circles/membership when asked.",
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
        Self::dispatch(&parts, |auth| tools::manage_circle(&self.deps, auth, input)).await
    }

    #[tool(
        name = "manage_document_access",
        description = "Manage direct user ACLs or circle links on a document when asked. Requires `confirm_share_secret: true` if a vault secret is attached.",
        annotations(
            title = "Manage Document Access",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn manage_document_access(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<ManageDocumentAccessInput>,
    ) -> Result<CallToolResult, McpError> {
        Self::dispatch(&parts, |auth| {
            tools::manage_document_access(&self.deps, auth, input)
        })
        .await
    }

    #[tool(
        name = "manage_document_links",
        description = "Upsert (`link`) or remove (`unlink`) a typed directional link between two documents (requires write on `from_id`, read on `to_id`).",
        annotations(
            title = "Manage Document Links",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn manage_document_links(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<ManageDocumentLinksInput>,
    ) -> Result<CallToolResult, McpError> {
        Self::dispatch(&parts, |auth| {
            tools::manage_document_links(&self.deps, auth, input)
        })
        .await
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for MyctxMcpServer {
    fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListToolsResult, McpError>> + Send + '_ {
        std::future::ready(self.tool_list(request.as_ref(), context.protocol_version()))
    }

    async fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<InitializeResult, McpError> {
        let response = self.negotiate_initialize(&request)?;
        if let Some(parts) = context.extensions.get::<Parts>()
            && let Ok(auth) = Self::extract_auth(parts)
            && (auth.secret_client.is_some() || auth.scopes.agent_id().is_some())
        {
            let mut tx = tools::rw_ctx(&self.deps, auth, "MCP client display name".into());
            tx.secret_client = auth.secret_client.clone();
            if myctx_store::secrets::remember_client_name(
                &self.deps.pools,
                &tx,
                &request.client_info.name,
            )
            .await
            .is_err()
            {
                tracing::warn!("unable to remember MCP client display name");
            }
        }
        context.peer.set_peer_info(request);
        Ok(response)
    }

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
        info.server_info = Implementation::new("myctx-mcp", env!("CARGO_PKG_VERSION"))
            .with_title("myctx")
            .with_description("Shared context for your AI agents and the people you choose")
            .with_website_url(base)
            .with_icons(icons);
        info
    }
}

/// Build the stateless JSON Streamable HTTP MCP service (`rmcp 3.13`) configured per RFC Sec 4.2.
pub fn streamable_http_service(
    config: Arc<Config>,
    pools: DbPools,
    blobs: Arc<dyn BlobStore>,
    sources: Option<SourcesHandle>,
) -> Result<StreamableHttpService<MyctxMcpServer, NeverSessionManager>> {
    streamable_http_service_with_registry(config, pools, blobs, None, sources)
}

/// Build the stateless JSON Streamable HTTP MCP service with an optional [`StoreRegistry`] for
/// coordinated `LocalEncrypted` write locking in `upload_file`.
pub fn streamable_http_service_with_registry(
    config: Arc<Config>,
    pools: DbPools,
    blobs: Arc<dyn BlobStore>,
    registry: Option<Arc<StoreRegistry>>,
    sources: Option<SourcesHandle>,
) -> Result<StreamableHttpService<MyctxMcpServer, NeverSessionManager>> {
    let public_host = config.server.public_host()?;
    let rmcp_origins = config.server.rmcp_allowed_origins()?;
    let max_body = config.server.mcp_max_request_body_bytes;

    let http_config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_allowed_hosts([public_host])
        .with_allowed_origins(rmcp_origins)
        .with_max_request_body_bytes(max_body);

    let mut server = MyctxMcpServer::new(config, pools, blobs, sources);
    if let Some(reg) = registry {
        server = server.with_registry(reg);
    }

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
        assert!(SERVER_INSTRUCTIONS.contains("search_documents"));
        assert!(SERVER_INSTRUCTIONS.contains("get_document"));
        assert!(SERVER_INSTRUCTIONS.contains("stemmed FTS"));
        assert!(SERVER_INSTRUCTIONS.contains("external_key"));
        assert!(SERVER_INSTRUCTIONS.contains("search_aliases"));
        assert!(SERVER_INSTRUCTIONS.contains("document and conversation"));
        assert!(!SERVER_INSTRUCTIONS.contains("orient.search_languages"));
        assert!(SERVER_INSTRUCTIONS.contains("NEVER write raw SSNs"));
        assert!(SERVER_INSTRUCTIONS.contains("get_secret"));
        assert!(!SERVER_INSTRUCTIONS.contains("set_secret"));
        assert!(SERVER_INSTRUCTIONS.contains("expected_version"));
        assert!(SERVER_INSTRUCTIONS.contains("manage_document"));
        assert!(SERVER_INSTRUCTIONS.contains("move_space"));
        assert!(SERVER_INSTRUCTIONS.contains("create_upload_link"));
        assert!(SERVER_INSTRUCTIONS.contains("upload_file"));
        assert!(SERVER_INSTRUCTIONS.contains("raw_upload_url"));
        assert!(SERVER_INSTRUCTIONS.contains("get_file"));
        assert!(SERVER_INSTRUCTIONS.contains("manage_circle"));
        assert!(SERVER_INSTRUCTIONS.contains("manage_document_access"));
        assert!(SERVER_INSTRUCTIONS.contains("manage_document_links"));
        assert!(SERVER_INSTRUCTIONS.contains("search_sources"));
        assert!(SERVER_INSTRUCTIONS.contains("get_source_document"));
        assert!(SERVER_INSTRUCTIONS.contains("import_source_document"));
        assert!(SERVER_INSTRUCTIONS.contains("manage_source"));
        assert!(
            SERVER_INSTRUCTIONS.len() < 1600,
            "instructions should stay compact for mobile context windows (actual: {} bytes)",
            SERVER_INSTRUCTIONS.len()
        );
    }

    #[test]
    fn tool_router_registers_all_tools_with_expected_annotations_and_budget() -> anyhow::Result<()>
    {
        let router = MyctxMcpServer::tool_router();
        let tools = router.list_all();
        assert_eq!(tools.len(), 17);

        let mut names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
        names.sort_unstable();
        let mut expected = vec![
            "create_upload_link",
            "search_files",
            "get_file",
            "get_document",
            "get_secret",
            "get_source_document",
            "import_source_document",
            "manage_circle",
            "manage_document",
            "manage_document_access",
            "manage_document_links",
            "manage_source",
            "orient",
            "save_document",
            "search_documents",
            "search_sources",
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

        [
            "orient",
            "search_documents",
            "get_document",
            "search_files",
            "get_file",
        ]
        .into_iter()
        .try_for_each(|ro| {
            let ann = by_name(ro)?.annotations.as_ref().context("annotations")?;
            assert_eq!(ann.read_only_hint, Some(true), "{ro} read_only_hint");
            assert_eq!(ann.destructive_hint, Some(false), "{ro} destructive_hint");
            assert_eq!(ann.idempotent_hint, Some(true), "{ro} idempotent_hint");
            assert_eq!(ann.open_world_hint, Some(false), "{ro} open_world_hint");
            anyhow::Ok(())
        })?;

        ["manage_document", "manage_circle", "manage_document_access"]
            .into_iter()
            .try_for_each(|destructive| {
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
                anyhow::Ok(())
            })?;

        let manage_document_ann = by_name("manage_document")?
            .annotations
            .as_ref()
            .context("annotations")?;
        assert_eq!(manage_document_ann.idempotent_hint, Some(true));

        ["manage_circle", "manage_document_access"]
            .into_iter()
            .try_for_each(|non_idempotent_acl| {
                let ann = by_name(non_idempotent_acl)?
                    .annotations
                    .as_ref()
                    .context("annotations")?;
                assert_eq!(
                    ann.idempotent_hint,
                    Some(false),
                    "{non_idempotent_acl} idempotent_hint"
                );
                anyhow::Ok(())
            })?;

        [
            "save_document",
            "create_upload_link",
            "upload_file",
            "get_secret",
            "manage_document_links",
        ]
        .into_iter()
        .try_for_each(|non_destructive_write| {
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
            anyhow::Ok(())
        })?;

        ["search_sources", "get_source_document"]
            .into_iter()
            .try_for_each(|ro_open_world| {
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
                anyhow::Ok(())
            })?;

        let import_ann = by_name("import_source_document")?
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

        let get_secret = by_name("get_secret")?;
        let guidance = get_secret
            .description
            .as_deref()
            .context("get_secret guidance")?;
        [
            "approval_url",
            "request_id",
            "Never poll",
            "denied",
            "rate_limited",
        ]
        .into_iter()
        .for_each(|term| {
            assert!(
                guidance.contains(term),
                "get_secret guidance missing {term}"
            );
        });
        let get_secret_ann = get_secret.annotations.as_ref().context("annotations")?;
        assert_eq!(get_secret_ann.idempotent_hint, Some(false));

        let upload_file_ann = by_name("upload_file")?
            .annotations
            .as_ref()
            .context("annotations")?;
        assert_eq!(upload_file_ann.idempotent_hint, Some(false));

        let links_ann = by_name("manage_document_links")?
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
        let Err(err) = MyctxMcpServer::extract_auth(&parts) else {
            anyhow::bail!("expected UNAUTHORIZED error");
        };
        assert!(matches!(err, AppError::Unauthorized(_)));
        Ok(())
    }

    #[tokio::test]
    async fn server_info_exposes_brand_title_and_png_svg_icons() -> anyhow::Result<()> {
        use secrecy::SecretString;
        use sqlx::postgres::PgPoolOptions;

        let toml = r#"
[server]
public_base_url = "https://ctx.example.com/"
allow_secrets = true

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write"]
required_scopes = ["context:read"]
"#;
        let secrets = myctx_core::config::RuntimeSecrets::empty_for_db_url(
            "postgres://myctx_mcp:pw@127.0.0.1/context",
        );
        let config = Arc::new(Config::from_toml_and_secrets(toml, secrets)?);
        let main_pool =
            PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1/context")?;
        let file_pool =
            PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1/context")?;
        let pools = DbPools::from_pools(
            main_pool,
            file_pool,
            std::time::Duration::from_secs(10),
            std::time::Duration::from_secs(30),
        );
        let blob_dir = tempfile::Builder::new().prefix("lc-mcp-info-").tempdir()?;
        let blobs: Arc<dyn BlobStore> = Arc::new(myctx_blobs::LocalPlaintextBlobStore::open(
            blob_dir.path().to_path_buf(),
        )?);
        let server = MyctxMcpServer::new(config.clone(), pools.clone(), blobs.clone(), None);
        let legacy = server.tool_list(None, None)?;
        assert_eq!(legacy.tools.len(), 13);
        assert_eq!((legacy.ttl_ms, legacy.cache_scope), (None, None));
        let current = server.tool_list(None, Some(ProtocolVersion::V_2026_07_28))?;
        assert_eq!(current.tools, legacy.tools);
        assert!(current.next_cursor.is_none());
        assert_eq!(current.ttl_ms, Some(0));
        assert_eq!(current.cache_scope, Some(CacheScope::Public));
        let request = PaginatedRequestParams::default().with_cursor(Some("invalid".into()));
        assert!(server.tool_list(Some(&request), None).is_err());

        let toml_no_secrets = format!(
            r#"
[server]
public_base_url = "https://ctx.example.com/"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write"]
required_scopes = ["context:read"]

[files]
blob_dir = "{blob_dir}"

[sources]
enabled = true
"#,
            blob_dir = blob_dir.path().display()
        );
        let mut secrets_with_sources = myctx_core::config::RuntimeSecrets::empty_for_db_url(
            "postgres://myctx_mcp:pw@127.0.0.1/context",
        );
        secrets_with_sources.sources_key = Some(SecretString::from("a5".repeat(32)));
        let cfg_no_secrets = Arc::new(Config::from_toml_and_secrets(
            &toml_no_secrets,
            secrets_with_sources,
        )?);
        cfg_no_secrets.verify_runtime_prereqs()?;
        let cipher = Arc::new(myctx_sources::SourceCipher::new(
            &*cfg_no_secrets
                .secrets
                .parse_sources_key()?
                .context("expected sources key")?,
        )?);
        let sync = Arc::new(myctx_sources::SourceSyncEngine::new(
            cfg_no_secrets.clone(),
            pools.clone(),
            blobs.clone(),
            cipher,
        ));
        let sources_handle = SourcesHandle { sync };

        let server_no_secrets = MyctxMcpServer::new(
            cfg_no_secrets,
            pools.clone(),
            blobs.clone(),
            Some(sources_handle.clone()),
        );
        assert_eq!(server_no_secrets.tool_router.list_all().len(), 16);
        assert!(
            !server_no_secrets
                .tool_router
                .list_all()
                .iter()
                .any(|t| matches!(t.name.as_ref(), "get_secret" | "set_secret"))
        );

        let server_all = MyctxMcpServer::new(config, pools, blobs, Some(sources_handle));
        assert_eq!(server_all.tool_router.list_all().len(), 17);

        let info = server.get_info();
        assert_eq!(info.server_info.name, "myctx-mcp");
        assert_eq!(info.server_info.title.as_deref(), Some("myctx"));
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

        Ok(())
    }
}
