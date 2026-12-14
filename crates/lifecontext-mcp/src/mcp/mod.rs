pub mod schema;
mod tools;

use std::sync::Arc;

use anyhow::Result;
use http::request::Parts;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::Extension;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolResult, ContentBlock, Icon, Implementation, ServerCapabilities, ServerConfig,
};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData as McpError, ServerHandler, tool, tool_handler, tool_router};

use crate::config::Config;
use crate::db::DbPools;
use crate::error::AppError;
use crate::mcp::schema::{
    ArchiveItemInput, CreateSourceSetupLinkInput, CreateUploadLinkInput, GetEmailInput,
    GetFileInput, GetItemInput, GetSecretInput, ImportEmailInput, ListSourcesInput,
    ManageCircleInput, ManageItemAccessInput, ManageItemLinksInput, MoveItemSpaceInput,
    OrientInput, RestoreItemInput, SaveItemInput, SearchEmailsInput, SearchItemsInput,
    SetSecretInput, SyncSourceInput, UploadFileInput,
};
use crate::mcp::tools::ToolDeps;
use crate::sources::SourcesState;
use crate::types::{AuthUser, BlobStore, CapabilityStore};

trait AppErrorMcpExt {
    fn to_mcp_call_result(&self) -> CallToolResult;
}

impl AppErrorMcpExt for AppError {
    fn to_mcp_call_result(&self) -> CallToolResult {
        CallToolResult::error(vec![ContentBlock::text(self.mcp_error_json())])
    }
}

/// Concise server-level instructions injected into Claude iOS / Grok iOS via `InitializeResult.instructions`.
pub const SERVER_INSTRUCTIONS: &str = "\
You are connected to lifecontext, a personal & family context vault on PostgreSQL 18 with per-user RLS (personal space + SQL-managed circles).

Workflow (Orient -> Search -> Inspect):
1. Call `orient` once at start for `allowed_spaces`, `circles`, tags, recent items, and expirations.
2. Search via `search_items` (EN/RU stemming, \"phrase\", OR, -exclude, typos, space/tag browse, `expiring_within_days`) before `get_item` (`my_access`, `members`, `circles`, `links`).
3. Page long docs (`body_truncated: true`) via `get_item(body_offset=next_body_offset)`.

Writing & Enriching:
- Lead `body` with a 1-2 line summary + EN/RU aliases; reuse tags from `orient`.
- Use lowercase `external_key` slugs on recurring docs (e.g. `alice-us-passport`, `trip-italy-2026`) for `save_item` upserts.
- NEVER write raw SSNs, full passport/visa/policy numbers, or PINs in `title`/`body` (`Last 4: 4821`; use `get_secret`/`set_secret` only when raw values are needed).
- Pass `expected_version` + brief `reason` on `save_item` updates, `move_item_space`, `archive_item` (or bulk `ids`), and `restore_item`.
- Use `manage_item_links` (`part_of`, `evidence_for`, `supersedes`, `related_to`) for dossiers & renewed docs (new `save_item` + `archive_item` old).

Access, Circles & Files:
- NEVER call `manage_circle`/`manage_item_access` unless asked; confirm before adding an `owner`, `move_item_space`, or sharing `has_secret: true`.
- Files: `get_file` (`/f/<tok>`, `inline_image: true` for small raster scans); `upload_file` (<= 1 MiB); `create_upload_link` (`raw_upload_url` HTTP PUT for CLI/agents, `upload_url` for browser/mobile).
- When enabled: `list_sources`, on-demand `search_emails`/`get_email`/`import_email`, `sync_source`, `create_source_setup_link` (never ask for IMAP passwords).";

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
            tool_router.remove_route("list_sources");
            tool_router.remove_route("create_source_setup_link");
            tool_router.remove_route("sync_source");
            tool_router.remove_route("search_emails");
            tool_router.remove_route("get_email");
            tool_router.remove_route("import_email");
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
        description = "Call once at session start to discover your allowed spaces, shared circles (with roles and members), vault access, tag catalog, recent items, and upcoming expirations.",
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
        description = "Search items using weighted EN+RU full-text & typo fuzzy search, browse by space/tags (omit query), or filter upcoming expirations with expiring_within_days.",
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
        description = "Read an item's full metadata, effective access (`my_access`), direct `members`, linked `circles`, bidirectional `links` (omitted when none), chunked Markdown body, active file list, and whether a vault secret is attached (never returns raw secret values). Pass optional `version` (>= 1) to inspect a historical revision.",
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
        description = "Create a new item (omit id; space defaults to personal space; optional external_key upserts; optional create-only circles/co_owners) or update an existing item with optimistic locking (pass id + expected_version). Lead body with a 1-2 line summary + EN/RU aliases; never put raw secrets in title/body.",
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
        name = "move_item_space",
        description = "Move an item to another space (e.g. personal -> family). Changes RLS visibility for the item AND all attached vault files/secrets; requires confirm_share_secret=true if a vault secret is attached.",
        annotations(
            title = "Move Item Space",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn move_item_space(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<MoveItemSpaceInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::move_item_space(&self.deps, auth, input).await)
    }

    #[tool(
        name = "archive_item",
        description = "Soft-archive a single item (id + expected_version), bulk soft-archive 1..=50 owned items atomically (ids), or soft-archive a vault file attachment (file_id). Reversible via restore_item; never hard-deletes.",
        annotations(
            title = "Archive Item or File",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn archive_item(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<ArchiveItemInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::archive_item(&self.deps, auth, input).await)
    }

    #[tool(
        name = "restore_item",
        description = "Restore a soft-archived item (pass id + expected_version; owner only) or a soft-archived vault file attachment (pass file_id; requires write access and an active parent item). Idempotent.",
        annotations(
            title = "Restore Item or File",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn restore_item(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<RestoreItemInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::restore_item(&self.deps, auth, input).await)
    }

    #[tool(
        name = "get_file",
        description = "Get file metadata and a short 1-tap clickable download link (/f/<tok>). Optionally set inline_image=true to visually inspect a small JPEG/PNG/GIF/WebP image.",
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
        description = "Create a short-lived upload link returning both `upload_url` (/u/<tok> mobile/browser form) and `raw_upload_url` (HTTP PUT /u/<tok>/raw with `X-Filename` header for streaming CLI/agent files up to `max_bytes`). Use for files larger than `upload_file`'s 1 MiB direct limit or mobile camera scans.",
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
        description = "Directly attach a small text (`content_text`) or base64 binary (`content_base64`) file up to `max_direct_upload_bytes` (default 1 MiB) to an active item, with optional atomic `replace_file_id`. For larger files, call `create_upload_link` and stream to `raw_upload_url` (HTTP PUT) or share `upload_url`.",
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
        description = "Read the raw sensitive JSON object from vault.secrets for an item (by id, or space + external_key), or pass optional `version` (>= 1) to inspect a historical secret snapshot from vault.secret_versions. Use only when full passport/SSN/SIN/policy numbers are needed.",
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
        description = "Store or merge raw sensitive key-value pairs (passport/SSN/SIN/policy numbers) into vault.secrets for an active item. Merges keys by default (merge=true) or replaces (merge=false), supports optional expected_version optimistic locking, and snapshots history in vault.secret_versions (audit logs key names only).",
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
        name = "list_sources",
        description = "List your connected personal email sources (sync_mode, status, imported_count, recent_imported, console URL). Never returns passwords.",
        annotations(
            title = "List Sources",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn list_sources(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<ListSourcesInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::list_sources(&self.deps, auth, input).await)
    }

    #[tool(
        name = "create_source_setup_link",
        description = "Create a single-use, 15-minute, owner-bound /?draft=<tok> link pre-filled with non-secret IMAP settings so the user can sign in with their Passkey and enter their password directly in the browser. Never ask for passwords in chat.",
        annotations(
            title = "Create Source Setup Link",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn create_source_setup_link(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<CreateSourceSetupLinkInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::create_source_setup_link(&self.deps, auth, input).await)
    }

    #[tool(
        name = "sync_source",
        description = "Trigger an immediate incremental sync for one of your `auto`-mode connected data sources (by source_id from list_sources) into your private space. Refuses `manual` (on-demand) sources - use `search_emails`, `get_email`, and `import_email` for on-demand mailboxes.",
        annotations(
            title = "Sync Source",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn sync_source(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<SyncSourceInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::sync_source(&self.deps, auth, input).await)
    }

    #[tool(
        name = "search_emails",
        description = "Read-only live IMAP header search across one mailbox or ALL connected mailboxes (omit `source_id` for a unified cross-mailbox feed; pass `status: \"new\"` to see only un-imported, un-skipped emails).",
        annotations(
            title = "Search Emails",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn search_emails(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<SearchEmailsInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::search_emails(&self.deps, auth, input).await)
    }

    #[tool(
        name = "get_email",
        description = "Read a single email's full headers, truncated clean text body, attachment list, and import_status read-only via IMAP EXAMINE (never marks Seen; zero DB writes).",
        annotations(
            title = "Get Email",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_email(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<GetEmailInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::get_email(&self.deps, auth, input).await)
    }

    #[tool(
        name = "import_email",
        description = "Selectively import one email (by source_id, folder, uid, uidvalidity) idempotently into lifecontext with optional target space/circle, tags, safe PDF/image attachments, and optional item_links attachment (link_to_id).",
        annotations(
            title = "Import Email",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn import_email(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<ImportEmailInput>,
    ) -> Result<CallToolResult, McpError> {
        let auth = match Self::extract_auth(&parts) {
            Ok(a) => a,
            Err(e) => return Ok(e.to_mcp_call_result()),
        };
        Self::map_result(tools::import_email(&self.deps, auth, input).await)
    }

    #[tool(
        name = "manage_circle",
        description = "List your circles (including archived circles and enabled `known_users` via `action: \"list\"`), or create, update, soft-archive, restore, and manage membership (`invite`, `set_role`, `remove`, `leave`) on a shared circle. Only mutate circles when explicitly requested by the user; owners cannot demote or remove other owners, and the last owner cannot leave.",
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
        description = "Manage direct user access (add_member, set_member_role, remove_member, leave) or circle links (link_circle, set_circle_access, unlink_circle) on a document. Only call when explicitly requested; requires confirm_share_secret=true when sharing an item with an attached vault secret.",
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
        description = "Create/update (`link`, idempotent) or remove (`unlink`) a typed directional link between two items (e.g. `part_of`, `evidence_for`, `supersedes`, `related_to`). Requires write access on `from_id` and read access on `to_id`; links stay two-sided privacy-safe under RLS.",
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
        assert!(SERVER_INSTRUCTIONS.contains("move_item_space"));
        assert!(SERVER_INSTRUCTIONS.contains("archive_item"));
        assert!(SERVER_INSTRUCTIONS.contains("restore_item"));
        assert!(SERVER_INSTRUCTIONS.contains("create_upload_link"));
        assert!(SERVER_INSTRUCTIONS.contains("upload_file"));
        assert!(SERVER_INSTRUCTIONS.contains("raw_upload_url"));
        assert!(SERVER_INSTRUCTIONS.contains("get_file"));
        assert!(SERVER_INSTRUCTIONS.contains("manage_circle"));
        assert!(SERVER_INSTRUCTIONS.contains("manage_item_access"));
        assert!(SERVER_INSTRUCTIONS.contains("manage_item_links"));
        assert!(SERVER_INSTRUCTIONS.contains("search_emails"));
        assert!(SERVER_INSTRUCTIONS.contains("get_email"));
        assert!(SERVER_INSTRUCTIONS.contains("import_email"));
        assert!(
            SERVER_INSTRUCTIONS.len() < 1800,
            "instructions should stay compact for mobile context windows (actual: {} bytes)",
            SERVER_INSTRUCTIONS.len()
        );
    }

    #[test]
    fn tool_router_registers_all_twenty_one_tools_with_expected_annotations() -> anyhow::Result<()>
    {
        let router = LifecontextMcpServer::tool_router();
        let tools = router.list_all();
        assert_eq!(tools.len(), 21);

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
            "list_sources",
        ] {
            let ann = by_name(ro)?.annotations.as_ref().context("annotations")?;
            assert_eq!(ann.read_only_hint, Some(true), "{ro} read_only_hint");
            assert_eq!(ann.destructive_hint, Some(false), "{ro} destructive_hint");
            assert_eq!(ann.idempotent_hint, Some(true), "{ro} idempotent_hint");
            assert_eq!(ann.open_world_hint, Some(false), "{ro} open_world_hint");
        }

        for destructive in [
            "move_item_space",
            "archive_item",
            "manage_circle",
            "manage_item_access",
        ] {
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
            "restore_item",
            "create_upload_link",
            "upload_file",
            "set_secret",
            "create_source_setup_link",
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

        let sync_ann = by_name("sync_source")?
            .annotations
            .as_ref()
            .context("annotations")?;
        assert_eq!(sync_ann.read_only_hint, Some(false));
        assert_eq!(sync_ann.destructive_hint, Some(false));
        assert_eq!(sync_ann.idempotent_hint, Some(true));
        assert_eq!(sync_ann.open_world_hint, Some(true));

        for ro_open_world in ["search_emails", "get_email"] {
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

        let import_ann = by_name("import_email")?
            .annotations
            .as_ref()
            .context("annotations")?;
        assert_eq!(import_ann.read_only_hint, Some(false));
        assert_eq!(import_ann.destructive_hint, Some(false));
        assert_eq!(import_ann.idempotent_hint, Some(true));
        assert_eq!(import_ann.open_world_hint, Some(true));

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

        let restore_ann = by_name("restore_item")?
            .annotations
            .as_ref()
            .context("annotations")?;
        assert_eq!(restore_ann.idempotent_hint, Some(true));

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
        let secrets = crate::config::RuntimeSecrets {
            db_url: SecretString::from(
                "postgres://lifecontext_mcp:pw@127.0.0.1/context".to_string(),
            ),
            oauth_signing_key_pem: SecretString::from(pem),
            oauth_signing_key_path: None,
            sources_key: None,
            sources_key_path: None,
        };
        let config = Arc::new(Config::from_toml_and_secrets(toml, secrets)?);
        let main_pool =
            PgPoolOptions::new().connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1/context")?;
        let file_pool =
            PgPoolOptions::new().connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1/context")?;
        let pools = DbPools::from_pools(main_pool, file_pool, 10_000, 30_000);
        let blob_dir = std::env::temp_dir().join(format!("lc-mcp-info-{}", uuid::Uuid::now_v7()));
        let blobs: Arc<dyn BlobStore> =
            Arc::new(crate::files::LocalFsBlobStore::open(blob_dir.clone())?);
        let caps: Arc<dyn CapabilityStore> = Arc::new(
            crate::files::InMemoryCapabilityStore::from_config(&config.files),
        );
        let server = LifecontextMcpServer::new(config, pools, caps, blobs, None);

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
