//! What can an assistant do?
//!
//! Never knows: SQL, keys and stored secrets.

pub mod options;
mod schema;
mod tools;

use std::sync::Arc;

use anyhow::Result;
use http::request::Parts;
use myctx_blobs::BlobStore;
use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_core::db::DbPools;
use myctx_search::options::SearchOptions;
use myctx_sources::SourcesHandle;
use myctx_transfers::options::FileOptions;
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
use serde::Serialize;
use serde_json::Value;

use crate::options::McpOptions;
use crate::schema::approvals::CreateApprovalLinkInput;
use crate::schema::assistants::ManageAssistantInput;
use crate::schema::files::{GetFileInput, SearchFilesInput};
use crate::schema::manage::ManageRecordInput;
use crate::schema::records::{GetRecordInput, OrientInput, SearchRecordsInput};
use crate::schema::save::SaveRecordInput;
use crate::schema::sharing::{ManageCircleInput, ManageRecordAccessInput, ManageRecordLinksInput};
use crate::schema::sources::{
    GetSourceDocumentInput, ImportSourceDocumentInput, ManageSourceInput, SearchSourcesInput,
};
use crate::schema::uploads::{CreateUploadLinkInput, UploadFileInput};
use crate::tools::ToolDeps;

#[derive(Debug, Serialize)]
pub(crate) struct McpErrorEnvelope {
    pub(crate) error: McpErrorPayload,
}

#[derive(Debug, Serialize)]
pub(crate) struct McpErrorPayload {
    pub(crate) code: ErrorCode,
    pub(crate) message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) details: Option<Value>,
}

pub(crate) fn mcp_error_payload(err: &ServiceError) -> McpErrorEnvelope {
    McpErrorEnvelope {
        error: McpErrorPayload {
            code: err.code(),
            message: err.public_message().into_owned(),
            details: err.details().cloned(),
        },
    }
}

trait ServiceErrorMcpExt {
    fn to_mcp_call_result(&self) -> CallToolResult;
}

impl ServiceErrorMcpExt for ServiceError {
    fn to_mcp_call_result(&self) -> CallToolResult {
        self.log_hidden_cause();
        let mut envelope = mcp_error_payload(self);
        // The console shows the same errors to people, so only assistants get the tool name.
        if matches!(
            self,
            ServiceError::Tool {
                code: ErrorCode::SpaceAccessDenied,
                ..
            }
        ) {
            envelope
                .error
                .message
                .push_str(" Call `orient` to view `allowed_spaces` and `effective_scopes`.");
        }
        let json = serde_json::to_string(&envelope).unwrap_or_else(|_| {
            r#"{"error":{"code":"INTERNAL_ERROR","message":"An internal server error occurred."}}"#
                .to_string()
        });
        CallToolResult::error(vec![ContentBlock::text(json)])
    }
}

/// Concise server-level instructions injected into MCP clients via `InitializeResult.instructions`.
pub const SERVER_INSTRUCTIONS: &str = "\
myctx stores private and shared documents and files.

Workflow:
1. Start with `orient` for spaces, circles, prefixes, recent documents, tags and sources.
2. Use `search_records` (stemmed FTS, \"phrase\", OR, -exclude, typos, `expiring_within_days`) before `get_record`. Page bodies with `body_offset=next_body_offset`.
3. `needs_approval`: use `create_approval_link` once for all records of the task.

Writing:
- Lead `body` with a short summary. Reuse tags and prefixes from `orient` and lowercase `external_key` slugs for `save_record` upserts.
- Derive `search_aliases` only from the document. Use requested languages or infer them from the document and conversation. All readers can search them. Exclude secrets and private chat details.
- Write ID, passport and policy numbers, PINs and passwords only into the body of a document created with `sensitive: true`, never into titles, names, tags, prefixes, notes or reasons.
- Pass `expected_revision` + `reason` on updates.
- A PDF or scan without text is found only by its name. Save what it says as its `body`, or offer that.

Access, Files & Sources:
- Use `manage_circle`/`manage_record_access` only if asked. Attached files are not shared with their document. Confirm before adding an `owner` or `move_space`.
- Files: `search_files`, `get_file`, `upload_file` (small direct uploads), `create_upload_link` (`raw_upload_url` PUT, or `upload_url` for a phone). Attach with `manage_record_links`.
- Sources (IMAP + Paperless): `search_sources`, `get_source_document`, `import_source_document`, `manage_source` (never ask for passwords).";

fn shorten_schema(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            if map.get("format").is_some_and(|format| format.is_string()) {
                map.remove("format");
            }
            if map.get("minimum") == Some(&0.into()) {
                map.remove("minimum");
            }
            if let Some(serde_json::Value::Array(types)) = map.get_mut("type") {
                types.retain(|kind| kind != "null");
                if let [kind] = types.as_slice() {
                    let kind = kind.clone();
                    map.insert("type".to_owned(), kind);
                }
            }
            if let Some(serde_json::Value::Array(values)) = map.get_mut("enum") {
                values.retain(|value| !value.is_null());
            }
            map.values_mut().for_each(shorten_schema);
        }
        serde_json::Value::Array(values) => values.iter_mut().for_each(shorten_schema),
        _ => {}
    }
}

/// Stateless `rmcp 3.13` server handler exposing the typed myctx tools.
#[derive(Clone)]
pub struct MyctxMcpServer {
    deps: ToolDeps,
    tool_router: ToolRouter<Self>,
}

impl MyctxMcpServer {
    pub fn new(
        options: Arc<McpOptions>,
        files: Arc<FileOptions>,
        search: Arc<SearchOptions>,
        pools: DbPools,
        blobs: Arc<dyn BlobStore>,
        sources: Option<SourcesHandle>,
    ) -> Self {
        let mut tool_router = Self::tools();
        if sources.is_none() {
            tool_router.remove_route("search_sources");
            tool_router.remove_route("get_source_document");
            tool_router.remove_route("import_source_document");
            tool_router.remove_route("manage_source");
        }
        Self {
            deps: ToolDeps {
                options,
                files,
                search,
                pools,
                blobs,
                sources,
            },
            tool_router,
        }
    }

    /// The tools without what each client knows anyway: `$schema`, because MCP says that it is JSON Schema 2020-12,
    /// and `null` for a parameter that is not in `required`.
    fn tools() -> ToolRouter<Self> {
        let mut router = Self::tool_router();
        router.map.values_mut().for_each(|route| {
            let schema = Arc::make_mut(&mut route.attr.input_schema);
            schema.remove("$schema");
            schema.values_mut().for_each(shorten_schema);
        });
        router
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

    fn extract_auth(parts: &Parts) -> Result<&AuthUser, ServiceError> {
        parts.extensions.get::<AuthUser>().ok_or_else(|| {
            ServiceError::Unauthorized(
                "Missing authenticated user context on MCP request.".to_string(),
            )
        })
    }

    /// Resolve the authenticated caller and run one tool, mapping [`ServiceError`] into an MCP
    /// tool-level error result (never a protocol error).
    async fn dispatch<'a, Fut>(
        &self,
        parts: &'a Parts,
        call: impl FnOnce(&'a AuthUser) -> Fut,
    ) -> Result<CallToolResult, McpError>
    where
        Fut: Future<Output = Result<CallToolResult, ServiceError>>,
    {
        let auth = match Self::extract_auth(parts) {
            Ok(auth) => auth,
            Err(err) => return Ok(err.to_mcp_call_result()),
        };
        Ok(match call(auth).await {
            Ok(result) => result,
            Err(err) => tools::explain_scope_error(&self.deps, auth, err)
                .await
                .to_mcp_call_result(),
        })
    }
}

#[tool_router]
impl MyctxMcpServer {
    #[tool(
        name = "orient",
        description = "Call once at start to list spaces, circles, prefixes, tags, recent documents, expirations and sources.",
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
        self.dispatch(&parts, |auth| tools::orient(&self.deps, auth, input))
            .await
    }

    #[tool(
        name = "search_records",
        description = "Search documents and files by title, tags and readable text. Sensitive ones match only by title, prefix and tags. Browse by prefix, tags or expiry.",
        annotations(
            title = "Search Records",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn search_records(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<SearchRecordsInput>,
    ) -> Result<CallToolResult, McpError> {
        self.dispatch(&parts, |auth| {
            tools::search_records(&self.deps, auth, input)
        })
        .await
    }

    #[tool(
        name = "get_record",
        description = "Read a document's or file's metadata, ACLs, links, files and chunked Markdown body. `needs_approval` means the text is withheld. `include_versions` lists history, `version` reads it.",
        annotations(
            title = "Get Record",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_record(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<GetRecordInput>,
    ) -> Result<CallToolResult, McpError> {
        self.dispatch(&parts, |auth| tools::get_record(&self.deps, auth, input))
            .await
    }

    #[tool(
        name = "save_record",
        description = "Create/upsert a document (omit `id`; optional `external_key`) or update a document or file (`id` + `expected_revision`).",
        annotations(
            title = "Save Record",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn save_record(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<SaveRecordInput>,
    ) -> Result<CallToolResult, McpError> {
        self.dispatch(&parts, |auth| tools::save_record(&self.deps, auth, input))
            .await
    }

    #[tool(
        name = "manage_record",
        description = "Archive, restore, move a document or file across spaces (`move_space`), go back to an earlier `version`, or change if it is sensitive. Attached files are records of their own: name them in `ids` to change them too. Only the person can delete. For something sensitive the person may first have to allow it (`approval_url`).",
        annotations(
            title = "Manage Record",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn manage_record(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<ManageRecordInput>,
    ) -> Result<CallToolResult, McpError> {
        self.dispatch(&parts, |auth| tools::manage_record(&self.deps, auth, input))
            .await
    }

    #[tool(
        name = "search_files",
        description = "Browse files, newest first, or find names, descriptions and indexed file text. `kind` leaves out files that need approval. Page with `next_cursor`.",
        annotations(
            title = "Search Files",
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
        self.dispatch(&parts, |auth| tools::search_files(&self.deps, auth, input))
            .await
    }

    #[tool(
        name = "get_file",
        description = "Get file metadata, its text (`text_offset`) and a download link that needs sign-in (programs use `raw_download_url`). `inline_image: true` shows a JPEG, PNG, GIF or WebP.",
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
        self.dispatch(&parts, |auth| tools::get_file(&self.deps, auth, input))
            .await
    }

    #[tool(
        name = "create_upload_link",
        description = "Create a short-lived upload link (`upload_url` browser form + `raw_upload_url` HTTP PUT) for files above the direct-upload limit. Afterwards find the file with `search_files`.",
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
        self.dispatch(&parts, |auth| {
            tools::create_upload_link(&self.deps, auth, input)
        })
        .await
    }

    #[tool(
        name = "upload_file",
        description = "Store a small text or base64 file as a new file, or as a new version with `replace_file_id`. Tell the user who `cannot_see` it.",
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
        self.dispatch(&parts, |auth| tools::upload_file(&self.deps, auth, input))
            .await
    }

    #[tool(
        name = "create_approval_link",
        description = "Ask the person to let you read or change records marked `needs_approval`. Name all records of a task at once. Show approval_url and ask them to review it and reply here. Never poll. After approval, repeat your call. Lists keep showing `needs_approval`. Stop on denied or rate_limited.",
        annotations(
            title = "Ask for Access",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn create_approval_link(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<CreateApprovalLinkInput>,
    ) -> Result<CallToolResult, McpError> {
        self.dispatch(&parts, |auth| {
            tools::create_approval_link(&self.deps, auth, input)
        })
        .await
    }

    #[tool(
        name = "manage_assistant",
        description = "Only when asked: show or limit assistants, end approvals, show who opened a sensitive record or the latest sign-ins. The person allows each call (`approval_url`).",
        annotations(
            title = "Manage Assistants",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn manage_assistant(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<ManageAssistantInput>,
    ) -> Result<CallToolResult, McpError> {
        self.dispatch(&parts, |auth| {
            tools::manage_assistant(&self.deps, auth, input)
        })
        .await
    }

    #[tool(
        name = "search_sources",
        description = "Live search in connected IMAP mailboxes (grouped by thread) and Paperless-ngx.",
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
        self.dispatch(&parts, |auth| {
            tools::search_sources(&self.deps, auth, input)
        })
        .await
    }

    #[tool(
        name = "get_source_document",
        description = "Preview an IMAP email (`folder`+`uid`+`uidvalidity`) or Paperless document (`paperless_document_id`). Stores nothing.",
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
        self.dispatch(&parts, |auth| {
            tools::get_source_document(&self.deps, auth, input)
        })
        .await
    }

    #[tool(
        name = "import_source_document",
        description = "Import an IMAP email, `thread_messages` or a `paperless_document_id` with optional tags, attachments and document link. Repeating it adds attachments only from new thread messages.",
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
        self.dispatch(&parts, |auth| {
            tools::import_source_document(&self.deps, auth, input)
        })
        .await
    }

    #[tool(
        name = "manage_source",
        description = "Manage connected sources: `setup_link` (15-min passkey link; never ask for passwords/tokens), `sync` (`auto` IMAP), `test` (lists all folders), `update` (name/sync_mode/enabled), or `dismiss`/`undismiss` feed items.",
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
        self.dispatch(&parts, |auth| tools::manage_source(&self.deps, auth, input))
            .await
    }

    #[tool(
        name = "manage_circle",
        description = "Change circles or their members when asked. The person may first have to allow it (`approval_url`). `orient` lists circles.",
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
        self.dispatch(&parts, |auth| tools::manage_circle(&self.deps, auth, input))
            .await
    }

    #[tool(
        name = "manage_record_access",
        description = "Manage direct user ACLs or circle links on a document or file when asked. Attached files do not follow (see `files_not_shared`). For a sensitive one the person has to allow it first (`approval_url`).",
        annotations(
            title = "Manage Record Access",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn manage_record_access(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<ManageRecordAccessInput>,
    ) -> Result<CallToolResult, McpError> {
        self.dispatch(&parts, |auth| {
            tools::manage_record_access(&self.deps, auth, input)
        })
        .await
    }

    #[tool(
        name = "manage_record_links",
        description = "Upsert (`link`) or remove (`unlink`) a typed link between two documents, or attach a file. Gives nobody access.",
        annotations(
            title = "Manage Record Links",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn manage_record_links(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(input): Parameters<ManageRecordLinksInput>,
    ) -> Result<CallToolResult, McpError> {
        self.dispatch(&parts, |auth| {
            tools::manage_record_links(&self.deps, auth, input)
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
            && (auth.caller.secret_client().is_some() || auth.caller.scopes().agent_id().is_some())
        {
            let caller = auth.caller.with_reason("MCP client display name");
            if myctx_access::approvals::remember_client_name(
                &self.deps.pools,
                &caller,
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
        let base = &self.deps.options.public_base_url;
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
    options: Arc<McpOptions>,
    files: Arc<FileOptions>,
    search: Arc<SearchOptions>,
    pools: DbPools,
    blobs: Arc<dyn BlobStore>,
    sources: Option<SourcesHandle>,
) -> Result<StreamableHttpService<MyctxMcpServer, NeverSessionManager>> {
    let http_config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_allowed_hosts([options.allowed_host.clone()])
        .with_allowed_origins(options.allowed_origins.clone())
        .with_max_request_body_bytes(options.max_request_body_bytes);

    let server = MyctxMcpServer::new(options, files, search, pools, blobs, sources);

    Ok(StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(NeverSessionManager::default()),
        http_config,
    ))
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;
    use http::{StatusCode, header};
    use myctx_config::{Config, RuntimeSecrets};
    use rstest::rstest;
    use sqlx::postgres::PgPoolOptions;

    use super::*;
    use crate::options::test_options;

    #[test]
    fn server_instructions_cover_core_rules_and_stay_concise() {
        assert!(SERVER_INSTRUCTIONS.contains("orient"));
        assert!(SERVER_INSTRUCTIONS.contains("search_records"));
        assert!(SERVER_INSTRUCTIONS.contains("get_record"));
        assert!(SERVER_INSTRUCTIONS.contains("stemmed FTS"));
        assert!(SERVER_INSTRUCTIONS.contains("external_key"));
        assert!(SERVER_INSTRUCTIONS.contains("search_aliases"));
        assert!(SERVER_INSTRUCTIONS.contains("document and conversation"));
        assert!(!SERVER_INSTRUCTIONS.contains("orient.search_languages"));
        assert!(SERVER_INSTRUCTIONS.contains("created with `sensitive: true`"));
        assert!(SERVER_INSTRUCTIONS.contains("create_approval_link"));
        assert!(SERVER_INSTRUCTIONS.contains("needs_approval"));
        assert!(!SERVER_INSTRUCTIONS.contains("get_secret"));
        assert!(SERVER_INSTRUCTIONS.contains("expected_revision"));
        assert!(SERVER_INSTRUCTIONS.contains("manage_record"));
        assert!(SERVER_INSTRUCTIONS.contains("move_space"));
        assert!(SERVER_INSTRUCTIONS.contains("create_upload_link"));
        assert!(SERVER_INSTRUCTIONS.contains("upload_file"));
        assert!(SERVER_INSTRUCTIONS.contains("raw_upload_url"));
        assert!(SERVER_INSTRUCTIONS.contains("get_file"));
        assert!(SERVER_INSTRUCTIONS.contains("manage_circle"));
        assert!(SERVER_INSTRUCTIONS.contains("manage_record_access"));
        assert!(SERVER_INSTRUCTIONS.contains("manage_record_links"));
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
        let router = MyctxMcpServer::tools();
        let tools = router.list_all();
        assert_eq!(tools.len(), 18);

        let mut names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
        names.sort_unstable();
        let mut expected = vec![
            "create_upload_link",
            "search_files",
            "get_file",
            "get_record",
            "create_approval_link",
            "get_source_document",
            "import_source_document",
            "manage_circle",
            "manage_record",
            "manage_record_access",
            "manage_record_links",
            "manage_assistant",
            "manage_source",
            "orient",
            "save_record",
            "search_records",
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
            "search_records",
            "get_record",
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

        ["manage_record", "manage_circle", "manage_record_access"]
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

        let manage_record_ann = by_name("manage_record")?
            .annotations
            .as_ref()
            .context("annotations")?;
        assert_eq!(manage_record_ann.idempotent_hint, Some(true));

        ["manage_circle", "manage_record_access"]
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
            "save_record",
            "create_upload_link",
            "upload_file",
            "create_approval_link",
            "manage_record_links",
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

        let create_approval_link = by_name("create_approval_link")?;
        let guidance = create_approval_link
            .description
            .as_deref()
            .context("create_approval_link guidance")?;
        ["approval_url", "Never poll", "denied", "rate_limited"]
            .into_iter()
            .for_each(|term| {
                assert!(
                    guidance.contains(term),
                    "create_approval_link guidance missing {term}"
                );
            });
        let create_approval_link_ann = create_approval_link
            .annotations
            .as_ref()
            .context("annotations")?;
        assert_eq!(create_approval_link_ann.idempotent_hint, Some(true));

        let upload_file_ann = by_name("upload_file")?
            .annotations
            .as_ref()
            .context("annotations")?;
        assert_eq!(upload_file_ann.idempotent_hint, Some(false));

        let links_ann = by_name("manage_record_links")?
            .annotations
            .as_ref()
            .context("annotations")?;
        assert_eq!(links_ann.idempotent_hint, Some(true));

        Ok(())
    }

    #[test]
    fn only_a_missing_space_or_circle_points_to_orient() -> anyhow::Result<()> {
        [
            (ErrorCode::SpaceAccessDenied, true),
            (ErrorCode::NotFound, false),
        ]
        .into_iter()
        .try_for_each(|(code, hinted)| {
            let result = ServiceError::tool(code, "Unavailable.").to_mcp_call_result();
            let text = &result.content[0].as_text().context("text")?.text;
            assert!(text.contains("Unavailable."));
            assert_eq!(text.contains("orient"), hinted, "{code:?}");
            anyhow::Ok(())
        })
    }

    #[test]
    fn mcp_error_payload_preserves_wire_json_shape() -> anyhow::Result<()> {
        let plain = serde_json::to_value(mcp_error_payload(&ServiceError::NotFound(
            "Missing.".into(),
        )))?;
        assert_eq!(
            plain,
            serde_json::json!({
                "error": {
                    "code": "NOT_FOUND",
                    "message": "Missing."
                }
            })
        );

        let with_details =
            serde_json::to_value(mcp_error_payload(&ServiceError::insufficient_scope(&[
                myctx_types::AuthScope::ContextWrite,
            ])))?;
        assert_eq!(
            with_details,
            serde_json::json!({
                "error": {
                    "code": "INSUFFICIENT_SCOPE",
                    "message": "Token lacks required scope(s): context:write.",
                    "details": {
                        "required_scopes": ["context:write"]
                    }
                }
            })
        );

        let hidden = serde_json::to_value(mcp_error_payload(&ServiceError::Internal(
            anyhow::anyhow!("secret db detail"),
        )))?;
        assert_eq!(
            hidden,
            serde_json::json!({
                "error": {
                    "code": "INTERNAL_ERROR",
                    "message": "An internal server error occurred."
                }
            })
        );
        Ok(())
    }

    #[test]
    fn extract_auth_fails_closed_when_missing_from_http_parts() -> anyhow::Result<()> {
        let req = http::Request::builder().uri("/mcp").body(())?;
        let (parts, _) = req.into_parts();
        let Err(err) = MyctxMcpServer::extract_auth(&parts) else {
            anyhow::bail!("expected UNAUTHORIZED error");
        };
        assert!(matches!(err, ServiceError::Unauthorized(_)));
        Ok(())
    }

    #[tokio::test]
    async fn server_info_exposes_brand_title_and_png_svg_icons() -> anyhow::Result<()> {
        let options = Arc::new(test_options());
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
        let files = Arc::new(myctx_transfers::test_support::test_options());
        let server = MyctxMcpServer::new(
            options.clone(),
            files.clone(),
            Arc::default(),
            pools.clone(),
            blobs.clone(),
            None,
        );
        let legacy = server.tool_list(None, None)?;
        assert_eq!(legacy.tools.len(), 14);
        assert_eq!((legacy.ttl_ms, legacy.cache_scope), (None, None));
        let current = server.tool_list(None, Some(ProtocolVersion::V_2026_07_28))?;
        assert_eq!(current.tools, legacy.tools);
        assert!(current.next_cursor.is_none());
        assert_eq!(current.ttl_ms, Some(0));
        assert_eq!(current.cache_scope, Some(CacheScope::Public));
        let request = PaginatedRequestParams::default().with_cursor(Some("invalid".into()));
        assert!(server.tool_list(Some(&request), None).is_err());

        let toml_with_sources = format!(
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
        let mut secrets_with_sources =
            RuntimeSecrets::empty_for_db_url("postgres://myctx_mcp:pw@127.0.0.1/context");
        secrets_with_sources.server_key = Some(myctx_sealing::new_identity()?.0);
        let cfg_with_sources = Arc::new(Config::from_toml_and_secrets(
            &toml_with_sources,
            secrets_with_sources,
        )?);
        cfg_with_sources.verify_runtime_prereqs()?;
        let sync = Arc::new(myctx_sources::SourceSyncEngine::new(
            cfg_with_sources,
            pools.clone(),
            blobs.clone(),
        ));
        let sources_handle = SourcesHandle { sync };

        let server_all = MyctxMcpServer::new(
            options,
            files,
            Arc::default(),
            pools,
            blobs,
            Some(sources_handle),
        );
        assert_eq!(server_all.tool_router.list_all().len(), 18);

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

    /// The part of the settings of rmcp that comes from the options.
    #[rstest]
    #[case::allowed("ctx.example.com", "https://chat.example.com", 400, StatusCode::OK)]
    #[case::other_host("localhost", "https://chat.example.com", 400, StatusCode::FORBIDDEN)]
    #[case::other_origin("ctx.example.com", "https://claude.ai", 400, StatusCode::FORBIDDEN)]
    #[case::too_large(
        "ctx.example.com",
        "https://chat.example.com",
        401,
        StatusCode::PAYLOAD_TOO_LARGE
    )]
    #[tokio::test]
    async fn service_answers_only_allowed_requests(
        #[case] host: &str,
        #[case] origin: &str,
        #[case] body_bytes: usize,
        #[case] expected: StatusCode,
    ) -> anyhow::Result<()> {
        let blob_dir = tempfile::tempdir()?;
        let pool =
            PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1/context")?;
        let service = streamable_http_service(
            Arc::new(test_options()),
            Arc::new(myctx_transfers::test_support::test_options()),
            Arc::default(),
            DbPools::from_pools(
                pool.clone(),
                pool,
                std::time::Duration::from_secs(10),
                std::time::Duration::from_secs(30),
            ),
            Arc::new(myctx_blobs::LocalPlaintextBlobStore::open(
                blob_dir.path().to_path_buf(),
            )?),
            None,
        )?;
        let list_tools = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let request = http::Request::post("/mcp")
            .header(header::HOST, host)
            .header(header::ORIGIN, origin)
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(header::CONTENT_TYPE, "application/json")
            .body(format!("{list_tools:body_bytes$}"))?;
        assert_eq!(service.handle(request).await.status(), expected);
        Ok(())
    }
}
