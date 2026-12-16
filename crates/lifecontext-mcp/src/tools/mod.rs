mod files;
mod items;
mod secrets;
mod sharing;
mod sources;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use lifecontext_blobs::{BlobStore, StoreRegistry};
use lifecontext_core::config::Config;
use lifecontext_core::db::{DbPools, TxContext};
use lifecontext_core::error::{AppError, McpErrorCode};
use lifecontext_core::types::{AuthUser, CapabilityStore};
use lifecontext_core::validated::AuthScope;
use lifecontext_sources::SourcesHandle;
use lifecontext_store::{ItemCircleRow, ItemMemberRow};
use rmcp::model::{CallToolResult, ContentBlock};

pub use self::files::{create_upload_link, get_file, search_files, upload_file};
pub use self::items::{get_item, manage_item, orient, save_item, search_items};
pub use self::secrets::{get_secret, set_secret};
pub use self::sharing::{manage_circle, manage_item_access, manage_item_links};
pub use self::sources::{get_source_item, import_source_item, manage_source, search_sources};
use crate::schema::{ItemCircleInfo, ItemMemberInfo};

#[derive(Clone)]
pub struct ToolDeps {
    pub config: Arc<Config>,
    pub pools: DbPools,
    pub caps: Arc<dyn CapabilityStore>,
    pub blobs: Arc<dyn BlobStore>,
    pub registry: Option<Arc<StoreRegistry>>,
    pub sources: Option<SourcesHandle>,
}

fn json_success<T: serde::Serialize>(val: &T) -> Result<CallToolResult, AppError> {
    let text = serde_json::to_string(val).map_err(|e| AppError::Internal(e.into()))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

fn require_scopes(auth: &AuthUser, required: &[AuthScope]) -> Result<(), AppError> {
    if required.iter().all(|&scope| auth.scopes.has(scope)) {
        Ok(())
    } else {
        Err(AppError::insufficient_scope(required))
    }
}

fn ro_ctx(deps: &ToolDeps, auth: &AuthUser) -> TxContext {
    TxContext::read_only(
        auth.user_id,
        auth.scopes.clone(),
        auth.actor.clone(),
        deps.pools.default_statement_timeout_ms(),
    )
    .with_credential_id(auth.credential_id.clone())
}

fn rw_ctx(deps: &ToolDeps, auth: &AuthUser, reason: String) -> TxContext {
    TxContext::read_write(
        auth.user_id,
        auth.scopes.clone(),
        auth.actor.clone(),
        Some(reason),
        deps.pools.default_statement_timeout_ms(),
    )
    .with_credential_id(auth.credential_id.clone())
}

fn invalid_input(msg: impl Into<String>) -> AppError {
    AppError::tool(McpErrorCode::InvalidInput, msg)
}

fn reject_if(cond: bool, msg: impl Into<String>) -> Result<(), AppError> {
    if cond {
        Err(invalid_input(msg))
    } else {
        Ok(())
    }
}

fn require_field<T>(opt: Option<T>, msg: impl Into<String>) -> Result<T, AppError> {
    opt.ok_or_else(|| invalid_input(msg))
}

fn map_item_members_mcp(rows: Vec<ItemMemberRow>) -> Vec<ItemMemberInfo> {
    rows.into_iter()
        .map(|m| ItemMemberInfo {
            member: m.member,
            role: m.role,
            from_version: m.from_version,
        })
        .collect()
}

fn map_item_circles_mcp(rows: Vec<ItemCircleRow>) -> Vec<ItemCircleInfo> {
    rows.into_iter()
        .map(|c| ItemCircleInfo {
            circle: c.circle,
            access: c.access,
            from_version: c.from_version,
        })
        .collect()
}
