mod approvals;
mod documents;
mod downloads;
mod files;
mod manage;
mod save;
mod sharing;
mod sources;
#[cfg(test)]
mod tests;
mod uploads;

use std::sync::Arc;

use myctx_blobs::BlobStore;
use myctx_config::Config;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::types::AuthUser;
use myctx_sources::SourcesHandle;
use myctx_types::AuthScope;
use rmcp::model::{CallToolResult, ContentBlock};

pub use self::approvals::create_approval_link;
pub use self::documents::{get_document, orient, search_documents};
pub use self::files::{get_file, search_files};
pub use self::manage::manage_document;
pub use self::save::save_document;
pub use self::sharing::{manage_circle, manage_document_access, manage_document_links};
pub use self::sources::{
    get_source_document, import_source_document, manage_source, search_sources,
};
pub use self::uploads::{create_upload_link, upload_file};

#[derive(Clone)]
pub struct ToolDeps {
    pub config: Arc<Config>,
    pub pools: DbPools,
    pub blobs: Arc<dyn BlobStore>,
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
    as_caller(
        TxContext::read_only(
            auth.user_id,
            auth.scopes.clone(),
            auth.actor.clone(),
            deps.pools.default_statement_timeout(),
        ),
        auth,
    )
}

pub fn rw_ctx(deps: &ToolDeps, auth: &AuthUser, reason: String) -> TxContext {
    as_caller(
        TxContext::read_write(
            auth.user_id,
            auth.scopes.clone(),
            auth.actor.clone(),
            Some(reason),
            deps.pools.default_statement_timeout(),
        ),
        auth,
    )
}

/// An approval for an app that cannot be identified holds only for its sign-in.
fn as_caller(ctx: TxContext, auth: &AuthUser) -> TxContext {
    TxContext {
        secret_client: auth.secret_client.clone(),
        ..ctx
    }
    .with_credential_id(auth.credential_id.clone())
}

fn invalid_input(msg: impl Into<String>) -> AppError {
    AppError::tool(ErrorCode::InvalidInput, msg)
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
