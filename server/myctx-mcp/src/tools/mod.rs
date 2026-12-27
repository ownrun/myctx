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
use myctx_store::only_selected;
use myctx_types::{AuthScope, RecordKind, RecordUuid};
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

/// What to do after a conflict. Which tool it is depends on the scopes.
const RELOAD: &str = "Call `get_document` or `get_file` to reload before retrying.";

fn json_success<T: serde::Serialize>(val: &T) -> Result<CallToolResult, AppError> {
    let text = serde_json::to_string(val).map_err(|e| AppError::Internal(e.into()))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

/// The page of a document or file, for the person.
fn console_url(deps: &ToolDeps, kind: RecordKind, id: RecordUuid) -> String {
    let base = deps.config.server.public_base_url_trimmed();
    format!("{base}/?{kind}={id}")
}

fn require_scopes(auth: &AuthUser, required: &[AuthScope]) -> Result<(), AppError> {
    if required.iter().all(|&scope| auth.scopes.has(scope)) {
        Ok(())
    } else {
        Err(AppError::insufficient_scope(required))
    }
}

/// An assistant limited to a selection has no scope for sharing or sources, whatever its sign-in says. Asking for the
/// scope again would not help.
pub(crate) async fn explain_scope_error(
    deps: &ToolDeps,
    auth: &AuthUser,
    err: AppError,
) -> AppError {
    let AppError::Tool {
        code: ErrorCode::InsufficientScope,
        details: Some(details),
        ..
    } = &err
    else {
        return err;
    };
    let taken_away = [
        AuthScope::SharingWrite,
        AuthScope::SourcesRead,
        AuthScope::SourcesWrite,
    ];
    let required = details["required_scopes"].as_array();
    if !required.is_some_and(|names| {
        taken_away
            .iter()
            .any(|s| names.contains(&s.as_str().into()))
    }) {
        return err;
    }
    match deps
        .pools
        .with_user_tx(&ro_ctx(deps, auth), |tx| Box::pin(only_selected(tx)))
        .await
    {
        Ok(false) => err,
        Ok(true) => AppError::tool(
            ErrorCode::WriteAccessDenied,
            "The person lets this assistant use only some records and circles. So it cannot share, move, change circles or use sources, and signing in again does not help. They can change this in the console, on the page of the assistant.",
        ),
        Err(other) => {
            tracing::warn!(error = %other, "could not check the limits of an assistant");
            err
        }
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
