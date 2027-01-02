mod access;
mod connected_accounts;
mod orient;
mod passwords;
mod records;
mod requests;
mod search;
#[cfg(test)]
pub(crate) mod tests;
mod transfers;

use std::sync::Arc;

use myctx_connector_host::{ConnectedAccountsHandle, Connections};
use myctx_database::access::only_selected;
use myctx_database::{AuthUser, Database, ErrorCode, ServiceError};
use myctx_search::Search;
use myctx_transfers::FileTransfers;
use myctx_types::{AuthScope, QuestionUuid, RecordKind, RecordUuid};
use rmcp::model::{CallToolResult, ContentBlock};

use crate::options::McpOptions;
pub(crate) use crate::tools::access::{
    create_approval_link, manage_assistant, manage_circle, manage_record_access,
};
pub(crate) use crate::tools::connected_accounts::{
    get_connected_item, import_connected_items, manage_connected_account, manage_connected_file,
    manage_mail, save_connected_file, save_mail_draft,
};
pub(crate) use crate::tools::orient::orient;
pub(crate) use crate::tools::passwords::{get_password, search_passwords};
pub(crate) use crate::tools::records::{
    get_record, manage_record, manage_record_links, save_record,
};
pub(crate) use crate::tools::search::search;
pub(crate) use crate::tools::transfers::upload_file;

/// All that the tools can use.
#[derive(Clone)]
pub struct ToolDeps {
    pub options: Arc<McpOptions>,
    pub database: Database,
    pub search: Search,
    pub connections: Connections,
    pub transfers: Arc<FileTransfers>,
    pub connected_accounts: Option<ConnectedAccountsHandle>,
}

/// What to do after a conflict.
const RELOAD: &str = "Call `get_record` to reload before retrying.";

fn json_success<T: serde::Serialize>(val: &T) -> Result<CallToolResult, ServiceError> {
    let text = serde_json::to_string(val).map_err(|e| ServiceError::Internal(e.into()))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

/// The page of a document or file, for the person.
fn console_url(deps: &ToolDeps, kind: RecordKind, id: RecordUuid) -> String {
    let base = &deps.options.public_base_url;
    format!("{base}/?{kind}={id}")
}

/// The list of assistants, with the open requests above it.
fn assistants_url(deps: &ToolDeps) -> String {
    format!("{}/?tab=agents", deps.options.public_base_url)
}

/// Where the person answers a request.
fn approval_url(deps: &ToolDeps, id: QuestionUuid) -> String {
    format!("{}/a/{id}", deps.options.public_base_url)
}

fn require_scopes(auth: &AuthUser, required: &[AuthScope]) -> Result<(), ServiceError> {
    if required
        .iter()
        .all(|&scope| auth.caller.scopes().has(scope))
    {
        Ok(())
    } else {
        Err(ServiceError::insufficient_scope(required))
    }
}

/// Either scope is enough to find something. PostgreSQL decides what the assistant sees of it.
fn require_read(auth: &AuthUser) -> Result<(), ServiceError> {
    if auth.caller.scopes().has(AuthScope::VaultRead) {
        return Ok(());
    }
    require_scopes(auth, &[AuthScope::ContextRead])
}

/// An assistant limited to a selection has no scope for sharing, whatever its sign-in says. Asking for the scope again
/// would not help.
pub(crate) async fn explain_scope_error(
    deps: &ToolDeps,
    auth: &AuthUser,
    err: ServiceError,
) -> ServiceError {
    let ServiceError::Tool {
        code: ErrorCode::InsufficientScope,
        details: Some(details),
        ..
    } = &err
    else {
        return err;
    };
    let required = details["required_scopes"].as_array();
    if !required.is_some_and(|names| names.contains(&AuthScope::SharingWrite.as_str().into())) {
        return err;
    }
    match only_selected(&deps.database, &auth.caller).await {
        Ok(false) => err,
        Ok(true) => ServiceError::tool(
            ErrorCode::WriteAccessDenied,
            "The person lets this assistant use only some records and circles. So it cannot share, move or change circles, and signing in again does not help. They can change this in the console, on the page of the assistant.",
        ),
        Err(other) => {
            tracing::warn!(error = %other, "could not check the limits of an assistant");
            err
        }
    }
}

fn invalid_input(msg: impl Into<String>) -> ServiceError {
    ServiceError::tool(ErrorCode::InvalidInput, msg)
}

fn reject_if(cond: bool, msg: impl Into<String>) -> Result<(), ServiceError> {
    if cond {
        Err(invalid_input(msg))
    } else {
        Ok(())
    }
}

fn require_field<T>(opt: Option<T>, msg: impl Into<String>) -> Result<T, ServiceError> {
    opt.ok_or_else(|| invalid_input(msg))
}
