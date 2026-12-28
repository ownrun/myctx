mod approvals;
mod assistants;
mod downloads;
mod files;
mod manage;
mod records;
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
use myctx_store::requests::{ask_action, take_request};
use myctx_types::{AssistantAction, AuditReason, AuthScope, RecordKind, RecordUuid, RequestStatus};
use rmcp::model::{CallToolResult, ContentBlock};

pub use self::approvals::create_approval_link;
pub use self::assistants::manage_assistant;
pub use self::files::{get_file, search_files};
pub use self::manage::manage_record;
pub use self::records::{get_record, orient, search_records};
pub use self::save::save_record;
pub use self::sharing::{manage_circle, manage_record_access, manage_record_links};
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
const RELOAD: &str = "Call `get_record` or `get_file` to reload before retrying.";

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

#[derive(serde::Serialize)]
struct RequestDoneOutput {
    status: RequestStatus,
    note: &'static str,
}

fn already_done() -> Result<CallToolResult, AppError> {
    json_success(&RequestDoneOutput {
        status: RequestStatus::Done,
        note: "The person allowed this a moment ago, and it is done. Load it again to see the result.",
    })
}

/// If only sensitivity is in the way, ask the person to let the server make the change.
async fn or_ask(
    deps: &ToolDeps,
    auth: &AuthUser,
    reason: &str,
    expected_revision: Option<i32>,
    action: Option<AssistantAction>,
    result: Result<CallToolResult, AppError>,
) -> Result<CallToolResult, AppError> {
    let Some(action) = action else {
        return result;
    };
    let err = match &result {
        // The answer to an earlier request must not count for the next one.
        Ok(_) => {
            if let Err(err) = taken(deps, auth, reason, &action).await {
                tracing::warn!(error = %err, "an answered request stays until its time is over");
            }
            return result;
        }
        Err(err) => err.code(),
    };
    // The change can be why the same call fails now, for example with an old revision or without access.
    let can_be_done = matches!(
        err,
        ErrorCode::PersonRequired
            | ErrorCode::VersionConflict
            | ErrorCode::NotFound
            | ErrorCode::OwnerAccessRequired
    );
    if can_be_done && taken(deps, auth, reason, &action).await? {
        return already_done();
    }
    if err == ErrorCode::PersonRequired {
        ask_person(deps, auth, reason, expected_revision, &action).await?;
        return already_done();
    }
    result
}

async fn taken(
    deps: &ToolDeps,
    auth: &AuthUser,
    reason: &str,
    action: &AssistantAction,
) -> Result<bool, AppError> {
    take_request(&deps.pools, &rw_ctx(deps, auth, reason.to_string()), action).await
}

/// Returns only if the person allowed this a moment ago. Otherwise the answer is an error, so that nobody takes the
/// link for the result.
async fn ask_person(
    deps: &ToolDeps,
    auth: &AuthUser,
    reason: &str,
    expected_revision: Option<i32>,
    action: &AssistantAction,
) -> Result<(), AppError> {
    let why = AuditReason::try_new(reason)?;
    let ctx = rw_ctx(deps, auth, why.as_str().to_string());
    let asked = ask_action(&deps.pools, &ctx, action, expected_revision, &why).await?;
    let message = match asked.status {
        RequestStatus::Done => return Ok(()),
        RequestStatus::Denied => {
            "The person said no. Do not ask about this again before `ends_at`."
        }
        RequestStatus::RateLimited => {
            "Too many of your requests wait for the person. Let them answer those first."
        }
        RequestStatus::New | RequestStatus::Pending => {
            "Nothing happened yet, because only the person can allow this. Give them `approval_url`. When they allow it there, the server does it. Do not poll. Repeat this call after they answer to get the result."
        }
    };
    let base = deps.config.server.public_base_url_trimmed();
    let url = (asked.status == RequestStatus::Pending)
        .then_some(asked.id)
        .flatten()
        .map(|id| format!("{base}/a/{id}"));
    // Not `APPROVAL_REQUIRED`, which asks for `create_approval_link`.
    Err(AppError::tool_with_details(
        ErrorCode::PersonRequired,
        message,
        serde_json::json!({ "status": asked.status, "approval_url": url, "ends_at": asked.ends_at }),
    ))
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
