mod access;
mod records;
mod search;
mod sources;
#[cfg(test)]
pub(crate) mod tests;
mod transfers;

use std::sync::Arc;

use jiff::Timestamp;
use myctx_access::Access;
use myctx_access::only_selected;
use myctx_access::requests::RequestedRecord;
use myctx_access::sharing::RecordName;
use myctx_auth::SignIns;
use myctx_blobs::BlobStore;
use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_plugins::{Connections, SourcesHandle};
use myctx_records::Records;
use myctx_requests::{RequestAnswer, Requests, ask_action, request_answer};
use myctx_search::Search;
use myctx_transfers::FileTransfers;
use myctx_types::{
    AgentId, AssistantAction, AuditReason, AuthScope, QuestionUuid, RecordKind, RecordUuid,
    RequestStatus,
};
use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::json;

pub use self::access::{
    create_approval_link, manage_assistant, manage_circle, manage_record_access,
};
pub use self::records::{get_file, get_record, manage_record, manage_record_links, save_record};
pub use self::search::{orient, search_files, search_records};
pub use self::sources::{
    get_source_document, import_source_document, manage_source, search_sources,
};
pub use self::transfers::{create_upload_link, upload_file};
use crate::options::McpOptions;
use crate::schema::parse_uuid;

/// All that the tools can use.
#[derive(Clone)]
pub struct ToolDeps {
    pub options: Arc<McpOptions>,
    pub access: Access,
    pub records: Records,
    pub requests: Requests,
    pub search: Search,
    pub sign_ins: SignIns,
    pub connections: Connections,
    pub transfers: Arc<FileTransfers>,
    pub blobs: Arc<dyn BlobStore>,
    pub sources: Option<SourcesHandle>,
}

/// Approvals of each assistant.
const SHOWN_APPROVALS: u32 = 20;

/// What to do after a conflict. Which tool it is depends on the scopes.
const RELOAD: &str = "Call `get_record` or `get_file` to reload before retrying.";

fn json_success<T: serde::Serialize>(val: &T) -> Result<CallToolResult, ServiceError> {
    let text = serde_json::to_string(val).map_err(|e| ServiceError::Internal(e.into()))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

/// The page of a document or file, for the person.
fn console_url(deps: &ToolDeps, kind: RecordKind, id: RecordUuid) -> String {
    let base = &deps.options.public_base_url;
    format!("{base}/?{kind}={id}")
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

/// An assistant limited to a selection has no scope for sharing or sources, whatever its sign-in says. Asking for the
/// scope again would not help.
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
    match only_selected(&deps.access, &auth.caller).await {
        Ok(false) => err,
        Ok(true) => ServiceError::tool(
            ErrorCode::WriteAccessDenied,
            "The person lets this assistant use only some records and circles. So it cannot share, move, change circles or use sources, and signing in again does not help. They can change this in the console, on the page of the assistant.",
        ),
        Err(other) => {
            tracing::warn!(error = %other, "could not check the limits of an assistant");
            err
        }
    }
}

/// If only the person may do it, ask them to let the server make the change.
async fn or_ask(
    deps: &ToolDeps,
    auth: &AuthUser,
    reason: &str,
    expected_revision: Option<i32>,
    action: Option<AssistantAction>,
    result: Result<CallToolResult, ServiceError>,
) -> Result<CallToolResult, ServiceError> {
    match (action, result) {
        (Some(action), Err(err)) if err.code() == ErrorCode::PersonRequired => {
            Err(ask_person(deps, auth, reason, expected_revision, &action).await?)
        }
        (_, result) => result,
    }
}

/// Ask, and say what the assistant does next. That is an error, so that nobody takes the link for the result.
async fn ask_person(
    deps: &ToolDeps,
    auth: &AuthUser,
    reason: &str,
    expected_revision: Option<i32>,
    action: &AssistantAction,
) -> Result<ServiceError, ServiceError> {
    let why = AuditReason::try_new(reason)?;
    let caller = auth.caller.with_reason(why.as_str().to_string());
    let asked = ask_action(&deps.requests, &caller, action, expected_revision, &why).await?;
    let base = &deps.options.public_base_url;
    Ok(match (asked.status, asked.id, asked.ends_at) {
        (RequestStatus::Pending, Some(id), Some(ends_at)) => waits(deps, id, ends_at),
        (RequestStatus::Denied, _, Some(ends_at)) => denied(deps, auth, ends_at),
        (RequestStatus::RateLimited, ..) => ServiceError::tool_with_details(
            ErrorCode::TooManyRequests,
            "Too many of your requests wait for the person. Give them `console_url` and let them answer those first.",
            json!({ "console_url": format!("{base}/?tab=agents") }),
        ),
        (RequestStatus::Link, ..) => {
            let url = match (action, action.records().first()) {
                (AssistantAction::ListSignIns, _) => format!("{base}/?tab=auth"),
                // The console opens a file here too. With several records the person starts with the first one.
                (_, Some(id)) => format!("{base}/?document={id}"),
                (_, None) => format!("{base}/?tab=agents"),
            };
            ServiceError::tool_with_details(
                ErrorCode::PersonRequired,
                "Nothing happened, because you cannot be told apart from other apps. Give the person `approval_url`. They can do it there themselves. Several records have a page each. Do not repeat this call.",
                json!({ "approval_url": url }),
            )
        }
        (status, ..) => {
            return Err(ServiceError::Internal(anyhow::anyhow!(
                "a new request cannot be {status}"
            )));
        }
    })
}

/// Not `APPROVAL_REQUIRED`, which asks for `create_approval_link`.
fn waits(deps: &ToolDeps, id: QuestionUuid, ends_at: Timestamp) -> ServiceError {
    let base = &deps.options.public_base_url;
    ServiceError::tool_with_details(
        ErrorCode::PersonRequired,
        "Nothing happened yet, because only the person can allow this. Give them `approval_url`. When they allow it there, the server does it. Do not poll. After they answer, repeat this call with `request_id` to get the result.",
        json!({ "request_id": id, "approval_url": format!("{base}/a/{id}"), "ends_at": ends_at }),
    )
}

fn denied(deps: &ToolDeps, auth: &AuthUser, ends_at: Timestamp) -> ServiceError {
    let base = &deps.options.public_base_url;
    let agent = auth.caller.scopes().agent_id().map_or("", AgentId::as_str);
    ServiceError::tool_with_details(
        ErrorCode::RequestDenied,
        "The person said no. Do not ask about this again before `ends_at`, unless they say that they let you ask again at `console_url`.",
        json!({ "ends_at": ends_at, "console_url": format!("{base}/?tab=agents&agent={agent}") }),
    )
}

/// Without `effects`, because they can name what the assistant may not see.
#[derive(serde::Serialize)]
struct RequestDoneOutput {
    allowed: bool,
    records: Vec<RequestedRecord>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    files_left_out: Vec<RecordName>,
}

/// The answer to a call with `request_id`. It changes nothing, so the other arguments do not matter.
async fn request_result(
    deps: &ToolDeps,
    auth: &AuthUser,
    id: &str,
) -> Result<CallToolResult, ServiceError> {
    // PostgreSQL checks which of the two the request needs.
    if !auth.caller.scopes().has(AuthScope::VaultRead) {
        require_scopes(auth, &[AuthScope::ContextRead])?;
    }
    let id = parse_uuid(id, "request_id")?;
    let answer = request_answer(&deps.requests, &auth.caller, id, SHOWN_APPROVALS)
        .await?
        .ok_or_else(|| {
            ServiceError::tool(
                ErrorCode::NotFound,
                "There is no such request any more. Look at what it was about to see if it was done, or call again without `request_id`.",
            )
        })?;
    match answer {
        RequestAnswer::Waits(ends_at) => Err(waits(deps, id, ends_at)),
        RequestAnswer::Denied(ends_at) => Err(denied(deps, auth, ends_at)),
        RequestAnswer::Done {
            records,
            files_left_out,
        } => json_success(&RequestDoneOutput {
            allowed: true,
            records,
            files_left_out,
        }),
        RequestAnswer::Assistants(found) => {
            access::assistants::list(found, auth.caller.scopes().agent_id())
        }
        RequestAnswer::Reads(found) => access::assistants::reads(found),
        RequestAnswer::SignIns => access::assistants::sign_ins(deps, auth).await,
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
