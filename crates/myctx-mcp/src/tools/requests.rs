use jiff::Timestamp;
use myctx_database::access::assistant_action::AssistantAction;
use myctx_database::access::requests::{AskedAction, RequestAnswer, RequestStatus, request_answer};
use myctx_database::changes::{AccessChanged, AssistantAnswer, ask_action, change_or_ask};
use myctx_database::{AuthUser, ErrorCode, ServiceError};
use myctx_types::{AgentId, AuditReason, QuestionUuid, RecordKind};
use rmcp::model::CallToolResult;
use serde_json::json;

use crate::schema::access::sharing::ChangeOutput;
use crate::schema::parse_uuid;
use crate::tools::{
    ToolDeps, approval_url, assistants_url, console_url, json_success, require_read,
};

/// Return what changed, or tell the assistant how the person can allow it.
pub(super) async fn change(
    deps: &ToolDeps,
    auth: &AuthUser,
    action: &AssistantAction,
    why: &AuditReason,
) -> Result<AccessChanged, ServiceError> {
    match change_or_ask(&deps.database, &auth.caller, action, why).await? {
        AssistantAnswer::Done(done) => Ok(done),
        AssistantAnswer::Asked(asked) => Err(after_asking(deps, auth, action, &asked)),
    }
}

/// If only the person may do it, ask them to let the server make the change.
pub(super) async fn or_ask(
    deps: &ToolDeps,
    auth: &AuthUser,
    reason: &str,
    action: Option<AssistantAction>,
    result: Result<CallToolResult, ServiceError>,
) -> Result<CallToolResult, ServiceError> {
    match (action, result) {
        (Some(action), Err(err)) if err.code() == ErrorCode::PersonRequired => {
            ask_person(deps, auth, reason, &action).await
        }
        (_, result) => result,
    }
}

/// Ask, whatever the assistant may do itself.
pub(super) async fn ask_person(
    deps: &ToolDeps,
    auth: &AuthUser,
    reason: &str,
    action: &AssistantAction,
) -> Result<CallToolResult, ServiceError> {
    let why = AuditReason::try_new(reason)?;
    let caller = auth.caller.with_reason(why.as_str().to_string());
    let asked = ask_action(&deps.database, &caller, action, &why).await?;
    Err(after_asking(deps, auth, action, &asked))
}

/// What the assistant does next. That is always an error, so that nobody takes the link for the result.
fn after_asking(
    deps: &ToolDeps,
    auth: &AuthUser,
    action: &AssistantAction,
    asked: &AskedAction,
) -> ServiceError {
    match (asked.status, asked.id, asked.ends_at) {
        (RequestStatus::Pending, Some(id), Some(ends_at)) => waits(deps, id, ends_at),
        (RequestStatus::Denied, _, Some(ends_at)) => denied(deps, auth, ends_at),
        (RequestStatus::RateLimited, ..) => ServiceError::tool_with_details(
            ErrorCode::TooManyRequests,
            "Too many of your requests wait for the person. Give them `console_url` and let them answer those first.",
            json!({ "console_url": assistants_url(deps) }),
        ),
        (RequestStatus::Link, ..) => {
            let url = match action.records().first() {
                // The console opens a file here too. With several records the person starts with the first one.
                Some(id) => console_url(deps, RecordKind::Document, *id),
                None => assistants_url(deps),
            };
            ServiceError::tool_with_details(
                ErrorCode::PersonRequired,
                "Nothing happened, because only the person can do this. Give them `approval_url`, where they do it themselves. Several records have a page each. Do not repeat this call.",
                json!({ "approval_url": url }),
            )
        }
        (status, ..) => ServiceError::Internal(anyhow::anyhow!("a new request cannot be {status}")),
    }
}

/// Not `APPROVAL_REQUIRED`, which asks for `create_approval_link`.
pub(super) fn waits(deps: &ToolDeps, id: QuestionUuid, ends_at: Timestamp) -> ServiceError {
    ServiceError::tool_with_details(
        ErrorCode::PersonRequired,
        "Nothing happened yet, because only the person can allow this. Give them `approval_url`. When they allow it there, the server does it. Do not poll. After they answer, repeat this call with `request_id` to get the result.",
        json!({ "request_id": id, "approval_url": approval_url(deps, id), "ends_at": ends_at }),
    )
}

pub(super) fn denied(deps: &ToolDeps, auth: &AuthUser, ends_at: Timestamp) -> ServiceError {
    let agent = auth.caller.scopes().agent_id().map_or("", AgentId::as_str);
    ServiceError::tool_with_details(
        ErrorCode::RequestDenied,
        "The person said no. Do not ask about this again before `ends_at`, unless they say that they let you ask again at `console_url`.",
        json!({ "ends_at": ends_at, "console_url": format!("{}&agent={agent}", assistants_url(deps)) }),
    )
}

/// Without `effects`: the person read them before they allowed it, and they can name what the assistant may not see.
#[derive(serde::Serialize)]
struct RequestDoneOutput {
    allowed: bool,
    #[serde(flatten)]
    change: ChangeOutput,
    /// Until then an owner can restore what is deleted.
    #[serde(skip_serializing_if = "Option::is_none")]
    purge_at: Option<Timestamp>,
}

pub(super) fn no_request() -> ServiceError {
    ServiceError::tool(
        ErrorCode::NotFound,
        "There is no such request any more. Look at what it was about to see if it was done, or call again without `request_id`.",
    )
}

/// The answer to a call with `request_id`. It changes nothing, so the other arguments do not matter.
pub(super) async fn request_result(
    deps: &ToolDeps,
    auth: &AuthUser,
    id: &str,
) -> Result<CallToolResult, ServiceError> {
    // PostgreSQL checks which of the two scopes the request needs.
    require_read(auth)?;
    let id = parse_uuid(id, "request_id")?;
    let answer = request_answer(&deps.database, &auth.caller, id)
        .await?
        .ok_or_else(no_request)?;
    match answer {
        RequestAnswer::Waits(ends_at) => Err(waits(deps, id, ends_at)),
        RequestAnswer::Denied(ends_at) => Err(denied(deps, auth, ends_at)),
        RequestAnswer::Done {
            records,
            kept,
            files_left_out,
            purge_at,
        } => json_success(&RequestDoneOutput {
            allowed: true,
            change: ChangeOutput {
                kept,
                ..ChangeOutput::new(records, files_left_out)
            },
            purge_at,
        }),
    }
}
