use myctx_connector_host::sync::FileDelete;
use myctx_database::connected_accounts::file_changes::FileDeleteAnswer;
use myctx_database::{AuthUser, ErrorCode, ServiceError};
use myctx_types::AuditReason;
use rmcp::model::CallToolResult;
use serde_json::json;

use crate::schema::connected_accounts::{
    ConnectedFileOperation, ManageConnectedFileInput, SaveConnectedFileInput,
};
use crate::schema::parse_uuid;
use crate::tools::connected_accounts::access::{WRITE, for_reason, may_use};
use crate::tools::connected_accounts::errors::service_error;
use crate::tools::connected_accounts::items::parse_items;
use crate::tools::requests::{after_asking, denied, waits};
use crate::tools::{ToolDeps, invalid_input, json_success, reject_if};

pub(crate) async fn save_connected_file(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SaveConnectedFileInput,
) -> Result<CallToolResult, ServiceError> {
    let (enabled, closed) = may_use(deps, auth, &WRITE).await?;
    let account = parse_uuid(&input.account_id, "account_id")?;
    closed.check(account)?;
    let id = parse_uuid(&input.id, "id")?;
    let auth = for_reason(auth, input.reason)?;
    let result = enabled
        .sync
        .save_connected_file(
            &auth,
            &deps.transfers,
            id,
            account,
            deps.options.slow_search_time,
        )
        .await
        .map_err(service_error)?;
    json_success(&json!({ "result": result }))
}

pub(crate) async fn manage_connected_file(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageConnectedFileInput,
) -> Result<CallToolResult, ServiceError> {
    let (enabled, closed) = may_use(deps, auth, &WRITE).await?;
    if let Some(request) = input.request_id {
        reject_if(
            input.items.is_some() || input.reason.is_some() || input.action.is_some(),
            "Pass `request_id` alone.",
        )?;
        let id = parse_uuid(&request, "request_id")?;
        let answer = enabled
            .sync
            .file_delete_result(&auth.caller, id)
            .await
            .map_err(service_error)?
            .ok_or_else(|| {
                ServiceError::tool(
                    ErrorCode::NotFound,
                    "No result is available for that request. Check the account. Do not repeat the move.",
                )
            })?;
        return match answer {
            FileDeleteAnswer::Pending(end) => Err(waits(deps, id, end)),
            FileDeleteAnswer::Running => Err(ServiceError::tool(
                ErrorCode::Unavailable,
                "The account is still moving the chosen files. Check later with the same `request_id`. Do not start another move.",
            )),
            FileDeleteAnswer::Denied(end) => Err(denied(deps, auth, end)),
            FileDeleteAnswer::Done {
                connected_account_id,
                results,
            } => {
                closed.check(connected_account_id)?;
                let results = results
                    .into_iter()
                    .map(|(item, state)| {
                        let result = state.as_ref().map_or("kept", |one| one.as_ref());
                        json!({ "item": item, "result": result })
                    })
                    .collect::<Vec<_>>();
                json_success(&json!({ "results": results }))
            }
        };
    }
    let (Some(ConnectedFileOperation::Delete), Some(items), Some(reason)) =
        (input.action, input.items, input.reason)
    else {
        return Err(invalid_input(
            "Pass `action: delete`, `items` and `reason`.",
        ));
    };
    let items = parse_items(items)?;
    closed.check_items(&items)?;
    let why = AuditReason::try_new(reason)?;
    let answer = enabled
        .sync
        .ask_file_delete(auth, &items, &why, deps.options.slow_search_time)
        .await
        .map_err(service_error)?;
    Err(match answer {
        FileDelete::Asked(asked) => after_asking(deps, auth, &[], &asked),
        FileDelete::Manual(links) => ServiceError::tool_with_details(
            ErrorCode::ConnectedAccountFailed,
            "No confirmed trash. Nothing moved. Give the person the links to check by hand.",
            json!({ "links": links }),
        ),
    })
}
