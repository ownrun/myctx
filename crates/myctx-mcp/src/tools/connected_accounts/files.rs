use myctx_database::{AuthUser, ServiceError};
use rmcp::model::CallToolResult;
use serde_json::json;

use crate::schema::connected_accounts::SaveConnectedFileInput;
use crate::schema::parse_uuid;
use crate::tools::connected_accounts::access::{WRITE, for_reason, may_use};
use crate::tools::connected_accounts::errors::service_error;
use crate::tools::{ToolDeps, json_success};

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
