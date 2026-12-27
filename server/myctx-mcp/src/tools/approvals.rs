//! `create_approval_link`: ask the person for records that the assistant may not read or change.
use myctx_core::error::AppError;
use myctx_core::types::AuthUser;
use myctx_store::approvals::ask_access;
use myctx_types::{AuditReason, AuthScope};
use rmcp::model::CallToolResult;

use super::{ToolDeps, json_success, reject_if, require_scopes, rw_ctx};
use crate::schema::approvals::{
    AskedRecordOutput, CreateApprovalLinkInput, CreateApprovalLinkOutput,
};
use crate::schema::parse_uuid;

pub async fn create_approval_link(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: CreateApprovalLinkInput,
) -> Result<CallToolResult, AppError> {
    // Files need only the scope for files.
    if !auth.scopes.has(AuthScope::VaultRead) {
        require_scopes(auth, &[AuthScope::ContextRead])?;
    }
    let parse = |ids: Option<Vec<String>>, name: &str| {
        ids.unwrap_or_default()
            .iter()
            .map(|id| parse_uuid(id, name))
            .collect::<Result<Vec<_>, _>>()
    };
    let read = parse(input.read_ids, "read_ids")?;
    let edit = parse(input.edit_ids, "edit_ids")?;
    reject_if(
        !(1..=20).contains(&(read.len() + edit.len())),
        "Name 1 to 20 records in `read_ids` and `edit_ids`.",
    )?;
    let why = AuditReason::try_new(&input.reason)?;
    let ctx = rw_ctx(deps, auth, why.as_str().to_string());
    let asked = ask_access(&deps.pools, &ctx, &read, &edit, Some(why)).await?;
    let base = deps.config.server.public_base_url_trimmed();
    json_success(&CreateApprovalLinkOutput {
        approval_url: asked
            .iter()
            .find_map(|record| record.question)
            .map(|question| format!("{base}/a/{question}")),
        records: asked
            .into_iter()
            .map(|record| AskedRecordOutput {
                id: record.id,
                status: record.status,
                level: record.level,
                ends_at: record.ends_at,
            })
            .collect(),
    })
}
