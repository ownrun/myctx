//! `create_approval_link`: ask the person for records that the assistant may not read or change.
use myctx_database::access::approvals::ask_access;
use myctx_database::{AuthUser, ServiceError};
use myctx_types::{AuditReason, AuthScope};
use rmcp::model::CallToolResult;

use crate::schema::access::approvals::{
    AskedRecordOutput, CreateApprovalLinkInput, CreateApprovalLinkOutput,
};
use crate::schema::parse_uuid;
use crate::tools::{ToolDeps, json_success, reject_if, require_scopes};

pub async fn create_approval_link(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: CreateApprovalLinkInput,
) -> Result<CallToolResult, ServiceError> {
    // Files need only the scope for files.
    if !auth.caller.scopes().has(AuthScope::VaultRead) {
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
    let caller = auth.caller.with_reason(why.as_str().to_string());
    let asked = ask_access(&deps.database, &caller, &read, &edit, Some(why)).await?;
    let base = &deps.options.public_base_url;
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
