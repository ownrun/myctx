use myctx_database::access::assistant_action::{AssistantAction, ShareWith};
use myctx_database::changes::change_access;
use myctx_database::{AuthUser, ServiceError};
use myctx_types::{AclRole, AuditReason, AuthScope, CircleAccess, CircleName, SpaceName, Username};
use rmcp::model::CallToolResult;

use crate::schema::access::sharing::{
    ChangeOutput, ManageRecordAccessAction, ManageRecordAccessInput,
};
use crate::schema::{normalize_member_role, parse_ids};
use crate::tools::requests::{or_ask, request_result};
use crate::tools::{ToolDeps, invalid_input, json_success, reject_if, require_scopes};

/// What the call asks for. The person allows the same if PostgreSQL leaves it to them.
fn access_action(
    me: &Username,
    input: &ManageRecordAccessInput,
) -> Result<AssistantAction, ServiceError> {
    let ids = parse_ids(&input.ids, "ids")?;
    let member = input
        .member
        .as_deref()
        .map(|raw| normalize_member_role(raw, "member"))
        .transpose()?;
    let circle = input
        .circle
        .as_deref()
        .map(CircleName::try_new)
        .transpose()?;
    let space = input.space.as_deref().map(SpaceName::try_new).transpose()?;
    Ok(match (input.action, member, circle, input.role, space) {
        (ManageRecordAccessAction::Share, Some(member), None, Some(role), None) => {
            AssistantAction::Share {
                ids,
                with: ShareWith::Member(member, role),
            }
        }
        (ManageRecordAccessAction::Share, None, Some(circle), Some(role), None) => {
            AssistantAction::Share {
                ids,
                with: ShareWith::Circle(circle, circle_access(role)?),
            }
        }
        (ManageRecordAccessAction::SetRole, Some(member), None, Some(role), None) => {
            AssistantAction::SetMemberRole { ids, member, role }
        }
        (ManageRecordAccessAction::SetRole, None, Some(circle), Some(role), None) => {
            AssistantAction::SetCircleAccess {
                ids,
                circle,
                access: circle_access(role)?,
            }
        }
        (ManageRecordAccessAction::Unshare, Some(member), None, None, None) => {
            reject_if(
                member == *me,
                "Use `leave` to give up the person's own access.",
            )?;
            AssistantAction::UnshareMember { ids, member }
        }
        (ManageRecordAccessAction::Unshare, None, Some(circle), None, None) => {
            AssistantAction::Unshare { ids, circle }
        }
        (ManageRecordAccessAction::Leave, None, None, None, None) => AssistantAction::Leave { ids },
        (ManageRecordAccessAction::Move, None, None, None, Some(space)) => {
            AssistantAction::Move { ids, space }
        }
        (action, ..) => {
            return Err(invalid_input(match action {
                ManageRecordAccessAction::Share | ManageRecordAccessAction::SetRole => {
                    "`share` and `set_role` need `role` and either `member` or `circle`, and nothing else."
                }
                ManageRecordAccessAction::Unshare => {
                    "`unshare` needs either `member` or `circle`, and nothing else."
                }
                ManageRecordAccessAction::Leave => {
                    "`leave` takes no `member`, `circle`, `role` or `space`."
                }
                ManageRecordAccessAction::Move => "`move` needs `space`, and nothing else.",
            }));
        }
    })
}

fn circle_access(role: AclRole) -> Result<CircleAccess, ServiceError> {
    match role {
        AclRole::Read => Ok(CircleAccess::Read),
        AclRole::Write => Ok(CircleAccess::Write),
        AclRole::Owner => Err(invalid_input(
            "A circle cannot be an owner. Its `role` is `read` or `write`.",
        )),
    }
}

pub(crate) async fn manage_record_access(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageRecordAccessInput,
) -> Result<CallToolResult, ServiceError> {
    if let Some(id) = &input.request_id {
        return request_result(deps, auth, id).await;
    }
    // PostgreSQL also asks for the right of the kind of each record.
    require_scopes(auth, &[AuthScope::ContextRead, AuthScope::SharingWrite])?;
    let reason = AuditReason::try_new(&input.reason)?.into_inner();
    let action = access_action(&auth.db_role, &input)?;
    let caller = auth.caller.with_reason(reason);
    let result = change_access(&deps.database, &caller, &action)
        .await
        .and_then(|done| json_success(&ChangeOutput::from(done)));
    or_ask(deps, auth, &input.reason, Some(action), result).await
}
