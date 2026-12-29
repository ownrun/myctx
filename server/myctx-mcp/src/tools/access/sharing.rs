use myctx_access::circles::{CircleDetail, CircleDetailOptions, InviteCircleMemberParams};
use myctx_access::{MemberOrder, circles as circles_domain};
use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_requests::change_access;
use myctx_types::{
    AclRole, AssistantAction, AuditReason, AuthScope, CircleAccess, CircleName, ShareWith,
    ShortDescription, SpaceName, Username,
};
use rmcp::model::CallToolResult;

use crate::schema::access::sharing::{
    ChangeOutput, CircleMemberSummary, ManageCircleAction, ManageCircleInput, ManageCircleOutput,
    ManageRecordAccessAction, ManageRecordAccessInput,
};
use crate::schema::{normalize_member_role, parse_ids};
use crate::tools::{
    ToolDeps, invalid_input, json_success, or_ask, reject_if, request_result, require_field,
    require_scopes,
};

/// Assistants are not asked to confirm, because PostgreSQL leaves it to the person where that is needed.
const SENSITIVE_IS_REFUSED: bool = true;

const MCP_CIRCLE_DETAIL: CircleDetailOptions =
    CircleDetailOptions::new(MemberOrder::UsernameAsc, false);

fn circle_detail_to_output(c: CircleDetail, action: &'static str) -> ManageCircleOutput {
    ManageCircleOutput {
        circle: c.name.into_inner(),
        action,
        description: Some(c.description),
        joint_ownership: Some(c.auto_co_own),
        archived_at: c.archived_at,
        my_role: c.my_role,
        members: c
            .members
            .into_iter()
            .map(|m| CircleMemberSummary {
                member: m.member.into_inner(),
                role: m.role,
            })
            .collect(),
    }
}

/// What to ask the person for if PostgreSQL leaves it to them.
fn circle_to_ask(input: &ManageCircleInput) -> Option<AssistantAction> {
    let circle = CircleName::try_new(&input.circle).ok()?;
    match input.action {
        ManageCircleAction::Restore => return Some(AssistantAction::RestoreCircle { circle }),
        ManageCircleAction::Leave => return Some(AssistantAction::LeaveCircle { circle }),
        ManageCircleAction::Update => {
            let description = input.description.as_ref().map(ShortDescription::try_new);
            return Some(AssistantAction::JoinOwnership {
                circle,
                description: description.transpose().ok()?,
            });
        }
        _ => {}
    }
    let member = normalize_member_role(input.member.as_deref()?, "member").ok()?;
    if input.action == ManageCircleAction::RemoveMember {
        return Some(AssistantAction::RemoveCircleMember { circle, member });
    }
    let role = input.role?;
    match input.action {
        ManageCircleAction::AddMember => Some(AssistantAction::AddCircleMember {
            circle,
            member,
            role,
        }),
        ManageCircleAction::SetRole => Some(AssistantAction::SetCircleMemberRole {
            circle,
            member,
            role,
        }),
        _ => None,
    }
}

pub async fn manage_circle(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageCircleInput,
) -> Result<CallToolResult, ServiceError> {
    if let Some(id) = &input.request_id {
        return request_result(deps, auth, id).await;
    }
    let (action, reason) = (circle_to_ask(&input), input.reason.clone());
    let result = change_circle(deps, auth, input).await;
    or_ask(deps, auth, &reason, action, result).await
}

async fn change_circle(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageCircleInput,
) -> Result<CallToolResult, ServiceError> {
    let action = input.action;
    match action {
        ManageCircleAction::Create => {
            require_scopes(auth, &[AuthScope::ContextRead, AuthScope::ContextWrite])?;
        }
        ManageCircleAction::Update
        | ManageCircleAction::Archive
        | ManageCircleAction::Restore
        | ManageCircleAction::AddMember
        | ManageCircleAction::SetRole
        | ManageCircleAction::RemoveMember => {
            // A circle gives access to documents and files.
            require_scopes(
                auth,
                &[
                    AuthScope::ContextRead,
                    AuthScope::ContextWrite,
                    AuthScope::VaultRead,
                    AuthScope::VaultWrite,
                    AuthScope::SharingWrite,
                ],
            )?;
        }
        ManageCircleAction::Leave => {
            require_scopes(auth, &[AuthScope::ContextRead, AuthScope::SharingWrite])?;
        }
    }
    let caller_role = &auth.db_role;

    let act = action.as_str();
    let circle = CircleName::try_new(&input.circle)?;
    let reason = AuditReason::try_new(&input.reason)?.into_inner();
    let description = input
        .description
        .map(ShortDescription::try_new)
        .transpose()?
        .map(ShortDescription::into_inner);
    let joint_ownership = input.joint_ownership;
    let role = input.role;
    let target_member = input
        .member
        .as_deref()
        .map(|raw| normalize_member_role(raw, "member"))
        .transpose()?;
    let caller = auth.caller.with_reason(reason);

    let output = match action {
        ManageCircleAction::Create => {
            reject_if(
                target_member.is_some() || role.is_some(),
                "`member` and `role` are not valid for `action: \"create\"`.",
            )?;
            let detail = circles_domain::create_circle(
                &deps.access,
                &caller,
                circle,
                description.unwrap_or_default(),
                joint_ownership.unwrap_or(false),
                MCP_CIRCLE_DETAIL,
            )
            .await?;
            circle_detail_to_output(detail, act)
        }
        ManageCircleAction::Update => {
            reject_if(
                target_member.is_some() || role.is_some(),
                "`member` and `role` are not valid for `action: \"update\"`.",
            )?;
            reject_if(
                description.is_none() && joint_ownership.is_none(),
                "Provide `description` and/or `joint_ownership` for `action: \"update\"`.",
            )?;
            let detail = circles_domain::update_circle(
                &deps.access,
                &caller,
                circle,
                description,
                joint_ownership,
                ErrorCode::InvalidInput,
                MCP_CIRCLE_DETAIL,
            )
            .await?;
            circle_detail_to_output(detail, act)
        }
        ManageCircleAction::Archive | ManageCircleAction::Restore => {
            reject_if(
                description.is_some()
                    || joint_ownership.is_some()
                    || target_member.is_some()
                    || role.is_some(),
                format!(
                    "`description`, `joint_ownership`, `member`, and `role` are not valid for `action: \"{act}\"`."
                ),
            )?;
            let detail = circles_domain::set_circle_archived(
                &deps.access,
                &caller,
                circle,
                action == ManageCircleAction::Archive,
                SENSITIVE_IS_REFUSED,
                MCP_CIRCLE_DETAIL,
            )
            .await?;
            circle_detail_to_output(detail, act)
        }
        ManageCircleAction::AddMember | ManageCircleAction::SetRole => {
            reject_if(
                description.is_some() || joint_ownership.is_some(),
                format!(
                    "`description` and `joint_ownership` are not valid for `action: \"{act}\"`."
                ),
            )?;
            let (Some(member), Some(new_role)) = (target_member, role) else {
                return Err(invalid_input(format!(
                    "`member` and `role` are required for `action: \"{act}\"`."
                )));
            };
            let detail = if action == ManageCircleAction::AddMember {
                circles_domain::invite_circle_member(
                    &deps.access,
                    &caller,
                    InviteCircleMemberParams {
                        circle,
                        member,
                        role: new_role,
                        confirm_share_sensitive: SENSITIVE_IS_REFUSED,
                        archived_circle_code: ErrorCode::InvalidInput,
                    },
                    MCP_CIRCLE_DETAIL,
                )
                .await?
            } else {
                circles_domain::set_circle_member_role(
                    &deps.access,
                    &caller,
                    circle,
                    member,
                    new_role,
                    ErrorCode::InvalidInput,
                    MCP_CIRCLE_DETAIL,
                )
                .await?
            };
            circle_detail_to_output(detail, act)
        }
        ManageCircleAction::RemoveMember => {
            reject_if(
                description.is_some() || joint_ownership.is_some() || role.is_some(),
                "`description`, `joint_ownership`, and `role` are not valid for `action: \"remove_member\"`.",
            )?;
            let member = require_field(
                target_member,
                "`member` is required for `action: \"remove_member\"`.",
            )?;
            reject_if(
                &member == caller_role,
                "Use `action: \"leave\"` to leave a circle yourself.",
            )?;
            let removed = circles_domain::remove_circle_member(
                &deps.access,
                &caller,
                circle,
                member,
                ErrorCode::InvalidInput,
                MCP_CIRCLE_DETAIL,
            )
            .await?;
            circle_detail_to_output(removed.circle, act)
        }
        ManageCircleAction::Leave => {
            reject_if(
                description.is_some()
                    || joint_ownership.is_some()
                    || target_member.is_some()
                    || role.is_some(),
                "`description`, `joint_ownership`, `member`, and `role` are not valid for `action: \"leave\"`.",
            )?;
            let left = circles_domain::leave_circle(&deps.access, &caller, circle).await?;
            ManageCircleOutput {
                circle: left.name.into_inner(),
                action: act,
                description: Some(left.description),
                joint_ownership: Some(left.auto_co_own),
                archived_at: left.archived_at,
                my_role: None,
                members: Vec::new(),
            }
        }
    };

    json_success(&output)
}

/// What the call asks for. The person allows the same if PostgreSQL leaves it to them.
fn access_action(
    me: &Username,
    input: &ManageRecordAccessInput,
) -> Result<AssistantAction, ServiceError> {
    let ids = parse_ids(&input.ids)?;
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

pub async fn manage_record_access(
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
    let result = change_access(&deps.requests, &caller, &action)
        .await
        .and_then(|done| json_success(&ChangeOutput::from(done)));
    or_ask(deps, auth, &input.reason, Some(action), result).await
}
