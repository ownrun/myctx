use myctx_database::access::assistant_action::AssistantAction;
use myctx_database::access::circles as circles_domain;
use myctx_database::access::circles::{
    CircleDetail, CircleDetailOptions, CircleSettings, CircleUpdate,
};
use myctx_database::{AuthUser, ServiceError};
use myctx_types::{AuditReason, AuthScope, CircleName, ShortDescription};
use rmcp::model::CallToolResult;

use crate::schema::access::sharing::{
    CircleMemberSummary, ManageCircleAction, ManageCircleInput, ManageCircleOutput,
};
use crate::schema::normalize_member_role;
use crate::tools::requests::{change, request_result};
use crate::tools::{
    ToolDeps, invalid_input, json_success, reject_if, require_field, require_scopes,
};

fn circle_detail_to_output(c: CircleDetail, action: &'static str) -> ManageCircleOutput {
    ManageCircleOutput {
        circle: c.name.into_inner(),
        action,
        description: c.description,
        joint_ownership: c.auto_co_own,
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

pub(crate) async fn manage_circle(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageCircleInput,
) -> Result<CallToolResult, ServiceError> {
    if let Some(id) = &input.request_id {
        return request_result(deps, auth, id).await;
    }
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
    let reason = AuditReason::try_new(&input.reason)?;
    let description = input
        .description
        .map(ShortDescription::try_new)
        .transpose()?;
    let joint_ownership = input.joint_ownership;
    let role = input.role;
    let target_member = input
        .member
        .as_deref()
        .map(|raw| normalize_member_role(raw, "member"))
        .transpose()?;
    let caller = || auth.caller.with_reason(reason.as_str());
    let change_circle = async |action: AssistantAction| {
        let done = change(deps, auth, &action, &reason).await?;
        done.circle
            .map(|circle| *circle)
            .ok_or_else(|| ServiceError::Internal(anyhow::anyhow!("missing changed circle")))
    };

    let detail = match action {
        ManageCircleAction::Create => {
            reject_if(
                target_member.is_some() || role.is_some(),
                "`member` and `role` are not valid for `action: \"create\"`.",
            )?;
            circles_domain::create_circle(
                &deps.database,
                &caller(),
                circle,
                description.unwrap_or_default().into_inner(),
                joint_ownership.unwrap_or(false),
                CircleDetailOptions::ASSISTANT,
            )
            .await?
        }
        ManageCircleAction::Update => {
            reject_if(
                target_member.is_some() || role.is_some(),
                "`member` and `role` are not valid for `action: \"update\"`.",
            )?;
            let settings = CircleSettings::new(description, joint_ownership)?;
            match circles_domain::update_circle(
                &deps.database,
                &caller(),
                circle,
                settings,
                CircleDetailOptions::ASSISTANT,
            )
            .await?
            {
                CircleUpdate::Changed(circle) => circle,
                CircleUpdate::Confirm(action) => change_circle(action).await?,
            }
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
            if action == ManageCircleAction::Restore {
                change_circle(AssistantAction::RestoreCircle { circle }).await?
            } else {
                circles_domain::set_circle_archived(
                    &deps.database,
                    &caller(),
                    circle,
                    true,
                    CircleDetailOptions::ASSISTANT,
                )
                .await?
            }
        }
        ManageCircleAction::AddMember | ManageCircleAction::SetRole => {
            reject_if(
                description.is_some() || joint_ownership.is_some(),
                format!(
                    "`description` and `joint_ownership` are not valid for `action: \"{act}\"`."
                ),
            )?;
            let (Some(member), Some(role)) = (target_member, role) else {
                return Err(invalid_input(format!(
                    "`member` and `role` are required for `action: \"{act}\"`."
                )));
            };
            let action = if action == ManageCircleAction::AddMember {
                AssistantAction::AddCircleMember {
                    circle,
                    member,
                    role,
                }
            } else {
                AssistantAction::SetCircleMemberRole {
                    circle,
                    member,
                    role,
                }
            };
            change_circle(action).await?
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
            change_circle(AssistantAction::RemoveCircleMember { circle, member }).await?
        }
        ManageCircleAction::Leave => {
            reject_if(
                description.is_some()
                    || joint_ownership.is_some()
                    || target_member.is_some()
                    || role.is_some(),
                "`description`, `joint_ownership`, `member`, and `role` are not valid for `action: \"leave\"`.",
            )?;
            change_circle(AssistantAction::LeaveCircle { circle }).await?
        }
    };
    json_success(&circle_detail_to_output(detail, act))
}
