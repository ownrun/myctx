use myctx_access::MemberOrder;
use myctx_access::circles as circles_domain;
use myctx_access::circles::{
    AddDocumentMemberParams, CircleDetail, CircleDetailOptions, InviteCircleMemberParams,
    LinkDocumentCircleParams, RecordCounts,
};
use myctx_access::sharing::{share_records, unshare_records};
use myctx_caller::{AuthUser, Caller, ErrorCode, ServiceError};
use myctx_records::documents::links::{delete_document_link, upsert_document_link};
use myctx_types::{
    AssistantAction, AuditReason, AuthScope, CircleName, LinkRelation, RecordUuid, ShareWith,
    ShortDescription, UnshareWith,
};
use rmcp::model::CallToolResult;

use super::{
    ToolDeps, invalid_input, json_success, or_ask, reject_if, require_field, require_scopes,
};
use crate::schema::sharing::{
    AttachedFilesOutput, CircleLinkAccess, CircleMemberSummary, ManageCircleAction,
    ManageCircleInput, ManageCircleOutput, ManageRecordAccessAction, ManageRecordAccessInput,
    ManageRecordAccessOutput, ManageRecordLinksAction, ManageRecordLinksInput,
    ManageRecordLinksOutput, ShareManyOutput,
};
use crate::schema::uploads::CannotSeeOutput;
use crate::schema::{normalize_member_role, parse_ids, parse_uuid};

/// Assistants are not asked to confirm, because PostgreSQL never lets them share something sensitive. The person is.
pub(super) const SENSITIVE_IS_REFUSED: bool = true;

const MCP_CIRCLE_DETAIL: CircleDetailOptions =
    CircleDetailOptions::new(MemberOrder::UsernameAsc, false);

fn circle_detail_to_output(
    c: CircleDetail,
    action: &'static str,
    detached: Option<RecordCounts>,
) -> ManageCircleOutput {
    ManageCircleOutput {
        circle: c.name.into_inner(),
        action,
        description: Some(c.description),
        auto_co_own: Some(c.auto_co_own),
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
        detached_document_count: detached.map(|counts| counts.documents),
        detached_file_count: detached.map(|counts| counts.files),
    }
}

/// What to ask the person for if the circle holds something sensitive.
fn circle_to_ask(input: &ManageCircleInput) -> Option<AssistantAction> {
    let circle = CircleName::try_new(&input.circle).ok()?;
    if input.action == ManageCircleAction::Restore {
        return Some(AssistantAction::RestoreCircle { circle });
    }
    let member = normalize_member_role(input.member.as_deref()?, "member").ok()?;
    let role = input.role?;
    match input.action {
        ManageCircleAction::AddMember => Some(AssistantAction::AddCircleMember {
            circle,
            member,
            role,
        }),
        ManageCircleAction::SetMemberRole => Some(AssistantAction::SetCircleMemberRole {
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
    let (action, reason) = (circle_to_ask(&input), input.reason.clone());
    let result = change_circle(deps, auth, input).await;
    or_ask(deps, auth, &reason, None, action, result).await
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
        | ManageCircleAction::SetMemberRole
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
    let auto_co_own = input.auto_co_own;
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
                auto_co_own.unwrap_or(false),
                MCP_CIRCLE_DETAIL,
            )
            .await?;
            circle_detail_to_output(detail, act, None)
        }
        ManageCircleAction::Update => {
            reject_if(
                target_member.is_some() || role.is_some(),
                "`member` and `role` are not valid for `action: \"update\"`.",
            )?;
            reject_if(
                description.is_none() && auto_co_own.is_none(),
                "Provide `description` and/or `auto_co_own` for `action: \"update\"`.",
            )?;
            let detail = circles_domain::update_circle(
                &deps.access,
                &caller,
                circle,
                description,
                auto_co_own,
                ErrorCode::InvalidInput,
                MCP_CIRCLE_DETAIL,
            )
            .await?;
            circle_detail_to_output(detail, act, None)
        }
        ManageCircleAction::Archive | ManageCircleAction::Restore => {
            reject_if(
                description.is_some()
                    || auto_co_own.is_some()
                    || target_member.is_some()
                    || role.is_some(),
                format!(
                    "`description`, `auto_co_own`, `member`, and `role` are not valid for `action: \"{act}\"`."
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
            circle_detail_to_output(detail, act, None)
        }
        ManageCircleAction::AddMember | ManageCircleAction::SetMemberRole => {
            reject_if(
                description.is_some() || auto_co_own.is_some(),
                format!("`description` and `auto_co_own` are not valid for `action: \"{act}\"`."),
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
            circle_detail_to_output(detail, act, None)
        }
        ManageCircleAction::RemoveMember => {
            reject_if(
                description.is_some() || auto_co_own.is_some() || role.is_some(),
                "`description`, `auto_co_own`, and `role` are not valid for `action: \"remove_member\"`.",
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
            circle_detail_to_output(removed.circle, act, Some(removed.detached))
        }
        ManageCircleAction::Leave => {
            reject_if(
                description.is_some()
                    || auto_co_own.is_some()
                    || target_member.is_some()
                    || role.is_some(),
                "`description`, `auto_co_own`, `member`, and `role` are not valid for `action: \"leave\"`.",
            )?;
            let left = circles_domain::leave_circle(&deps.access, &caller, circle).await?;
            ManageCircleOutput {
                circle: left.name.into_inner(),
                action: act,
                description: Some(left.description),
                auto_co_own: Some(left.auto_co_own),
                archived_at: left.archived_at,
                my_role: None,
                members: Vec::new(),
                detached_document_count: Some(left.detached.documents),
                detached_file_count: Some(left.detached.files),
            }
        }
    };

    json_success(&output)
}

async fn share_many(
    deps: &ToolDeps,
    caller: &Caller,
    action: &'static str,
    ids: Vec<RecordUuid>,
    with: ShareWith,
) -> Result<ShareManyOutput, ServiceError> {
    let already = share_records(
        &deps.access,
        caller,
        ids.clone(),
        with,
        SENSITIVE_IS_REFUSED,
    )
    .await?;
    Ok(ShareManyOutput {
        action,
        ids,
        already_shared_ids: Some(already),
        not_shared_ids: None,
        note: "Those shared already keep their role or access.",
    })
}

async fn unshare_many(
    deps: &ToolDeps,
    caller: &Caller,
    action: &'static str,
    ids: Vec<RecordUuid>,
    with: UnshareWith,
) -> Result<ShareManyOutput, ServiceError> {
    let not_shared = unshare_records(&deps.access, caller, ids.clone(), with).await?;
    Ok(ShareManyOutput {
        action,
        ids,
        already_shared_ids: None,
        not_shared_ids: Some(not_shared),
        note: "They may still see them through another share or circle.",
    })
}

/// What to ask the person for if a record is sensitive.
fn access_to_ask(input: &ManageRecordAccessInput) -> Option<AssistantAction> {
    let ids = match &input.ids {
        Some(ids) => parse_ids(ids).ok()?,
        None => vec![parse_uuid(input.id.as_deref()?, "id").ok()?],
    };
    let member = || normalize_member_role(input.member.as_deref()?, "member").ok();
    let circle = || CircleName::try_new(input.circle.as_deref()?).ok();
    let one = |ids: Vec<RecordUuid>| ids.try_into().ok();
    Some(match input.action {
        ManageRecordAccessAction::AddMember => AssistantAction::Share {
            ids,
            with: ShareWith::Member(member()?, input.role?),
        },
        ManageRecordAccessAction::LinkCircle => AssistantAction::Share {
            ids,
            with: ShareWith::Circle(circle()?, input.access.unwrap_or(CircleLinkAccess::Write)),
        },
        ManageRecordAccessAction::RemoveMember => AssistantAction::Unshare {
            ids,
            with: UnshareWith::Member(member()?),
        },
        ManageRecordAccessAction::UnlinkCircle => AssistantAction::Unshare {
            ids,
            with: UnshareWith::Circle(circle()?),
        },
        ManageRecordAccessAction::SetMemberRole => AssistantAction::SetMemberRole {
            ids: one(ids)?,
            member: member()?,
            role: input.role?,
        },
        ManageRecordAccessAction::SetCircleAccess => AssistantAction::SetCircleAccess {
            ids: one(ids)?,
            circle: circle()?,
            access: input.access?,
        },
        ManageRecordAccessAction::Leave => AssistantAction::Leave { ids: one(ids)? },
    })
}

pub async fn manage_record_access(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageRecordAccessInput,
) -> Result<CallToolResult, ServiceError> {
    let (action, reason) = (access_to_ask(&input), input.reason.clone());
    let result = change_access(deps, auth, input).await;
    or_ask(deps, auth, &reason, None, action, result).await
}

async fn change_access(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageRecordAccessInput,
) -> Result<CallToolResult, ServiceError> {
    require_scopes(auth, &[AuthScope::ContextRead, AuthScope::SharingWrite])?;
    let reason = AuditReason::try_new(&input.reason)?.into_inner();
    let action = input.action;
    let act = action.as_str();
    let caller_role = &auth.db_role;

    let target_member = input
        .member
        .as_deref()
        .map(|raw| normalize_member_role(raw, "member"))
        .transpose()?;
    let target_circle = input
        .circle
        .as_deref()
        .map(CircleName::try_new)
        .transpose()?;
    let role = input.role;
    let access = input.access;
    let caller = auth.caller.with_reason(reason);

    if let Some(ids) = input.ids {
        reject_if(input.id.is_some(), "Pass `id` or `ids`, not both.")?;
        let ids = parse_ids(&ids)?;
        let output = match (action, target_member, role, target_circle, access) {
            (ManageRecordAccessAction::AddMember, Some(member), Some(role), None, None) => {
                share_many(deps, &caller, act, ids, ShareWith::Member(member, role)).await?
            }
            (ManageRecordAccessAction::LinkCircle, None, None, Some(circle), access) => {
                let with = ShareWith::Circle(circle, access.unwrap_or(CircleLinkAccess::Write));
                share_many(deps, &caller, act, ids, with).await?
            }
            (ManageRecordAccessAction::RemoveMember, Some(member), None, None, None)
                if &member != caller_role =>
            {
                unshare_many(deps, &caller, act, ids, UnshareWith::Member(member)).await?
            }
            (ManageRecordAccessAction::UnlinkCircle, None, None, Some(circle), None) => {
                unshare_many(deps, &caller, act, ids, UnshareWith::Circle(circle)).await?
            }
            _ => {
                return Err(invalid_input(
                    "With `ids`, use `add_member` (`member`, `role`), `remove_member` (`member` other than yourself), `link_circle` (`circle`, optional `access`) or `unlink_circle` (`circle`).",
                ));
            }
        };
        return json_success(&output);
    }
    let document_id = parse_uuid(
        &require_field(input.id, "`id` or `ids` is required.")?,
        "id",
    )?;

    let acl = match action {
        ManageRecordAccessAction::AddMember => {
            reject_if(
                target_circle.is_some() || access.is_some(),
                "`circle` and `access` are not valid for `action: \"add_member\"`.",
            )?;
            let (Some(member), Some(new_role)) = (target_member, role) else {
                return Err(invalid_input(
                    "`member` and `role` are required for `action: \"add_member\"`.",
                ));
            };
            circles_domain::add_document_member(
                &deps.access,
                &caller,
                AddDocumentMemberParams {
                    document_id,
                    member,
                    role: new_role,
                    confirm_share_sensitive: SENSITIVE_IS_REFUSED,
                    member_order: MemberOrder::UsernameAsc,
                },
            )
            .await?
        }
        ManageRecordAccessAction::SetMemberRole => {
            reject_if(
                target_circle.is_some() || access.is_some(),
                "`circle` and `access` are not valid for `action: \"set_member_role\"`.",
            )?;
            let (Some(member), Some(new_role)) = (target_member, role) else {
                return Err(invalid_input(
                    "`member` and `role` are required for `action: \"set_member_role\"`.",
                ));
            };
            circles_domain::set_document_member_role(
                &deps.access,
                &caller,
                document_id,
                member,
                new_role,
                MemberOrder::UsernameAsc,
            )
            .await?
        }
        ManageRecordAccessAction::RemoveMember => {
            reject_if(
                role.is_some() || target_circle.is_some() || access.is_some(),
                "`role`, `circle`, and `access` are not valid for `action: \"remove_member\"`.",
            )?;
            let member = require_field(
                target_member,
                "`member` is required for `action: \"remove_member\"`.",
            )?;
            reject_if(
                &member == caller_role,
                "Use `action: \"leave\"` to leave a document yourself.",
            )?;
            circles_domain::remove_document_member(
                &deps.access,
                &caller,
                document_id,
                member,
                MemberOrder::UsernameAsc,
            )
            .await?
        }
        ManageRecordAccessAction::Leave => {
            reject_if(
                target_member.is_some()
                    || role.is_some()
                    || target_circle.is_some()
                    || access.is_some(),
                "Omit `member`, `role`, `circle`, and `access` for `action: \"leave\"`.",
            )?;
            circles_domain::leave_document(
                &deps.access,
                &caller,
                document_id,
                MemberOrder::UsernameAsc,
            )
            .await?
        }
        ManageRecordAccessAction::LinkCircle => {
            reject_if(
                target_member.is_some() || role.is_some(),
                "`member` and `role` are not valid for `action: \"link_circle\"`.",
            )?;
            let circle = require_field(
                target_circle,
                "`circle` is required for `action: \"link_circle\"`.",
            )?;
            let link_access = access.unwrap_or(CircleLinkAccess::Write);
            circles_domain::link_document_circle(
                &deps.access,
                &caller,
                LinkDocumentCircleParams {
                    document_id,
                    circle,
                    access: link_access,
                    confirm_share_sensitive: SENSITIVE_IS_REFUSED,
                    archived_circle_code: ErrorCode::InvalidInput,
                    member_order: MemberOrder::UsernameAsc,
                },
            )
            .await?
        }
        ManageRecordAccessAction::SetCircleAccess => {
            reject_if(
                target_member.is_some() || role.is_some(),
                "`member` and `role` are not valid for `action: \"set_circle_access\"`.",
            )?;
            let (Some(circle), Some(link_access)) = (target_circle, access) else {
                return Err(invalid_input(
                    "`circle` and `access` are required for `action: \"set_circle_access\"`.",
                ));
            };
            circles_domain::set_document_circle_access(
                &deps.access,
                &caller,
                document_id,
                circle,
                link_access,
                MemberOrder::UsernameAsc,
            )
            .await?
        }
        ManageRecordAccessAction::UnlinkCircle => {
            reject_if(
                target_member.is_some() || role.is_some() || access.is_some(),
                "`member`, `role`, and `access` are not valid for `action: \"unlink_circle\"`.",
            )?;
            let circle = require_field(
                target_circle,
                "`circle` is required for `action: \"unlink_circle\"`.",
            )?;
            circles_domain::unlink_document_circle(
                &deps.access,
                &caller,
                document_id,
                circle,
                MemberOrder::UsernameAsc,
            )
            .await?
        }
    };

    json_success(&ManageRecordAccessOutput {
        id: acl.document_id,
        action: act,
        my_access: acl.my_access,
        members: acl.members,
        circles: acl.circles,
        sensitive: acl.sensitive,
        revision: acl.revision,
        files_not_shared: AttachedFilesOutput::new(acl.files_not_shared),
        files_still_shared: AttachedFilesOutput::new(acl.files_still_shared),
    })
}

pub async fn manage_record_links(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageRecordLinksInput,
) -> Result<CallToolResult, ServiceError> {
    require_scopes(auth, &[AuthScope::ContextRead, AuthScope::ContextWrite])?;
    let from_id = parse_uuid(&input.from_id, "from_id")?;
    let to_id = parse_uuid(&input.to_id, "to_id")?;
    if from_id == to_id {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`from_id` and `to_id` must be different.",
        ));
    }
    let relation = LinkRelation::try_new(&input.relation)?.into_inner();
    let reason = AuditReason::try_new(&input.reason)?.into_inner();
    let action = input.action;

    let note = match action {
        ManageRecordLinksAction::Link => {
            ShortDescription::try_new(input.note.unwrap_or_default())?.into_inner()
        }
        ManageRecordLinksAction::Unlink => {
            if input.note.is_some() {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`note` is not valid for `action: \"unlink\"`.",
                ));
            }
            String::new()
        }
    };

    let caller = auth.caller.with_reason(reason);

    let output = match action {
        ManageRecordLinksAction::Link => {
            let saved = upsert_document_link(
                &deps.records,
                &caller,
                from_id,
                to_id,
                relation,
                note,
                false,
            )
            .await?;
            ManageRecordLinksOutput {
                action: action.as_str(),
                from_id: saved.from_id,
                to_id: saved.to_id,
                relation: saved.relation.into_inner(),
                note: Some(saved.note),
                changed: saved.changed,
                cannot_see: CannotSeeOutput::new(saved.cannot_see),
            }
        }
        ManageRecordLinksAction::Unlink => {
            delete_document_link(
                &deps.records,
                &caller,
                from_id,
                to_id,
                relation.clone(),
                false,
                true,
            )
            .await?;
            ManageRecordLinksOutput {
                action: action.as_str(),
                from_id,
                to_id,
                relation,
                note: None,
                changed: true,
                cannot_see: None,
            }
        }
    };

    json_success(&output)
}
