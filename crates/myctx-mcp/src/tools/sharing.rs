use myctx_core::error::{AppError, McpErrorCode};
use myctx_core::types::AuthUser;
use myctx_core::validated::AuthScope;
use myctx_store::MemberOrder;
use myctx_store::circles::{
    self as circles_domain, AddDocumentMemberParams, CircleDetail, CircleDetailOptions,
    LinkDocumentCircleParams,
};
use myctx_store::documents as documents_domain;
use rmcp::model::CallToolResult;

use super::{
    ToolDeps, invalid_input, json_success, map_document_circles_mcp, map_document_members_mcp,
    reject_if, require_field, require_scopes, ro_ctx, rw_ctx,
};
use crate::schema::{
    CircleLinkAccess, CircleMemberSummary, CircleSummary, MAX_DESCRIPTION_CHARS,
    MAX_LINK_NOTE_CHARS, ManageCircleAction, ManageCircleInput, ManageCircleListOutput,
    ManageCircleOutput, ManageDocumentAccessAction, ManageDocumentAccessInput,
    ManageDocumentAccessOutput, ManageDocumentLinksAction, ManageDocumentLinksInput,
    ManageDocumentLinksOutput, normalize_link_relation, normalize_member_role, normalize_space,
    parse_uuid, validate_opt_reason, validate_reason,
};

const MCP_CIRCLE_DETAIL: CircleDetailOptions =
    CircleDetailOptions::new(MemberOrder::UsernameAsc, false);

fn circle_detail_to_output(
    c: CircleDetail,
    action: &'static str,
    detached_document_count: Option<i64>,
) -> ManageCircleOutput {
    ManageCircleOutput {
        circle: c.name,
        action,
        description: Some(c.description),
        auto_co_own: Some(c.auto_co_own),
        archived_at: c.archived_at,
        my_role: c.my_role,
        members: c
            .members
            .into_iter()
            .map(|m| CircleMemberSummary {
                member: m.member,
                role: m.role,
            })
            .collect(),
        detached_document_count,
    }
}

pub async fn manage_circle(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageCircleInput,
) -> Result<CallToolResult, AppError> {
    let action = input.action;
    match action {
        ManageCircleAction::List => require_scopes(auth, &[AuthScope::ContextRead])?,
        ManageCircleAction::Create
        | ManageCircleAction::Update
        | ManageCircleAction::Archive
        | ManageCircleAction::Restore => {
            require_scopes(auth, &[AuthScope::ContextRead, AuthScope::ContextWrite])?;
        }
        ManageCircleAction::Invite
        | ManageCircleAction::SetRole
        | ManageCircleAction::Remove
        | ManageCircleAction::Leave => {
            require_scopes(auth, &[AuthScope::ContextRead, AuthScope::SharingWrite])?;
        }
    }
    let caller_user_id = auth.user_id;
    let caller_role = auth.db_role.as_str().to_string();

    if action == ManageCircleAction::List {
        reject_if(
            input.circle.is_some()
                || input.description.is_some()
                || input.auto_co_own.is_some()
                || input.member.is_some()
                || input.role.is_some(),
            "Only `include_archived` (optional) is valid for `action: \"list\"`.",
        )?;
        let _ = validate_opt_reason(input.reason.as_deref())?;
        let include_archived = input.include_archived.unwrap_or(true);
        let known_users = circles_domain::list_known_users(&deps.pools).await?;
        let ro = ro_ctx(deps, auth);

        let circles: Vec<CircleSummary> = circles_domain::list_circles(
            &deps.pools,
            &ro,
            caller_user_id,
            include_archived,
            false,
            MemberOrder::UsernameAsc,
        )
        .await?
        .into_iter()
        .map(|c| CircleSummary {
            name: c.name,
            description: c.description,
            my_role: c.my_role.unwrap_or_default(),
            auto_co_own: c.auto_co_own,
            member_count: c.member_count,
            document_count: c.document_count.unwrap_or(0),
            members: c
                .members
                .into_iter()
                .map(|m| CircleMemberSummary {
                    member: m.member,
                    role: m.role,
                })
                .collect(),
            archived_at: c.archived_at,
        })
        .collect();

        return json_success(&ManageCircleListOutput {
            action: action.as_str(),
            circles,
            known_users,
        });
    }

    reject_if(
        input.include_archived.is_some(),
        "`include_archived` is only valid for `action: \"list\"`.",
    )?;
    let act = action.as_str();
    let circle = normalize_space(require_field(
        input.circle.as_deref(),
        format!("`circle` is required for `action: \"{act}\"`."),
    )?)?;
    let reason = validate_reason(require_field(
        input.reason.as_deref(),
        format!("`reason` is required for `action: \"{act}\"`."),
    )?)?;
    let description = match input.description {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim().to_string();
            reject_if(
                trimmed.chars().count() > MAX_DESCRIPTION_CHARS,
                format!(
                    "`description` exceeds maximum length of {MAX_DESCRIPTION_CHARS} characters."
                ),
            )?;
            Some(trimmed)
        }
    };
    let auto_co_own = input.auto_co_own;
    let role = input.role;
    let target_member = input
        .member
        .as_deref()
        .map(|raw| normalize_member_role(raw, "member"))
        .transpose()?;
    let ctx = rw_ctx(deps, auth, reason);

    let output = match action {
        ManageCircleAction::List => {
            return Err(AppError::Internal(anyhow::anyhow!(
                "ManageCircleAction::List handled above"
            )));
        }
        ManageCircleAction::Create => {
            reject_if(
                target_member.is_some() || role.is_some(),
                "`member` and `role` are not valid for `action: \"create\"`.",
            )?;
            let detail = circles_domain::create_circle(
                &deps.pools,
                &ctx,
                caller_user_id,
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
                &deps.pools,
                &ctx,
                caller_user_id,
                circle,
                description,
                auto_co_own,
                McpErrorCode::InvalidInput,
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
                &deps.pools,
                &ctx,
                caller_user_id,
                circle,
                action == ManageCircleAction::Archive,
                MCP_CIRCLE_DETAIL,
            )
            .await?;
            circle_detail_to_output(detail, act, None)
        }
        ManageCircleAction::Invite | ManageCircleAction::SetRole => {
            reject_if(
                description.is_some() || auto_co_own.is_some(),
                format!("`description` and `auto_co_own` are not valid for `action: \"{act}\"`."),
            )?;
            let (Some(member), Some(new_role)) = (target_member, role) else {
                return Err(invalid_input(format!(
                    "`member` and `role` are required for `action: \"{act}\"`."
                )));
            };
            let detail = if action == ManageCircleAction::Invite {
                circles_domain::invite_circle_member(
                    &deps.pools,
                    &ctx,
                    caller_user_id,
                    circle,
                    member,
                    new_role.as_str(),
                    McpErrorCode::InvalidInput,
                    MCP_CIRCLE_DETAIL,
                )
                .await?
            } else {
                circles_domain::set_circle_member_role(
                    &deps.pools,
                    &ctx,
                    caller_user_id,
                    circle,
                    member,
                    new_role.as_str(),
                    McpErrorCode::InvalidInput,
                    MCP_CIRCLE_DETAIL,
                )
                .await?
            };
            circle_detail_to_output(detail, act, None)
        }
        ManageCircleAction::Remove => {
            reject_if(
                description.is_some() || auto_co_own.is_some() || role.is_some(),
                "`description`, `auto_co_own`, and `role` are not valid for `action: \"remove\"`.",
            )?;
            let member = require_field(
                target_member,
                "`member` is required for `action: \"remove\"`.",
            )?;
            reject_if(
                member == caller_role,
                "Use `action: \"leave\"` to leave a circle yourself.",
            )?;
            let removed = circles_domain::remove_circle_member(
                &deps.pools,
                &ctx,
                caller_user_id,
                circle,
                member,
                McpErrorCode::InvalidInput,
                MCP_CIRCLE_DETAIL,
            )
            .await?;
            circle_detail_to_output(removed.circle, act, Some(removed.detached_document_count))
        }
        ManageCircleAction::Leave => {
            reject_if(
                description.is_some()
                    || auto_co_own.is_some()
                    || target_member.is_some()
                    || role.is_some(),
                "`description`, `auto_co_own`, `member`, and `role` are not valid for `action: \"leave\"`.",
            )?;
            let left =
                circles_domain::leave_circle(&deps.pools, &ctx, caller_user_id, circle).await?;
            ManageCircleOutput {
                circle: left.name,
                action: act,
                description: Some(left.description),
                auto_co_own: Some(left.auto_co_own),
                archived_at: left.archived_at,
                my_role: None,
                members: Vec::new(),
                detached_document_count: Some(left.detached_document_count),
            }
        }
    };

    json_success(&output)
}

pub async fn manage_document_access(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageDocumentAccessInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::ContextRead, AuthScope::SharingWrite])?;
    let document_id = parse_uuid(&input.id, "id")?;
    let reason = validate_reason(&input.reason)?;
    let action = input.action;
    let act = action.as_str();
    let caller_user_id = auth.user_id;
    let caller_role = auth.db_role.as_str().to_string();
    let confirm_share_secret = input.confirm_share_secret.unwrap_or(false);

    let target_member = input
        .member
        .as_deref()
        .map(|raw| normalize_member_role(raw, "member"))
        .transpose()?;
    let target_circle = input.circle.as_deref().map(normalize_space).transpose()?;
    let role = input.role;
    let access = input.access;
    let ctx = rw_ctx(deps, auth, reason);

    let acl = match action {
        ManageDocumentAccessAction::AddMember => {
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
                &deps.pools,
                &ctx,
                AddDocumentMemberParams {
                    document_id,
                    member,
                    role: new_role.as_str(),
                    confirm_share_secret,
                    confirm_action: Some(act),
                    member_order: MemberOrder::UsernameAsc,
                },
            )
            .await?
        }
        ManageDocumentAccessAction::SetMemberRole => {
            reject_if(
                target_circle.is_some() || access.is_some() || input.confirm_share_secret.is_some(),
                "`circle`, `access`, and `confirm_share_secret` are not valid for `action: \"set_member_role\"`.",
            )?;
            let (Some(member), Some(new_role)) = (target_member, role) else {
                return Err(invalid_input(
                    "`member` and `role` are required for `action: \"set_member_role\"`.",
                ));
            };
            circles_domain::set_document_member_role(
                &deps.pools,
                &ctx,
                caller_user_id,
                document_id,
                member,
                new_role.as_str(),
                MemberOrder::UsernameAsc,
            )
            .await?
        }
        ManageDocumentAccessAction::RemoveMember => {
            reject_if(
                role.is_some()
                    || target_circle.is_some()
                    || access.is_some()
                    || input.confirm_share_secret.is_some(),
                "`role`, `circle`, `access`, and `confirm_share_secret` are not valid for `action: \"remove_member\"`.",
            )?;
            let member = require_field(
                target_member,
                "`member` is required for `action: \"remove_member\"`.",
            )?;
            reject_if(
                member == caller_role,
                "Use `action: \"leave\"` to leave a document yourself.",
            )?;
            circles_domain::remove_document_member(
                &deps.pools,
                &ctx,
                document_id,
                member,
                MemberOrder::UsernameAsc,
            )
            .await?
        }
        ManageDocumentAccessAction::Leave => {
            reject_if(
                target_member.is_some()
                    || role.is_some()
                    || target_circle.is_some()
                    || access.is_some()
                    || input.confirm_share_secret.is_some(),
                "Omit `member`, `role`, `circle`, `access`, and `confirm_share_secret` for `action: \"leave\"`.",
            )?;
            circles_domain::leave_document(&deps.pools, &ctx, document_id, MemberOrder::UsernameAsc)
                .await?
        }
        ManageDocumentAccessAction::LinkCircle => {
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
                &deps.pools,
                &ctx,
                LinkDocumentCircleParams {
                    document_id,
                    circle,
                    access: link_access.as_str(),
                    confirm_share_secret,
                    confirm_action: Some(act),
                    archived_circle_code: McpErrorCode::InvalidInput,
                    member_order: MemberOrder::UsernameAsc,
                },
            )
            .await?
        }
        ManageDocumentAccessAction::SetCircleAccess => {
            reject_if(
                target_member.is_some() || role.is_some() || input.confirm_share_secret.is_some(),
                "`member`, `role`, and `confirm_share_secret` are not valid for `action: \"set_circle_access\"`.",
            )?;
            let (Some(circle), Some(link_access)) = (target_circle, access) else {
                return Err(invalid_input(
                    "`circle` and `access` are required for `action: \"set_circle_access\"`.",
                ));
            };
            circles_domain::set_document_circle_access(
                &deps.pools,
                &ctx,
                document_id,
                circle,
                link_access.as_str(),
                MemberOrder::UsernameAsc,
            )
            .await?
        }
        ManageDocumentAccessAction::UnlinkCircle => {
            reject_if(
                target_member.is_some()
                    || role.is_some()
                    || access.is_some()
                    || input.confirm_share_secret.is_some(),
                "`member`, `role`, `access`, and `confirm_share_secret` are not valid for `action: \"unlink_circle\"`.",
            )?;
            let circle = require_field(
                target_circle,
                "`circle` is required for `action: \"unlink_circle\"`.",
            )?;
            circles_domain::unlink_document_circle(
                &deps.pools,
                &ctx,
                document_id,
                circle,
                MemberOrder::UsernameAsc,
            )
            .await?
        }
    };

    json_success(&ManageDocumentAccessOutput {
        document_id: acl.document_id,
        action: act,
        my_access: acl.my_access,
        members: map_document_members_mcp(acl.members),
        circles: map_document_circles_mcp(acl.circles),
        has_attached_secret: acl.has_attached_secret,
    })
}

pub async fn manage_document_links(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageDocumentLinksInput,
) -> Result<CallToolResult, AppError> {
    require_scopes(auth, &[AuthScope::ContextRead, AuthScope::ContextWrite])?;
    let from_id = parse_uuid(&input.from_id, "from_id")?;
    let to_id = parse_uuid(&input.to_id, "to_id")?;
    if from_id == to_id {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`from_id` and `to_id` must refer to different documents.",
        ));
    }
    let relation = normalize_link_relation(&input.relation)?;
    let reason = validate_reason(&input.reason)?;
    let action = input.action;

    let note = match action {
        ManageDocumentLinksAction::Link => {
            let trimmed = input.note.unwrap_or_default().trim().to_string();
            if trimmed.chars().count() > MAX_LINK_NOTE_CHARS {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    format!("`note` exceeds maximum length of {MAX_LINK_NOTE_CHARS} characters."),
                ));
            }
            trimmed
        }
        ManageDocumentLinksAction::Unlink => {
            if input.note.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`note` is not valid for `action: \"unlink\"`.",
                ));
            }
            String::new()
        }
    };

    let ctx = rw_ctx(deps, auth, reason);

    let output = match action {
        ManageDocumentLinksAction::Link => {
            let saved = documents_domain::upsert_document_link(
                &deps.pools,
                &ctx,
                from_id,
                to_id,
                relation,
                note,
                false,
            )
            .await?;
            ManageDocumentLinksOutput {
                action: action.as_str(),
                from_id: saved.from_id,
                to_id: saved.to_id,
                relation: saved.relation,
                note: Some(saved.note),
                changed: saved.changed,
            }
        }
        ManageDocumentLinksAction::Unlink => {
            documents_domain::delete_document_link(
                &deps.pools,
                &ctx,
                from_id,
                to_id,
                relation.clone(),
                false,
                true,
            )
            .await?;
            ManageDocumentLinksOutput {
                action: action.as_str(),
                from_id,
                to_id,
                relation,
                note: None,
                changed: true,
            }
        }
    };

    json_success(&output)
}
