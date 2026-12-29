use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::handler::Handler as _;
use axum::http::StatusCode;
use myctx_caller::{ErrorCode, ServiceError};
use myctx_oauth::WebSessionUser;
use myctx_store::MemberOrder;
use myctx_store::circles::{
    self as circles_domain, AddDocumentMemberParams, CircleDetail, CircleDetailOptions,
    DocumentAclResult, LinkDocumentCircleParams, MoveDocumentSpaceParams,
};
use myctx_store::sharing::FileToShare;
use myctx_types::{AuditReason, CircleName, ShortDescription, SpaceName, Username};
use myctx_wire::circles::{
    AclRole, AddDocumentMemberRequest, CircleAccess, CircleEnvelope, CircleMemberView, CircleView,
    CirclesListQuery, CirclesListResponse, CreateCircleRequest, DocumentAclMutationResponse,
    InviteCircleMemberRequest, LinkDocumentCircleRequest, MoveDocumentSpaceRequest,
    MoveDocumentSpaceResponse, OptionalReasonRequest, RemoveCircleMemberResponse,
    RestoreCircleRequest, SetCircleAccessRequest, SetRoleRequest, UpdateCircleRequest,
};
use myctx_wire::content::{AttachedRecordChange, RecordRef};
use myctx_wire::endpoints;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::ConsoleState;
use crate::content::{document_circle_view, document_member_view, record_ref, seen_by_caller};
use crate::http::EndpointRouter as _;
use crate::http::{ApiErr, ApiResult, ConsoleRouter, parse_document_id, parse_json, parse_query};
use crate::http::{api_error, api_json, many_ids};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .on(endpoints::LIST_CIRCLES, get_api_circles)
        .on(endpoints::CREATE_CIRCLE, post_api_create_circle)
        .on(endpoints::UPDATE_CIRCLE, put_api_update_circle)
        .on(endpoints::ARCHIVE_CIRCLE, post_api_archive_circle)
        .on(endpoints::RESTORE_CIRCLE, post_api_restore_circle)
        .on(
            endpoints::INVITE_CIRCLE_MEMBER,
            post_api_invite_circle_member,
        )
        .on(
            endpoints::SET_CIRCLE_MEMBER_ROLE,
            put_api_set_circle_member_role,
        )
        .on(
            endpoints::REMOVE_CIRCLE_MEMBER,
            delete_api_remove_circle_member,
        )
        .on(
            endpoints::MOVE_RECORD,
            put_api_move_document_space.layer(many_ids()),
        )
        .on(endpoints::ADD_RECORD_MEMBER, post_api_add_document_member)
        .on(
            endpoints::SET_RECORD_MEMBER_ROLE,
            put_api_set_document_member_role,
        )
        .on(
            endpoints::REMOVE_RECORD_MEMBER,
            delete_api_remove_document_member,
        )
        .on(endpoints::LINK_RECORD_CIRCLE, post_api_link_document_circle)
        .on(
            endpoints::SET_RECORD_CIRCLE_ACCESS,
            put_api_set_document_circle_access,
        )
        .on(
            endpoints::UNLINK_RECORD_CIRCLE,
            delete_api_unlink_document_circle,
        )
}

const CONSOLE_CIRCLE_DETAIL: CircleDetailOptions =
    CircleDetailOptions::new(MemberOrder::RoleThenUsername, true);

fn circle_view(c: CircleDetail) -> CircleView {
    let counts = c.counts.unwrap_or_default();
    CircleView {
        name: c.name,
        description: c.description,
        auto_co_own: c.auto_co_own,
        my_role: c.my_role.unwrap_or(AclRole::Read),
        document_count: counts.documents,
        file_count: counts.files,
        members: c
            .members
            .into_iter()
            .map(|m| CircleMemberView {
                member: m.member,
                role: m.role,
                joined_at: m.joined_at,
            })
            .collect(),
        created_at: c.created_at,
        archived_at: c.archived_at,
    }
}

fn acl_mutation_response(r: DocumentAclResult) -> DocumentAclMutationResponse {
    DocumentAclMutationResponse {
        record_id: r.document_id,
        revision: r.revision,
        my_access: r.my_access,
        members: r.members.into_iter().map(document_member_view).collect(),
        circles: r.circles.into_iter().map(document_circle_view).collect(),
        sensitive: r.sensitive,
        files_not_shared: can_share(r.files_not_shared),
    }
}

/// The console offers to share these too.
fn can_share(files: Vec<FileToShare>) -> Vec<RecordRef> {
    files
        .into_iter()
        .filter(|found| found.can_share)
        .map(|found| record_ref(found.file))
        .collect()
}

fn reason_or_default(reason: Option<AuditReason>, default: &'static str) -> String {
    reason.map_or_else(|| default.to_string(), AuditReason::into_inner)
}

// Raw HTTP input DTOs keep JSON syntax/unknown-field rejections distinct from semantic
// domain validation (`ServiceError::Validation` -> HTTP 400 with `code: "invalid_input"`).

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCreateCircleInput {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    auto_co_own: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

impl TryFrom<RawCreateCircleInput> for CreateCircleRequest {
    type Error = ServiceError;

    fn try_from(raw: RawCreateCircleInput) -> Result<Self, Self::Error> {
        Ok(Self {
            name: CircleName::try_new(raw.name)?,
            description: raw.description.map(ShortDescription::try_new).transpose()?,
            auto_co_own: raw.auto_co_own,
            reason: AuditReason::try_optional(raw.reason.as_deref())?,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUpdateCircleInput {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    auto_co_own: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

impl TryFrom<RawUpdateCircleInput> for UpdateCircleRequest {
    type Error = ServiceError;

    fn try_from(raw: RawUpdateCircleInput) -> Result<Self, Self::Error> {
        Ok(Self {
            description: raw.description.map(ShortDescription::try_new).transpose()?,
            auto_co_own: raw.auto_co_own,
            reason: AuditReason::try_optional(raw.reason.as_deref())?,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLinkDocumentCircleInput {
    circle: String,
    #[serde(default)]
    access: Option<String>,
    #[serde(default)]
    confirm_share_sensitive: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

impl TryFrom<RawLinkDocumentCircleInput> for LinkDocumentCircleRequest {
    type Error = ServiceError;

    fn try_from(raw: RawLinkDocumentCircleInput) -> Result<Self, Self::Error> {
        let circle = CircleName::try_new(raw.circle)?;
        let access = raw
            .access
            .as_deref()
            .map(parse_circle_access_enum)
            .transpose()?;
        Ok(Self {
            circle,
            access,
            confirm_share_sensitive: raw.confirm_share_sensitive,
            reason: AuditReason::try_optional(raw.reason.as_deref())?,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInviteCircleMemberInput {
    member: String,
    role: String,
    #[serde(default)]
    confirm_share_sensitive: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

impl TryFrom<RawInviteCircleMemberInput> for InviteCircleMemberRequest {
    type Error = ServiceError;

    fn try_from(raw: RawInviteCircleMemberInput) -> Result<Self, Self::Error> {
        Ok(Self {
            member: Username::parse_normalized(&raw.member)?,
            role: parse_acl_role_enum(&raw.role)?,
            confirm_share_sensitive: raw.confirm_share_sensitive,
            reason: AuditReason::try_optional(raw.reason.as_deref())?,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSetRoleInput {
    role: String,
    #[serde(default)]
    reason: Option<String>,
}

impl TryFrom<RawSetRoleInput> for SetRoleRequest {
    type Error = ServiceError;

    fn try_from(raw: RawSetRoleInput) -> Result<Self, Self::Error> {
        Ok(Self {
            role: parse_acl_role_enum(&raw.role)?,
            reason: AuditReason::try_optional(raw.reason.as_deref())?,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAddDocumentMemberInput {
    member: String,
    role: String,
    #[serde(default)]
    confirm_share_sensitive: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

impl TryFrom<RawAddDocumentMemberInput> for AddDocumentMemberRequest {
    type Error = ServiceError;

    fn try_from(raw: RawAddDocumentMemberInput) -> Result<Self, Self::Error> {
        Ok(Self {
            member: Username::parse_normalized(&raw.member)?,
            role: parse_acl_role_enum(&raw.role)?,
            confirm_share_sensitive: raw.confirm_share_sensitive,
            reason: AuditReason::try_optional(raw.reason.as_deref())?,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSetCircleAccessInput {
    access: String,
    #[serde(default)]
    reason: Option<String>,
}

impl TryFrom<RawSetCircleAccessInput> for SetCircleAccessRequest {
    type Error = ServiceError;

    fn try_from(raw: RawSetCircleAccessInput) -> Result<Self, Self::Error> {
        Ok(Self {
            access: parse_circle_access_enum(&raw.access)?,
            reason: AuditReason::try_optional(raw.reason.as_deref())?,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMoveDocumentSpaceInput {
    space: String,
    expected_revision: i32,
    #[serde(default)]
    also: Vec<AttachedRecordChange>,
    #[serde(default)]
    confirm_share_sensitive: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

impl TryFrom<RawMoveDocumentSpaceInput> for MoveDocumentSpaceRequest {
    type Error = ServiceError;

    fn try_from(raw: RawMoveDocumentSpaceInput) -> Result<Self, Self::Error> {
        Ok(Self {
            space: SpaceName::try_new(raw.space)?,
            expected_revision: raw.expected_revision,
            also: raw.also,
            confirm_share_sensitive: raw.confirm_share_sensitive,
            reason: AuditReason::try_optional(raw.reason.as_deref())?,
        })
    }
}

fn normalize_circle_name(raw: &str) -> Result<CircleName, ServiceError> {
    CircleName::try_new(raw).map_err(ServiceError::from)
}

fn normalize_member_role(raw: &str) -> Result<Username, ServiceError> {
    Username::parse_normalized(raw).map_err(ServiceError::from)
}

fn parse_acl_role_enum(raw: &str) -> Result<AclRole, ServiceError> {
    AclRole::parse_case_insensitive(raw).ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            "Invalid role: expected `read`, `write`, or `owner`.",
        )
    })
}

fn parse_circle_access_enum(raw: &str) -> Result<CircleAccess, ServiceError> {
    CircleAccess::parse_case_insensitive(raw).ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            "Invalid circle access: expected `read` or `write`.",
        )
    })
}

fn parse_optional_body<T: Default + DeserializeOwned>(body: &Bytes) -> Result<T, ServiceError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    serde_json::from_slice(body).map_err(|e| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            format!("Invalid JSON request body: {e}"),
        )
    })
}

fn parse_optional_reason_body(body: &Bytes, default: &'static str) -> Result<String, ServiceError> {
    let parsed: OptionalReasonRequest = parse_optional_body(body)?;
    Ok(reason_or_default(parsed.reason, default))
}

// ============================================================================
// Circles Endpoints
// ============================================================================

async fn get_api_circles(
    State(state): State<Arc<ConsoleState>>,
    query: Result<Query<CirclesListQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let query = parse_query(query)?;
    let include_archived = query.include_archived.unwrap_or(false);
    let known_users = circles_domain::list_known_users(&state.pools)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "failed listing enabled users from mcp.users_ro");
            ApiErr::from(api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading known users.",
            ))
        })?
        .into_iter()
        .map(|user| user.username)
        .collect();

    let caller = session.caller();
    let circles = circles_domain::list_circles(
        &state.pools,
        &caller,
        include_archived,
        true,
        MemberOrder::RoleThenUsername,
    )
    .await?;

    Ok(api_json(
        StatusCode::OK,
        &CirclesListResponse {
            circles: circles.into_iter().map(circle_view).collect(),
            known_users,
        },
    ))
}

async fn post_api_create_circle(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<RawCreateCircleInput>, JsonRejection>,
) -> ApiResult {
    let req = CreateCircleRequest::try_from(parse_json(payload)?)?;
    let description = req
        .description
        .map(ShortDescription::into_inner)
        .unwrap_or_default();
    let reason = reason_or_default(req.reason, "Created circle from web console");
    let caller = session.caller().with_reason(reason);
    let circle = circles_domain::create_circle(
        &state.pools,
        &caller,
        req.name,
        description,
        req.auto_co_own.unwrap_or(false),
        CONSOLE_CIRCLE_DETAIL,
    )
    .await?;
    Ok(api_json(
        StatusCode::CREATED,
        &CircleEnvelope {
            circle: circle_view(circle),
        },
    ))
}

async fn put_api_update_circle(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_name): Path<String>,
    Session(session): Session,
    payload: Result<Json<RawUpdateCircleInput>, JsonRejection>,
) -> ApiResult {
    let req = UpdateCircleRequest::try_from(parse_json(payload)?)?;
    let name = normalize_circle_name(&raw_name)?;
    let description = req.description.map(ShortDescription::into_inner);
    if description.is_none() && req.auto_co_own.is_none() {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "Provide `description` and/or `auto_co_own` to update circle settings.",
        )
        .into());
    }
    let reason = reason_or_default(req.reason, "Updated circle from web console");
    let caller = session.caller().with_reason(reason);
    let circle = circles_domain::update_circle(
        &state.pools,
        &caller,
        name,
        description,
        req.auto_co_own,
        ErrorCode::DocumentArchived,
        CONSOLE_CIRCLE_DETAIL,
    )
    .await?;
    Ok(api_json(
        StatusCode::OK,
        &CircleEnvelope {
            circle: circle_view(circle),
        },
    ))
}

async fn post_api_archive_circle(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_name): Path<String>,
    Session(session): Session,
    body: Bytes,
) -> ApiResult {
    let reason = parse_optional_reason_body(&body, "Archived circle from web console")?;
    mutate_circle_archive_state(state, raw_name, session, reason, true, false).await
}

async fn post_api_restore_circle(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_name): Path<String>,
    Session(session): Session,
    body: Bytes,
) -> ApiResult {
    let req: RestoreCircleRequest = parse_optional_body(&body)?;
    let reason = reason_or_default(req.reason, "Restored circle from web console");
    let confirmed = req.confirm_share_sensitive.unwrap_or(false);
    mutate_circle_archive_state(state, raw_name, session, reason, false, confirmed).await
}

async fn mutate_circle_archive_state(
    state: Arc<ConsoleState>,
    raw_name: String,
    session: WebSessionUser,
    reason: String,
    archive: bool,
    confirm_share_sensitive: bool,
) -> ApiResult {
    let name = normalize_circle_name(&raw_name)?;
    let caller = session.caller().with_reason(reason);
    let circle = circles_domain::set_circle_archived(
        &state.pools,
        &caller,
        name,
        archive,
        confirm_share_sensitive,
        CONSOLE_CIRCLE_DETAIL,
    )
    .await?;
    Ok(api_json(
        StatusCode::OK,
        &CircleEnvelope {
            circle: circle_view(circle),
        },
    ))
}

async fn post_api_invite_circle_member(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_name): Path<String>,
    Session(session): Session,
    payload: Result<Json<RawInviteCircleMemberInput>, JsonRejection>,
) -> ApiResult {
    let raw = parse_json(payload)?;
    let name = normalize_circle_name(&raw_name)?;
    let req = InviteCircleMemberRequest::try_from(raw)?;
    let role = req.role;
    let reason = reason_or_default(req.reason, "Invited circle member from web console");
    let caller = session.caller().with_reason(reason);
    let circle = circles_domain::invite_circle_member(
        &state.pools,
        &caller,
        circles_domain::InviteCircleMemberParams {
            circle: name,
            member: req.member,
            role,
            confirm_share_sensitive: req.confirm_share_sensitive.unwrap_or(false),
            archived_circle_code: ErrorCode::DocumentArchived,
        },
        CONSOLE_CIRCLE_DETAIL,
    )
    .await?;
    Ok(api_json(
        StatusCode::CREATED,
        &CircleEnvelope {
            circle: circle_view(circle),
        },
    ))
}

async fn put_api_set_circle_member_role(
    State(state): State<Arc<ConsoleState>>,
    Path((raw_name, raw_member)): Path<(String, String)>,
    Session(session): Session,
    payload: Result<Json<RawSetRoleInput>, JsonRejection>,
) -> ApiResult {
    let raw = parse_json(payload)?;
    let name = normalize_circle_name(&raw_name)?;
    let member = normalize_member_role(&raw_member)?;
    let req = SetRoleRequest::try_from(raw)?;
    let new_role = req.role;
    let reason = reason_or_default(req.reason, "Updated circle member role from web console");
    let caller = session.caller().with_reason(reason);
    let circle = circles_domain::set_circle_member_role(
        &state.pools,
        &caller,
        name,
        member,
        new_role,
        ErrorCode::DocumentArchived,
        CONSOLE_CIRCLE_DETAIL,
    )
    .await?;
    Ok(api_json(
        StatusCode::OK,
        &CircleEnvelope {
            circle: circle_view(circle),
        },
    ))
}

async fn delete_api_remove_circle_member(
    State(state): State<Arc<ConsoleState>>,
    Path((raw_name, raw_member)): Path<(String, String)>,
    Session(session): Session,
    body: Bytes,
) -> ApiResult {
    let name = normalize_circle_name(&raw_name)?;
    let member = normalize_member_role(&raw_member)?;
    let is_self_leave = member == session.db_role;
    let default_reason = if is_self_leave {
        "Left circle from web console"
    } else {
        "Removed circle member from web console"
    };
    let reason = parse_optional_reason_body(&body, default_reason)?;
    let caller = session.caller().with_reason(reason);

    let resp = if is_self_leave {
        let left = circles_domain::leave_circle(&state.pools, &caller, name).await?;
        RemoveCircleMemberResponse {
            removed: true,
            detached_document_count: left.detached.documents,
            detached_file_count: left.detached.files,
            circle: None,
        }
    } else {
        let removed = circles_domain::remove_circle_member(
            &state.pools,
            &caller,
            name,
            member,
            ErrorCode::DocumentArchived,
            CONSOLE_CIRCLE_DETAIL,
        )
        .await?;
        RemoveCircleMemberResponse {
            removed: true,
            detached_document_count: removed.detached.documents,
            detached_file_count: removed.detached.files,
            circle: Some(circle_view(removed.circle)),
        }
    };
    Ok(api_json(StatusCode::OK, &resp))
}

// ============================================================================
// Document Access / Sharing Endpoints
// ============================================================================

async fn post_api_add_document_member(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<RawAddDocumentMemberInput>, JsonRejection>,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let req = AddDocumentMemberRequest::try_from(parse_json(payload)?)?;
    let role = req.role;
    let reason = reason_or_default(req.reason, "Shared document from web console");
    let caller = session.caller().with_reason(reason);
    let acl = circles_domain::add_document_member(
        &state.pools,
        &caller,
        AddDocumentMemberParams {
            document_id,
            member: req.member,
            role,
            confirm_share_sensitive: req.confirm_share_sensitive.unwrap_or(false),
            member_order: MemberOrder::RoleThenUsername,
        },
    )
    .await?;
    Ok(api_json(StatusCode::CREATED, &acl_mutation_response(acl)))
}

async fn put_api_set_document_member_role(
    State(state): State<Arc<ConsoleState>>,
    Path((raw_id, raw_member)): Path<(String, String)>,
    Session(session): Session,
    payload: Result<Json<RawSetRoleInput>, JsonRejection>,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let raw = parse_json(payload)?;
    let member = normalize_member_role(&raw_member)?;
    let req = SetRoleRequest::try_from(raw)?;
    let new_role = req.role;
    let reason = reason_or_default(req.reason, "Updated document member role from web console");
    let caller = session.caller().with_reason(reason);
    let acl = circles_domain::set_document_member_role(
        &state.pools,
        &caller,
        document_id,
        member,
        new_role,
        MemberOrder::RoleThenUsername,
    )
    .await?;
    Ok(api_json(StatusCode::OK, &acl_mutation_response(acl)))
}

async fn delete_api_remove_document_member(
    State(state): State<Arc<ConsoleState>>,
    Path((raw_id, raw_member)): Path<(String, String)>,
    Session(session): Session,
    body: Bytes,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let member = normalize_member_role(&raw_member)?;
    let is_self_leave = member == session.db_role;
    let default_reason = if is_self_leave {
        "Left document from web console"
    } else {
        "Removed document member from web console"
    };
    let reason = parse_optional_reason_body(&body, default_reason)?;
    let caller = session.caller().with_reason(reason);
    let acl = if is_self_leave {
        circles_domain::leave_document(
            &state.pools,
            &caller,
            document_id,
            MemberOrder::RoleThenUsername,
        )
        .await?
    } else {
        circles_domain::remove_document_member(
            &state.pools,
            &caller,
            document_id,
            member,
            MemberOrder::RoleThenUsername,
        )
        .await?
    };
    Ok(api_json(StatusCode::OK, &acl_mutation_response(acl)))
}

async fn post_api_link_document_circle(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<RawLinkDocumentCircleInput>, JsonRejection>,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let req = LinkDocumentCircleRequest::try_from(parse_json(payload)?)?;
    let access = req.access.unwrap_or(CircleAccess::Write);
    let reason = reason_or_default(req.reason, "Linked document to circle from web console");
    let caller = session.caller().with_reason(reason);
    let acl = circles_domain::link_document_circle(
        &state.pools,
        &caller,
        LinkDocumentCircleParams {
            document_id,
            circle: req.circle,
            access,
            confirm_share_sensitive: req.confirm_share_sensitive.unwrap_or(false),
            archived_circle_code: ErrorCode::DocumentArchived,
            member_order: MemberOrder::RoleThenUsername,
        },
    )
    .await?;
    Ok(api_json(StatusCode::CREATED, &acl_mutation_response(acl)))
}

async fn put_api_set_document_circle_access(
    State(state): State<Arc<ConsoleState>>,
    Path((raw_id, raw_circle)): Path<(String, String)>,
    Session(session): Session,
    payload: Result<Json<RawSetCircleAccessInput>, JsonRejection>,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let raw = parse_json(payload)?;
    let circle = normalize_circle_name(&raw_circle)?;
    let req = SetCircleAccessRequest::try_from(raw)?;
    let access = req.access;
    let reason = reason_or_default(
        req.reason,
        "Updated document circle access from web console",
    );
    let caller = session.caller().with_reason(reason);
    let acl = circles_domain::set_document_circle_access(
        &state.pools,
        &caller,
        document_id,
        circle,
        access,
        MemberOrder::RoleThenUsername,
    )
    .await?;
    Ok(api_json(StatusCode::OK, &acl_mutation_response(acl)))
}

async fn delete_api_unlink_document_circle(
    State(state): State<Arc<ConsoleState>>,
    Path((raw_id, raw_circle)): Path<(String, String)>,
    Session(session): Session,
    body: Bytes,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let circle = normalize_circle_name(&raw_circle)?;
    let reason =
        parse_optional_reason_body(&body, "Unlinked circle from document via web console")?;
    let caller = session.caller().with_reason(reason);
    let acl = circles_domain::unlink_document_circle(
        &state.pools,
        &caller,
        document_id,
        circle,
        MemberOrder::RoleThenUsername,
    )
    .await?;
    Ok(api_json(StatusCode::OK, &acl_mutation_response(acl)))
}

async fn put_api_move_document_space(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<RawMoveDocumentSpaceInput>, JsonRejection>,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let req = MoveDocumentSpaceRequest::try_from(parse_json(payload)?)?;
    let personal_space = SpaceName::try_new(session.db_role.as_str())
        .map_err(|err| ServiceError::Internal(err.into()))?;
    let reason = reason_or_default(req.reason, "Moved document space in web console");
    let caller = session.caller().with_reason(reason);

    let moved = circles_domain::move_document_space(
        &state.pools,
        &caller,
        MoveDocumentSpaceParams {
            document_id,
            also: seen_by_caller(req.also),
            target_space: req.space,
            expected_revision: Some(req.expected_revision),
            confirm_share_sensitive: req.confirm_share_sensitive.unwrap_or(false),
            skip_confirm_space: Some(personal_space),
            include_acl: true,
            member_order: MemberOrder::RoleThenUsername,
        },
    )
    .await
    .map_err(|e| e.into_app_error("Reload and try again."))?;

    Ok(api_json(
        StatusCode::OK,
        &MoveDocumentSpaceResponse {
            record_id: moved.document_id,
            space: moved.to_space,
            revision: moved.revision,
            updated_at: moved.updated_at,
            my_access: moved.my_access,
            members: moved
                .members
                .into_iter()
                .map(document_member_view)
                .collect(),
            circles: moved
                .circles
                .into_iter()
                .map(document_circle_view)
                .collect(),
            sensitive: moved.sensitive,
            files_not_shared: can_share(moved.files_not_shared),
        },
    ))
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use anyhow::Context as _;

    use super::*;

    #[test]
    fn circle_and_member_validators_enforce_rules() -> anyhow::Result<()> {
        assert_eq!(normalize_circle_name("  Family-2026 ")?, "family-2026");
        assert!(normalize_circle_name("").is_err());
        assert!(normalize_circle_name("1family").is_err());
        assert!(normalize_circle_name("bad space").is_err());
        assert!(normalize_circle_name(&"a".repeat(64)).is_err());

        assert_eq!(normalize_member_role(" Alice ")?, "alice");
        assert!(normalize_member_role("bad-dash").is_err());

        assert_eq!(parse_acl_role_enum("Owner")?, AclRole::Owner);
        assert_eq!(parse_acl_role_enum("write")?, AclRole::Write);
        assert_eq!(parse_acl_role_enum("READ")?, AclRole::Read);
        assert!(parse_acl_role_enum("admin").is_err());

        assert_eq!(parse_circle_access_enum("write")?, CircleAccess::Write);
        assert_eq!(parse_circle_access_enum("READ")?, CircleAccess::Read);
        assert!(parse_circle_access_enum("owner").is_err());
        Ok(())
    }

    #[tokio::test]
    async fn reason_and_description_validation_and_deny_unknown_fields() -> anyhow::Result<()> {
        use crate::http::validate_reason;

        assert_eq!(validate_reason(None, "default")?, "default");
        assert_eq!(validate_reason(Some("  "), "default")?, "default");
        assert!(validate_reason(Some(&"a".repeat(500)), "d").is_ok());
        assert!(validate_reason(Some(&"a".repeat(501)), "d").is_err());
        assert!(validate_reason(Some("line\nbreak"), "d").is_err());

        // Production TryFrom conversions preserve HTTP 400 + `invalid_input` error code.
        let ok_create =
            CreateCircleRequest::try_from(serde_json::from_str::<RawCreateCircleInput>(
                r#"{"name":"  Home-2026 ","description":"  Home docs  "}"#,
            )?)?;
        assert_eq!(ok_create.name.as_str(), "home-2026");
        assert_eq!(
            ok_create.description.as_ref().map(ShortDescription::as_str),
            Some("Home docs")
        );

        let cleared_desc = UpdateCircleRequest::try_from(serde_json::from_str::<
            RawUpdateCircleInput,
        >(r#"{"description":"   "}"#)?)?;
        assert_eq!(
            cleared_desc
                .description
                .as_ref()
                .map(ShortDescription::as_str),
            Some("")
        );

        for bad_json in [
            r#"{"name":"bad space"}"#,
            &format!(r#"{{"name":"home","description":"{}"}}"#, "x".repeat(501)),
            r#"{"name":"home","description":"bad\u0000nul"}"#,
        ] {
            let raw: RawCreateCircleInput = serde_json::from_str(bad_json)?;
            let err = CreateCircleRequest::try_from(raw)
                .err()
                .context("expected invalid CreateCircleRequest")?;
            let resp = crate::http::app_error_response(err);
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            let body = axum::body::to_bytes(resp.into_body(), 4096).await?;
            let json: serde_json::Value = serde_json::from_slice(&body)?;
            assert_eq!(json["code"], "invalid_input");
            assert_eq!(json["error"]["code"], "invalid_input");
        }

        assert_eq!(
            parse_optional_reason_body(&Bytes::new(), "Default")?,
            "Default"
        );
        assert_eq!(
            parse_optional_reason_body(&Bytes::from_static(b"  "), "Default")?,
            "Default"
        );
        assert_eq!(
            parse_optional_reason_body(&Bytes::from_static(br#"{"reason":"Custom"}"#), "Default")?,
            "Custom"
        );
        assert!(
            parse_optional_reason_body(&Bytes::from_static(br#"{"extra":true}"#), "Default")
                .is_err()
        );

        assert!(
            serde_json::from_str::<RawCreateCircleInput>(r#"{"name":"home","unknown":1}"#).is_err()
        );
        assert!(
            serde_json::from_str::<AddDocumentMemberRequest>(
                r#"{"member":"bob","role":"read","confirm_share_sensitive":true}"#
            )
            .is_ok()
        );
        assert!(
            serde_json::from_str::<RawLinkDocumentCircleInput>(
                r#"{"circle":"family","access":"read","extra":1}"#
            )
            .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn move_document_space_validation_and_schema() -> anyhow::Result<()> {
        let parsed = MoveDocumentSpaceRequest::try_from(serde_json::from_str::<
            RawMoveDocumentSpaceInput,
        >(
            r#"{"space":"  Family-2026 ","expected_revision":1,"confirm_share_sensitive":true,"reason":"Promote to family"}"#,
        )?)?;
        assert_eq!(parsed.space.as_str(), "family-2026");
        assert_eq!(parsed.confirm_share_sensitive, Some(true));
        assert_eq!(
            parsed.reason.as_ref().map(AuditReason::as_str),
            Some("Promote to family")
        );

        let max_len =
            MoveDocumentSpaceRequest::try_from(serde_json::from_str::<RawMoveDocumentSpaceInput>(
                &format!(r#"{{"space":"{}","expected_revision":1}}"#, "a".repeat(63)),
            )?)?;
        assert_eq!(max_len.space.as_str().len(), 63);

        for bad_space in ["", "1space", "bad space", "bad/slash", &"a".repeat(64)] {
            let raw = RawMoveDocumentSpaceInput {
                space: bad_space.to_string(),
                expected_revision: 1,
                also: Vec::new(),
                confirm_share_sensitive: None,
                reason: None,
            };
            let err = MoveDocumentSpaceRequest::try_from(raw)
                .err()
                .context("expected invalid MoveDocumentSpaceRequest")?;
            let resp = crate::http::app_error_response(err);
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            let body = axum::body::to_bytes(resp.into_body(), 4096).await?;
            let json: serde_json::Value = serde_json::from_slice(&body)?;
            assert_eq!(json["code"], "invalid_input");
            assert_eq!(json["error"]["code"], "invalid_input");
        }

        let minimal =
            MoveDocumentSpaceRequest::try_from(serde_json::from_str::<RawMoveDocumentSpaceInput>(
                r#"{"space":"alice","expected_revision":1}"#,
            )?)?;
        assert_eq!(minimal.space.as_str(), "alice");
        assert_eq!(minimal.confirm_share_sensitive, None);
        assert_eq!(minimal.reason, None);

        assert!(
            serde_json::from_str::<RawMoveDocumentSpaceInput>(
                r#"{"space":"family","expected_revision":1,"extra":1}"#
            )
            .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn acl_and_circle_membership_raw_inputs_preserve_invalid_input_code() -> anyhow::Result<()>
    {
        // Case-insensitive normalization succeeds through TryFrom.
        let invite = InviteCircleMemberRequest::try_from(serde_json::from_str::<
            RawInviteCircleMemberInput,
        >(
            r#"{"member":"  Alice ","role":"Owner"}"#,
        )?)?;
        assert_eq!(invite.member.as_str(), "alice");
        assert_eq!(invite.role, AclRole::Owner);

        let set_role = SetRoleRequest::try_from(serde_json::from_str::<RawSetRoleInput>(
            r#"{"role":"READ"}"#,
        )?)?;
        assert_eq!(set_role.role, AclRole::Read);

        let add_member =
            AddDocumentMemberRequest::try_from(serde_json::from_str::<RawAddDocumentMemberInput>(
                r#"{"member":"Bob","role":"WRITE","confirm_share_sensitive":true}"#,
            )?)?;
        assert_eq!(add_member.member.as_str(), "bob");
        assert_eq!(add_member.role, AclRole::Write);
        assert_eq!(add_member.confirm_share_sensitive, Some(true));

        let link_circle = LinkDocumentCircleRequest::try_from(serde_json::from_str::<
            RawLinkDocumentCircleInput,
        >(
            r#"{"circle":" Family ","access":"READ"}"#,
        )?)?;
        assert_eq!(link_circle.circle.as_str(), "family");
        assert_eq!(link_circle.access, Some(CircleAccess::Read));

        let set_access = SetCircleAccessRequest::try_from(serde_json::from_str::<
            RawSetCircleAccessInput,
        >(r#"{"access":"Write"}"#)?)?;
        assert_eq!(set_access.access, CircleAccess::Write);

        // Invalid roles, access levels, and member names preserve 400 + invalid_input.
        let bad_errors = [
            InviteCircleMemberRequest::try_from(
                serde_json::from_str::<RawInviteCircleMemberInput>(
                    r#"{"member":"alice","role":"admin"}"#,
                )?,
            )
            .err()
            .context("expected invalid InviteCircleMemberRequest")?,
            InviteCircleMemberRequest::try_from(
                serde_json::from_str::<RawInviteCircleMemberInput>(
                    r#"{"member":"kid-1","role":"read"}"#,
                )?,
            )
            .err()
            .context("expected invalid InviteCircleMemberRequest")?,
            SetRoleRequest::try_from(serde_json::from_str::<RawSetRoleInput>(
                r#"{"role":"superadmin"}"#,
            )?)
            .err()
            .context("expected invalid SetRoleRequest")?,
            AddDocumentMemberRequest::try_from(serde_json::from_str::<RawAddDocumentMemberInput>(
                r#"{"member":"bad-dash","role":"read"}"#,
            )?)
            .err()
            .context("expected invalid AddDocumentMemberRequest")?,
            LinkDocumentCircleRequest::try_from(
                serde_json::from_str::<RawLinkDocumentCircleInput>(
                    r#"{"circle":"family","access":"owner"}"#,
                )?,
            )
            .err()
            .context("expected invalid LinkDocumentCircleRequest")?,
            SetCircleAccessRequest::try_from(serde_json::from_str::<RawSetCircleAccessInput>(
                r#"{"access":"owner"}"#,
            )?)
            .err()
            .context("expected invalid SetCircleAccessRequest")?,
        ];

        for err in bad_errors {
            let resp = crate::http::app_error_response(err);
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            let body = axum::body::to_bytes(resp.into_body(), 4096).await?;
            let json: serde_json::Value = serde_json::from_slice(&body)?;
            assert_eq!(json["code"], "invalid_input");
            assert_eq!(json["error"]["code"], "invalid_input");
        }

        // Unknown fields are rejected on every raw input DTO.
        assert!(
            serde_json::from_str::<RawInviteCircleMemberInput>(
                r#"{"member":"alice","role":"read","extra":1}"#
            )
            .is_err()
        );
        assert!(serde_json::from_str::<RawSetRoleInput>(r#"{"role":"read","extra":1}"#).is_err());
        assert!(
            serde_json::from_str::<RawAddDocumentMemberInput>(
                r#"{"member":"bob","role":"read","extra":1}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<RawSetCircleAccessInput>(r#"{"access":"read","extra":1}"#)
                .is_err()
        );

        // Precedence: when both circle and access are invalid, circle is validated first.
        let both_bad = LinkDocumentCircleRequest::try_from(serde_json::from_str::<
            RawLinkDocumentCircleInput,
        >(
            r#"{"circle":"bad space","access":"owner"}"#,
        )?)
        .err()
        .context("expected invalid LinkDocumentCircleRequest")?;
        let resp = crate::http::app_error_response(both_bad);
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(resp.into_body(), 4096).await?;
        let json: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(json["code"], "invalid_input");
        let msg = json["error"]["message"].as_str().unwrap_or_default();
        assert!(
            msg.to_ascii_lowercase().contains("circle"),
            "expected circle validation error before access error, got: {msg}"
        );
        Ok(())
    }
}
