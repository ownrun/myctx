use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use myctx_core::db::TxContext;
use myctx_core::error::{AppError, BlobError, McpErrorCode};
use myctx_core::validated::{
    AuditReason, CircleName, EffectiveScopes, ShortDescription, SpaceName, UserId, Username,
};
use myctx_oauth::WebSessionUser;
use myctx_sources::store::AUDIT_ACTOR_UI;
use myctx_store::circles::{
    self as circles_domain, AddDocumentMemberParams, CircleDetail, CircleDetailOptions,
    DocumentAclResult, LinkDocumentCircleParams, MoveDocumentSpaceParams,
};
use myctx_store::{DocumentCircleRow, DocumentMemberRow, MemberOrder, format_opt_ts, format_ts};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::content::{DocumentCircleAccess, DocumentMemberAccess};
use crate::routes::{
    SourcesState, api_error, api_json, app_error_response, check_api_guards, current_session,
};

// ============================================================================
// Request & Response Schemas
// ============================================================================

#[derive(Debug, Deserialize, Default)]
pub struct CirclesListQuery {
    #[serde(default)]
    include_archived: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CirclesListResponse {
    pub circles: Vec<CircleView>,
    pub known_users: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct CircleEnvelope {
    pub circle: CircleView,
}

#[derive(Debug, Clone, Serialize)]
pub struct CircleMemberView {
    pub member: String,
    pub role: String,
    pub joined_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CircleView {
    pub name: String,
    pub description: String,
    pub auto_co_own: bool,
    pub my_role: String,
    pub document_count: i64,
    pub members: Vec<CircleMemberView>,
    pub created_at: String,
    pub archived_at: Option<String>,
}

const CONSOLE_CIRCLE_DETAIL: CircleDetailOptions =
    CircleDetailOptions::new(MemberOrder::RoleThenUsername, true);

impl From<CircleDetail> for CircleView {
    fn from(c: CircleDetail) -> Self {
        Self {
            name: c.name,
            description: c.description,
            auto_co_own: c.auto_co_own,
            my_role: c.my_role.unwrap_or_default(),
            document_count: c.document_count.unwrap_or(0),
            members: c
                .members
                .into_iter()
                .map(|m| CircleMemberView {
                    member: m.member,
                    role: m.role,
                    joined_at: format_ts(m.joined_at),
                })
                .collect(),
            created_at: format_ts(c.created_at),
            archived_at: format_opt_ts(c.archived_at),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCircleRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub auto_co_own: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateCircleRequest {
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub auto_co_own: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionalReasonRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteCircleMemberRequest {
    pub member: String,
    pub role: String,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetRoleRequest {
    pub role: String,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RemoveCircleMemberResponse {
    pub removed: bool,
    pub detached_document_count: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub circle: Option<CircleView>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddDocumentMemberRequest {
    pub member: String,
    pub role: String,
    #[serde(default)]
    pub confirm_share_secret: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkDocumentCircleRequest {
    pub circle: String,
    #[serde(default)]
    pub access: Option<String>,
    #[serde(default)]
    pub confirm_share_secret: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetCircleAccessRequest {
    pub access: String,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DocumentAclMutationResponse {
    pub document_id: Uuid,
    pub my_access: Option<String>,
    pub members: Vec<DocumentMemberAccess>,
    pub circles: Vec<DocumentCircleAccess>,
    pub has_secret: bool,
}

pub fn map_document_members(rows: Vec<DocumentMemberRow>) -> Vec<DocumentMemberAccess> {
    rows.into_iter()
        .map(|m| DocumentMemberAccess {
            member: m.member,
            role: m.role,
            from_version: m.from_version,
        })
        .collect()
}

pub fn map_document_circles(rows: Vec<DocumentCircleRow>) -> Vec<DocumentCircleAccess> {
    rows.into_iter()
        .map(|c| DocumentCircleAccess {
            circle: c.circle,
            access: c.access,
            from_version: c.from_version,
        })
        .collect()
}

impl From<DocumentAclResult> for DocumentAclMutationResponse {
    fn from(r: DocumentAclResult) -> Self {
        let has_secret = if r.my_access.is_some() {
            r.has_attached_secret.unwrap_or(false)
        } else {
            false
        };
        Self {
            document_id: r.document_id,
            my_access: r.my_access,
            members: map_document_members(r.members),
            circles: map_document_circles(r.circles),
            has_secret,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoveDocumentSpaceRequest {
    pub space: String,
    #[serde(default)]
    pub confirm_share_secret: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct MoveDocumentSpaceResponse {
    pub document_id: Uuid,
    pub space: String,
    pub version: i32,
    pub updated_at: String,
    pub my_access: Option<String>,
    pub members: Vec<DocumentMemberAccess>,
    pub circles: Vec<DocumentCircleAccess>,
    pub has_secret: bool,
}

// ============================================================================
// Shared Console HTTP & Validation Helpers
// ============================================================================

/// Unified error type for Console JSON handlers allowing clean `?` propagation.
pub struct ApiErr(Response);

impl From<Response> for ApiErr {
    fn from(resp: Response) -> Self {
        Self(resp)
    }
}

impl From<AppError> for ApiErr {
    fn from(err: AppError) -> Self {
        Self(app_error_response(err))
    }
}

impl From<BlobError> for ApiErr {
    fn from(err: BlobError) -> Self {
        Self::from(AppError::from(err))
    }
}

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        self.0
    }
}

pub type ApiResult = Result<Response, ApiErr>;

pub async fn require_session(
    state: &SourcesState,
    headers: &HeaderMap,
) -> Result<WebSessionUser, ApiErr> {
    current_session(state, headers)
        .await
        .ok_or_else(|| ApiErr(api_error(StatusCode::UNAUTHORIZED, "Please sign in first.")))
}

pub async fn require_write_session(
    state: &SourcesState,
    headers: &HeaderMap,
) -> Result<WebSessionUser, ApiErr> {
    let session = require_session(state, headers).await?;
    check_api_guards(state, headers, &session)?;
    Ok(session)
}

pub fn parse_json<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, ApiErr> {
    payload.map(|Json(v)| v).map_err(|err| {
        ApiErr(api_error(
            StatusCode::BAD_REQUEST,
            format!("Invalid JSON request body: {}", err.body_text()),
        ))
    })
}

pub fn parse_query<T>(query: Result<Query<T>, QueryRejection>) -> Result<T, ApiErr> {
    query.map(|Query(q)| q).map_err(|_| {
        ApiErr(api_error(
            StatusCode::BAD_REQUEST,
            "Invalid query parameters.",
        ))
    })
}

pub fn parse_document_id(raw: &str) -> Result<Uuid, ApiErr> {
    Uuid::parse_str(raw)
        .map_err(|_| ApiErr(api_error(StatusCode::BAD_REQUEST, "Invalid document ID.")))
}

pub fn bad_request(msg: impl Into<String>) -> ApiErr {
    ApiErr(api_error(StatusCode::BAD_REQUEST, msg))
}

pub fn ui_ro_tx(state: &SourcesState, user_id: UserId) -> TxContext {
    TxContext::read_only(
        user_id,
        EffectiveScopes::console_full(),
        AUDIT_ACTOR_UI.to_string(),
        state.pools.default_statement_timeout_ms(),
    )
}

pub fn ui_rw_tx(state: &SourcesState, user_id: UserId, reason: String) -> TxContext {
    TxContext::read_write(
        user_id,
        EffectiveScopes::console_full(),
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    )
}

fn parse_opt_bool(raw: Option<&str>, name: &str) -> Result<bool, String> {
    match raw.map(str::trim) {
        None | Some("") => Ok(false),
        Some("1" | "true" | "TRUE" | "yes") => Ok(true),
        Some("0" | "false" | "FALSE" | "no") => Ok(false),
        Some(_) => Err(format!("Invalid boolean for `{name}`.")),
    }
}

fn normalize_circle_name(raw: &str) -> Result<String, AppError> {
    CircleName::try_new(raw)
        .map(CircleName::into_inner)
        .map_err(AppError::from)
}

fn normalize_space_slug(raw: &str) -> Result<String, AppError> {
    SpaceName::try_new(raw)
        .map(SpaceName::into_inner)
        .map_err(AppError::from)
}

fn normalize_member_role(raw: &str) -> Result<String, AppError> {
    Username::parse_normalized(raw)
        .map(Username::into_inner)
        .map_err(AppError::from)
}

fn parse_acl_role(raw: &str) -> Result<&'static str, AppError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "read" => Ok("read"),
        "write" => Ok("write"),
        "owner" => Ok("owner"),
        _ => Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Invalid role: expected `read`, `write`, or `owner`.",
        )),
    }
}

fn parse_circle_access(raw: &str) -> Result<&'static str, AppError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "read" => Ok("read"),
        "write" => Ok("write"),
        _ => Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Invalid circle access: expected `read` or `write`.",
        )),
    }
}

fn validate_description(raw: Option<&str>) -> Result<Option<String>, AppError> {
    raw.map(|s| ShortDescription::try_new(s).map(ShortDescription::into_inner))
        .transpose()
        .map_err(AppError::from)
}

fn validate_reason(raw: Option<&str>, default: &'static str) -> Result<String, AppError> {
    AuditReason::parse_or_default(raw, default)
        .map(AuditReason::into_inner)
        .map_err(AppError::from)
}

fn parse_optional_reason_body(body: &Bytes, default: &'static str) -> Result<String, AppError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(default.to_string());
    }
    let parsed: OptionalReasonRequest = serde_json::from_slice(body).map_err(|e| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            format!("Invalid JSON request body: {e}"),
        )
    })?;
    validate_reason(parsed.reason.as_deref(), default)
}

// ============================================================================
// Circles Endpoints
// ============================================================================

pub async fn get_api_circles(
    State(state): State<Arc<SourcesState>>,
    query: Result<Query<CirclesListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let query = parse_query(query)?;
    let include_archived = parse_opt_bool(query.include_archived.as_deref(), "include_archived")
        .map_err(bad_request)?;
    let known_users = circles_domain::list_known_users(&state.pools)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "failed listing enabled users from mcp.users_ro");
            ApiErr(api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading known users.",
            ))
        })?;

    let tx_ctx = ui_ro_tx(&state, session.user_id);
    let circles = circles_domain::list_circles(
        &state.pools,
        &tx_ctx,
        session.user_id,
        include_archived,
        true,
        MemberOrder::RoleThenUsername,
    )
    .await?;

    Ok(api_json(
        StatusCode::OK,
        &CirclesListResponse {
            circles: circles.into_iter().map(CircleView::from).collect(),
            known_users,
        },
    ))
}

pub async fn post_api_create_circle(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
    payload: Result<Json<CreateCircleRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let req = parse_json(payload)?;
    let name = normalize_circle_name(&req.name)?;
    let description = validate_description(req.description.as_deref())?.unwrap_or_default();
    let reason = validate_reason(req.reason.as_deref(), "Created circle from web console")?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);
    let circle = circles_domain::create_circle(
        &state.pools,
        &tx_ctx,
        session.user_id,
        name,
        description,
        req.auto_co_own.unwrap_or(false),
        CONSOLE_CIRCLE_DETAIL,
    )
    .await?;
    Ok(api_json(
        StatusCode::CREATED,
        &CircleEnvelope {
            circle: circle.into(),
        },
    ))
}

pub async fn put_api_update_circle(
    State(state): State<Arc<SourcesState>>,
    Path(raw_name): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateCircleRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let req = parse_json(payload)?;
    let name = normalize_circle_name(&raw_name)?;
    let description = validate_description(req.description.as_deref())?;
    if description.is_none() && req.auto_co_own.is_none() {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Provide `description` and/or `auto_co_own` to update circle settings.",
        )
        .into());
    }
    let reason = validate_reason(req.reason.as_deref(), "Updated circle from web console")?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);
    let circle = circles_domain::update_circle(
        &state.pools,
        &tx_ctx,
        session.user_id,
        name,
        description,
        req.auto_co_own,
        McpErrorCode::DocumentArchived,
        CONSOLE_CIRCLE_DETAIL,
    )
    .await?;
    Ok(api_json(
        StatusCode::OK,
        &CircleEnvelope {
            circle: circle.into(),
        },
    ))
}

pub async fn post_api_archive_circle(
    State(state): State<Arc<SourcesState>>,
    Path(raw_name): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    mutate_circle_archive_state(state, raw_name, headers, body, true).await
}

pub async fn post_api_restore_circle(
    State(state): State<Arc<SourcesState>>,
    Path(raw_name): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    mutate_circle_archive_state(state, raw_name, headers, body, false).await
}

async fn mutate_circle_archive_state(
    state: Arc<SourcesState>,
    raw_name: String,
    headers: HeaderMap,
    body: Bytes,
    archive: bool,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let name = normalize_circle_name(&raw_name)?;
    let default_reason = if archive {
        "Archived circle from web console"
    } else {
        "Restored circle from web console"
    };
    let reason = parse_optional_reason_body(&body, default_reason)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);
    let circle = circles_domain::set_circle_archived(
        &state.pools,
        &tx_ctx,
        session.user_id,
        name,
        archive,
        CONSOLE_CIRCLE_DETAIL,
    )
    .await?;
    Ok(api_json(
        StatusCode::OK,
        &CircleEnvelope {
            circle: circle.into(),
        },
    ))
}

pub async fn post_api_invite_circle_member(
    State(state): State<Arc<SourcesState>>,
    Path(raw_name): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<InviteCircleMemberRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let req = parse_json(payload)?;
    let name = normalize_circle_name(&raw_name)?;
    let member = normalize_member_role(&req.member)?;
    let role = parse_acl_role(&req.role)?;
    let reason = validate_reason(
        req.reason.as_deref(),
        "Invited circle member from web console",
    )?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);
    let circle = circles_domain::invite_circle_member(
        &state.pools,
        &tx_ctx,
        session.user_id,
        name,
        member,
        role,
        McpErrorCode::DocumentArchived,
        CONSOLE_CIRCLE_DETAIL,
    )
    .await?;
    Ok(api_json(
        StatusCode::CREATED,
        &CircleEnvelope {
            circle: circle.into(),
        },
    ))
}

pub async fn put_api_set_circle_member_role(
    State(state): State<Arc<SourcesState>>,
    Path((raw_name, raw_member)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<SetRoleRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let req = parse_json(payload)?;
    let name = normalize_circle_name(&raw_name)?;
    let member = normalize_member_role(&raw_member)?;
    let new_role = parse_acl_role(&req.role)?;
    let reason = validate_reason(
        req.reason.as_deref(),
        "Updated circle member role from web console",
    )?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);
    let circle = circles_domain::set_circle_member_role(
        &state.pools,
        &tx_ctx,
        session.user_id,
        name,
        member,
        new_role,
        McpErrorCode::DocumentArchived,
        CONSOLE_CIRCLE_DETAIL,
    )
    .await?;
    Ok(api_json(
        StatusCode::OK,
        &CircleEnvelope {
            circle: circle.into(),
        },
    ))
}

pub async fn delete_api_remove_circle_member(
    State(state): State<Arc<SourcesState>>,
    Path((raw_name, raw_member)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let name = normalize_circle_name(&raw_name)?;
    let member = normalize_member_role(&raw_member)?;
    let is_self_leave = member == session.db_role.as_str();
    let default_reason = if is_self_leave {
        "Left circle from web console"
    } else {
        "Removed circle member from web console"
    };
    let reason = parse_optional_reason_body(&body, default_reason)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);

    let resp = if is_self_leave {
        let left =
            circles_domain::leave_circle(&state.pools, &tx_ctx, session.user_id, name).await?;
        RemoveCircleMemberResponse {
            removed: true,
            detached_document_count: left.detached_document_count,
            circle: None,
        }
    } else {
        let removed = circles_domain::remove_circle_member(
            &state.pools,
            &tx_ctx,
            session.user_id,
            name,
            member,
            McpErrorCode::DocumentArchived,
            CONSOLE_CIRCLE_DETAIL,
        )
        .await?;
        RemoveCircleMemberResponse {
            removed: true,
            detached_document_count: removed.detached_document_count,
            circle: Some(removed.circle.into()),
        }
    };
    Ok(api_json(StatusCode::OK, &resp))
}

// ============================================================================
// Document Access / Sharing Endpoints
// ============================================================================

pub async fn post_api_add_document_member(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AddDocumentMemberRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let document_id = parse_document_id(&raw_id)?;
    let req = parse_json(payload)?;
    let member = normalize_member_role(&req.member)?;
    let role = parse_acl_role(&req.role)?;
    let reason = validate_reason(req.reason.as_deref(), "Shared document from web console")?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);
    let acl = circles_domain::add_document_member(
        &state.pools,
        &tx_ctx,
        AddDocumentMemberParams {
            document_id,
            member,
            role,
            confirm_share_secret: req.confirm_share_secret.unwrap_or(false),
            confirm_action: None,
            member_order: MemberOrder::RoleThenUsername,
        },
    )
    .await?;
    Ok(api_json(
        StatusCode::CREATED,
        &DocumentAclMutationResponse::from(acl),
    ))
}

pub async fn put_api_set_document_member_role(
    State(state): State<Arc<SourcesState>>,
    Path((raw_id, raw_member)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<SetRoleRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let document_id = parse_document_id(&raw_id)?;
    let req = parse_json(payload)?;
    let member = normalize_member_role(&raw_member)?;
    let new_role = parse_acl_role(&req.role)?;
    let reason = validate_reason(
        req.reason.as_deref(),
        "Updated document member role from web console",
    )?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);
    let acl = circles_domain::set_document_member_role(
        &state.pools,
        &tx_ctx,
        session.user_id,
        document_id,
        member,
        new_role,
        MemberOrder::RoleThenUsername,
    )
    .await?;
    Ok(api_json(
        StatusCode::OK,
        &DocumentAclMutationResponse::from(acl),
    ))
}

pub async fn delete_api_remove_document_member(
    State(state): State<Arc<SourcesState>>,
    Path((raw_id, raw_member)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let document_id = parse_document_id(&raw_id)?;
    let member = normalize_member_role(&raw_member)?;
    let is_self_leave = member == session.db_role.as_str();
    let default_reason = if is_self_leave {
        "Left document from web console"
    } else {
        "Removed document member from web console"
    };
    let reason = parse_optional_reason_body(&body, default_reason)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);
    let acl = if is_self_leave {
        circles_domain::leave_document(
            &state.pools,
            &tx_ctx,
            document_id,
            MemberOrder::RoleThenUsername,
        )
        .await?
    } else {
        circles_domain::remove_document_member(
            &state.pools,
            &tx_ctx,
            document_id,
            member,
            MemberOrder::RoleThenUsername,
        )
        .await?
    };
    Ok(api_json(
        StatusCode::OK,
        &DocumentAclMutationResponse::from(acl),
    ))
}

pub async fn post_api_link_document_circle(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<LinkDocumentCircleRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let document_id = parse_document_id(&raw_id)?;
    let req = parse_json(payload)?;
    let circle = normalize_circle_name(&req.circle)?;
    let access = match req.access.as_deref() {
        Some(raw) => parse_circle_access(raw)?,
        None => "write",
    };
    let reason = validate_reason(
        req.reason.as_deref(),
        "Linked document to circle from web console",
    )?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);
    let acl = circles_domain::link_document_circle(
        &state.pools,
        &tx_ctx,
        LinkDocumentCircleParams {
            document_id,
            circle,
            access,
            confirm_share_secret: req.confirm_share_secret.unwrap_or(false),
            confirm_action: None,
            archived_circle_code: McpErrorCode::DocumentArchived,
            member_order: MemberOrder::RoleThenUsername,
        },
    )
    .await?;
    Ok(api_json(
        StatusCode::CREATED,
        &DocumentAclMutationResponse::from(acl),
    ))
}

pub async fn put_api_set_document_circle_access(
    State(state): State<Arc<SourcesState>>,
    Path((raw_id, raw_circle)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<SetCircleAccessRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let document_id = parse_document_id(&raw_id)?;
    let req = parse_json(payload)?;
    let circle = normalize_circle_name(&raw_circle)?;
    let access = parse_circle_access(&req.access)?;
    let reason = validate_reason(
        req.reason.as_deref(),
        "Updated document circle access from web console",
    )?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);
    let acl = circles_domain::set_document_circle_access(
        &state.pools,
        &tx_ctx,
        document_id,
        circle,
        access,
        MemberOrder::RoleThenUsername,
    )
    .await?;
    Ok(api_json(
        StatusCode::OK,
        &DocumentAclMutationResponse::from(acl),
    ))
}

pub async fn delete_api_unlink_document_circle(
    State(state): State<Arc<SourcesState>>,
    Path((raw_id, raw_circle)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let document_id = parse_document_id(&raw_id)?;
    let circle = normalize_circle_name(&raw_circle)?;
    let reason =
        parse_optional_reason_body(&body, "Unlinked circle from document via web console")?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);
    let acl = circles_domain::unlink_document_circle(
        &state.pools,
        &tx_ctx,
        document_id,
        circle,
        MemberOrder::RoleThenUsername,
    )
    .await?;
    Ok(api_json(
        StatusCode::OK,
        &DocumentAclMutationResponse::from(acl),
    ))
}

pub async fn put_api_move_document_space(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<MoveDocumentSpaceRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let document_id = parse_document_id(&raw_id)?;
    let req = parse_json(payload)?;
    let space = normalize_space_slug(&req.space)?;
    let reason = validate_reason(req.reason.as_deref(), "Moved document space in web console")?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);

    let moved = circles_domain::move_document_space(
        &state.pools,
        &tx_ctx,
        MoveDocumentSpaceParams {
            document_id,
            target_space: space,
            expected_version: None,
            confirm_share_secret: req.confirm_share_secret.unwrap_or(false),
            skip_secret_confirm_space: Some(session.db_role.as_str().to_string()),
            include_acl: true,
            include_move_summary: false,
            member_order: MemberOrder::RoleThenUsername,
        },
    )
    .await
    .map_err(|e| e.into_app_error("Reload and try again."))?;

    let has_secret = if moved.my_access.is_some() {
        moved.has_attached_secret.unwrap_or(false)
    } else {
        false
    };
    Ok(api_json(
        StatusCode::OK,
        &MoveDocumentSpaceResponse {
            document_id: moved.document_id,
            space: moved.to_space,
            version: moved.version,
            updated_at: format_ts(moved.updated_at),
            my_access: moved.my_access,
            members: map_document_members(moved.members),
            circles: map_document_circles(moved.circles),
            has_secret,
        },
    ))
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn circle_and_member_validators_enforce_rules() {
        assert_eq!(
            normalize_circle_name("  Family-2026 ").unwrap(),
            "family-2026"
        );
        assert!(normalize_circle_name("").is_err());
        assert!(normalize_circle_name("1family").is_err());
        assert!(normalize_circle_name("bad space").is_err());
        assert!(normalize_circle_name(&"a".repeat(64)).is_err());

        assert_eq!(normalize_member_role(" Alice ").unwrap(), "alice");
        assert!(normalize_member_role("postgres").is_err());
        assert!(normalize_member_role("myctx_mcp").is_err());
        assert!(normalize_member_role("bad-dash").is_err());

        assert_eq!(parse_acl_role("Owner").unwrap(), "owner");
        assert_eq!(parse_acl_role("write").unwrap(), "write");
        assert_eq!(parse_acl_role("READ").unwrap(), "read");
        assert!(parse_acl_role("admin").is_err());

        assert_eq!(parse_circle_access("write").unwrap(), "write");
        assert_eq!(parse_circle_access("READ").unwrap(), "read");
        assert!(parse_circle_access("owner").is_err());
    }

    #[test]
    fn reason_and_description_validation_and_deny_unknown_fields() {
        assert_eq!(validate_reason(None, "default").unwrap(), "default");
        assert_eq!(validate_reason(Some("  "), "default").unwrap(), "default");
        assert!(validate_reason(Some(&"a".repeat(500)), "d").is_ok());
        assert!(validate_reason(Some(&"a".repeat(501)), "d").is_err());
        assert!(validate_reason(Some("line\nbreak"), "d").is_err());

        assert_eq!(validate_description(None).unwrap(), None);
        assert_eq!(
            validate_description(Some("  Home docs  ")).unwrap(),
            Some("Home docs".to_string())
        );
        assert!(validate_description(Some(&"x".repeat(501))).is_err());
        assert!(validate_description(Some("bad\0nul")).is_err());

        assert_eq!(
            parse_optional_reason_body(&Bytes::new(), "Default").unwrap(),
            "Default"
        );
        assert_eq!(
            parse_optional_reason_body(&Bytes::from_static(b"  "), "Default").unwrap(),
            "Default"
        );
        assert_eq!(
            parse_optional_reason_body(&Bytes::from_static(br#"{"reason":"Custom"}"#), "Default")
                .unwrap(),
            "Custom"
        );
        assert!(
            parse_optional_reason_body(&Bytes::from_static(br#"{"extra":true}"#), "Default")
                .is_err()
        );

        assert!(
            serde_json::from_str::<CreateCircleRequest>(r#"{"name":"home","unknown":1}"#).is_err()
        );
        assert!(
            serde_json::from_str::<AddDocumentMemberRequest>(
                r#"{"member":"bob","role":"read","confirm_share_secret":true}"#
            )
            .is_ok()
        );
        assert!(
            serde_json::from_str::<LinkDocumentCircleRequest>(
                r#"{"circle":"family","access":"read","extra":1}"#
            )
            .is_err()
        );
    }

    #[test]
    fn move_document_space_validation_and_schema() {
        assert_eq!(
            normalize_space_slug("  Family-2026 ").unwrap(),
            "family-2026"
        );
        assert_eq!(normalize_space_slug("alice").unwrap(), "alice");
        assert_eq!(normalize_space_slug(&"a".repeat(63)).unwrap().len(), 63);
        assert!(normalize_space_slug("").is_err());
        assert!(normalize_space_slug("1space").is_err());
        assert!(normalize_space_slug("bad space").is_err());
        assert!(normalize_space_slug("bad/slash").is_err());
        assert!(normalize_space_slug(&"a".repeat(64)).is_err());

        let parsed: MoveDocumentSpaceRequest = serde_json::from_str(
            r#"{"space":"family","confirm_share_secret":true,"reason":"Promote to family"}"#,
        )
        .unwrap();
        assert_eq!(parsed.space, "family");
        assert_eq!(parsed.confirm_share_secret, Some(true));
        assert_eq!(parsed.reason.as_deref(), Some("Promote to family"));

        let minimal: MoveDocumentSpaceRequest =
            serde_json::from_str(r#"{"space":"alice"}"#).unwrap();
        assert_eq!(minimal.space, "alice");
        assert_eq!(minimal.confirm_share_secret, None);
        assert_eq!(minimal.reason, None);

        assert!(
            serde_json::from_str::<MoveDocumentSpaceRequest>(r#"{"space":"family","extra":1}"#)
                .is_err()
        );
    }
}
