use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use chrono::{DateTime, SecondsFormat, Utc};
use lifecontext_core::config::DbRole;
use lifecontext_core::db::TxContext;
use lifecontext_core::error::{AppError, McpErrorCode};
use lifecontext_sources::store::AUDIT_ACTOR_UI;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::content::{ItemCircleAccess, ItemMemberAccess};
use crate::routes::{
    SourcesState, api_error, api_json, app_error_response, check_api_guards, current_session,
};

const MAX_DESCRIPTION_CHARS: usize = 500;
const MAX_REASON_CHARS: usize = 500;

// ============================================================================
// Request & Response Schemas
// ============================================================================

#[derive(Debug, Deserialize, Default)]
pub(crate) struct CirclesListQuery {
    #[serde(default)]
    include_archived: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct CirclesListResponse {
    pub circles: Vec<CircleView>,
    pub known_users: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct CircleEnvelope {
    pub circle: CircleView,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct CircleMemberView {
    pub member: String,
    pub role: String,
    pub joined_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct CircleView {
    pub name: String,
    pub description: String,
    pub auto_co_own: bool,
    pub my_role: String,
    pub item_count: i64,
    pub members: Vec<CircleMemberView>,
    pub created_at: String,
    pub archived_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateCircleRequest {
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
pub(crate) struct UpdateCircleRequest {
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub auto_co_own: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OptionalReasonRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InviteCircleMemberRequest {
    pub member: String,
    pub role: String,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SetRoleRequest {
    pub role: String,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct RemoveCircleMemberResponse {
    pub removed: bool,
    pub detached_item_count: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub circle: Option<CircleView>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AddItemMemberRequest {
    pub member: String,
    pub role: String,
    #[serde(default)]
    pub confirm_share_secret: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LinkItemCircleRequest {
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
pub(crate) struct SetCircleAccessRequest {
    pub access: String,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ItemAclMutationResponse {
    pub item_id: Uuid,
    pub my_access: Option<String>,
    pub members: Vec<ItemMemberAccess>,
    pub circles: Vec<ItemCircleAccess>,
    pub has_secret: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MoveItemSpaceRequest {
    pub space: String,
    #[serde(default)]
    pub confirm_share_secret: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct MoveItemSpaceResponse {
    pub item_id: Uuid,
    pub space: String,
    pub version: i32,
    pub updated_at: String,
    pub my_access: Option<String>,
    pub members: Vec<ItemMemberAccess>,
    pub circles: Vec<ItemCircleAccess>,
    pub has_secret: bool,
}

// ============================================================================
// Validation Helpers
// ============================================================================

fn format_ts(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn format_opt_ts(dt: Option<DateTime<Utc>>) -> Option<String> {
    dt.map(format_ts)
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
    let norm = raw.trim().to_ascii_lowercase();
    let mut chars = norm.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_lowercase());
    let rest_ok =
        chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'));
    if norm.is_empty() || norm.len() > 63 || !first_ok || !rest_ok {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Invalid circle name: must be 1..=63 characters matching `^[a-z][a-z0-9_-]*$`.",
        ));
    }
    Ok(norm)
}

fn normalize_space_slug(raw: &str) -> Result<String, AppError> {
    let norm = raw.trim().to_ascii_lowercase();
    let mut chars = norm.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_lowercase());
    let rest_ok =
        chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'));
    if norm.is_empty() || norm.len() > 63 || !first_ok || !rest_ok {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Invalid space name: must be 1..=63 characters matching `^[a-z][a-z0-9_-]*$`.",
        ));
    }
    Ok(norm)
}

fn normalize_member_role(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let role = DbRole::parse(&trimmed).map_err(|_| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            "Invalid member role name: must be a valid non-reserved lowercase user role.",
        )
    })?;
    Ok(role.as_str().to_string())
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
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("Description exceeds maximum length of {MAX_DESCRIPTION_CHARS} characters."),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Description must not contain control characters.",
        ));
    }
    Ok(Some(trimmed.to_string()))
}

fn validate_reason(raw: Option<&str>, default: &'static str) -> Result<String, AppError> {
    let Some(s) = raw else {
        return Ok(default.to_string());
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(default.to_string());
    }
    if trimmed.chars().count() > MAX_REASON_CHARS {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("Reason exceeds maximum length of {MAX_REASON_CHARS} characters."),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Reason must not contain control characters.",
        ));
    }
    Ok(trimmed.to_string())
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

async fn ensure_pg_role_exists(
    tx: &mut Transaction<'_, Postgres>,
    member: &str,
) -> Result<(), AppError> {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = $1)")
            .bind(member)
            .fetch_one(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;
    if !exists {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Target member role does not exist.",
        ));
    }
    Ok(())
}

async fn load_circle_view(
    tx: &mut Transaction<'_, Postgres>,
    circle: &str,
    caller_role: &str,
) -> Result<CircleView, AppError> {
    let row = sqlx::query(
        "SELECT name, description, auto_co_own, created_at, archived_at
         FROM context.circles
         WHERE name = $1",
    )
    .bind(circle)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Circle not found."))?;

    let member_rows = sqlx::query(
        "SELECT member, role, joined_at
         FROM context.circle_members
         WHERE circle = $1
         ORDER BY
           CASE role WHEN 'owner' THEN 1 WHEN 'write' THEN 2 ELSE 3 END,
           member ASC",
    )
    .bind(circle)
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let mut members = Vec::with_capacity(member_rows.len());
    let mut my_role = String::new();
    for mr in member_rows {
        let m: String = mr.get("member");
        let role: String = mr.get("role");
        if m == caller_role {
            my_role = role.clone();
        }
        members.push(CircleMemberView {
            member: m,
            role,
            joined_at: format_ts(mr.get("joined_at")),
        });
    }

    let item_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint
         FROM context.item_circles ic
         JOIN context.items i ON i.id = ic.item_id
         WHERE ic.circle = $1 AND i.archived_at IS NULL",
    )
    .bind(circle)
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    Ok(CircleView {
        name: row.get("name"),
        description: row.get("description"),
        auto_co_own: row.get("auto_co_own"),
        my_role,
        item_count,
        members,
        created_at: format_ts(row.get("created_at")),
        archived_at: format_opt_ts(row.get("archived_at")),
    })
}

async fn count_detached_items_for_departure(
    tx: &mut Transaction<'_, Postgres>,
    circle: &str,
    departing_member: &str,
) -> Result<i64, AppError> {
    sqlx::query_scalar(
        "SELECT COUNT(*)::bigint
         FROM context.item_circles ic
         WHERE ic.circle = $1
           AND NOT EXISTS (
             SELECT 1
             FROM context.item_members im
             JOIN context.circle_members cm
               ON cm.circle = $1 AND cm.member = im.member
             WHERE im.item_id = ic.item_id
               AND im.role = 'owner'
               AND im.member <> $2
           )",
    )
    .bind(circle)
    .bind(departing_member)
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)
}

async fn load_item_acl_response(
    tx: &mut Transaction<'_, Postgres>,
    item_id: Uuid,
    has_secret: bool,
) -> Result<ItemAclMutationResponse, AppError> {
    let my_access: Option<String> =
        sqlx::query_scalar("SELECT context.my_item_access_name($1::uuid)")
            .bind(item_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;

    if my_access.is_none() {
        return Ok(ItemAclMutationResponse {
            item_id,
            my_access: None,
            members: Vec::new(),
            circles: Vec::new(),
            has_secret: false,
        });
    }

    let members: Vec<ItemMemberAccess> = sqlx::query(
        "SELECT member, role, from_version
         FROM context.item_members
         WHERE item_id = $1::uuid
         ORDER BY
           CASE role WHEN 'owner' THEN 1 WHEN 'write' THEN 2 ELSE 3 END,
           member ASC",
    )
    .bind(item_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .into_iter()
    .map(|r| ItemMemberAccess {
        member: r.get("member"),
        role: r.get("role"),
        from_version: r.get("from_version"),
    })
    .collect();

    let circles: Vec<ItemCircleAccess> = sqlx::query(
        "SELECT circle, access, from_version
         FROM context.item_circles
         WHERE item_id = $1::uuid
         ORDER BY circle ASC",
    )
    .bind(item_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .into_iter()
    .map(|r| ItemCircleAccess {
        circle: r.get("circle"),
        access: r.get("access"),
        from_version: r.get("from_version"),
    })
    .collect();

    Ok(ItemAclMutationResponse {
        item_id,
        my_access,
        members,
        circles,
        has_secret,
    })
}

// ============================================================================
// Circles Endpoints
// ============================================================================

pub(crate) async fn get_api_circles(
    State(state): State<Arc<SourcesState>>,
    query: Result<Query<CirclesListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    let Ok(Query(query)) = query else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid query parameters.");
    };
    let include_archived =
        match parse_opt_bool(query.include_archived.as_deref(), "include_archived") {
            Ok(b) => b,
            Err(msg) => return api_error(StatusCode::BAD_REQUEST, msg),
        };

    let known_users: Vec<String> = match state.pools.list_enabled_users().await {
        Ok(users) => {
            let mut roles: Vec<String> = users
                .into_iter()
                .map(|u| u.db_role.as_str().to_string())
                .collect();
            roles.sort();
            roles.dedup();
            roles
        }
        Err(err) => {
            tracing::error!(error = %err, "failed listing enabled users from mcp.users");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed loading known users.",
            );
        }
    };

    let caller_role = session.db_role.as_str().to_string();
    let tx_ctx = TxContext::read_only(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let circle_rows = sqlx::query(
                    "SELECT c.name, c.description, c.auto_co_own, c.created_at, c.archived_at
                     FROM context.circles c
                     WHERE c.archived_at IS NULL
                        OR ($1::boolean AND context.my_circle_access_any(c.name) = 3)
                     ORDER BY (c.archived_at IS NOT NULL) ASC, c.name ASC",
                )
                .bind(include_archived)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if circle_rows.is_empty() {
                    return Ok(Vec::new());
                }

                let names: Vec<String> = circle_rows.iter().map(|r| r.get("name")).collect();

                let member_rows = sqlx::query(
                    "SELECT circle, member, role, joined_at
                     FROM context.circle_members
                     WHERE circle = ANY($1::text[])
                     ORDER BY
                       circle ASC,
                       CASE role WHEN 'owner' THEN 1 WHEN 'write' THEN 2 ELSE 3 END,
                       member ASC",
                )
                .bind(&names)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let mut members_by_circle: HashMap<String, Vec<CircleMemberView>> =
                    HashMap::with_capacity(names.len());
                let mut my_roles: HashMap<String, String> = HashMap::with_capacity(names.len());
                for mr in member_rows {
                    let circle_name: String = mr.get("circle");
                    let member: String = mr.get("member");
                    let role: String = mr.get("role");
                    if member == caller_role {
                        my_roles.insert(circle_name.clone(), role.clone());
                    }
                    members_by_circle
                        .entry(circle_name)
                        .or_default()
                        .push(CircleMemberView {
                            member,
                            role,
                            joined_at: format_ts(mr.get("joined_at")),
                        });
                }

                let count_rows = sqlx::query(
                    "SELECT ic.circle, COUNT(*)::bigint AS cnt
                     FROM context.item_circles ic
                     JOIN context.items i ON i.id = ic.item_id
                     WHERE ic.circle = ANY($1::text[])
                       AND i.archived_at IS NULL
                     GROUP BY ic.circle",
                )
                .bind(&names)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let mut counts: HashMap<String, i64> = HashMap::with_capacity(count_rows.len());
                for cr in count_rows {
                    counts.insert(cr.get("circle"), cr.get("cnt"));
                }

                let circles: Vec<CircleView> = circle_rows
                    .into_iter()
                    .map(|r| {
                        let name: String = r.get("name");
                        let my_role = my_roles.remove(&name).unwrap_or_default();
                        let members = members_by_circle.remove(&name).unwrap_or_default();
                        let item_count = counts.get(&name).copied().unwrap_or(0);
                        CircleView {
                            name,
                            description: r.get("description"),
                            auto_co_own: r.get("auto_co_own"),
                            my_role,
                            item_count,
                            members,
                            created_at: format_ts(r.get("created_at")),
                            archived_at: format_opt_ts(r.get("archived_at")),
                        }
                    })
                    .collect();

                Ok(circles)
            })
        })
        .await;

    match res {
        Ok(circles) => api_json(
            StatusCode::OK,
            &CirclesListResponse {
                circles,
                known_users,
            },
        ),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn post_api_create_circle(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
    payload: Result<Json<CreateCircleRequest>, JsonRejection>,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let Json(req) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };
    let name = match normalize_circle_name(&req.name) {
        Ok(n) => n,
        Err(err) => return app_error_response(err),
    };
    let description = match validate_description(req.description.as_deref()) {
        Ok(d) => d.unwrap_or_default(),
        Err(err) => return app_error_response(err),
    };
    let auto_co_own = req.auto_co_own.unwrap_or(false);
    let reason = match validate_reason(req.reason.as_deref(), "Created circle from web console") {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };

    let caller_role = session.db_role.as_str().to_string();
    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                sqlx::query(
                    "INSERT INTO context.circles (name, description, auto_co_own)
                     VALUES ($1, $2, $3)",
                )
                .bind(&name)
                .bind(&description)
                .bind(auto_co_own)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                load_circle_view(tx, &name, &caller_role).await
            })
        })
        .await;

    match res {
        Ok(circle) => api_json(StatusCode::CREATED, &CircleEnvelope { circle }),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn put_api_update_circle(
    State(state): State<Arc<SourcesState>>,
    Path(raw_name): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateCircleRequest>, JsonRejection>,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let name = match normalize_circle_name(&raw_name) {
        Ok(n) => n,
        Err(err) => return app_error_response(err),
    };
    let Json(req) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };
    let description = match validate_description(req.description.as_deref()) {
        Ok(d) => d,
        Err(err) => return app_error_response(err),
    };
    let auto_co_own = req.auto_co_own;
    if description.is_none() && auto_co_own.is_none() {
        return app_error_response(AppError::tool(
            McpErrorCode::InvalidInput,
            "Provide `description` and/or `auto_co_own` to update circle settings.",
        ));
    }
    let reason = match validate_reason(req.reason.as_deref(), "Updated circle from web console") {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };

    let caller_role = session.db_role.as_str().to_string();
    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                // Plain SELECT pre-check so non-owners get 403 instead of 404 from UPDATE RLS.
                let existing = sqlx::query(
                    "SELECT archived_at, context.my_circle_access_any(name) AS my_access
                     FROM context.circles
                     WHERE name = $1",
                )
                .bind(&name)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Circle not found."))?;

                let my_access: i16 = existing.get("my_access");
                if my_access < 3 {
                    return Err(AppError::tool(
                        McpErrorCode::OwnerAccessRequired,
                        "Only a circle owner can update circle settings.",
                    ));
                }
                let archived_at: Option<DateTime<Utc>> = existing.get("archived_at");
                if archived_at.is_some() {
                    return Err(AppError::tool(
                        McpErrorCode::ItemArchived,
                        "Circle is archived; restore it before updating settings.",
                    ));
                }

                let upd = sqlx::query(
                    "UPDATE context.circles
                     SET description = COALESCE($2::text, description),
                         auto_co_own = COALESCE($3::boolean, auto_co_own)
                     WHERE name = $1 AND archived_at IS NULL",
                )
                .bind(&name)
                .bind(description.as_deref())
                .bind(auto_co_own)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if upd.rows_affected() == 0 {
                    let recheck = sqlx::query(
                        "SELECT archived_at, context.my_circle_access_any(name) AS my_access
                         FROM context.circles
                         WHERE name = $1",
                    )
                    .bind(&name)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    return match recheck {
                        None => Err(AppError::tool(McpErrorCode::NotFound, "Circle not found.")),
                        Some(r) if r.get::<i16, _>("my_access") < 3 => Err(AppError::tool(
                            McpErrorCode::OwnerAccessRequired,
                            "Only a circle owner can update circle settings.",
                        )),
                        Some(_) => Err(AppError::tool(
                            McpErrorCode::ItemArchived,
                            "Circle is archived; restore it before updating settings.",
                        )),
                    };
                }

                load_circle_view(tx, &name, &caller_role).await
            })
        })
        .await;

    match res {
        Ok(circle) => api_json(StatusCode::OK, &CircleEnvelope { circle }),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn post_api_archive_circle(
    State(state): State<Arc<SourcesState>>,
    Path(raw_name): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    mutate_circle_archive_state(state, raw_name, headers, body, true).await
}

pub(crate) async fn post_api_restore_circle(
    State(state): State<Arc<SourcesState>>,
    Path(raw_name): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    mutate_circle_archive_state(state, raw_name, headers, body, false).await
}

async fn mutate_circle_archive_state(
    state: Arc<SourcesState>,
    raw_name: String,
    headers: HeaderMap,
    body: Bytes,
    archive: bool,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let name = match normalize_circle_name(&raw_name) {
        Ok(n) => n,
        Err(err) => return app_error_response(err),
    };
    let default_reason = if archive {
        "Archived circle from web console"
    } else {
        "Restored circle from web console"
    };
    let reason = match parse_optional_reason_body(&body, default_reason) {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };

    let caller_role = session.db_role.as_str().to_string();
    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let existing = sqlx::query(
                    "SELECT context.my_circle_access_any(name) AS my_access
                     FROM context.circles
                     WHERE name = $1",
                )
                .bind(&name)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Circle not found."))?;

                let my_access: i16 = existing.get("my_access");
                if my_access < 3 {
                    return Err(AppError::tool(
                        McpErrorCode::OwnerAccessRequired,
                        if archive {
                            "Only a circle owner can archive a circle."
                        } else {
                            "Only a circle owner can restore a circle."
                        },
                    ));
                }

                let upd = if archive {
                    sqlx::query(
                        "UPDATE context.circles
                         SET archived_at = COALESCE(archived_at, now())
                         WHERE name = $1",
                    )
                    .bind(&name)
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                } else {
                    sqlx::query(
                        "UPDATE context.circles
                         SET archived_at = NULL
                         WHERE name = $1",
                    )
                    .bind(&name)
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                };

                if upd.rows_affected() == 0 {
                    return Err(AppError::tool(
                        McpErrorCode::OwnerAccessRequired,
                        "Only a circle owner can modify this circle.",
                    ));
                }

                load_circle_view(tx, &name, &caller_role).await
            })
        })
        .await;

    match res {
        Ok(circle) => api_json(StatusCode::OK, &CircleEnvelope { circle }),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn post_api_invite_circle_member(
    State(state): State<Arc<SourcesState>>,
    Path(raw_name): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<InviteCircleMemberRequest>, JsonRejection>,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let name = match normalize_circle_name(&raw_name) {
        Ok(n) => n,
        Err(err) => return app_error_response(err),
    };
    let Json(req) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };
    let member = match normalize_member_role(&req.member) {
        Ok(m) => m,
        Err(err) => return app_error_response(err),
    };
    let role = match parse_acl_role(&req.role) {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };
    let reason = match validate_reason(
        req.reason.as_deref(),
        "Invited circle member from web console",
    ) {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };

    let caller_role = session.db_role.as_str().to_string();
    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                // Plain SELECT first so non-owners receive 403 instead of 404 from FOR UPDATE RLS.
                let access_row = sqlx::query(
                    "SELECT context.my_circle_access_any(name) AS my_access
                     FROM context.circles
                     WHERE name = $1",
                )
                .bind(&name)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Circle not found."))?;

                let my_access: i16 = access_row.get("my_access");
                if my_access < 3 {
                    return Err(AppError::tool(
                        McpErrorCode::OwnerAccessRequired,
                        "Only a circle owner can invite members.",
                    ));
                }

                // Canonical lock order: lock parent circle FOR UPDATE before mutating circle_members.
                let circle_row = sqlx::query(
                    "SELECT archived_at
                     FROM context.circles
                     WHERE name = $1
                     FOR UPDATE",
                )
                .bind(&name)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Circle not found."))?;

                let archived_at: Option<DateTime<Utc>> = circle_row.get("archived_at");
                if archived_at.is_some() {
                    return Err(AppError::tool(
                        McpErrorCode::ItemArchived,
                        "Cannot invite members to an archived circle; restore it first.",
                    ));
                }

                ensure_pg_role_exists(tx, &member).await?;

                sqlx::query(
                    "INSERT INTO context.circle_members (circle, member, role)
                     VALUES ($1, $2, $3)",
                )
                .bind(&name)
                .bind(&member)
                .bind(role)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                load_circle_view(tx, &name, &caller_role).await
            })
        })
        .await;

    match res {
        Ok(circle) => api_json(StatusCode::CREATED, &CircleEnvelope { circle }),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn put_api_set_circle_member_role(
    State(state): State<Arc<SourcesState>>,
    Path((raw_name, raw_member)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<SetRoleRequest>, JsonRejection>,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let name = match normalize_circle_name(&raw_name) {
        Ok(n) => n,
        Err(err) => return app_error_response(err),
    };
    let member = match normalize_member_role(&raw_member) {
        Ok(m) => m,
        Err(err) => return app_error_response(err),
    };
    let Json(req) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };
    let new_role = match parse_acl_role(&req.role) {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };
    let reason = match validate_reason(
        req.reason.as_deref(),
        "Updated circle member role from web console",
    ) {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };

    let caller_role = session.db_role.as_str().to_string();
    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let access_row = sqlx::query(
                    "SELECT context.my_circle_access_any(name) AS my_access
                     FROM context.circles
                     WHERE name = $1",
                )
                .bind(&name)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Circle not found."))?;

                let my_access: i16 = access_row.get("my_access");
                if my_access < 3 {
                    return Err(AppError::tool(
                        McpErrorCode::OwnerAccessRequired,
                        "Only a circle owner can change member roles.",
                    ));
                }

                // Canonical lock order: lock parent circle FOR UPDATE before mutating circle_members.
                let circle_row = sqlx::query(
                    "SELECT archived_at
                     FROM context.circles
                     WHERE name = $1
                     FOR UPDATE",
                )
                .bind(&name)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Circle not found."))?;

                let archived_at: Option<DateTime<Utc>> = circle_row.get("archived_at");
                if archived_at.is_some() {
                    return Err(AppError::tool(
                        McpErrorCode::ItemArchived,
                        "Cannot change roles in an archived circle; restore it first.",
                    ));
                }

                let current_role: String = sqlx::query_scalar(
                    "SELECT role
                     FROM context.circle_members
                     WHERE circle = $1 AND member = $2",
                )
                .bind(&name)
                .bind(&member)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| {
                    AppError::tool(McpErrorCode::NotFound, "Member not found in circle.")
                })?;

                if current_role == "owner" && member != caller_role && new_role != "owner" {
                    return Err(AppError::tool(
                        McpErrorCode::CannotModifyCoOwner,
                        "Cannot demote another circle owner; owners can only self-demote.",
                    ));
                }

                if current_role != new_role {
                    let upd = sqlx::query(
                        "UPDATE context.circle_members
                         SET role = $3
                         WHERE circle = $1 AND member = $2",
                    )
                    .bind(&name)
                    .bind(&member)
                    .bind(new_role)
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    if upd.rows_affected() == 0 {
                        let recheck_role: Option<String> = sqlx::query_scalar(
                            "SELECT role
                             FROM context.circle_members
                             WHERE circle = $1 AND member = $2",
                        )
                        .bind(&name)
                        .bind(&member)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        return match recheck_role.as_deref() {
                            None => Err(AppError::tool(
                                McpErrorCode::NotFound,
                                "Member not found in circle.",
                            )),
                            Some("owner") if member != caller_role => Err(AppError::tool(
                                McpErrorCode::CannotModifyCoOwner,
                                "Cannot demote another circle owner; owners can only self-demote.",
                            )),
                            Some(_) => Err(AppError::tool(
                                McpErrorCode::OwnerAccessRequired,
                                "Only an owner of an active circle can change member roles.",
                            )),
                        };
                    }
                }

                load_circle_view(tx, &name, &caller_role).await
            })
        })
        .await;

    match res {
        Ok(circle) => api_json(StatusCode::OK, &CircleEnvelope { circle }),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn delete_api_remove_circle_member(
    State(state): State<Arc<SourcesState>>,
    Path((raw_name, raw_member)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let name = match normalize_circle_name(&raw_name) {
        Ok(n) => n,
        Err(err) => return app_error_response(err),
    };
    let member = match normalize_member_role(&raw_member) {
        Ok(m) => m,
        Err(err) => return app_error_response(err),
    };
    let caller_role = session.db_role.as_str().to_string();
    let is_self_leave = member == caller_role;
    let default_reason = if is_self_leave {
        "Left circle from web console"
    } else {
        "Removed circle member from web console"
    };
    let reason = match parse_optional_reason_body(&body, default_reason) {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };

    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let access_row = sqlx::query(
                    "SELECT archived_at, context.my_circle_access_any(name) AS my_access
                     FROM context.circles
                     WHERE name = $1",
                )
                .bind(&name)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Circle not found."))?;

                let my_access: i16 = access_row.get("my_access");

                if is_self_leave {
                    // Owners lock parent circle FOR UPDATE in canonical order; non-owners cannot
                    // run FOR UPDATE due to rls_circles_update (trigger acquires the lock internally).
                    if my_access >= 3 {
                        let _ = sqlx::query(
                            "SELECT name FROM context.circles WHERE name = $1 FOR UPDATE",
                        )
                        .bind(&name)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .ok_or_else(|| {
                            AppError::tool(McpErrorCode::NotFound, "Circle not found.")
                        })?;
                    }

                    let detached_item_count =
                        count_detached_items_for_departure(tx, &name, &caller_role).await?;

                    let del = sqlx::query(
                        "DELETE FROM context.circle_members
                         WHERE circle = $1 AND member = current_user",
                    )
                    .bind(&name)
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    if del.rows_affected() == 0 {
                        return Err(AppError::tool(
                            McpErrorCode::NotFound,
                            "You are not a member of this circle.",
                        ));
                    }

                    return Ok(RemoveCircleMemberResponse {
                        removed: true,
                        detached_item_count,
                        circle: None,
                    });
                }

                if my_access < 3 {
                    return Err(AppError::tool(
                        McpErrorCode::OwnerAccessRequired,
                        "Only a circle owner can remove members.",
                    ));
                }

                // Canonical lock order: lock parent circle FOR UPDATE.
                let circle_row = sqlx::query(
                    "SELECT archived_at
                     FROM context.circles
                     WHERE name = $1
                     FOR UPDATE",
                )
                .bind(&name)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Circle not found."))?;

                let archived_at: Option<DateTime<Utc>> = circle_row.get("archived_at");
                if archived_at.is_some() {
                    return Err(AppError::tool(
                        McpErrorCode::ItemArchived,
                        "Cannot remove members from an archived circle; restore it first.",
                    ));
                }

                let current_role: String = sqlx::query_scalar(
                    "SELECT role
                     FROM context.circle_members
                     WHERE circle = $1 AND member = $2",
                )
                .bind(&name)
                .bind(&member)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| {
                    AppError::tool(McpErrorCode::NotFound, "Member not found in circle.")
                })?;

                if current_role == "owner" {
                    return Err(AppError::tool(
                        McpErrorCode::CannotModifyCoOwner,
                        "Cannot remove another circle owner; owners can only leave voluntarily.",
                    ));
                }

                let detached_item_count =
                    count_detached_items_for_departure(tx, &name, &member).await?;

                let del = sqlx::query(
                    "DELETE FROM context.circle_members
                     WHERE circle = $1 AND member = $2",
                )
                .bind(&name)
                .bind(&member)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if del.rows_affected() == 0 {
                    let recheck_role: Option<String> = sqlx::query_scalar(
                        "SELECT role
                         FROM context.circle_members
                         WHERE circle = $1 AND member = $2",
                    )
                    .bind(&name)
                    .bind(&member)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    return match recheck_role.as_deref() {
                        None => Err(AppError::tool(
                            McpErrorCode::NotFound,
                            "Member not found in circle.",
                        )),
                        Some("owner") => Err(AppError::tool(
                            McpErrorCode::CannotModifyCoOwner,
                            "Cannot remove another circle owner; owners can only leave voluntarily.",
                        )),
                        Some(_) => Err(AppError::tool(
                            McpErrorCode::OwnerAccessRequired,
                            "Only an owner of an active circle can remove members.",
                        )),
                    };
                }

                let circle = load_circle_view(tx, &name, &caller_role).await?;
                Ok(RemoveCircleMemberResponse {
                    removed: true,
                    detached_item_count,
                    circle: Some(circle),
                })
            })
        })
        .await;

    match res {
        Ok(resp) => api_json(StatusCode::OK, &resp),
        Err(err) => app_error_response(err),
    }
}

// ============================================================================
// Document Access / Sharing Endpoints
// ============================================================================

async fn check_item_has_secret(
    tx: &mut Transaction<'_, Postgres>,
    item_id: Uuid,
    can_access_vault: bool,
) -> Result<bool, AppError> {
    if !can_access_vault {
        return Ok(false);
    }
    let can_select_secrets: bool = sqlx::query_scalar(
        "SELECT pg_catalog.has_table_privilege(current_user, 'vault.secrets', 'SELECT')",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    if !can_select_secrets {
        return Ok(false);
    }
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM vault.secrets WHERE item_id = $1::uuid)")
        .bind(item_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)
}

pub(crate) async fn post_api_add_item_member(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AddItemMemberRequest>, JsonRejection>,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let Ok(item_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid item ID.");
    };
    let Json(req) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };
    let member = match normalize_member_role(&req.member) {
        Ok(m) => m,
        Err(err) => return app_error_response(err),
    };
    let role = match parse_acl_role(&req.role) {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };
    let confirm_share_secret = req.confirm_share_secret.unwrap_or(false);
    let reason = match validate_reason(req.reason.as_deref(), "Shared item from web console") {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };

    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let item_row = sqlx::query(
                    "SELECT
                       archived_at,
                       context.my_item_access(id) AS my_access,
                       pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS can_access_vault
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Item not found."))?;

                let my_access: i16 = item_row.get("my_access");
                if my_access < 3 {
                    return Err(AppError::tool(
                        McpErrorCode::OwnerAccessRequired,
                        "Only a document owner can share an item with another user.",
                    ));
                }
                let archived_at: Option<DateTime<Utc>> = item_row.get("archived_at");
                if archived_at.is_some() {
                    return Err(AppError::tool(
                        McpErrorCode::ItemArchived,
                        "Archived items cannot be shared; restore the item first.",
                    ));
                }

                ensure_pg_role_exists(tx, &member).await?;

                let can_access_vault: bool = item_row.get("can_access_vault");
                let has_secret = check_item_has_secret(tx, item_id, can_access_vault).await?;
                if has_secret && !confirm_share_secret {
                    return Err(AppError::tool_with_details(
                        McpErrorCode::SecretShareConfirmationRequired,
                        format!(
                            "This item has an attached vault secret. Granting `{member}` `{role}` access will expose its secret (subject to their vault privilege). Confirm and retry with `confirm_share_secret: true`."
                        ),
                        json!({
                            "item_id": item_id,
                            "member": member,
                            "role": role,
                            "has_secret": true,
                        }),
                    ));
                }

                sqlx::query(
                    "INSERT INTO context.item_members (item_id, member, role)
                     VALUES ($1::uuid, $2, $3)",
                )
                .bind(item_id)
                .bind(&member)
                .bind(role)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                load_item_acl_response(tx, item_id, has_secret).await
            })
        })
        .await;

    match res {
        Ok(resp) => api_json(StatusCode::CREATED, &resp),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn put_api_set_item_member_role(
    State(state): State<Arc<SourcesState>>,
    Path((raw_id, raw_member)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<SetRoleRequest>, JsonRejection>,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let Ok(item_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid item ID.");
    };
    let member = match normalize_member_role(&raw_member) {
        Ok(m) => m,
        Err(err) => return app_error_response(err),
    };
    let Json(req) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };
    let new_role = match parse_acl_role(&req.role) {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };
    let reason = match validate_reason(
        req.reason.as_deref(),
        "Updated item member role from web console",
    ) {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };

    let caller_role = session.db_role.as_str().to_string();
    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let item_row = sqlx::query(
                    "SELECT
                       context.my_item_access(id) AS my_access,
                       pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS can_access_vault
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Item not found."))?;

                let my_access: i16 = item_row.get("my_access");
                if my_access < 3 {
                    return Err(AppError::tool(
                        McpErrorCode::OwnerAccessRequired,
                        "Only a document owner can change item member roles.",
                    ));
                }

                let current_role: String = sqlx::query_scalar(
                    "SELECT role
                     FROM context.item_members
                     WHERE item_id = $1::uuid AND member = $2",
                )
                .bind(item_id)
                .bind(&member)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| {
                    AppError::tool(
                        McpErrorCode::NotFound,
                        "Member does not have direct access to this item.",
                    )
                })?;

                if current_role == "owner" && member != caller_role && new_role != "owner" {
                    return Err(AppError::tool(
                        McpErrorCode::CannotModifyCoOwner,
                        "Cannot demote another document owner; owners can only self-demote.",
                    ));
                }

                if current_role != new_role {
                    let upd = sqlx::query(
                        "UPDATE context.item_members
                         SET role = $3
                         WHERE item_id = $1::uuid AND member = $2",
                    )
                    .bind(item_id)
                    .bind(&member)
                    .bind(new_role)
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    if upd.rows_affected() == 0 {
                        let recheck_role: Option<String> = sqlx::query_scalar(
                            "SELECT role
                             FROM context.item_members
                             WHERE item_id = $1::uuid AND member = $2",
                        )
                        .bind(item_id)
                        .bind(&member)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        return match recheck_role.as_deref() {
                            None => Err(AppError::tool(
                                McpErrorCode::NotFound,
                                "Member does not have direct access to this item.",
                            )),
                            Some("owner") if member != caller_role => Err(AppError::tool(
                                McpErrorCode::CannotModifyCoOwner,
                                "Cannot demote another document owner; owners can only self-demote.",
                            )),
                            Some(_) => Err(AppError::tool(
                                McpErrorCode::OwnerAccessRequired,
                                "Only a document owner can change item member roles.",
                            )),
                        };
                    }
                }

                let can_access_vault: bool = item_row.get("can_access_vault");
                let has_secret = check_item_has_secret(tx, item_id, can_access_vault).await?;
                load_item_acl_response(tx, item_id, has_secret).await
            })
        })
        .await;

    match res {
        Ok(resp) => api_json(StatusCode::OK, &resp),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn delete_api_remove_item_member(
    State(state): State<Arc<SourcesState>>,
    Path((raw_id, raw_member)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let Ok(item_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid item ID.");
    };
    let member = match normalize_member_role(&raw_member) {
        Ok(m) => m,
        Err(err) => return app_error_response(err),
    };
    let caller_role = session.db_role.as_str().to_string();
    let is_self_leave = member == caller_role;
    let default_reason = if is_self_leave {
        "Left item from web console"
    } else {
        "Removed item member from web console"
    };
    let reason = match parse_optional_reason_body(&body, default_reason) {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };

    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let item_row = sqlx::query(
                    "SELECT
                       context.my_item_access(id) AS my_access,
                       pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS can_access_vault
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Item not found."))?;

                let my_access: i16 = item_row.get("my_access");
                let can_access_vault: bool = item_row.get("can_access_vault");

                if is_self_leave {
                    let del = sqlx::query(
                        "DELETE FROM context.item_members
                         WHERE item_id = $1::uuid AND member = current_user",
                    )
                    .bind(item_id)
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    if del.rows_affected() == 0 {
                        return Err(AppError::tool(
                            McpErrorCode::NotFound,
                            "You do not have a direct membership row on this item.",
                        ));
                    }
                } else {
                    if my_access < 3 {
                        return Err(AppError::tool(
                            McpErrorCode::OwnerAccessRequired,
                            "Only a document owner can remove item members.",
                        ));
                    }

                    let current_role: String = sqlx::query_scalar(
                        "SELECT role
                         FROM context.item_members
                         WHERE item_id = $1::uuid AND member = $2",
                    )
                    .bind(item_id)
                    .bind(&member)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .ok_or_else(|| {
                        AppError::tool(
                            McpErrorCode::NotFound,
                            "Member does not have direct access to this item.",
                        )
                    })?;

                    if current_role == "owner" {
                        return Err(AppError::tool(
                            McpErrorCode::CannotModifyCoOwner,
                            "Cannot remove another document owner; owners can only leave voluntarily.",
                        ));
                    }

                    let del = sqlx::query(
                        "DELETE FROM context.item_members
                         WHERE item_id = $1::uuid AND member = $2",
                    )
                    .bind(item_id)
                    .bind(&member)
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    if del.rows_affected() == 0 {
                        let recheck_role: Option<String> = sqlx::query_scalar(
                            "SELECT role
                             FROM context.item_members
                             WHERE item_id = $1::uuid AND member = $2",
                        )
                        .bind(item_id)
                        .bind(&member)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        return match recheck_role.as_deref() {
                            None => Err(AppError::tool(
                                McpErrorCode::NotFound,
                                "Member does not have direct access to this item.",
                            )),
                            Some("owner") => Err(AppError::tool(
                                McpErrorCode::CannotModifyCoOwner,
                                "Cannot remove another document owner; owners can only leave voluntarily.",
                            )),
                            Some(_) => Err(AppError::tool(
                                McpErrorCode::OwnerAccessRequired,
                                "Only a document owner can remove item members.",
                            )),
                        };
                    }
                }

                let still_visible: Option<String> =
                    sqlx::query_scalar("SELECT context.my_item_access_name($1::uuid)")
                        .bind(item_id)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                let has_secret = if still_visible.is_some() {
                    check_item_has_secret(tx, item_id, can_access_vault).await?
                } else {
                    false
                };
                load_item_acl_response(tx, item_id, has_secret).await
            })
        })
        .await;

    match res {
        Ok(resp) => api_json(StatusCode::OK, &resp),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn post_api_link_item_circle(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<LinkItemCircleRequest>, JsonRejection>,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let Ok(item_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid item ID.");
    };
    let Json(req) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };
    let circle = match normalize_circle_name(&req.circle) {
        Ok(c) => c,
        Err(err) => return app_error_response(err),
    };
    let access = match req.access.as_deref() {
        Some(raw) => match parse_circle_access(raw) {
            Ok(a) => a,
            Err(err) => return app_error_response(err),
        },
        None => "write",
    };
    let confirm_share_secret = req.confirm_share_secret.unwrap_or(false);
    let reason = match validate_reason(
        req.reason.as_deref(),
        "Linked item to circle from web console",
    ) {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };

    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let item_row = sqlx::query(
                    "SELECT
                       archived_at,
                       context.my_item_access(id) AS my_access,
                       pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS can_access_vault
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Item not found."))?;

                let my_access: i16 = item_row.get("my_access");
                if my_access < 3 {
                    return Err(AppError::tool(
                        McpErrorCode::OwnerAccessRequired,
                        "Only a document owner can link an item to a circle.",
                    ));
                }
                let archived_at: Option<DateTime<Utc>> = item_row.get("archived_at");
                if archived_at.is_some() {
                    return Err(AppError::tool(
                        McpErrorCode::ItemArchived,
                        "Archived items cannot be linked to circles; restore the item first.",
                    ));
                }

                let circle_row = sqlx::query(
                    "SELECT archived_at, context.my_circle_access(name) AS circle_access
                     FROM context.circles
                     WHERE name = $1",
                )
                .bind(&circle)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| {
                    AppError::tool(
                        McpErrorCode::SpaceAccessDenied,
                        format!("Circle `{circle}` was not found or you are not a member of it."),
                    )
                })?;

                let circle_archived: Option<DateTime<Utc>> = circle_row.get("archived_at");
                if circle_archived.is_some() {
                    return Err(AppError::tool(
                        McpErrorCode::ItemArchived,
                        format!("Cannot link item to archived circle `{circle}`."),
                    ));
                }
                let circle_access: i16 = circle_row.get("circle_access");
                if circle_access < 2 {
                    return Err(AppError::tool(
                        McpErrorCode::WriteAccessDenied,
                        format!("You need write or owner access in circle `{circle}` to link items to it."),
                    ));
                }

                let can_access_vault: bool = item_row.get("can_access_vault");
                let has_secret = check_item_has_secret(tx, item_id, can_access_vault).await?;
                if has_secret && !confirm_share_secret {
                    return Err(AppError::tool_with_details(
                        McpErrorCode::SecretShareConfirmationRequired,
                        format!(
                            "This item has an attached vault secret. Linking it to circle `{circle}` (`{access}`) will expose its secret to vault-enabled members of `{circle}`. Confirm and retry with `confirm_share_secret: true`."
                        ),
                        json!({
                            "item_id": item_id,
                            "circle": circle,
                            "access": access,
                            "has_secret": true,
                        }),
                    ));
                }

                sqlx::query(
                    "INSERT INTO context.item_circles (item_id, circle, access)
                     VALUES ($1::uuid, $2, $3)",
                )
                .bind(item_id)
                .bind(&circle)
                .bind(access)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                load_item_acl_response(tx, item_id, has_secret).await
            })
        })
        .await;

    match res {
        Ok(resp) => api_json(StatusCode::CREATED, &resp),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn put_api_set_item_circle_access(
    State(state): State<Arc<SourcesState>>,
    Path((raw_id, raw_circle)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<SetCircleAccessRequest>, JsonRejection>,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let Ok(item_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid item ID.");
    };
    let circle = match normalize_circle_name(&raw_circle) {
        Ok(c) => c,
        Err(err) => return app_error_response(err),
    };
    let Json(req) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };
    let access = match parse_circle_access(&req.access) {
        Ok(a) => a,
        Err(err) => return app_error_response(err),
    };
    let reason = match validate_reason(
        req.reason.as_deref(),
        "Updated item circle access from web console",
    ) {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };

    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let item_row = sqlx::query(
                    "SELECT
                       context.my_item_access(id) AS my_access,
                       pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS can_access_vault
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Item not found."))?;

                let my_access: i16 = item_row.get("my_access");
                if my_access < 3 {
                    return Err(AppError::tool(
                        McpErrorCode::OwnerAccessRequired,
                        "Only a document owner can update a circle link's access level.",
                    ));
                }

                let upd = sqlx::query(
                    "UPDATE context.item_circles
                     SET access = $3
                     WHERE item_id = $1::uuid AND circle = $2",
                )
                .bind(item_id)
                .bind(&circle)
                .bind(access)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if upd.rows_affected() == 0 {
                    let still_exists: bool = sqlx::query_scalar(
                        "SELECT EXISTS (
                           SELECT 1 FROM context.item_circles
                           WHERE item_id = $1::uuid AND circle = $2
                         )",
                    )
                    .bind(item_id)
                    .bind(&circle)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    return if still_exists {
                        Err(AppError::tool(
                            McpErrorCode::OwnerAccessRequired,
                            "Only a document owner can update a circle link's access level.",
                        ))
                    } else {
                        Err(AppError::tool(
                            McpErrorCode::NotFound,
                            format!("Item is not linked to circle `{circle}`."),
                        ))
                    };
                }

                let can_access_vault: bool = item_row.get("can_access_vault");
                let has_secret = check_item_has_secret(tx, item_id, can_access_vault).await?;
                load_item_acl_response(tx, item_id, has_secret).await
            })
        })
        .await;

    match res {
        Ok(resp) => api_json(StatusCode::OK, &resp),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn delete_api_unlink_item_circle(
    State(state): State<Arc<SourcesState>>,
    Path((raw_id, raw_circle)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let Ok(item_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid item ID.");
    };
    let circle = match normalize_circle_name(&raw_circle) {
        Ok(c) => c,
        Err(err) => return app_error_response(err),
    };
    let reason =
        match parse_optional_reason_body(&body, "Unlinked circle from item via web console") {
            Ok(r) => r,
            Err(err) => return app_error_response(err),
        };

    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let item_row = sqlx::query(
                    "SELECT
                       context.my_item_access(id) AS my_access,
                       pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS can_access_vault
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Item not found."))?;

                let my_access: i16 = item_row.get("my_access");
                let can_access_vault: bool = item_row.get("can_access_vault");

                let exists: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                       SELECT 1 FROM context.item_circles
                       WHERE item_id = $1::uuid AND circle = $2
                     )",
                )
                .bind(item_id)
                .bind(&circle)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if !exists {
                    return Err(AppError::tool(
                        McpErrorCode::NotFound,
                        format!("Item is not linked to circle `{circle}`."),
                    ));
                }

                let circle_access: i16 =
                    sqlx::query_scalar("SELECT context.my_circle_access($1)")
                        .bind(&circle)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                if my_access < 3 && circle_access < 3 {
                    return Err(AppError::tool(
                        McpErrorCode::OwnerAccessRequired,
                        format!(
                            "Only a document owner or an owner of circle `{circle}` can unlink this item from `{circle}`."
                        ),
                    ));
                }

                let del = sqlx::query(
                    "DELETE FROM context.item_circles
                     WHERE item_id = $1::uuid AND circle = $2",
                )
                .bind(item_id)
                .bind(&circle)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if del.rows_affected() == 0 {
                    let still_exists: bool = sqlx::query_scalar(
                        "SELECT EXISTS (
                           SELECT 1 FROM context.item_circles
                           WHERE item_id = $1::uuid AND circle = $2
                         )",
                    )
                    .bind(item_id)
                    .bind(&circle)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    return if still_exists {
                        Err(AppError::tool(
                            McpErrorCode::OwnerAccessRequired,
                            format!(
                                "Only a document owner or an owner of circle `{circle}` can unlink this item from `{circle}`."
                            ),
                        ))
                    } else {
                        Err(AppError::tool(
                            McpErrorCode::NotFound,
                            format!("Item is not linked to circle `{circle}`."),
                        ))
                    };
                }

                let still_visible: Option<String> =
                    sqlx::query_scalar("SELECT context.my_item_access_name($1::uuid)")
                        .bind(item_id)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                let has_secret = if still_visible.is_some() {
                    check_item_has_secret(tx, item_id, can_access_vault).await?
                } else {
                    false
                };
                load_item_acl_response(tx, item_id, has_secret).await
            })
        })
        .await;

    match res {
        Ok(resp) => api_json(StatusCode::OK, &resp),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn put_api_move_item_space(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<MoveItemSpaceRequest>, JsonRejection>,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let Ok(item_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid item ID.");
    };
    let Json(req) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };
    let space = match normalize_space_slug(&req.space) {
        Ok(s) => s,
        Err(err) => return app_error_response(err),
    };
    let confirm_share_secret = req.confirm_share_secret.unwrap_or(false);
    let reason = match validate_reason(req.reason.as_deref(), "Moved item space in web console") {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };

    let caller_role = session.db_role.as_str().to_string();
    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                // Q1a: Plain SELECT first so read-only / non-owner members get 403 instead of 404.
                let item_row = sqlx::query(
                    "SELECT
                       space,
                       version,
                       updated_at,
                       archived_at,
                       context.my_item_access(id) AS my_access,
                       pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS can_access_vault
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Item not found."))?;

                let my_access: i16 = item_row.get("my_access");
                if my_access < 3 {
                    return Err(AppError::tool(
                        McpErrorCode::OwnerAccessRequired,
                        "Only a document owner can move an item to another space.",
                    ));
                }
                let archived_at: Option<DateTime<Utc>> = item_row.get("archived_at");
                if archived_at.is_some() {
                    return Err(AppError::tool(
                        McpErrorCode::ItemArchived,
                        "Archived items cannot be moved; restore the item first.",
                    ));
                }

                let mut current_space: String = item_row.get("space");
                let mut current_version: i32 = item_row.get("version");
                let mut current_updated_at: DateTime<Utc> = item_row.get("updated_at");
                let can_access_vault: bool = item_row.get("can_access_vault");

                if space != current_space {
                    // Canonical lock order: lock target circle FOR SHARE before locking item FOR UPDATE.
                    let _ = sqlx::query(
                        "SELECT 1 FROM context.circles WHERE name = $1 FOR SHARE",
                    )
                    .bind(&space)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let locked = sqlx::query(
                        "SELECT space, version, updated_at, archived_at
                         FROM context.items
                         WHERE id = $1::uuid
                         FOR UPDATE",
                    )
                    .bind(item_id)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Item not found."))?;

                    let locked_archived: Option<DateTime<Utc>> = locked.get("archived_at");
                    if locked_archived.is_some() {
                        return Err(AppError::tool(
                            McpErrorCode::ItemArchived,
                            "Archived items cannot be moved; restore the item first.",
                        ));
                    }
                    current_space = locked.get("space");
                    current_version = locked.get("version");
                    current_updated_at = locked.get("updated_at");
                }

                let has_secret = check_item_has_secret(tx, item_id, can_access_vault).await?;

                let (final_space, version, updated_at) = if space != current_space {
                    if has_secret && space != caller_role && !confirm_share_secret {
                        return Err(AppError::tool_with_details(
                            McpErrorCode::SecretShareConfirmationRequired,
                            format!(
                                "This item has an attached vault secret. Moving it from `{current_space}` to `{space}` will expose its secret to vault-enabled members of `{space}`. Confirm and retry with `confirm_share_secret: true`."
                            ),
                            json!({
                                "item_id": item_id,
                                "from_space": current_space,
                                "space": space,
                                "has_secret": true,
                            }),
                        ));
                    }

                    let updated = sqlx::query(
                        "UPDATE context.items
                         SET space = $2
                         WHERE id = $1::uuid AND archived_at IS NULL
                         RETURNING space, version, updated_at",
                    )
                    .bind(item_id)
                    .bind(&space)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    (
                        updated.get("space"),
                        updated.get("version"),
                        updated.get("updated_at"),
                    )
                } else {
                    (current_space, current_version, current_updated_at)
                };

                let acl = load_item_acl_response(tx, item_id, has_secret).await?;
                Ok(MoveItemSpaceResponse {
                    item_id,
                    space: final_space,
                    version,
                    updated_at: format_ts(updated_at),
                    my_access: acl.my_access,
                    members: acl.members,
                    circles: acl.circles,
                    has_secret: acl.has_secret,
                })
            })
        })
        .await;

    match res {
        Ok(resp) => api_json(StatusCode::OK, &resp),
        Err(err) => app_error_response(err),
    }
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
        assert!(normalize_member_role("lifecontext_mcp").is_err());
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
            serde_json::from_str::<AddItemMemberRequest>(
                r#"{"member":"bob","role":"read","confirm_share_secret":true}"#
            )
            .is_ok()
        );
        assert!(
            serde_json::from_str::<LinkItemCircleRequest>(
                r#"{"circle":"family","access":"read","extra":1}"#
            )
            .is_err()
        );
    }

    #[test]
    fn move_item_space_validation_and_schema() {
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

        let parsed: MoveItemSpaceRequest = serde_json::from_str(
            r#"{"space":"family","confirm_share_secret":true,"reason":"Promote to family"}"#,
        )
        .unwrap();
        assert_eq!(parsed.space, "family");
        assert_eq!(parsed.confirm_share_secret, Some(true));
        assert_eq!(parsed.reason.as_deref(), Some("Promote to family"));

        let minimal: MoveItemSpaceRequest = serde_json::from_str(r#"{"space":"alice"}"#).unwrap();
        assert_eq!(minimal.space, "alice");
        assert_eq!(minimal.confirm_share_secret, None);
        assert_eq!(minimal.reason, None);

        assert!(
            serde_json::from_str::<MoveItemSpaceRequest>(r#"{"space":"family","extra":1}"#)
                .is_err()
        );
    }
}
