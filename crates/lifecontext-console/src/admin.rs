use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use chrono::{DateTime, SecondsFormat, Utc};
use lifecontext_core::config::DbRole;
use lifecontext_core::db::TxContext;
use lifecontext_core::error::{AppError, McpErrorCode};
use lifecontext_core::types::generate_random_token;
use lifecontext_core::validated::{
    AuditReason, CircleName, DisplayName, InviteTtlHours, InviteTtlSeconds, OidcSubject,
    StoredOidcIssuer, UserId, Username,
};
use lifecontext_files::security::extract_cookie;
use lifecontext_oauth::hash_token;
use lifecontext_sources::store::AUDIT_ACTOR_UI;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::routes::{
    SourcesState, api_error, api_error_with_code, api_json, app_error_response, check_api_guards,
    current_session,
};

const MAX_STARTER_CIRCLES: usize = 50;

// ============================================================================
// Request & Response Schemas
// ============================================================================

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct UserIdentityView {
    pub issuer: String,
    pub subject: String,
    pub email: String,
    pub created_at: String,
    pub last_login_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct PendingInviteView {
    pub id: Uuid,
    pub created_by: String,
    pub starter_circles: Vec<String>,
    pub expires_at: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct AdminUserView {
    pub user_id: UserId,
    pub username: String,
    pub display_name: String,
    pub can_access_vault: bool,
    pub is_admin: bool,
    pub enabled: bool,
    pub tokens_valid_after: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub identities: Vec<UserIdentityView>,
    pub active_invites: Vec<PendingInviteView>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct CreatedInviteView {
    pub id: Uuid,
    pub user_id: UserId,
    pub username: String,
    pub starter_circles: Vec<String>,
    pub expires_at: String,
    pub invite_url: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct AdminUsersListResponse {
    pub users: Vec<AdminUserView>,
    pub owned_circles: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct AdminUserEnvelope {
    pub user: AdminUserView,
}

#[derive(Debug, Serialize)]
pub(crate) struct CreateAdminUserResponse {
    pub user: AdminUserView,
    pub invite: Option<CreatedInviteView>,
}

#[derive(Debug, Serialize)]
pub(crate) struct CreatedInviteEnvelope {
    pub invite: CreatedInviteView,
}

#[derive(Debug, Serialize)]
pub(crate) struct RevokeUserSessionsResponse {
    pub revoked_refresh_tokens: u64,
    pub tokens_valid_after: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateAdminUserRequest {
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub can_access_vault: bool,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default)]
    pub create_invite: bool,
    #[serde(default)]
    pub starter_circles: Vec<String>,
    #[serde(default)]
    pub ttl_hours: Option<u32>,
    #[serde(default)]
    pub ttl_seconds: Option<u32>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateAdminUserRequest {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub can_access_vault: Option<bool>,
    #[serde(default)]
    pub is_admin: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub new_username: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateUserInviteRequest {
    #[serde(default)]
    pub starter_circles: Vec<String>,
    #[serde(default)]
    pub ttl_hours: Option<u32>,
    #[serde(default)]
    pub ttl_seconds: Option<u32>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateInviteRequest {
    #[serde(default)]
    pub user_id: Option<UserId>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub starter_circles: Vec<String>,
    #[serde(default)]
    pub ttl_hours: Option<u32>,
    #[serde(default)]
    pub ttl_seconds: Option<u32>,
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
pub(crate) struct UnlinkIdentityRequest {
    pub issuer: String,
    pub subject: String,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawIdentityJson {
    issuer: String,
    subject: String,
    email: String,
    created_at: DateTime<Utc>,
    last_login_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
struct RawInviteJson {
    id: Uuid,
    created_by: String,
    starter_circles: Vec<String>,
    expires_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
}

// ============================================================================
// Validation & Formatting Helpers
// ============================================================================

fn format_ts(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn format_opt_ts(dt: Option<DateTime<Utc>>) -> Option<String> {
    dt.map(format_ts)
}

pub(crate) fn admin_ui_disabled_response() -> Response {
    api_error(
        StatusCode::NOT_FOUND,
        "Admin web UI is disabled on this server.",
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UserTarget {
    Id(UserId),
    Username(DbRole),
}

fn parse_username(raw: &str) -> Result<DbRole, AppError> {
    Username::parse_normalized(raw).map_err(AppError::from)
}

fn parse_user_target(raw: &str) -> Result<UserTarget, AppError> {
    let trimmed = raw.trim();
    if let Ok(uuid) = Uuid::parse_str(trimmed) {
        return UserId::from_non_nil(uuid)
            .map(UserTarget::Id)
            .map_err(AppError::from);
    }
    parse_username(trimmed).map(UserTarget::Username)
}

fn decode_user_id(raw: Uuid) -> Result<UserId, AppError> {
    UserId::from_non_nil(raw).map_err(|err| {
        tracing::error!(error = %err, "database returned invalid/nil user_id");
        AppError::tool(
            McpErrorCode::InternalError,
            "Invalid user identifier returned by database.",
        )
    })
}

async fn resolve_admin_target_user_id(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    target: &UserTarget,
) -> Result<UserId, AppError> {
    match target {
        UserTarget::Id(uid) => Ok(*uid),
        UserTarget::Username(username) => {
            let row: Option<Uuid> = sqlx::query_scalar(
                "SELECT user_id FROM context.admin_list_users() WHERE username = $1",
            )
            .bind(username.as_str())
            .fetch_optional(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;
            match row {
                Some(raw) => decode_user_id(raw),
                None => Err(AppError::tool(McpErrorCode::NotFound, "User not found.")),
            }
        }
    }
}

fn validate_display_name(raw: Option<&str>) -> Result<Option<String>, AppError> {
    raw.map(|s| DisplayName::try_new(s).map(DisplayName::into_inner))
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
    let req: OptionalReasonRequest = serde_json::from_slice(body).map_err(|err| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            format!("Invalid JSON request body: {err}"),
        )
    })?;
    validate_reason(req.reason.as_deref(), default)
}

fn normalize_starter_circles(raw: &[String]) -> Result<Vec<String>, AppError> {
    if raw.len() > MAX_STARTER_CIRCLES {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("Too many starter circles (maximum is {MAX_STARTER_CIRCLES})."),
        ));
    }
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        if entry.trim().is_empty() {
            continue;
        }
        out.push(CircleName::try_new(entry)?.into_inner());
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn resolve_invite_ttl_secs(
    ttl_hours: Option<u32>,
    ttl_seconds: Option<u32>,
) -> Result<i32, AppError> {
    if ttl_hours.is_some() && ttl_seconds.is_some() {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Specify either `ttl_hours` or `ttl_seconds`, not both.",
        ));
    }
    if let Some(secs) = ttl_seconds {
        return Ok(InviteTtlSeconds::from_u32(secs)?.into_inner());
    }
    if let Some(hours) = ttl_hours {
        return Ok(InviteTtlHours::try_new(hours)?.as_secs_i32());
    }
    Ok(InviteTtlSeconds::default().into_inner())
}

fn parse_unlink_issuer(raw: &str) -> Result<String, AppError> {
    StoredOidcIssuer::try_new(raw)
        .map(StoredOidcIssuer::into_inner)
        .map_err(AppError::from)
}

fn parse_admin_user_row(row: &sqlx::postgres::PgRow) -> Result<AdminUserView, AppError> {
    let raw_identities: serde_json::Value = row.get("identities");
    let parsed_identities: Vec<RawIdentityJson> =
        serde_json::from_value(raw_identities).map_err(|err| {
            tracing::error!(error = %err, "failed decoding identities jsonb from admin_list_users");
            AppError::tool(
                McpErrorCode::InternalError,
                "Failed decoding linked identity data.",
            )
        })?;
    let identities = parsed_identities
        .into_iter()
        .map(|i| UserIdentityView {
            issuer: i.issuer,
            subject: i.subject,
            email: i.email,
            created_at: format_ts(i.created_at),
            last_login_at: format_opt_ts(i.last_login_at),
        })
        .collect();

    let raw_invites: serde_json::Value = row.get("active_invites");
    let parsed_invites: Vec<RawInviteJson> = serde_json::from_value(raw_invites).map_err(|err| {
        tracing::error!(error = %err, "failed decoding active_invites jsonb from admin_list_users");
        AppError::tool(
            McpErrorCode::InternalError,
            "Failed decoding pending invite data.",
        )
    })?;
    let active_invites = parsed_invites
        .into_iter()
        .map(|inv| PendingInviteView {
            id: inv.id,
            created_by: inv.created_by,
            starter_circles: inv.starter_circles,
            expires_at: format_ts(inv.expires_at),
            created_at: format_ts(inv.created_at),
        })
        .collect();

    Ok(AdminUserView {
        user_id: decode_user_id(row.get("user_id"))?,
        username: row.get("username"),
        display_name: row.get("display_name"),
        can_access_vault: row.get("can_access_vault"),
        is_admin: row.get("is_admin"),
        enabled: row.get("enabled"),
        tokens_valid_after: format_opt_ts(row.get("tokens_valid_after")),
        created_at: format_ts(row.get("created_at")),
        updated_at: format_ts(row.get("updated_at")),
        identities,
        active_invites,
    })
}

fn build_invite_url(base_url: &str, raw_token: &str) -> String {
    format!("{}/invite/{raw_token}", base_url.trim_end_matches('/'))
}

// ============================================================================
// Route Handlers
// ============================================================================

pub(crate) async fn get_api_admin_users(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
) -> Response {
    if !state.config.admin.web_ui_enabled {
        return admin_ui_disabled_response();
    }
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };

    let tx_ctx = TxContext::read_only(
        session.user_id,
        AUDIT_ACTOR_UI.to_string(),
        state.pools.default_statement_timeout_ms(),
    );

    let outcome = state
        .pools
        .with_user_tx(&tx_ctx, |tx| {
            Box::pin(async move {
                let user_rows = sqlx::query(
                    "SELECT user_id, username, display_name, can_access_vault, is_admin, enabled,
                            NULLIF(tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after,
                            created_at, updated_at, identities, active_invites
                     FROM context.admin_list_users()",
                )
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let mut users = Vec::with_capacity(user_rows.len());
                for row in &user_rows {
                    users.push(parse_admin_user_row(row)?);
                }

                let owned_circles: Vec<String> = sqlx::query_scalar(
                    "SELECT c.name
                     FROM context.circles c
                     JOIN context.circle_members cm ON cm.circle = c.name
                     WHERE c.archived_at IS NULL
                       AND cm.user_id = context.acting_user_id()
                       AND cm.role = 'owner'
                     ORDER BY c.name ASC",
                )
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                Ok(AdminUsersListResponse {
                    users,
                    owned_circles,
                })
            })
        })
        .await;

    match outcome {
        Ok(resp) => api_json(StatusCode::OK, &resp),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn post_api_admin_create_user(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
    payload: Result<Json<CreateAdminUserRequest>, JsonRejection>,
) -> Response {
    if !state.config.admin.web_ui_enabled {
        return admin_ui_disabled_response();
    }
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let Json(payload) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error_with_code(
                StatusCode::BAD_REQUEST,
                "invalid_input",
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };

    let username = match parse_username(&payload.username) {
        Ok(u) => u,
        Err(err) => return app_error_response(err),
    };
    let display_name = match validate_display_name(payload.display_name.as_deref()) {
        Ok(d) => d.unwrap_or_default(),
        Err(err) => return app_error_response(err),
    };
    let reason = match validate_reason(
        payload.reason.as_deref(),
        "Created user account via web console",
    ) {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };

    let invite_spec = if payload.create_invite {
        let circles = match normalize_starter_circles(&payload.starter_circles) {
            Ok(c) => c,
            Err(err) => return app_error_response(err),
        };
        let ttl_secs = match resolve_invite_ttl_secs(payload.ttl_hours, payload.ttl_seconds) {
            Ok(t) => t,
            Err(err) => return app_error_response(err),
        };
        let raw_token = generate_random_token();
        let token_hash = hash_token(&raw_token);
        Some((raw_token, token_hash, circles, ttl_secs))
    } else {
        if !payload.starter_circles.is_empty()
            || payload.ttl_hours.is_some()
            || payload.ttl_seconds.is_some()
        {
            return api_error_with_code(
                StatusCode::BAD_REQUEST,
                "invalid_input",
                "`starter_circles`, `ttl_hours`, and `ttl_seconds` require `create_invite: true`.",
            );
        }
        None
    };

    let can_access_vault = payload.can_access_vault;
    let is_admin = payload.is_admin;
    let public_base_url = state.config.server.public_base_url_trimmed().to_string();

    let tx_ctx = TxContext::read_write(
        session.user_id,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let outcome = state
        .pools
        .with_user_tx(&tx_ctx, |tx| {
            Box::pin(async move {
                let created_row = sqlx::query(
                    "SELECT id
                     FROM context.admin_create_user($1, $2, $3, $4)",
                )
                .bind(username.as_str())
                .bind(&display_name)
                .bind(can_access_vault)
                .bind(is_admin)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                let created_user_id = decode_user_id(created_row.get("id"))?;

                let created_invite =
                    if let Some((raw_token, token_hash, circles, ttl_secs)) = invite_spec {
                        let inv_row = sqlx::query(
                            "SELECT invite_id, user_id, username, starter_circles, expires_at
                             FROM context.admin_create_invite($1, $2, $3, $4)",
                        )
                        .bind(token_hash.as_slice())
                        .bind(created_user_id.as_uuid())
                        .bind(&circles)
                        .bind(ttl_secs)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        let invite_id: Uuid = inv_row.get("invite_id");
                        let inv_user_id = decode_user_id(inv_row.get("user_id"))?;
                        let inv_username: String = inv_row.get("username");
                        let inv_circles: Vec<String> = inv_row.get("starter_circles");
                        let expires_at: DateTime<Utc> = inv_row.get("expires_at");
                        Some(CreatedInviteView {
                            id: invite_id,
                            user_id: inv_user_id,
                            username: inv_username,
                            starter_circles: inv_circles,
                            expires_at: format_ts(expires_at),
                            invite_url: build_invite_url(&public_base_url, &raw_token),
                        })
                    } else {
                        None
                    };

                let user_row = sqlx::query(
                    "SELECT user_id, username, display_name, can_access_vault, is_admin, enabled,
                            NULLIF(tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after,
                            created_at, updated_at, identities, active_invites
                     FROM context.admin_list_users()
                     WHERE user_id = $1",
                )
                .bind(created_user_id.as_uuid())
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let user = parse_admin_user_row(&user_row)?;
                Ok(CreateAdminUserResponse {
                    user,
                    invite: created_invite,
                })
            })
        })
        .await;

    match outcome {
        Ok(resp) => api_json(StatusCode::CREATED, &resp),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn patch_api_admin_update_user(
    State(state): State<Arc<SourcesState>>,
    Path(raw_target): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateAdminUserRequest>, JsonRejection>,
) -> Response {
    if !state.config.admin.web_ui_enabled {
        return admin_ui_disabled_response();
    }
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let target = match parse_user_target(&raw_target) {
        Ok(t) => t,
        Err(err) => return app_error_response(err),
    };

    let Json(payload) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error_with_code(
                StatusCode::BAD_REQUEST,
                "invalid_input",
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };

    let display_name = match validate_display_name(payload.display_name.as_deref()) {
        Ok(d) => d,
        Err(err) => return app_error_response(err),
    };
    let new_username = match payload
        .new_username
        .as_deref()
        .map(parse_username)
        .transpose()
    {
        Ok(u) => u,
        Err(err) => return app_error_response(err),
    };
    if display_name.is_none()
        && payload.can_access_vault.is_none()
        && payload.is_admin.is_none()
        && payload.enabled.is_none()
        && new_username.is_none()
    {
        return api_error_with_code(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "Specify at least one field to update (`display_name`, `can_access_vault`, `is_admin`, `enabled`, or `new_username`).",
        );
    }

    let reason = match validate_reason(
        payload.reason.as_deref(),
        "Updated user account via web console",
    ) {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };

    let can_access_vault = payload.can_access_vault;
    let is_admin = payload.is_admin;
    let enabled = payload.enabled;

    let tx_ctx = TxContext::read_write(
        session.user_id,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let outcome = state
        .pools
        .with_user_tx(&tx_ctx, |tx| {
            Box::pin(async move {
                // Capture linked identities & pending invites BEFORE admin_update_user so that
                // valid self-demotion or self-disable does not fail a subsequent admin_list_users()
                // check inside the same transaction.
                let existing_row = match &target {
                    UserTarget::Id(uid) => sqlx::query(
                        "SELECT user_id, username, display_name, can_access_vault, is_admin,
                                enabled,
                                NULLIF(tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after,
                                created_at, updated_at, identities, active_invites
                         FROM context.admin_list_users()
                         WHERE user_id = $1",
                    )
                    .bind(uid.as_uuid())
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?,
                    UserTarget::Username(username) => sqlx::query(
                        "SELECT user_id, username, display_name, can_access_vault, is_admin,
                                enabled,
                                NULLIF(tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after,
                                created_at, updated_at, identities, active_invites
                         FROM context.admin_list_users()
                         WHERE username = $1",
                    )
                    .bind(username.as_str())
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?,
                };

                let Some(existing_row) = existing_row else {
                    return Err(AppError::tool(McpErrorCode::NotFound, "User not found."));
                };
                let parsed_existing = parse_admin_user_row(&existing_row)?;
                let target_user_id = parsed_existing.user_id;
                let existing_identities = parsed_existing.identities;
                let existing_invites = parsed_existing.active_invites;

                let updated_row = sqlx::query(
                    "SELECT id, username, display_name, can_access_vault, is_admin, enabled,
                            NULLIF(tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after,
                            created_at, updated_at
                     FROM context.admin_update_user($1, $2, $3, $4, $5, $6)",
                )
                .bind(target_user_id.as_uuid())
                .bind(display_name.as_deref())
                .bind(can_access_vault)
                .bind(is_admin)
                .bind(enabled)
                .bind(new_username.as_ref().map(DbRole::as_str))
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let next_enabled: bool = updated_row.get("enabled");
                Ok(AdminUserView {
                    user_id: decode_user_id(updated_row.get("id"))?,
                    username: updated_row.get("username"),
                    display_name: updated_row.get("display_name"),
                    can_access_vault: updated_row.get("can_access_vault"),
                    is_admin: updated_row.get("is_admin"),
                    enabled: next_enabled,
                    tokens_valid_after: format_opt_ts(updated_row.get("tokens_valid_after")),
                    created_at: format_ts(updated_row.get("created_at")),
                    updated_at: format_ts(updated_row.get("updated_at")),
                    identities: existing_identities,
                    active_invites: if next_enabled {
                        existing_invites
                    } else {
                        Vec::new()
                    },
                })
            })
        })
        .await;

    match outcome {
        Ok(user) => {
            if !user.enabled {
                if let Some(sync) = state.sync.as_ref() {
                    sync.invalidate_feed_cache(user.user_id);
                }
                if user.user_id == session.user_id
                    && let Some(raw_token) =
                        extract_cookie(&headers, state.oauth.web_session_cookie_name())
                {
                    state.oauth.revoke_web_session_token(raw_token).await;
                }
            }
            api_json(StatusCode::OK, &AdminUserEnvelope { user })
        }
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn post_api_admin_revoke_user_sessions(
    State(state): State<Arc<SourcesState>>,
    Path(raw_target): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.config.admin.web_ui_enabled {
        return admin_ui_disabled_response();
    }
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let target = match parse_user_target(&raw_target) {
        Ok(t) => t,
        Err(err) => return app_error_response(err),
    };
    let reason = match parse_optional_reason_body(&body, "Admin revoked user sessions via console")
    {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };

    let tx_ctx = TxContext::read_write(
        session.user_id,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let outcome = state
        .pools
        .with_user_tx(&tx_ctx, |tx| {
            Box::pin(async move {
                let caller_is_admin: bool = sqlx::query_scalar("SELECT context.my_is_admin()")
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                if !caller_is_admin {
                    return Err(AppError::tool(
                        McpErrorCode::AdminAccessRequired,
                        "This action requires administrator privileges.",
                    ));
                }

                let target_user_id = resolve_admin_target_user_id(tx, &target).await?;

                let revoked: i64 = sqlx::query_scalar("SELECT context.revoke_user_sessions($1)")
                    .bind(target_user_id.as_uuid())
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                let tva: Option<DateTime<Utc>> = sqlx::query_scalar(
                    "SELECT NULLIF(tokens_valid_after, '-infinity'::TIMESTAMPTZ)
                     FROM context.admin_list_users()
                     WHERE user_id = $1",
                )
                .bind(target_user_id.as_uuid())
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let tokens_valid_after = format_ts(tva.unwrap_or_else(Utc::now));
                Ok((
                    target_user_id,
                    RevokeUserSessionsResponse {
                        revoked_refresh_tokens: u64::try_from(revoked.max(0)).unwrap_or(0),
                        tokens_valid_after,
                    },
                ))
            })
        })
        .await;

    match outcome {
        Ok((target_user_id, resp)) => {
            if target_user_id == session.user_id
                && let Some(raw_token) =
                    extract_cookie(&headers, state.oauth.web_session_cookie_name())
            {
                state.oauth.revoke_web_session_token(raw_token).await;
            }
            api_json(StatusCode::OK, &resp)
        }
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn post_api_admin_create_user_invite(
    State(state): State<Arc<SourcesState>>,
    Path(raw_target): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CreateUserInviteRequest>, JsonRejection>,
) -> Response {
    if !state.config.admin.web_ui_enabled {
        return admin_ui_disabled_response();
    }
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let target = match parse_user_target(&raw_target) {
        Ok(t) => t,
        Err(err) => return app_error_response(err),
    };
    let Json(payload) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error_with_code(
                StatusCode::BAD_REQUEST,
                "invalid_input",
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };

    create_invite_inner(
        &state,
        session.user_id,
        target,
        &payload.starter_circles,
        payload.ttl_hours,
        payload.ttl_seconds,
        payload.reason.as_deref(),
    )
    .await
}

pub(crate) async fn post_api_admin_create_invite(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
    payload: Result<Json<CreateInviteRequest>, JsonRejection>,
) -> Response {
    if !state.config.admin.web_ui_enabled {
        return admin_ui_disabled_response();
    }
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let Json(payload) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error_with_code(
                StatusCode::BAD_REQUEST,
                "invalid_input",
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };
    let target = match (payload.user_id, payload.username.as_deref()) {
        (Some(uid), None) => UserTarget::Id(uid),
        (None, Some(raw)) => match parse_user_target(raw) {
            Ok(t) => t,
            Err(err) => return app_error_response(err),
        },
        (Some(_), Some(_)) => {
            return api_error_with_code(
                StatusCode::BAD_REQUEST,
                "invalid_input",
                "Specify either `user_id` or `username`, not both.",
            );
        }
        (None, None) => {
            return api_error_with_code(
                StatusCode::BAD_REQUEST,
                "invalid_input",
                "Specify `user_id` or `username`.",
            );
        }
    };

    create_invite_inner(
        &state,
        session.user_id,
        target,
        &payload.starter_circles,
        payload.ttl_hours,
        payload.ttl_seconds,
        payload.reason.as_deref(),
    )
    .await
}

async fn create_invite_inner(
    state: &SourcesState,
    caller_user_id: UserId,
    target: UserTarget,
    raw_circles: &[String],
    ttl_hours: Option<u32>,
    ttl_seconds: Option<u32>,
    raw_reason: Option<&str>,
) -> Response {
    let starter_circles = match normalize_starter_circles(raw_circles) {
        Ok(c) => c,
        Err(err) => return app_error_response(err),
    };
    let ttl_secs = match resolve_invite_ttl_secs(ttl_hours, ttl_seconds) {
        Ok(t) => t,
        Err(err) => return app_error_response(err),
    };
    let reason = match validate_reason(raw_reason, "Created invite via web console") {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };

    let raw_token = generate_random_token();
    let token_hash = hash_token(&raw_token);
    let public_base_url = state.config.server.public_base_url_trimmed().to_string();

    let tx_ctx = TxContext::read_write(
        caller_user_id,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let outcome = state
        .pools
        .with_user_tx(&tx_ctx, |tx| {
            Box::pin(async move {
                let target_user_id = resolve_admin_target_user_id(tx, &target).await?;

                let row = sqlx::query(
                    "SELECT invite_id, user_id, username, starter_circles, expires_at
                     FROM context.admin_create_invite($1, $2, $3, $4)",
                )
                .bind(token_hash.as_slice())
                .bind(target_user_id.as_uuid())
                .bind(&starter_circles)
                .bind(ttl_secs)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let invite_id: Uuid = row.get("invite_id");
                let inv_user_id = decode_user_id(row.get("user_id"))?;
                let inv_username: String = row.get("username");
                let inv_circles: Vec<String> = row.get("starter_circles");
                let expires_at: DateTime<Utc> = row.get("expires_at");

                Ok(CreatedInviteView {
                    id: invite_id,
                    user_id: inv_user_id,
                    username: inv_username,
                    starter_circles: inv_circles,
                    expires_at: format_ts(expires_at),
                    invite_url: build_invite_url(&public_base_url, &raw_token),
                })
            })
        })
        .await;

    match outcome {
        Ok(invite) => api_json(StatusCode::CREATED, &CreatedInviteEnvelope { invite }),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn delete_api_admin_revoke_invite(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !state.config.admin.web_ui_enabled {
        return admin_ui_disabled_response();
    }
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let Ok(invite_id) = Uuid::parse_str(raw_id.trim()) else {
        return api_error_with_code(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "Invalid invite ID: expected UUID.",
        );
    };

    let tx_ctx = TxContext::read_write(
        session.user_id,
        AUDIT_ACTOR_UI.to_string(),
        Some("Revoked invite via web console".to_string()),
        state.pools.default_statement_timeout_ms(),
    );

    let outcome = state
        .pools
        .with_user_tx(&tx_ctx, |tx| {
            Box::pin(async move {
                let revoked: bool = sqlx::query_scalar("SELECT context.admin_revoke_invite($1)")
                    .bind(invite_id)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                Ok(revoked)
            })
        })
        .await;

    match outcome {
        Ok(true) => api_json(StatusCode::OK, &json!({ "revoked": true })),
        Ok(false) => api_error_with_code(
            StatusCode::NOT_FOUND,
            "not_found",
            "Pending invite not found.",
        ),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn delete_api_admin_unlink_identity(
    State(state): State<Arc<SourcesState>>,
    Path(raw_target): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UnlinkIdentityRequest>, JsonRejection>,
) -> Response {
    if !state.config.admin.web_ui_enabled {
        return admin_ui_disabled_response();
    }
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }

    let target = match parse_user_target(&raw_target) {
        Ok(t) => t,
        Err(err) => return app_error_response(err),
    };
    let Json(payload) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error_with_code(
                StatusCode::BAD_REQUEST,
                "invalid_input",
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };

    let issuer = match parse_unlink_issuer(&payload.issuer) {
        Ok(v) => v,
        Err(err) => return app_error_response(err),
    };
    let subject = match OidcSubject::try_new(&payload.subject).map(OidcSubject::into_inner) {
        Ok(v) => v,
        Err(err) => return app_error_response(err.into()),
    };
    let reason = match validate_reason(
        payload.reason.as_deref(),
        "Unlinked OIDC identity via web console",
    ) {
        Ok(r) => r,
        Err(err) => return app_error_response(err),
    };

    let tx_ctx = TxContext::read_write(
        session.user_id,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let outcome = state
        .pools
        .with_user_tx(&tx_ctx, |tx| {
            Box::pin(async move {
                let target_user_id = resolve_admin_target_user_id(tx, &target).await?;

                let unlinked: bool =
                    sqlx::query_scalar("SELECT context.admin_unlink_identity($1, $2, $3)")
                        .bind(target_user_id.as_uuid())
                        .bind(&issuer)
                        .bind(&subject)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                Ok(unlinked)
            })
        })
        .await;

    match outcome {
        Ok(true) => api_json(StatusCode::OK, &json!({ "unlinked": true })),
        Ok(false) => api_error_with_code(
            StatusCode::NOT_FOUND,
            "not_found",
            "Linked identity not found.",
        ),
        Err(err) => app_error_response(err),
    }
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use axum::http::StatusCode;
    use lifecontext_core::error::{AppError, McpErrorCode};
    use serde_json::{Value, json};

    use super::*;

    #[test]
    fn deny_unknown_fields_rejects_extra_keys_on_all_admin_requests() {
        assert!(
            serde_json::from_value::<CreateAdminUserRequest>(json!({
                "username": "kid1",
                "unknown_field": true
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<UpdateAdminUserRequest>(json!({
                "is_admin": true,
                "username": "evil"
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<CreateUserInviteRequest>(json!({
                "ttl_hours": 24,
                "token_hash": "nope"
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<CreateInviteRequest>(json!({
                "username": "kid1",
                "extra": 1
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<UnlinkIdentityRequest>(json!({
                "issuer": "https://id.example.com",
                "subject": "sub-1",
                "extra": "bad"
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<OptionalReasonRequest>(json!({
                "reason": "ok",
                "extra": "bad"
            }))
            .is_err()
        );
    }

    #[test]
    fn username_validation_rejects_reserved_and_malformed_names() -> anyhow::Result<()> {
        assert_eq!(parse_username("  Alice_1 ")?.as_str(), "alice_1");
        let uid = Uuid::now_v7();
        assert_eq!(
            parse_user_target(&uid.to_string())?,
            UserTarget::Id(UserId::from_non_nil(uid)?)
        );
        assert!(parse_user_target(&Uuid::nil().to_string()).is_err());
        assert_eq!(
            parse_user_target("  Alice_1 ")?,
            UserTarget::Username(parse_username("alice_1")?)
        );
        assert!(
            serde_json::from_value::<UpdateAdminUserRequest>(json!({
                "new_username": "alice_renamed"
            }))
            .is_ok()
        );
        assert!(parse_username("").is_err());
        assert!(parse_username("1kid").is_err());
        assert!(parse_username("bad-hyphen").is_err());
        assert!(parse_username("postgres").is_err());
        assert!(parse_username("context").is_err());
        assert!(parse_username("lifecontext_mcp").is_err());
        assert!(parse_username("lifecontext_user").is_err());
        assert!(parse_username("lifecontext_vault").is_err());
        assert!(parse_username("space_family").is_err());
        assert!(parse_username("pg_monitor").is_err());
        Ok(())
    }

    #[test]
    fn display_name_and_starter_circles_validation() -> anyhow::Result<()> {
        assert_eq!(
            validate_display_name(Some("  Alice Smith  "))?,
            Some("Alice Smith".to_string())
        );
        assert!(validate_display_name(Some("Bad\nLine")).is_err());
        assert!(validate_display_name(Some(&"a".repeat(121))).is_err());

        let circles = normalize_starter_circles(&[
            " Family ".to_string(),
            "home-2026".to_string(),
            "family".to_string(),
            "".to_string(),
        ])?;
        assert_eq!(circles, vec!["family", "home-2026"]);
        assert!(normalize_starter_circles(&["bad circle".to_string()]).is_err());
        assert!(normalize_starter_circles(&["1invalid".to_string()]).is_err());
        Ok(())
    }

    #[test]
    fn invite_ttl_resolution_enforces_bounds_and_exclusivity() -> anyhow::Result<()> {
        assert_eq!(resolve_invite_ttl_secs(None, None)?, 86_400);
        assert_eq!(resolve_invite_ttl_secs(Some(1), None)?, 3_600);
        assert_eq!(resolve_invite_ttl_secs(Some(168), None)?, 604_800);
        assert_eq!(resolve_invite_ttl_secs(None, Some(60))?, 60);
        assert_eq!(resolve_invite_ttl_secs(None, Some(604_800))?, 604_800);

        assert!(resolve_invite_ttl_secs(Some(0), None).is_err());
        assert!(resolve_invite_ttl_secs(Some(169), None).is_err());
        assert!(resolve_invite_ttl_secs(None, Some(59)).is_err());
        assert!(resolve_invite_ttl_secs(None, Some(604_801)).is_err());
        assert!(resolve_invite_ttl_secs(Some(1), Some(3600)).is_err());
        Ok(())
    }

    #[test]
    fn invite_url_builder_trims_trailing_slash() {
        assert_eq!(
            build_invite_url("https://ctx.example.com/", "abc123"),
            "https://ctx.example.com/invite/abc123"
        );
        assert_eq!(
            build_invite_url("https://ctx.example.com", "abc123"),
            "https://ctx.example.com/invite/abc123"
        );
    }

    #[test]
    fn unlink_issuer_allows_legacy_and_non_canonical_stored_keys() -> anyhow::Result<()> {
        assert_eq!(parse_unlink_issuer("  __legacy__  ")?, "__legacy__");
        assert_eq!(
            parse_unlink_issuer(" https://id.example.com/ ")?,
            "https://id.example.com/"
        );
        assert_eq!(
            parse_unlink_issuer("http://pocket-id:1411")?,
            "http://pocket-id:1411"
        );
        assert!(parse_unlink_issuer("   ").is_err());
        assert!(parse_unlink_issuer("https://id.example.com/\nfoo").is_err());
        assert!(parse_unlink_issuer(&"a".repeat(1025)).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn admin_error_mappings_emit_expected_http_statuses_and_codes() -> anyhow::Result<()> {
        let cases = [
            (
                McpErrorCode::AdminAccessRequired,
                StatusCode::FORBIDDEN,
                "admin_access_required",
            ),
            (
                McpErrorCode::CannotModifyCoAdmin,
                StatusCode::FORBIDDEN,
                "cannot_modify_co_admin",
            ),
            (
                McpErrorCode::OwnerAccessRequired,
                StatusCode::FORBIDDEN,
                "owner_access_required",
            ),
            (
                McpErrorCode::UserDisabled,
                StatusCode::FORBIDDEN,
                "user_disabled",
            ),
            (
                McpErrorCode::LastAdminProtected,
                StatusCode::CONFLICT,
                "last_admin_protected",
            ),
            (
                McpErrorCode::InviteLimitExceeded,
                StatusCode::CONFLICT,
                "invite_limit_exceeded",
            ),
            (
                McpErrorCode::ExternalKeyConflict,
                StatusCode::CONFLICT,
                "external_key_conflict",
            ),
            (McpErrorCode::NotFound, StatusCode::NOT_FOUND, "not_found"),
            (
                McpErrorCode::InvalidInput,
                StatusCode::BAD_REQUEST,
                "invalid_input",
            ),
        ];

        for (code, expected_status, expected_slug) in cases {
            let resp = app_error_response(AppError::tool(code, "test message"));
            assert_eq!(resp.status(), expected_status);
            let bytes = to_bytes(resp.into_body(), 4096).await?;
            let body: Value = serde_json::from_slice(&bytes)?;
            assert_eq!(body["code"], expected_slug);
            assert_eq!(body["error"]["code"], expected_slug);
        }
        Ok(())
    }
}
