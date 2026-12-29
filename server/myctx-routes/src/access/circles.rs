use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use myctx_access::MemberOrder;
use myctx_access::circles as circles_domain;
use myctx_access::circles::{CircleDetail, CircleDetailOptions};
use myctx_auth::WebSessionUser;
use myctx_caller::{ErrorCode, ServiceError};
use myctx_console_api::access::{
    AclRole, CircleEnvelope, CircleMemberView, CircleView, CirclesListQuery, CirclesListResponse,
    CreateCircleRequest, InviteCircleMemberRequest, OptionalReasonRequest,
    RemoveCircleMemberResponse, RestoreCircleRequest, SetRoleRequest, UpdateCircleRequest,
};
use myctx_console_api::endpoints;
use myctx_types::{AuditReason, CircleName, ShortDescription, Username};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::ConsoleState;
use crate::http::EndpointRouter as _;
use crate::http::{ApiErr, ApiResult, ConsoleRouter, parse_json, parse_query};
use crate::http::{api_error, api_json};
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
}

const CONSOLE_CIRCLE_DETAIL: CircleDetailOptions =
    CircleDetailOptions::new(MemberOrder::RoleThenUsername, true);

fn circle_view(c: CircleDetail) -> CircleView {
    let counts = c.counts.unwrap_or_default();
    CircleView {
        name: c.name,
        description: c.description,
        joint_ownership: c.auto_co_own,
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
    joint_ownership: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

impl TryFrom<RawCreateCircleInput> for CreateCircleRequest {
    type Error = ServiceError;

    fn try_from(raw: RawCreateCircleInput) -> Result<Self, Self::Error> {
        Ok(Self {
            name: CircleName::try_new(raw.name)?,
            description: raw.description.map(ShortDescription::try_new).transpose()?,
            joint_ownership: raw.joint_ownership,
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
    joint_ownership: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

impl TryFrom<RawUpdateCircleInput> for UpdateCircleRequest {
    type Error = ServiceError;

    fn try_from(raw: RawUpdateCircleInput) -> Result<Self, Self::Error> {
        Ok(Self {
            description: raw.description.map(ShortDescription::try_new).transpose()?,
            joint_ownership: raw.joint_ownership,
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
    let known_users = circles_domain::list_known_users(&state.access)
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
        &state.access,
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
        &state.access,
        &caller,
        req.name,
        description,
        req.joint_ownership.unwrap_or(false),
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
    if description.is_none() && req.joint_ownership.is_none() {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "Provide `description` and/or `joint_ownership` to update circle settings.",
        )
        .into());
    }
    let reason = reason_or_default(req.reason, "Updated circle from web console");
    let caller = session.caller().with_reason(reason);
    let circle = circles_domain::update_circle(
        &state.access,
        &caller,
        name,
        description,
        req.joint_ownership,
        ErrorCode::RecordArchived,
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
        &state.access,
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
        &state.access,
        &caller,
        circles_domain::InviteCircleMemberParams {
            circle: name,
            member: req.member,
            role,
            confirm_share_sensitive: req.confirm_share_sensitive.unwrap_or(false),
            archived_circle_code: ErrorCode::RecordArchived,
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
        &state.access,
        &caller,
        name,
        member,
        new_role,
        ErrorCode::RecordArchived,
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
        let left = circles_domain::leave_circle(&state.access, &caller, name).await?;
        RemoveCircleMemberResponse {
            removed: true,
            detached_document_count: left.detached.documents,
            detached_file_count: left.detached.files,
            circle: None,
        }
    } else {
        let removed = circles_domain::remove_circle_member(
            &state.access,
            &caller,
            name,
            member,
            ErrorCode::RecordArchived,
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

        // Invalid roles and member names preserve 400 + invalid_input.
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
        Ok(())
    }
}
