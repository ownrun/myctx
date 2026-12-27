use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use myctx_core::error::AppError;
use myctx_store::approvals::{self, RevokeScope, SingleApprovalAction};
use myctx_store::secrets::SecretCipher;
use myctx_types::ApprovalUuid;
use myctx_wire::OkResponse;
use serde::Deserialize;

use super::dto::{ApprovalAction, ApprovalDecisionRequest, ApprovalFilter, approval_view};
use crate::ConsoleState;
use crate::http::{
    ApiErr, ApiResult, ConsoleRouter, bad_request, no_cache_json, parse_json, parse_uuid,
};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .route("/api/secret-approvals", get(get_approvals))
        .route("/api/secret-approvals/{id}", post(decide_approval))
}

async fn get_approvals(
    Query(filter): Query<ApprovalFilter>,
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    let tx = state.read_tx(session.user_id);
    let approvals: Vec<_> = approvals::approvals(
        &state.pools,
        SecretCipher::from_config(&state.config).map_err(AppError::Internal)?,
        &tx,
        filter.document_id,
    )
    .await?
    .into_iter()
    .map(approval_view)
    .collect();
    Ok(no_cache_json(&approvals))
}

/// Raw HTTP input for `POST /api/content/approvals/{id}` so only string `action` values
/// are accepted (rejecting Serde's externally tagged enum object form `{"action":{"always":null}}`)
/// and unsupported strings preserve the original error message.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApprovalDecisionInput {
    action: String,
    #[serde(default)]
    expected_ids: Option<Vec<ApprovalUuid>>,
}

fn parse_approval_decision(
    raw: RawApprovalDecisionInput,
) -> Result<ApprovalDecisionRequest, ApiErr> {
    let action = ApprovalAction::parse_exact(&raw.action).ok_or_else(|| {
        bad_request("This request is unavailable or the decision is not allowed.")
    })?;
    Ok(ApprovalDecisionRequest {
        action,
        expected_ids: raw.expected_ids,
    })
}

async fn decide_approval(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<RawApprovalDecisionInput>, JsonRejection>,
) -> ApiResult {
    let id: ApprovalUuid = parse_uuid(&raw_id, "approval")?;
    let decision = parse_approval_decision(parse_json(payload)?)?;
    let tx = state.write_tx(session.user_id, "Review secret access".to_string());
    enum DecisionTarget {
        Revoke(RevokeScope),
        Single(SingleApprovalAction),
    }

    let target = match decision.action {
        ApprovalAction::RevokeAgent => DecisionTarget::Revoke(RevokeScope::Agent),
        ApprovalAction::RevokeConnection => DecisionTarget::Revoke(RevokeScope::Connection),
        ApprovalAction::RevokeField => DecisionTarget::Revoke(RevokeScope::Field),
        ApprovalAction::Once => DecisionTarget::Single(SingleApprovalAction::Once),
        ApprovalAction::Always => DecisionTarget::Single(SingleApprovalAction::Always),
        ApprovalAction::Deny => DecisionTarget::Single(SingleApprovalAction::Deny),
        ApprovalAction::Revoke => DecisionTarget::Single(SingleApprovalAction::Revoke),
    };
    match target {
        DecisionTarget::Revoke(scope) => {
            let ids = decision
                .expected_ids
                .ok_or_else(|| bad_request("Missing approval IDs."))?;
            approvals::revoke_approvals(&state.pools, &tx, id, scope, ids).await?;
        }
        DecisionTarget::Single(action) => {
            if decision.expected_ids.is_some()
                || !approvals::decide_approval(&state.pools, &tx, id, action).await?
            {
                return Err(bad_request(
                    "This request is unavailable or the decision is not allowed.",
                ));
            }
        }
    }
    Ok(no_cache_json(&OkResponse::OK))
}

#[cfg(test)]
mod tests;
