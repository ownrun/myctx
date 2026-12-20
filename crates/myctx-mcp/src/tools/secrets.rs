use myctx_core::error::{AppError, McpErrorCode};
use myctx_core::types::{ApprovedDownload, AuthUser};
use myctx_core::validated::AuthScope;
use myctx_store::secrets::{ApprovedSecret, SecretReply, SecretTarget, request_target};
use rmcp::model::CallToolResult;
use serde_json::json;

use super::{ToolDeps, json_success, require_scopes, rw_ctx};
use crate::schema::secrets::GetSecretInput;
use crate::schema::{parse_opt_uuid, parse_uuid, validate_opt_reason};

pub async fn get_secret(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetSecretInput,
) -> Result<CallToolResult, AppError> {
    if !deps.config.server.allow_secrets {
        return Err(AppError::tool(
            McpErrorCode::VaultAccessDenied,
            "Vault secret tools are disabled on this server.",
        ));
    }
    if !auth.scopes.can_request_secrets() {
        require_scopes(auth, &[AuthScope::ContextRead])?;
    }
    let document = parse_uuid(&input.id, "id")?;
    let request = parse_opt_uuid(input.request_id.as_deref(), "request_id")?;
    let target = input.target()?;
    let reason = validate_opt_reason(input.reason.as_deref())?;
    let mut ctx = rw_ctx(
        deps,
        auth,
        if reason.is_empty() {
            "mcp get_secret".into()
        } else {
            reason
        },
    );
    let client = auth.secret_client.clone().ok_or_else(|| {
        AppError::ServiceUnavailable(
            "Secret approvals are temporarily unavailable. Please retry.".into(),
        )
    })?;
    ctx.secret_client = Some(client.clone());
    let reply = request_target(&deps.pools, &ctx, document, &target, request).await?;
    let base = deps.config.server.public_base_url_trimmed();
    let result = match reply {
        SecretReply::Denied => json!({"status":"denied"}),
        SecretReply::RateLimited => json!({"status":"rate_limited"}),
        SecretReply::Pending {
            request_id,
            review_id,
            expires_at,
        } => json!({
            "status":"pending", "request_id":request_id, "expires_at":expires_at,
            "approval_url":format!("{base}/?tab=secrets#approval-{review_id}")
        }),
        SecretReply::Approved(approved) => match (target, approved) {
            (SecretTarget::Field(expected), ApprovedSecret::Field { key, value })
                if expected.as_str() == key =>
            {
                json!({"status":"approved","key":key,"value":value})
            }
            (SecretTarget::File(file_id), ApprovedSecret::File { grant_id }) => {
                let (token, expires) = deps.caps.mint_download(
                    file_id,
                    auth.user_id,
                    auth.db_role.clone(),
                    auth.actor.clone(),
                    auth.scopes.clone(),
                    Some(ApprovedDownload {
                        grant: grant_id,
                        client,
                    }),
                )?;
                json!({
                    "status":"approved", "file_id":file_id, "method":"POST",
                    "download_url":format!("{base}/f/{token}/secret"), "download_expires_at":expires
                })
            }
            _ => {
                return Err(AppError::Internal(anyhow::anyhow!(
                    "Mismatched secret approval"
                )));
            }
        },
    };
    json_success(&result)
}
