use myctx_core::error::{AppError, McpErrorCode};
use myctx_core::types::AuthUser;
use myctx_core::validated::AuthScope;
use rmcp::model::CallToolResult;

use super::{ToolDeps, json_success, reject_if, require_scopes, rw_ctx};
use crate::schema::{GetSecretInput, parse_opt_uuid, parse_uuid, validate_opt_reason};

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
    require_scopes(auth, &[AuthScope::VaultRead])?;
    let item = parse_uuid(&input.id, "id")?;
    let request = parse_opt_uuid(input.request_id.as_deref(), "request_id")?;
    reject_if(
        input.key.trim().is_empty()
            || input.key.chars().count() > myctx_store::secrets::MAX_SECRET_KEY_CHARS
            || input.key.chars().any(char::is_control),
        "Provide one valid top-level key.",
    )?;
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
    ctx.secret_client = Some(auth.secret_client.clone().ok_or_else(|| {
        AppError::ServiceUnavailable(
            "Secret approvals are temporarily unavailable. Please retry.".into(),
        )
    })?);
    let mut result =
        myctx_store::secrets::request_key(&deps.pools, &ctx, item, input.key, request).await?;
    if let Some(review) = result
        .as_object_mut()
        .and_then(|obj| obj.remove("review_id"))
    {
        let id = review
            .as_str()
            .and_then(|id| uuid::Uuid::parse_str(id).ok())
            .ok_or_else(|| AppError::Internal(anyhow::anyhow!("Invalid approval handle")))?;
        result["approval_url"] = format!(
            "{}/?tab=secrets#approval-{id}",
            deps.config.server.public_base_url_trimmed()
        )
        .into();
    }
    json_success(&result)
}
