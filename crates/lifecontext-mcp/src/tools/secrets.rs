use lifecontext_core::error::{AppError, McpErrorCode};
use lifecontext_core::types::AuthUser;
use lifecontext_core::validated::AuthScope;
use lifecontext_store::secrets::{self as secrets_domain, SecretLookup, UpsertSecretParams};
use rmcp::model::CallToolResult;

use super::{ToolDeps, json_success, require_scopes, rw_ctx};
use crate::schema::{
    GetSecretInput, GetSecretOutput, MAX_SECRET_BYTES, SetSecretInput, SetSecretOutput,
    normalize_space, parse_opt_uuid, parse_uuid, validate_external_key, validate_opt_reason,
    validate_reason,
};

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

    let parsed_id = parse_opt_uuid(input.id.as_deref(), "id")?;
    let lookup = match (
        parsed_id,
        input.space.as_deref(),
        input.external_key.as_deref(),
    ) {
        (Some(id), None, None) => SecretLookup::ById(id),
        (None, Some(sp), Some(ext)) => {
            require_scopes(auth, &[AuthScope::ContextRead, AuthScope::VaultRead])?;
            SecretLookup::ByExternalKey {
                space: normalize_space(sp)?,
                external_key: validate_external_key(ext)?,
            }
        }
        _ => {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "Provide either `id`, or both `space` and `external_key`.",
            ));
        }
    };

    let requested_version = input.version;
    if let Some(ver) = requested_version
        && ver < 1
    {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`version` must be >= 1.",
        ));
    }
    let raw_reason = validate_opt_reason(input.reason.as_deref())?;
    let reason = if raw_reason.is_empty() {
        "mcp get_secret".to_string()
    } else {
        raw_reason
    };

    let ctx = rw_ctx(deps, auth, reason);

    let revealed =
        secrets_domain::reveal_secret(&deps.pools, &ctx, lookup, requested_version, true).await?;

    json_success(&GetSecretOutput {
        item_id: revealed.item_id,
        space: revealed.space,
        title: revealed.title,
        ends_on: revealed.ends_on,
        version: revealed.version,
        latest_version: revealed.latest_version,
        versions_available: revealed.versions_available,
        is_historical: revealed.is_historical,
        secret: revealed.data,
        updated_at: revealed.updated_at,
        updated_by: revealed.updated_by,
        actor_app: revealed.actor_app,
        change_reason: revealed.change_reason,
        changed_fields: revealed.changed_fields,
    })
}

pub async fn set_secret(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SetSecretInput,
) -> Result<CallToolResult, AppError> {
    if !deps.config.server.allow_secrets {
        return Err(AppError::tool(
            McpErrorCode::VaultAccessDenied,
            "Vault secret tools are disabled on this server.",
        ));
    }
    require_scopes(auth, &[AuthScope::VaultRead, AuthScope::VaultWrite])?;

    let item_id = parse_uuid(&input.id, "id")?;
    let expected_version = input.expected_version;
    if let Some(ver) = expected_version
        && ver < 1
    {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`expected_version` must be >= 1.",
        ));
    }
    let reason = validate_reason(&input.reason)?;
    if input.secret.is_empty() {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`secret` must be a non-empty JSON object.",
        ));
    }
    if input.secret.keys().any(|k| k.trim().is_empty()) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`secret` keys must be non-empty strings.",
        ));
    }

    let secret_value = serde_json::Value::Object(input.secret);
    let serialized_len = serde_json::to_vec(&secret_value)
        .map_err(|e| AppError::Internal(e.into()))?
        .len();
    if serialized_len > MAX_SECRET_BYTES {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("`secret` exceeds maximum serialized size of {MAX_SECRET_BYTES} bytes."),
        ));
    }
    let merge = input.merge.unwrap_or(true);

    let ctx = rw_ctx(deps, auth, reason);

    let saved = secrets_domain::upsert_secret(
        &deps.pools,
        &ctx,
        UpsertSecretParams {
            item_id,
            secret_value,
            merge,
            expected_version,
        },
    )
    .await?;

    json_success(&SetSecretOutput {
        item_id: saved.item_id,
        version: saved.version,
        outcome: saved.outcome,
        changed: saved.changed,
        keys: saved.keys,
        merge: saved.merge,
        updated_at: saved.updated_at,
        updated_by: saved.updated_by,
    })
}
