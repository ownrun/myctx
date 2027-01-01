pub(super) mod access;
pub(super) mod errors;
mod items;
mod mail;
mod paperless;
pub(super) mod search;
mod setup;

use myctx_connector_host::accounts::get_user_connected_account;
use myctx_connector_host::sync::TestFailure;
use myctx_connector_host::{ConnectedAccountRecord, ConnectedAccountsHandle, SyncAuditContext};
use myctx_database::connected_accounts::audit::{
    ConnectedAccountAuditActor, ConnectedAccountAuditMeta,
};
use myctx_database::{AuthUser, ErrorCode, ServiceError};
use myctx_types::{AuthScope, ConnectedAccountUuid, SyncMode};
use rmcp::model::CallToolResult;

use crate::schema::connected_accounts::{
    ManageConnectedAccountAction, ManageConnectedAccountInput, ManageConnectedAccountSyncOutput,
    ManageConnectedAccountTestOutput, ManageConnectedAccountTriageOutput,
};
use crate::schema::{parse_opt_uuid, parse_uuid};
use crate::tools::connected_accounts::access::{Closed, WRITE, may_use};
use crate::tools::connected_accounts::errors::service_error;
use crate::tools::connected_accounts::items::parse_items;
pub(crate) use crate::tools::connected_accounts::items::{
    get_connected_item, import_connected_items,
};
pub(crate) use crate::tools::connected_accounts::mail::{manage_mail, save_mail_draft};
use crate::tools::connected_accounts::setup::manage_connected_account_setup_link;
use crate::tools::{ToolDeps, json_success, reject_if, require_field, require_scopes};

fn audit_meta(auth: &AuthUser) -> ConnectedAccountAuditMeta<'_> {
    ConnectedAccountAuditMeta {
        actor: ConnectedAccountAuditActor::McpClient(auth.caller.actor()),
        auth_key_id: auth.caller.credential_id(),
        session_jti: None,
        enc_key_id: None,
    }
}

pub(crate) async fn manage_connected_account(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageConnectedAccountInput,
) -> Result<CallToolResult, ServiceError> {
    let (enabled, closed) = may_use(deps, auth, &WRITE).await?;
    // These two take only `items`, and say so. Another answer would send the assistant to ask for the account.
    let only_items = matches!(
        input.action,
        ManageConnectedAccountAction::Dismiss | ManageConnectedAccountAction::Undismiss
    );
    if !only_items && let Some(id) = parse_opt_uuid(input.account_id.as_deref(), "account_id")? {
        closed.check(id)?;
    }

    match input.action {
        ManageConnectedAccountAction::SetupLink => {
            manage_connected_account_setup_link(deps, auth, input).await
        }
        ManageConnectedAccountAction::Sync => {
            manage_connected_account_sync(deps, enabled, auth, input).await
        }
        ManageConnectedAccountAction::Test => {
            manage_connected_account_test(deps, enabled, auth, input).await
        }
        ManageConnectedAccountAction::Dismiss | ManageConnectedAccountAction::Undismiss => {
            manage_connected_account_triage(enabled, &closed, auth, input).await
        }
    }
}

/// An assistant can find a password manager too, but it only searches its list. Only the person changes one.
async fn with_items(
    deps: &ToolDeps,
    auth: &AuthUser,
    account_id: ConnectedAccountUuid,
) -> Result<ConnectedAccountRecord, ServiceError> {
    let connected_account = get_user_connected_account(&deps.connections, &auth.caller, account_id)
        .await
        .map_err(service_error)?
        .ok_or_else(|| {
            ServiceError::tool(
                ErrorCode::NotFound,
                "Connected account not found in your account.",
            )
        })?;
    reject_if(
        !deps.connections.has_items(connected_account.kind),
        "This is a password manager. Use `search_passwords`.",
    )?;
    Ok(connected_account)
}

async fn manage_connected_account_sync(
    deps: &ToolDeps,
    enabled: &ConnectedAccountsHandle,
    auth: &AuthUser,
    input: ManageConnectedAccountInput,
) -> Result<CallToolResult, ServiceError> {
    if input.kind.is_some()
        || input.name.is_some()
        || input.host_or_url.is_some()
        || input.username.is_some()
        || input.sync_mode.is_some()
        || input.enabled.is_some()
        || input.items.is_some()
    {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`action: \"sync\"` only accepts `account_id`.",
        ));
    }
    let raw_id = input.account_id.as_deref().ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            "`account_id` is required for `action: \"sync\"`.",
        )
    })?;
    let account_id = parse_uuid(raw_id, "account_id")?;

    let src = with_items(deps, auth, account_id).await?;

    reject_if(
        !enabled.sync.can_sync(src.kind),
        format!(
            "Connected account '{}' never syncs. Use `search`, `get_connected_item`, and `import_connected_items` instead.",
            src.name
        ),
    )?;

    if src.settings.sync_mode == SyncMode::Manual {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!(
                "Connected account '{}' is configured for on-demand (manual) mode and does not bulk-sync. Use `search`, `get_connected_item`, and `import_connected_items` instead. The person can turn on automatic sync on the page `connected_accounts` of `orient.console_pages`.",
                src.name
            ),
        ));
    }

    let files = enabled.sync.sync_adds_files(src.kind, &src.settings);
    if files {
        // All of them, because a new sign-in gets exactly the scopes that the error names.
        let [read, write] = WRITE;
        require_scopes(
            auth,
            &[read, write, AuthScope::VaultRead, AuthScope::VaultWrite],
        )?;
    }
    enabled.sync.check_may_sync(auth, files).await?;
    let outcome = enabled
        .sync
        .sync_connected_account_record_with_audit(
            &src,
            SyncAuditContext {
                actor: ConnectedAccountAuditActor::McpClient(auth.caller.actor()),
                auth_key_id: auth.caller.credential_id(),
                session_jti: None,
            },
        )
        .await
        .map_err(|err| {
            tracing::warn!(
                account_id = %src.id,
                owner_role = %auth.db_role,
                error = %format!("{err:#}"),
                "MCP manage_connected_account(sync) failed"
            );
            ServiceError::tool(
                ErrorCode::InternalError,
                format!(
                    "Sync failed for {:?}. Check /?tab=connected-accounts for error details.",
                    src.name
                ),
            )
        })?;

    json_success(&ManageConnectedAccountSyncOutput {
        action: input.action.as_str(),
        account_id: outcome.connected_account_id,
        account_name: outcome.connected_account_name,
        target_space: outcome.owner_role.into_inner(),
        fetched_messages: outcome.fetched_messages,
        imported_documents: outcome.imported_documents,
        attached_files: outcome.attached_files,
        skipped_filtered: outcome.skipped_filtered,
        skipped_oversized: outcome.skipped_oversized,
    })
}

async fn manage_connected_account_test(
    deps: &ToolDeps,
    enabled: &ConnectedAccountsHandle,
    auth: &AuthUser,
    input: ManageConnectedAccountInput,
) -> Result<CallToolResult, ServiceError> {
    reject_if(
        input.has_settings() || input.items.is_some(),
        "`action: \"test\"` only accepts `account_id`.",
    )?;
    let raw_id = require_field(
        input.account_id,
        "`account_id` is required for `action: \"test\"`.",
    )?;
    let account_id = parse_uuid(&raw_id, "account_id")?;
    with_items(deps, auth, account_id).await?;
    let tested = enabled
        .sync
        .test_connected_account(auth, account_id, audit_meta(auth))
        .await
        // The answer of the other server does not belong in a chat.
        .map_err(|TestFailure { error, short }| {
            tracing::warn!(%account_id, error = %format!("{error:#}"), "testing a connected account failed");
            ServiceError::tool(ErrorCode::ConnectedAccountFailed, short)
        })?;
    json_success(&ManageConnectedAccountTestOutput {
        action: input.action.as_str(),
        account_id,
        folders: tested.folders,
        document_count: tested.document_count,
    })
}

async fn manage_connected_account_triage(
    enabled: &ConnectedAccountsHandle,
    closed: &Closed,
    auth: &AuthUser,
    input: ManageConnectedAccountInput,
) -> Result<CallToolResult, ServiceError> {
    let action = input.action.as_str();
    reject_if(
        input.has_settings() || input.account_id.is_some(),
        format!("`action: \"{action}\"` only accepts `items`."),
    )?;
    let items = require_field(
        input.items,
        format!("`items` is required for `action: \"{action}\"`."),
    )?;
    let items = parse_items(items)?;
    closed.check_items(&items)?;
    let import_statuses = enabled
        .sync
        .set_dismissed(
            auth,
            &items,
            input.action == ManageConnectedAccountAction::Dismiss,
            audit_meta(auth),
        )
        .await
        .map_err(service_error)?;
    json_success(&ManageConnectedAccountTriageOutput {
        action,
        import_statuses,
    })
}
