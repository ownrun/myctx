use myctx_database::connected_accounts::audit::{
    AuditEvent, ConnectedAccountAuditAction, ConnectedAccountAuditActor, insert_audit_event,
};
use myctx_database::connected_accounts::drafts::ConnectedAccountDraft;
use myctx_database::{AuthUser, ErrorCode, ServiceError};
use myctx_types::{ConnectedAccountName, ConnectorKind, SyncMode};
use rmcp::model::CallToolResult;
use serde_json::json;

use crate::schema::connected_accounts::{
    ManageConnectedAccountInput, ManageConnectedAccountSetupLinkOutput, SetupUrl,
};
use crate::schema::parse_opt_uuid;
use crate::tools::connected_accounts::access::with_items;
use crate::tools::connected_accounts::{mail, paperless};
use crate::tools::{ToolDeps, json_success, reject_if};

/// What an assistant enters for a setup link.
pub(super) struct Entered<'a> {
    pub(super) address: Option<&'a str>,
    pub(super) username: Option<&'a str>,
    pub(super) sync_mode: Option<SyncMode>,
}

/// The checked address, in the field that the form of its system shows.
#[derive(Default)]
pub(super) struct CheckedAddress {
    pub(super) host: Option<String>,
    pub(super) base_url: Option<String>,
}

pub(super) async fn manage_connected_account_setup_link(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageConnectedAccountInput,
) -> Result<CallToolResult, ServiceError> {
    if input.items.is_some() {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`items` is only valid for `dismiss` or `undismiss`.",
        ));
    }
    let account_id = parse_opt_uuid(input.account_id.as_deref(), "account_id")?;
    let existing = match account_id {
        Some(id) => Some(with_items(deps, auth, id).await?),
        None => None,
    };

    let explicit_kind = input.kind;
    reject_if(
        explicit_kind.is_some_and(|kind| !deps.connections.has_items(kind)),
        "The person connects a password manager on the page `connected_accounts` of `orient.console_pages`.",
    )?;
    let raw_host_or_url = input
        .host_or_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Guard against indirect prompt injection phishing: edit setup links must NEVER
    // swap an existing connected account's endpoint, and the person must see only their own settings.
    reject_if(
        account_id.is_some() && input.has_settings(),
        "With `account_id`, `setup_link` takes nothing else. The person changes the settings on the page that it opens.",
    )?;

    let looks_like_paperless = raw_host_or_url.is_some_and(paperless::is_address);
    let kind = explicit_kind.or(looks_like_paperless.then_some(ConnectorKind::Paperless));
    let username = input.username.as_deref().map(str::trim);
    let entered = Entered {
        address: raw_host_or_url,
        username: username.filter(|username| !username.is_empty()),
        sync_mode: input.sync_mode,
    };
    let checked = match kind {
        Some(ConnectorKind::Paperless) => paperless::check(&deps.connections, &entered)?,
        None | Some(ConnectorKind::Imap | ConnectorKind::Bitwarden) => {
            mail::check(&deps.connections, &entered)?
        }
    };
    let shown_kind = kind.or(existing.map(|connected_account| connected_account.kind));
    let secret = match shown_kind {
        Some(ConnectorKind::Paperless) => paperless::SECRET,
        None | Some(ConnectorKind::Imap | ConnectorKind::Bitwarden) => mail::SECRET,
    };

    let name = ConnectedAccountName::try_optional(input.name.as_deref())?
        .map(ConnectedAccountName::into_inner);

    let sync_mode = input
        .sync_mode
        .or(account_id.is_none().then_some(SyncMode::Manual));

    let mode = if account_id.is_some() {
        "edit"
    } else {
        "create"
    };
    let audit_host = checked.host.clone();
    let audit_base_url = checked.base_url.clone();

    let draft = ConnectedAccountDraft {
        connected_account_id: account_id,
        kind,
        name,
        base_url: checked.base_url,
        host: checked.host,
        username: entered.username.map(str::to_owned),
        sync_mode,
        enabled: input.enabled,
    };

    let (token, expires_at) = draft.mint(&deps.database, &auth.caller).await?;
    insert_audit_event(
        &deps.database,
        &auth
            .caller
            .with_reason("Create connected account setup link"),
        &AuditEvent {
            owner_user_id: Some(auth.caller.user_id()),
            owner_role: auth.db_role.as_str(),
            connected_account_id: account_id,
            action: ConnectedAccountAuditAction::ConnectedAccountDraftCreated,
            actor: ConnectedAccountAuditActor::McpClient(auth.caller.actor()),
            auth_key_id: auth.caller.credential_id(),
            session_jti: None,
            enc_key_id: None,
            details: json!({
                "mode": mode,
                "kind": shown_kind.map(ConnectorKind::as_str),
                "host": audit_host,
                "base_url": audit_base_url,
            }),
        },
    )
    .await;

    let there = if account_id.is_some() {
        "change the settings".to_owned()
    } else {
        format!("review the pre-filled settings and enter their {secret}")
    };
    let base = &deps.options.public_base_url;
    json_success(&ManageConnectedAccountSetupLinkOutput {
        action: input.action.as_str(),
        url: SetupUrl::new(format!("{base}/?draft={}", token.as_ref().expose()).into()),
        expires_at,
        mode,
        instructions: format!(
            "Share this link with the user. It ends at `expires_at`, is single-use, and is bound to their account. They will sign in with their passkey, then {there} directly in the browser."
        ),
    })
}
