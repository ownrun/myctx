use myctx_connector_host::accounts::get_user_connected_account;
use myctx_connector_host::sync::account_of_item;
use myctx_connector_host::{ConnectedAccountRecord, ConnectedAccountsHandle};
use myctx_database::connected_accounts::assistants::{MyAccount, SeesNoAccounts, my_accounts};
use myctx_database::{AuthUser, ErrorCode, ServiceError};
use myctx_types::{
    AccountAccess, AuditReason, AuthScope, ConnectedAccountItem, ConnectedAccountUuid,
    ConnectorKind,
};
use serde_json::json;

use crate::schema::connected_accounts::NotSearched;
use crate::tools::connected_accounts::errors::service_error;
use crate::tools::{ToolDeps, reject_if, require_scopes};

pub(super) const WRITE: [AuthScope; 2] = [AuthScope::ContextRead, AuthScope::ContextWrite];

pub(crate) fn require_connected_accounts(
    deps: &ToolDeps,
) -> Result<&ConnectedAccountsHandle, ServiceError> {
    deps.connected_accounts.as_ref().ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            "Connected accounts are not enabled on this server.",
        )
    })
}

/// All accounts of the person, with what this assistant may do with each.
pub(crate) async fn visible_accounts(
    deps: &ToolDeps,
    auth: &AuthUser,
    scopes: &[AuthScope],
) -> Result<Vec<MyAccount>, ServiceError> {
    require_connected_accounts(deps)?;
    // First why it sees none, because another sign-in does not help against that.
    let accounts = my_accounts(&deps.database, &auth.caller)
        .await?
        .map_err(|why| {
            let message = match why {
                SeesNoAccounts::Selected => {
                    "The person lets you use only some records and circles, so you cannot see or use connected accounts. Signing in again does not help."
                }
                SeesNoAccounts::Unidentified => {
                    "This server cannot identify your app, so it cannot see or use connected accounts."
                }
            };
            ServiceError::tool(ErrorCode::WriteAccessDenied, message)
        })?;
    require_scopes(auth, scopes)?;
    Ok(accounts)
}

/// The accounts that a tool may not use.
pub(crate) struct Closed(Vec<MyAccount>);

impl Closed {
    /// PostgreSQL checks it too, but there such an account is only not found.
    pub(crate) fn check(&self, id: ConnectedAccountUuid) -> Result<(), ServiceError> {
        match self.0.iter().find(|account| account.id == id) {
            Some(account) => Err(account_refused(account)),
            None => Ok(()),
        }
    }

    pub(super) fn check_items(&self, items: &[ConnectedAccountItem]) -> Result<(), ServiceError> {
        items
            .iter()
            .try_for_each(|item| self.check(account_of_item(item).map_err(service_error)?))
    }

    /// Those that a search left out, of the kinds that it is about.
    pub(crate) fn not_searched(self, of_kind: impl Fn(ConnectorKind) -> bool) -> Vec<NotSearched> {
        self.0
            .into_iter()
            .filter(|account| of_kind(account.kind))
            .map(|account| NotSearched {
                message: why_not(account.access),
                account_id: account.id,
                account_name: account.name,
                kind: account.kind,
                access: account.access,
            })
            .collect()
    }
}

/// The scopes, and which accounts are closed for this assistant.
pub(crate) async fn may_use<'a>(
    deps: &'a ToolDeps,
    auth: &AuthUser,
    scopes: &[AuthScope],
) -> Result<(&'a ConnectedAccountsHandle, Closed), ServiceError> {
    let mut accounts = visible_accounts(deps, auth, scopes).await?;
    accounts.retain(|account| account.access != AccountAccess::Allow);
    Ok((require_connected_accounts(deps)?, Closed(accounts)))
}

pub(super) fn why_not(access: AccountAccess) -> &'static str {
    match access {
        AccountAccess::Ask => {
            "You may not use this account yet. If you need it, ask the person with `manage_assistant` and its ID as `use_account`."
        }
        AccountAccess::Allow | AccountAccess::Deny => {
            "The person does not let you use this account, and you cannot ask for it."
        }
    }
}

pub(crate) fn account_refused(account: &MyAccount) -> ServiceError {
    ServiceError::tool_with_details(
        ErrorCode::AccountNotAllowed,
        why_not(account.access),
        json!({
            "account_id": account.id,
            "account_name": account.name,
            "access": account.access,
        }),
    )
}

/// The same assistant, with why it does this.
pub(super) fn for_reason(auth: &AuthUser, reason: String) -> Result<AuthUser, ServiceError> {
    let reason = AuditReason::try_new(reason)?;
    Ok(AuthUser {
        caller: auth.caller.with_reason(reason.into_inner()),
        ..auth.clone()
    })
}

/// An assistant can find a password manager too, but it only searches its list. Only the person changes one.
pub(super) async fn with_items(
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
