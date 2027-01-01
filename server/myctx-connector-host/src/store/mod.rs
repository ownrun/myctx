//! The queries of connected accounts. Nothing here reads settings or logins, which only connectors can.

mod crud;
mod import_stats;
mod logins;
#[cfg(test)]
mod tests;
mod types;

pub use crud::{
    create_connected_account, delete_connected_account_with_audit, get_user_connected_account,
    list_user_connected_accounts, parse_connected_account_row,
    toggle_connected_account_enabled_with_audit, update_connected_account,
};
pub use import_stats::{
    ConnectedAccountImportStats, ConnectedAccountImportedEmailSummary, import_stats,
};
pub use logins::LoginBinding;
pub use types::{
    AccountFields, ChangedConnectedAccount, CheckedSettings, ConnectedAccountRecord, DecidedLogin,
    LockedAccount, NewConnectedAccount, SealedLogin,
};
