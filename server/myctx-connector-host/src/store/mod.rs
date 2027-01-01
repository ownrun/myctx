mod crud;
mod mail_changes;
mod places;
#[cfg(test)]
mod tests;
mod types;

pub use crud::{
    MAX_ERROR_BACKOFF, compute_error_backoff, create_connected_account_with_limit,
    delete_connected_account_with_audit, get_user_connected_account, list_user_connected_accounts,
    parse_connected_account_row, record_sync_error, record_sync_success,
    toggle_connected_account_enabled_with_audit, update_connected_account_tx,
};
pub(crate) use crud::{SyncTarget, list_connected_accounts_to_sync, username_of};
pub(crate) use mail_changes::{
    ArchivedMail, MailChange, MovedMail, archived_mails, begin_mail_changes, check_mail_change,
    end_mail_changes, mails_to_move_back,
};
pub use mail_changes::{MailOfCall, ShownMail, explain_mail_changes, mails_of_calls};
pub use places::{get_place, save_place};
pub use types::{ConnectedAccountChange, ConnectedAccountRecord, LoginChange};
