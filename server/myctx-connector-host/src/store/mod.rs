mod crud;
mod mail_changes;
#[cfg(test)]
mod tests;
mod types;

pub(crate) use crud::username_of;
pub use crud::{
    create_connected_account_with_limit, delete_connected_account_with_audit,
    get_user_connected_account, list_user_connected_accounts, parse_connected_account_row,
    toggle_connected_account_enabled_with_audit, update_connected_account_tx,
};
pub(crate) use mail_changes::{
    ArchivedMail, MailChange, MovedMail, archived_mails, begin_mail_changes, check_mail_change,
    end_mail_changes, mails_to_move_back,
};
pub use mail_changes::{MailOfCall, ShownMail, explain_mail_changes, mails_of_calls};
pub use types::{ConnectedAccountChange, ConnectedAccountRecord, LoginChange};
