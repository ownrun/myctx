pub(super) mod access;
pub(super) mod errors;
mod files;
mod items;
mod mail;
mod manage;
mod paperless;
pub(super) mod search;
mod setup;

pub(crate) use crate::tools::connected_accounts::files::{
    manage_connected_file, save_connected_file,
};
pub(crate) use crate::tools::connected_accounts::items::{
    get_connected_item, import_connected_items,
};
pub(crate) use crate::tools::connected_accounts::mail::{manage_mail, save_mail_draft};
pub(crate) use crate::tools::connected_accounts::manage::manage_connected_account;
