//! How the console shows each system that a person can connect. Pages ask here, so that only this folder and the form of
//! a system know it.

mod bitwarden;
mod mail;
mod paperless;

use myctx_console_api::connected_accounts::{
    ConnectedAccountView, ConnectorKindWire, EmailFeedHitView, SyncModeWire,
};
use myctx_types::AccountAccess;

pub use self::mail::{is_email_chain, sender_name};
use crate::ui::IconName;

pub struct System {
    pub name: &'static str,
    pub icon: IconName,
    /// Where a person chooses what to connect.
    pub add_title: &'static str,
    pub add_text: &'static str,
    pub delete_hint: &'static str,
    /// The line below the name of a connection.
    pub subtitle: fn(&ConnectedAccountView) -> String,
    /// A password manager has nothing for the feed.
    feed: Option<Feed>,
}

/// How the items of a system look in the feed.
pub struct Feed {
    pub item: &'static str,
    sender: fn(&EmailFeedHitView) -> String,
    /// If each item is one file of this kind.
    pub file: Option<&'static str>,
    /// Whether an import saves the files, if the person did not choose. `None` leaves it to the settings.
    pub saves_files: Option<bool>,
    can_import_by_itself: bool,
}

/// What a person chooses for assistants.
pub const fn access_label(access: AccountAccess) -> &'static str {
    match access {
        AccountAccess::Allow => "Allow",
        AccountAccess::Ask => "Ask",
        AccountAccess::Deny => "Deny",
    }
}

pub fn system(kind: ConnectorKindWire) -> &'static System {
    match kind {
        ConnectorKindWire::Imap => &mail::SYSTEM,
        ConnectorKindWire::Paperless => &paperless::SYSTEM,
        ConnectorKindWire::Bitwarden => &bitwarden::SYSTEM,
    }
}

pub fn feed_of(kind: ConnectorKindWire) -> Option<&'static Feed> {
    system(kind).feed.as_ref()
}

/// Who an item is from, as the feed shows it.
pub fn feed_sender(hit: &EmailFeedHitView) -> String {
    feed_of(hit.kind).map_or_else(|| sender_name(&hit.from), |feed| (feed.sender)(hit))
}

/// Whether new items become documents by themselves. `None` if the system cannot do that.
pub fn imports_by_itself(connected_account: &ConnectedAccountView) -> Option<bool> {
    feed_of(connected_account.kind())
        .filter(|feed| feed.can_import_by_itself)
        .map(|_| connected_account.sync_mode() == SyncModeWire::Auto)
}

/// Somebody who has only mailboxes reads of mailboxes, and everybody else of connected accounts.
pub fn only_mail(connected_accounts: &[ConnectedAccountView]) -> bool {
    connected_accounts
        .iter()
        .all(|connected_account| connected_account.kind() == ConnectorKindWire::Imap)
}

/// The icon for all connected accounts together.
pub fn feed_icon(connected_accounts: &[ConnectedAccountView]) -> IconName {
    if only_mail(connected_accounts) {
        mail::SYSTEM.icon
    } else {
        IconName::Layers
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_system_describes_itself() {
        ConnectorKindWire::VARIANTS.iter().for_each(|kind| {
            let it = system(*kind);
            let texts = [it.name, it.add_title, it.add_text, it.delete_hint];
            assert!(texts.iter().all(|text| !text.is_empty()), "{kind}");
            let same_name = ConnectorKindWire::VARIANTS
                .iter()
                .filter(|other| system(**other).name == it.name);
            assert_eq!(same_name.count(), 1, "{kind}");
        });
        assert!(feed_of(ConnectorKindWire::Bitwarden).is_none());
    }
}
