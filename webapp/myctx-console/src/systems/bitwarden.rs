use myctx_console_api::connected_accounts::ConnectedAccountView;

use super::System;
use crate::ui::IconName;

pub(super) const SYSTEM: System = System {
    name: "Bitwarden",
    icon: IconName::Key,
    add_title: "Bitwarden or Vaultwarden",
    add_text: "List which logins you have, after a click on your phone",
    delete_hint: "Removes the API key and the list. Your vault stays as it is.",
    subtitle,
    feed: None,
};

fn subtitle(src: &ConnectedAccountView) -> String {
    let paused = if src.enabled { "" } else { " \u{00B7} Paused" };
    format!("{}{paused}", src.username)
}
