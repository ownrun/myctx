use std::sync::Arc;

use myctx_plugin_bitwarden::BitwardenPlugin;
use myctx_plugin_host::Plugins;
use myctx_plugin_imap::{LiveImapTransport, MailPlugin};
use myctx_plugin_paperless::{LivePaperlessTransport, PaperlessPlugin};

/// All systems that a person can connect to. No other crate has this list.
pub fn plugins() -> Plugins {
    Plugins::new([
        Arc::new(MailPlugin::new(Arc::new(LiveImapTransport))) as _,
        Arc::new(PaperlessPlugin::new(Arc::new(LivePaperlessTransport))) as _,
        Arc::new(BitwardenPlugin) as _,
    ])
}
