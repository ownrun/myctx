use std::time::Duration;

use anyhow::Context as _;
use myctx_net_guard::Host;
use myctx_types::{
    BoxFuture, DocumentTitle, ExternalKey, PluginKind, PluginName, PluginUuid, SyncPart,
};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::{Draft, ItemRef, Login, News, Page, Passwords, PluginError, Preview, Query, Settings};

/// A sync gives up on a plugin that needs longer for one part.
pub const FIND_NEW_TIMEOUT: Duration = Duration::from_secs(180);

/// One system that a person can connect to, such as a mailbox.
pub trait Plugin: Send + Sync {
    fn kind(&self) -> PluginKind;

    fn wording(&self) -> &'static Wording;

    /// Check what a person entered and bring it into the form that is saved.
    fn check_settings(&self, entered: Value) -> Result<Settings, PluginError>;

    /// Read settings that were checked when they were saved.
    fn read_settings(&self, saved: Value) -> Result<Settings, PluginError>;

    /// Check a login that a person entered and bring it into the form that is sealed.
    fn check_login(&self, entered: &Login) -> Result<Login, PluginError>;

    fn test<'a>(
        &'a self,
        connection: &'a Connection<'a>,
    ) -> BoxFuture<'a, Result<Tested, PluginError>>;

    /// Short words for a person that never repeat a login, an address or an answer of the other system.
    fn explain(&self, err: &PluginError) -> &'static str;

    /// If a login names an account.
    fn accounts(&self) -> Option<&dyn Accounts> {
        None
    }

    /// If a person can search and import what is in it.
    fn items(&self) -> Option<&dyn Items> {
        None
    }

    /// If it is a password manager.
    fn passwords(&self) -> Option<&dyn Passwords> {
        None
    }

    /// If a sync can look for new items on its own.
    fn finds_new(&self) -> Option<&dyn FindsNew> {
        None
    }
}

/// Mails, scans or other things that become documents.
pub trait Items: Send + Sync {
    /// The first words of its import keys. The ID of the connection follows after a colon.
    fn key_prefixes(&self) -> &'static [&'static str];

    /// What somebody hears if two imports of the same item met.
    fn imported_twice(&self) -> &'static str;

    /// Whether a list can be limited to a folder, a sender and dates.
    fn can_filter(&self) -> bool {
        false
    }

    fn list<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        query: &'a Query,
    ) -> BoxFuture<'a, Result<Page, PluginError>>;

    fn preview<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        item: &'a ItemRef,
    ) -> BoxFuture<'a, Result<Preview, PluginError>>;

    fn fetch<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        asked: &'a Asked,
        wish: &'a Wish,
    ) -> BoxFuture<'a, Result<Draft<'a>, PluginError>>;

    /// The import key of something that a person wants to hide or see again. `None` if only a preview can say it.
    fn key(&self, plugin: PluginUuid, item: &ItemRef) -> Result<Option<ExternalKey>, PluginError>;
}

pub trait Accounts {
    fn name(&self, login: &Login) -> Result<String, PluginError>;

    /// The same secret for another account.
    fn rename(&self, login: &Login, name: &str) -> Result<Login, PluginError>;
}

pub trait FindsNew: Send + Sync {
    /// Look for items after the saved place. `None` means that this part never synced.
    fn find_new<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        part: &'a SyncPart,
        place: Option<&'a Value>,
    ) -> BoxFuture<'a, Result<News, PluginError>>;
}

/// One connection of a person, for one call.
#[derive(Debug, Clone, Copy)]
pub struct Connection<'a> {
    pub id: PluginUuid,
    pub name: &'a PluginName,
    /// [`Settings::saved`].
    pub settings: &'a Value,
    pub login: &'a Login,
    pub limits: &'a Limits,
}

impl Connection<'_> {
    pub fn settings<T: DeserializeOwned>(&self) -> Result<T, PluginError> {
        Ok(T::deserialize(self.settings).context("the settings are damaged")?)
    }
}

#[derive(Debug, Clone)]
pub struct Limits {
    /// Hosts that may have a private address.
    pub allowed_private_hosts: Vec<Host>,
    pub max_item_bytes: usize,
    pub max_file_bytes: u64,
}

/// What a person wants to import as one document.
#[derive(Debug, Clone)]
pub enum Asked {
    One(ItemRef),
    Conversation(Vec<ItemRef>),
}

/// How a person wants the document of an import.
#[derive(Debug, Clone, Default)]
pub struct Wish {
    /// Instead of the title in the other system.
    pub title: Option<DocumentTitle>,
    /// Besides the tags of the settings.
    pub tags: Vec<String>,
    /// Whether to save files, instead of what the connection does.
    pub files: Option<bool>,
    /// Save only these files, by their place in [`Preview::files`].
    pub only_files: Option<Vec<usize>>,
}

/// What a test of a connection found.
#[derive(Debug, Clone, Default)]
pub struct Tested {
    pub folders: Option<Vec<String>>,
    pub document_count: Option<u64>,
    pub tags: Vec<String>,
    /// What the log of the test shows.
    pub noted: Map<String, Value>,
}

/// Sentences that name the system.
#[derive(Debug)]
pub struct Wording {
    pub paused: &'static str,
    /// A list cannot open the saved login.
    pub login_locked: &'static str,
    /// Somebody wants to keep a saved login that does not open.
    pub login_lost: &'static str,
    /// Somebody wants to keep the login for another server.
    pub login_for_other_server: &'static str,
    /// The field in the log that says whether the login changed.
    pub login_changed_field: &'static str,
}
