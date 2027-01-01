use myctx_types::{BoxFuture, ConnectorKind};
use serde_json::{Map, Value};

use crate::connection::Connection;
use crate::error::ConnectorError;
use crate::items::Items;
use crate::login::Login;
use crate::mail_drafts::SavesDrafts;
use crate::moves::Moves;
use crate::news::FindsNew;
use crate::passwords::Passwords;
use crate::settings::Settings;
use crate::thread::Threads;

/// One system that a person can connect to, such as a mailbox.
///
/// It is `Send` and `Sync` because requests and the sync share it on several threads. The traits that it gives out are only
/// borrowed from it, so `Sync` is enough for them.
pub trait Connector: Send + Sync {
    fn kind(&self) -> ConnectorKind;

    fn wording(&self) -> &'static Wording;

    /// Check what a person entered and bring it into the form that is saved.
    fn check_settings(&self, entered: Value) -> Result<Settings, ConnectorError>;

    /// Read settings that were checked when they were saved.
    fn read_settings(&self, saved: Value) -> Result<Settings, ConnectorError>;

    /// Check a login that a person entered and bring it into the form that is sealed.
    fn check_login(&self, entered: &Login) -> Result<Login, ConnectorError>;

    fn test<'a>(
        &'a self,
        connection: &'a Connection<'a>,
    ) -> BoxFuture<'a, Result<Tested, ConnectorError>>;

    /// Short words for a person that never repeat a login, an address or an answer of the other system.
    fn explain(&self, err: &ConnectorError) -> &'static str;

    /// Whether a login has a username. This is known without a login.
    fn has_username(&self) -> bool {
        false
    }

    /// The username in this login, if it has one.
    fn username(&self, _login: &Login) -> Result<Option<String>, ConnectorError> {
        Ok(None)
    }

    /// The same secret for another username. A login without a username stays as it is.
    fn rename(&self, login: &Login, _username: &str) -> Result<Login, ConnectorError> {
        Ok(login.clone())
    }

    /// If a person can search and import what is in it.
    fn items(&self) -> Option<&dyn Items> {
        None
    }

    /// If it is a password manager.
    fn passwords(&self) -> Option<&dyn Passwords> {
        None
    }

    /// If its items can belong to a conversation that somebody can read as a whole.
    fn threads(&self) -> Option<&dyn Threads> {
        None
    }

    /// If myctx can move its mails to an archive.
    fn moves(&self) -> Option<&dyn Moves> {
        None
    }

    /// If myctx can save a new mail there without sending it.
    fn saves_drafts(&self) -> Option<&dyn SavesDrafts> {
        None
    }

    /// If a sync can look for new items on its own.
    fn finds_new(&self) -> Option<&dyn FindsNew> {
        None
    }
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

/// Words of this system, for people and for the log.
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
