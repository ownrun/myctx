//! What does every plugin have to offer?
//!
//! Never knows: Any single system.
//!
//! A [`Plugin`] knows one other system, such as mailboxes. It gets the settings and the login of one connection and
//! answers with lists, previews and [`Draft`]s. It never gets a text that we saved, and it saves nothing itself.

mod draft;
mod error;
mod items;
mod login;
mod plugin;
mod settings;

pub use draft::{Content, Draft, DraftFile, DraftMessage, Found, NewItem, News};
pub use error::{Failure, PluginError, Reason};
pub use items::{
    Conversation, DocumentDetails, FileInfo, ItemRef, ListedItem, Member, Page, Preview, Query,
};
pub use login::Login;
pub use plugin::{
    Accounts, Asked, Connection, FIND_NEW_TIMEOUT, FindsNew, Limits, Named, Plugin, Tested, Wish,
    Wording,
};
pub use settings::Settings;

/// Tags that the settings of one connection can add to a document.
pub const MAX_TAGS: usize = 20;
