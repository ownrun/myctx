//! What does every connector have to offer?
//!
//! Never knows: Any single system.
//!
//! A [`Connector`] knows one kind of system, such as mailboxes. For each call it gets a [`Connection`]: the settings
//! and the login of one connected account. What only some systems can do is a trait of its own, such as [`Items`],
//! [`Threads`], [`FindsNew`] or [`Passwords`], and the connector says which of them it has. Only [`Moves`] and
//! [`SavesDrafts`] change something in the other system.
//!
//! A connector never gets a text that we saved, and it saves nothing in myctx itself. An item becomes a document
//! through the [`Draft`] that it returns. Nothing of a password manager becomes one.

mod connection;
mod connector;
mod draft;
mod error;
mod items;
mod login;
mod mail_drafts;
mod moves;
mod news;
mod passwords;
mod settings;
mod thread;

pub use connection::{Connection, Limits};
pub use connector::{Connector, Tested, Wording};
pub use draft::{Content, Draft, DraftFile, DraftMessage};
pub use error::{ConnectorError, Failure, Reason};
pub use items::{
    Asked, Conversation, DocumentDetails, FileInfo, ItemRef, Items, ListedItem, Member, Page,
    Preview, Query, Wish,
};
pub use login::{Login, Usernames};
pub use mail_drafts::{PreparedDraft, ReadyMail, SavedDraft, SavesDrafts, WrittenMail};
pub use moves::{MailToFind, MailToMove, Moved, Moves, PlannedMove};
pub use news::{FIND_NEW_TIMEOUT, FindsNew, Found, NewItem, News};
pub use passwords::{
    Answer, Approval, PasswordItem, PasswordItemKind, PasswordList, Passwords, Revealed,
    RevealedSecret, SecretInfo, SignIn, Started, WantedSecret,
};
pub use settings::{MAX_TAGS, Settings};
pub use thread::{Thread, ThreadMessage, Threads};
