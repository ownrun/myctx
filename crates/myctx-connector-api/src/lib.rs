//! What does every connector have to offer?
//!
//! Never knows: Any single system.
//!
//! A [`Connector`] knows one kind of system, such as mailboxes. For each call it gets a [`Connection`]: the settings
//! and the login of one connected account. What only some systems can do is a trait of its own: [`Items`],
//! [`FileChanges`] or [`Passwords`]. What only a mailbox can do is not here but in `myctx-connector-imap`, such as to find new mails for a
//! sync.
//!
//! For an upload the connector gets just one text or file. It saves nothing in myctx itself. An item becomes a document
//! through the [`Draft`] that it returns. Nothing of a password manager becomes one.

mod connection;
mod connector;
mod draft;
mod error;
mod files;
mod items;
mod login;
mod passwords;
mod settings;

pub use connection::{Connection, Limits};
pub use connector::{Connector, Tested, Wording};
pub use draft::{Content, Draft, DraftFile, DraftMessage};
pub use error::{ConnectorError, Failure, Reason};
pub use files::{FileChanges, FileSnapshot, TrashCheck, Upload};
pub use items::{
    Asked, Conversation, DocumentDetails, FileInfo, ItemRef, Items, ListedItem, Member, Page,
    Preview, Query, Wish,
};
pub use login::Login;
pub use passwords::{
    Answer, Approval, PasswordItem, PasswordItemKind, PasswordList, Passwords, Revealed,
    RevealedSecret, SecretInfo, SignIn, Started, WantedSecret,
};
pub use settings::{MAX_TAGS, Settings};
