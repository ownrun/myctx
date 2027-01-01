//! What does every connector have to offer?
//!
//! Never knows: Any single system.
//!
//! A [`ConnectedAccount`] knows one other system, such as mailboxes. It gets the settings and the login of one connection and
//! answers with lists, previews and [`Draft`]s. With [`Moves`] it also moves mails there, and with [`SavesDrafts`] it saves
//! drafts of new mails there. It never gets a text that we saved, and it saves nothing in myctx itself. A
//! password manager has [`Passwords`] instead, and nothing of it becomes a document.

mod connector;
mod draft;
mod error;
mod items;
mod login;
mod passwords;
mod settings;

pub use connector::{
    Asked, Connection, Connector, FIND_NEW_TIMEOUT, FindsNew, Items, Limits, Moves, SavesDrafts,
    Tested, Threads, Usernames, Wish, Wording,
};
pub use draft::{Content, Draft, DraftFile, DraftMessage, Found, NewItem, News};
pub use error::{ConnectorError, Failure, Reason};
pub use items::{
    Conversation, DocumentDetails, FileInfo, ItemRef, ListedItem, MailToFind, MailToMove, Member,
    Moved, Page, PlannedMove, PreparedDraft, Preview, Query, ReadyMail, SavedDraft, Thread,
    ThreadMessage, WrittenMail,
};
pub use login::Login;
pub use passwords::{
    Answer, Approval, PasswordItem, PasswordItemKind, PasswordList, Passwords, Revealed,
    RevealedSecret, SecretInfo, SignIn, Started, WantedSecret,
};
pub use settings::Settings;

/// Tags that the settings of one connection can add to a document.
pub const MAX_TAGS: usize = 20;
