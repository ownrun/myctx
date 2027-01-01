//! What does every connector have to offer?
//!
//! Never knows: Any single system.
//!
//! A [`ConnectedAccount`] knows one other system, such as mailboxes. It gets the settings and the login of one connection and
//! answers with lists, previews and [`Draft`]s. With [`Moves`] it also moves mails there, and with [`SavesDrafts`] it saves
//! drafts of new mails there. It never gets a text that we saved, and it saves nothing in myctx itself. A
//! password manager has [`Passwords`] instead, and nothing of it becomes a document.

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
