//! What does this email say?
//!
//! Never knows: The network, the database, where a message comes from or what becomes of it.
//!
//! [`Email`] reads a whole message, and [`Headers`] also only its headers, as a list of mails has them. Both turn bytes
//! into plain values, so reading a strange email cannot load anything.
//!
//! Strangers write emails, so nothing here is checked: anybody can write any sender, and the type and name of an
//! attachment can be wrong. A subject or name can have characters that nobody sees, so use [`visible`] before somebody
//! reads it. An [`Address`] does that itself when it is written, and so does [`Email::text`]. The caller decides which attachments it takes, and how large
//! they may be.

mod headers;
mod html;
mod message;
mod seen;
mod style;
mod visible;

pub use headers::{Address, Headers, MessageId, MessageIdError};
pub use html::clean_single_line;
pub use message::{Attachment, Email};
pub use visible::visible;
