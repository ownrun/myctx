use std::time::Duration;

pub mod access;
pub mod attachments;
pub mod history;
pub mod list;
pub mod reader;
pub mod relations;
pub mod secret;

pub use list::DocumentsView;
pub use reader::DocumentReaderView;

/// How long a revealed secret stays on the screen.
const SECRET_AUTOHIDE: Duration = Duration::from_secs(60);
