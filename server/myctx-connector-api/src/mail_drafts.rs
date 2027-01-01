use std::time::Duration;

use myctx_types::{BoxFuture, MailAddress, MailSubject, RecordText, SyncPart};

use crate::connection::Connection;
use crate::error::ConnectorError;
use crate::items::ItemRef;

pub trait SavesDrafts: Send + Sync {
    /// Finds the folder for drafts and reads the mail that `mail` answers. It changes nothing.
    fn prepare_draft<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        mail: &'a WrittenMail,
        time: Duration,
    ) -> BoxFuture<'a, Result<PreparedDraft, ConnectorError>>;

    /// Saves it once, and sends nothing.
    fn save_draft<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        mail: &'a ReadyMail,
        time: Duration,
    ) -> BoxFuture<'a, SavedDraft>;
}

/// A new mail that somebody wrote.
#[derive(Debug, Clone)]
pub struct WrittenMail {
    /// Empty only for an answer. Then it goes where the other mail says.
    pub to: Vec<MailAddress>,
    pub cc: Vec<MailAddress>,
    /// If it is missing in an answer, it comes from the other mail.
    pub subject: Option<MailSubject>,
    pub text: RecordText,
    pub answers: Option<ItemRef>,
}

pub struct PreparedDraft {
    /// [`Preview::saved_keys`](crate::Preview::saved_keys) of the mail that it answers.
    pub answered_keys: Vec<String>,
    /// An error says something about that mail. So first check if the caller may read it.
    pub mail: Result<ReadyMail, ConnectorError>,
}

/// It has everything that the other system gets.
pub struct ReadyMail {
    pub folder: SyncPart,
    /// Missing if the login is no address.
    pub from: Option<MailAddress>,
    pub to: Vec<MailAddress>,
    pub cc: Vec<MailAddress>,
    pub subject: Option<MailSubject>,
    pub raw: Vec<u8>,
}

#[derive(Debug)]
pub enum SavedDraft {
    Done,
    /// There is no new draft.
    Failed(ConnectorError),
    /// Nobody knows if the server did it.
    Unknown,
}
