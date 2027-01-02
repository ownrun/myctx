use std::time::Duration;

use myctx_connector_api::{Connection, ConnectorError, ItemRef};
use myctx_email::Headers;
use myctx_types::MailAddress;
use tokio::time::Instant;

use crate::compose::WrittenMail;
use crate::connector::thread::thread_message;
use crate::connector::{MailConnector, folder_of, open, parse_apart, unreadable};
use crate::drafts::{DraftPlace, ReadyMail, SavedDraft, write};

pub struct PreparedDraft {
    /// [`Preview::saved_keys`](myctx_connector_api::Preview::saved_keys) of the mail that it answers.
    pub answered_keys: Vec<String>,
    /// An error says something about that mail. So first check if the caller may read it.
    pub mail: Result<ReadyMail, ConnectorError>,
}

impl MailConnector {
    /// Finds the folder for drafts and reads the mail that `mail` answers. It changes nothing.
    pub async fn prepare_draft(
        &self,
        connection: &Connection<'_>,
        mail: &WrittenMail,
        time: Duration,
    ) -> Result<PreparedDraft, ConnectorError> {
        let deadline = Instant::now() + time;
        let (settings, login) = open(connection)?;
        let answers = mail.answers.as_ref().map(ItemRef::read).transpose()?;
        let place = self
            .transport
            .find_drafts(
                &settings,
                &login,
                answers.as_ref(),
                connection.limits.max_item_bytes,
                deadline,
                &connection.limits.allowed_private_hosts,
            )
            .await?;
        let from = MailAddress::try_new(login.username.as_str()).ok();
        let (id, max_file_bytes) = (connection.id, connection.limits.max_file_bytes);
        let mail = mail.clone();
        parse_apart(move || {
            let DraftPlace { folder, answered } = place;
            let headers = answered
                .as_ref()
                .map(|mail| Headers::parse(&mail.raw_headers));
            let answered_keys = match answered {
                Some(mail) => {
                    thread_message(id, mail, max_file_bytes)?
                        .ok_or_else(unreadable)?
                        .preview
                        .saved_keys
                }
                None => Vec::new(),
            };
            Ok(PreparedDraft {
                answered_keys,
                mail: write(&mail, from, &folder, headers.as_ref()),
            })
        })
        .await
    }

    /// Saves it once, and sends nothing.
    pub async fn save_draft(
        &self,
        connection: &Connection<'_>,
        mail: &ReadyMail,
        time: Duration,
    ) -> SavedDraft {
        let deadline = Instant::now() + time;
        let opened = open(connection).and_then(|opened| Ok((opened, folder_of(&mail.folder)?)));
        let ((settings, login), folder) = match opened {
            Ok(opened) => opened,
            Err(error) => return SavedDraft::Failed(error),
        };
        let hosts = &connection.limits.allowed_private_hosts;
        self.transport
            .save_draft(&settings, &login, &folder, &mail.raw, deadline, hosts)
            .await
    }
}
