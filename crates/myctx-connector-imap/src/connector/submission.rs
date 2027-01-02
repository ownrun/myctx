//! Prepare one message for the owner to review. No draft folder, submission login or delivery here.

use std::time::Duration;

use myctx_connector_api::{Connection, ConnectorError, Items as _, Reason};
use myctx_email::Headers;
use myctx_types::{
    ConnectedAccountUuid, ExternalKey, MAX_MAIL_ADDRESSES, MailAddress, MailPreview,
};
use tokio::time::timeout;

use crate::compose::{WrittenMail, compose};
use crate::connector::{MailConnector, open, parse_apart, read};
use crate::email::{Files, Mail, compute_external_key, keys_of_message};
use crate::fetch::FetchedSingleMessage;
use crate::place::ImapMessageFetchRef;

pub struct PreparedSubmission {
    /// Check access to all of these before revealing even an error about the original.
    pub answered_keys: Vec<String>,
    pub mail: Result<OutgoingMail, ConnectorError>,
}

/// The bytes are built together with the preview. Neither can change while the question is open.
/// No Debug because both contain the full text.
pub struct OutgoingMail {
    preview: MailPreview,
    raw: Vec<u8>,
}

impl OutgoingMail {
    /// The host seals both together. It must never show the encoded message in the console.
    pub fn into_parts(self) -> (MailPreview, Vec<u8>) {
        (self.preview, self.raw)
    }

    fn compose(
        mail: WrittenMail,
        from: MailAddress,
        answered: Option<&Headers>,
    ) -> Result<Self, ConnectorError> {
        let composed = compose(&mail, Some(&from), answered)?;
        if composed.to.is_empty() {
            return Err(ConnectorError::Invalid("A new mail needs `to`.".into()));
        }
        if composed.to.len() + mail.cc.len() > MAX_MAIL_ADDRESSES {
            return Err(ConnectorError::Invalid(format!(
                "`to` and `cc` take {MAX_MAIL_ADDRESSES} addresses together."
            )));
        }
        Ok(Self {
            preview: MailPreview {
                from,
                to: composed.to,
                cc: mail.cc,
                subject: composed.subject,
                text: mail.text,
            },
            raw: composed.raw,
        })
    }
}

impl MailConnector {
    /// Only an answer needs to read the original. The sender comes from the owner's outgoing settings.
    pub async fn prepare_submission(
        &self,
        connection: Option<&Connection<'_>>,
        mail: WrittenMail,
        from: MailAddress,
        time: Duration,
    ) -> Result<PreparedSubmission, ConnectorError> {
        let Some(item) = &mail.answers else {
            return parse_apart(move || {
                Ok(PreparedSubmission {
                    answered_keys: Vec::new(),
                    mail: OutgoingMail::compose(mail, from, None),
                })
            })
            .await;
        };
        let connection = connection.ok_or(ConnectorError::NotFound)?;
        let id = connection.id;
        let limits = connection.limits;
        let key = self.key(id, item)?;
        let place: ImapMessageFetchRef = item.read()?;
        let (settings, login) = open(connection)?;
        let fetch = self.transport.fetch_single_message(
            &settings,
            &login,
            &place,
            limits.max_item_bytes,
            &limits.allowed_private_hosts,
        );
        let fetched = timeout(time, fetch).await.map_err(|_elapsed| {
            ConnectorError::unavailable(Reason::TimedOut, "The mailbox did not answer in time.")
        })??;
        if fetched.folder != place.folder
            || fetched.uid != place.uid
            || fetched.uidvalidity != place.uidvalidity
        {
            return Err(ConnectorError::NotFound);
        }
        let max_file_bytes = limits.max_file_bytes;
        parse_apart(move || answer(id, key.as_ref(), fetched, max_file_bytes, mail, from)).await
    }
}

fn answer(
    account: ConnectedAccountUuid,
    key: Option<&ExternalKey>,
    fetched: FetchedSingleMessage,
    max_file_bytes: u64,
    mail: WrittenMail,
    from: MailAddress,
) -> Result<PreparedSubmission, ConnectorError> {
    let email = read(&fetched.raw_rfc822)?;
    let original = Mail::of(&email, &Files::No, max_file_bytes)?;
    let mail = if key.is_some_and(|key| key.as_str() != compute_external_key(account, &original)) {
        Err(ConnectorError::NotFound)
    } else {
        OutgoingMail::compose(mail, from, Some(&email.headers()))
    };
    Ok(PreparedSubmission {
        answered_keys: keys_of_message(account, &original),
        mail,
    })
}

#[cfg(test)]
mod tests;
