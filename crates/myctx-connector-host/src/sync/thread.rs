//! Shows a whole conversation before anybody imports it.

use std::time::Duration;

use myctx_connector_api::Preview;
use myctx_database::AuthUser;
use myctx_types::{
    ConnectedAccountItem, ConnectedAccountName, ConnectedAccountUuid, ConnectorKind,
    EmailImportStatus,
};

use crate::error::ConnectedAccountError;
use crate::sync::ConnectedAccountSyncEngine;
use crate::sync::import_status::{classify_email_status, resolve_email_statuses};
use crate::sync::item::{name_item, open_item};
use crate::sync::preview::truncate_preview_body;

/// A conversation with its texts, before anybody imports it.
#[derive(Debug, Clone)]
pub struct ThreadOutcome {
    pub connected_account_id: ConnectedAccountUuid,
    pub connected_account_name: ConnectedAccountName,
    pub kind: ConnectorKind,
    /// Oldest first.
    pub messages: Vec<ThreadMail>,
    /// False if a text is missing, or a mail of the searched folders can be missing.
    pub complete: bool,
}

#[derive(Debug, Clone)]
pub struct ThreadMail {
    pub item: ConnectedAccountItem,
    /// Only the newest mails have their text and files.
    pub has_text: bool,
    pub preview: Preview,
    /// Whether the text of `preview` is only the start.
    pub truncated: bool,
    pub import_status: EmailImportStatus,
}

impl ConnectedAccountSyncEngine {
    /// The conversation of a mail. `max_chars` is for all texts together, and `time` for the mailbox.
    ///
    /// It returns nothing if one of the mails needs an approval, or if its record is in the trash.
    pub async fn read_thread(
        &self,
        auth: &AuthUser,
        item: &ConnectedAccountItem,
        max_chars: usize,
        time: Duration,
    ) -> Result<ThreadOutcome, ConnectedAccountError> {
        let (connected_account_id, item) = open_item(item)?;
        let (connected_account, _, login) = self
            .open_connected_account(auth, connected_account_id)
            .await?;
        let mut thread = self
            .connections
            .systems
            .mail(connected_account.kind)
            .ok_or_else(|| ConnectedAccountError::invalid("Only a mail has a `thread`."))?
            .thread(&self.connection(&connected_account, &login), &item, time)
            .await?;

        let saved_keys = thread
            .messages
            .iter_mut()
            .flat_map(|one| std::mem::take(&mut one.preview.saved_keys))
            .collect();
        self.require_original(auth, connected_account_id, saved_keys, false)
            .await?;
        let keys: Vec<_> = thread
            .messages
            .iter()
            .map(|one| one.preview.key.as_str().to_owned())
            .collect();
        let statuses = resolve_email_statuses(self, auth, &keys).await?;

        let lengths: Vec<_> = thread
            .messages
            .iter()
            .map(|one| one.preview.text.trim().chars().count())
            .collect();
        let messages = thread
            .messages
            .into_iter()
            .zip(shares(&lengths, max_chars))
            .map(|(mut one, share)| {
                let key = Some(one.preview.key.as_str());
                let (import_status, _, _) =
                    classify_email_status(key, &statuses.existing, &statuses.dismissed);
                let (text, _, truncated) = truncate_preview_body(&one.preview.text, share);
                one.preview.text = text;
                Ok(ThreadMail {
                    item: name_item(connected_account.id, &one.item)?,
                    has_text: one.has_text,
                    preview: one.preview,
                    truncated,
                    import_status,
                })
            })
            .collect::<Result<_, ConnectedAccountError>>()?;
        Ok(ThreadOutcome {
            connected_account_id: connected_account.id,
            connected_account_name: connected_account.name,
            kind: connected_account.kind,
            messages,
            complete: thread.complete,
        })
    }
}

/// How much of each text fits. Short ones stay whole, and the others share the rest.
fn shares(lengths: &[usize], max: usize) -> Vec<usize> {
    let mut shortest_first: Vec<_> = (0..lengths.len()).collect();
    shortest_first.sort_by_key(|&index| lengths[index]);
    let mut shares = vec![0; lengths.len()];
    let mut left = max;
    (1..=lengths.len())
        .rev()
        .zip(shortest_first)
        .for_each(|(waiting, index)| {
            shares[index] = lengths[index].min(left / waiting);
            left -= shares[index];
        });
    shares
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::all_fit(&[10, 20], 30, &[10, 20])]
    #[case::one_too_many(&[10, 21], 30, &[10, 20])]
    #[case::a_long_one_costs_the_short_ones_nothing(&[500, 10, 20], 100, &[70, 10, 20])]
    #[case::long_ones_share(&[500, 10, 500], 100, &[45, 10, 45])]
    #[case::more_mails_than_characters(&[5, 5, 5], 2, &[0, 1, 1])]
    #[case::no_mail(&[], 100, &[])]
    fn texts_share_the_space(
        #[case] lengths: &[usize],
        #[case] max: usize,
        #[case] expected: &[usize],
    ) {
        assert_eq!(shares(lengths, max), expected);
    }
}
