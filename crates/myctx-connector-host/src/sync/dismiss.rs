//! Hide listed items that the person does not want to import, or show them again.

use std::collections::HashSet;

use myctx_database::connected_accounts::audit::ConnectedAccountAuditMeta;
use myctx_database::connected_accounts::triage::{set_triage_with_audit, undismiss_triage_key};
use myctx_database::{AuthUser, Caller, ErrorCode};
use myctx_types::{ConnectedAccountItem, ConnectedAccountUuid, ExternalKey};

use crate::error::ConnectedAccountError;
use crate::sync::import_status::{classify_email_status, resolve_email_statuses};
use crate::sync::item::open_items_of_one_account;
use crate::sync::{ConnectedAccountSyncEngine, EmailImportStatus, items_of};

/// A whole page of a list.
const MAX_DISMISSED_ITEMS: usize = 100;
/// Each of them needs a connection to the other system.
const MAX_LOOKED_UP_ITEMS: usize = 10;

impl ConnectedAccountSyncEngine {
    /// Hide items of one connected account, or show them again: all of them or none. Returns the status of each.
    pub async fn set_dismissed(
        &self,
        auth: &AuthUser,
        items: &[ConnectedAccountItem],
        dismiss: bool,
        audit: ConnectedAccountAuditMeta<'_>,
    ) -> Result<Vec<EmailImportStatus>, ConnectedAccountError> {
        let invalid = |text| ConnectedAccountError::invalid(text);
        let (connected_account_id, opened) = open_items_of_one_account(items, MAX_DISMISSED_ITEMS)?;
        // A paused connected account too, if the list knew the import keys.
        let connected_account = self
            .connected_account_of_item(auth, connected_account_id)
            .await?;
        let system = items_of(self.system(connected_account.kind)?)?;
        let mut keys = opened
            .iter()
            .map(|reference| system.key(connected_account_id, reference))
            .collect::<Result<Vec<_>, _>>()?;
        let unknown: HashSet<&ConnectedAccountItem> = keys
            .iter()
            .zip(items)
            .filter_map(|(key, item)| key.is_none().then_some(item))
            .collect();
        if unknown.len() > MAX_LOOKED_UP_ITEMS {
            return Err(invalid(format!(
                "{} of these mails have no Message-ID, so the server has to open each of them. One call takes at most {MAX_LOOKED_UP_ITEMS} of those.",
                unknown.len()
            )));
        }
        for item in unknown {
            let found = self.preview_item(auth, item, 0).await?.preview.key;
            keys.iter_mut()
                .zip(items)
                .filter(|(_, asked)| *asked == item)
                .for_each(|(key, _)| *key = Some(found.clone()));
        }
        let keys: Vec<ExternalKey> = keys.into_iter().flatten().collect();
        set_triage_with_audit(
            &self.pools,
            auth,
            connected_account_id,
            &keys,
            dismiss,
            audit,
        )
        .await?;
        let lookup: Vec<String> = keys.iter().map(|key| key.as_str().to_owned()).collect();
        let statuses = resolve_email_statuses(self, auth, &lookup).await?;
        Ok(keys
            .iter()
            .map(|key| {
                classify_email_status(Some(key.as_str()), &statuses.existing, &statuses.dismissed).0
            })
            .collect())
    }

    /// What is saved now needs no place in the list of hidden items.
    pub(super) async fn clear_dismissed_triage_keys(
        &self,
        caller: &Caller,
        connected_account_id: ConnectedAccountUuid,
        keys: &[ExternalKey],
        label: &str,
    ) {
        for key in keys {
            if let Err(err) =
                undismiss_triage_key(&self.pools, caller, connected_account_id, key).await
            {
                // Finding a conversation that is already saved does not need Edit. Clearing its marks
                // does, and the same refusal applies to every mail of the conversation.
                if err.code() == ErrorCode::WriteAccessDenied {
                    return;
                }
                tracing::warn!(
                    connected_account_id = %connected_account_id,
                    owner_user_id = %caller.user_id(),
                    error = %err,
                    "failed auto-clearing dismissed triage row after {label} import"
                );
            }
        }
    }
}
