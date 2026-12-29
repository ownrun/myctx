//! The web API and the tools still name an item by the fields of its system, such as the folder and number of a mail.
//! This is the only place that knows both ways to name one. It goes away when they take an [`ItemRef`].

use std::collections::HashMap;

use myctx_caller::ServiceError;
use myctx_plugin_api::{Asked, ItemRef};
use myctx_types::{
    ImapFolder, ImapMessageFetchRef, ImapUid, ImapUidValidity, MAX_THREAD_IMPORT_MESSAGES,
    PaperlessDocId, PaperlessDocumentRef,
};

use crate::error::service_error;

pub fn mail_item(message: &ImapMessageFetchRef) -> Result<ItemRef, ServiceError> {
    ItemRef::of(message).map_err(service_error)
}

pub fn scan_item(doc_id: PaperlessDocId) -> Result<ItemRef, ServiceError> {
    ItemRef::of(&PaperlessDocumentRef { doc_id }).map_err(service_error)
}

pub fn mail_of(item: &ItemRef) -> Result<ImapMessageFetchRef, ServiceError> {
    item.read().map_err(service_error)
}

pub fn scan_of(item: &ItemRef) -> Result<PaperlessDocId, ServiceError> {
    item.read::<PaperlessDocumentRef>()
        .map(|scan| scan.doc_id)
        .map_err(service_error)
}

/// The fields of one row of a list. An item has those of its own system.
#[derive(Default)]
pub(super) struct ItemFields {
    pub folder: Option<ImapFolder>,
    pub uid: Option<ImapUid>,
    pub uidvalidity: Option<ImapUidValidity>,
    pub doc_id: Option<PaperlessDocId>,
}

impl ItemFields {
    pub fn of(item: &ItemRef) -> Self {
        match (mail_of(item), scan_of(item)) {
            (Ok(mail), _) => Self {
                folder: Some(mail.folder),
                uid: Some(mail.uid),
                uidvalidity: Some(mail.uidvalidity),
                doc_id: None,
            },
            (_, Ok(doc_id)) => Self {
                doc_id: Some(doc_id),
                ..Self::default()
            },
            _ => Self::default(),
        }
    }
}

/// A bounded, nonempty thread in first-seen order, with no duplicate messages.
#[derive(Debug, Clone)]
pub struct ThreadMessages(Vec<ImapMessageFetchRef>);

impl ThreadMessages {
    pub fn from_refs(
        messages: impl IntoIterator<Item = ImapMessageFetchRef>,
    ) -> Result<Self, ServiceError> {
        let messages: Vec<ImapMessageFetchRef> = messages.into_iter().collect();
        if !(1..=MAX_THREAD_IMPORT_MESSAGES).contains(&messages.len()) {
            return Err(ServiceError::BadRequest(format!(
                "Provide between 1 and {MAX_THREAD_IMPORT_MESSAGES} email references."
            )));
        }
        let mut seen = HashMap::with_capacity(messages.len());
        let mut refs = Vec::with_capacity(messages.len());
        messages.into_iter().try_for_each(|message| {
            let key = (message.folder.clone(), message.uid);
            if let Some(previous) = seen.insert(key, message.uidvalidity) {
                if previous != message.uidvalidity {
                    return Err(ServiceError::BadRequest(format!(
                        "Conflicting uidvalidity for folder {:?} UID {}.",
                        message.folder.as_str(),
                        message.uid
                    )));
                }
                return Ok::<_, ServiceError>(());
            }
            refs.push(message);
            Ok::<_, ServiceError>(())
        })?;
        Ok(Self(refs))
    }

    pub fn asked(&self) -> Result<Asked, ServiceError> {
        self.0
            .iter()
            .map(mail_item)
            .collect::<Result<_, _>>()
            .map(Asked::Conversation)
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use myctx_caller::ErrorCode;

    use super::*;

    #[test]
    fn an_item_has_the_fields_of_its_own_system() -> Result<()> {
        let mail = ImapMessageFetchRef::try_new("INBOX", 7, 9001)?;
        let fields = ItemFields::of(&mail_item(&mail)?);
        assert_eq!(fields.uid, Some(mail.uid));
        assert_eq!(fields.doc_id, None);
        let scan = PaperlessDocId::try_new(418)?;
        let fields = ItemFields::of(&scan_item(scan)?);
        assert_eq!(fields.doc_id, Some(scan));
        assert_eq!(fields.folder, None);
        Ok(())
    }

    #[test]
    fn thread_messages_validate_bounds_and_deduplicate() -> Result<()> {
        let Err(empty_err) = ThreadMessages::from_refs([]) else {
            anyhow::bail!("expected invalid input for empty messages");
        };
        assert_eq!(empty_err.code(), ErrorCode::InvalidInput);

        [(" ", 1, 1), ("Inbox", 0, 1), ("Inbox", 1, 0)]
            .into_iter()
            .try_for_each(|(folder, uid, uidvalidity)| {
                let Err(error) = ImapMessageFetchRef::try_new(folder, uid, uidvalidity) else {
                    anyhow::bail!("accepted invalid message reference");
                };
                assert_eq!(ServiceError::from(error).code(), ErrorCode::InvalidInput);
                anyhow::Ok(())
            })?;

        let inbox = ImapFolder::try_new("INBOX")?;
        let uv9001 = ImapUidValidity::try_new(9001)?;
        let uv9002 = ImapUidValidity::try_new(9002)?;
        let over: Vec<ImapMessageFetchRef> = (1..=u32::try_from(MAX_THREAD_IMPORT_MESSAGES)? + 1)
            .map(|uid| {
                Ok(ImapMessageFetchRef {
                    folder: inbox.clone(),
                    uid: ImapUid::try_new(uid)?,
                    uidvalidity: uv9001,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(
            ThreadMessages::from_refs(over[..MAX_THREAD_IMPORT_MESSAGES].to_vec())?
                .0
                .len(),
            MAX_THREAD_IMPORT_MESSAGES
        );
        let Err(over_err) = ThreadMessages::from_refs(over) else {
            anyhow::bail!("expected invalid input for an oversized thread");
        };
        assert_eq!(over_err.code(), ErrorCode::InvalidInput);

        // Deduplicates exact duplicates and normalizes "inbox" -> "INBOX"
        let deduped = ThreadMessages::from_refs([
            ImapMessageFetchRef {
                folder: ImapFolder::try_new("inbox")?,
                uid: ImapUid::try_new(10)?,
                uidvalidity: uv9001,
            },
            ImapMessageFetchRef {
                folder: inbox.clone(),
                uid: ImapUid::try_new(10)?,
                uidvalidity: uv9001,
            },
            ImapMessageFetchRef {
                folder: inbox.clone(),
                uid: ImapUid::try_new(11)?,
                uidvalidity: uv9001,
            },
        ])?;
        let deduped = &deduped.0;
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[0].folder.as_str(), "INBOX");
        assert_eq!(deduped[0].uid.get(), 10);
        assert_eq!(deduped[1].uid.get(), 11);

        // Conflicting uidvalidity for same (folder, uid) is rejected
        let Err(conflict_err) = ThreadMessages::from_refs([
            ImapMessageFetchRef {
                folder: inbox.clone(),
                uid: ImapUid::try_new(10)?,
                uidvalidity: uv9001,
            },
            ImapMessageFetchRef {
                folder: inbox,
                uid: ImapUid::try_new(10)?,
                uidvalidity: uv9002,
            },
        ]) else {
            anyhow::bail!("expected invalid input for conflicting uidvalidity");
        };
        assert_eq!(conflict_err.code(), ErrorCode::InvalidInput);
        Ok(())
    }
}
