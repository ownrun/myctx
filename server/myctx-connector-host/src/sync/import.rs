use std::collections::{HashMap, HashSet};
use std::io::Cursor;

use jiff::Timestamp;
use myctx_connector_api::{Asked, Content, Draft, DraftFile, DraftMessage, ItemRef, Wish};
use myctx_database::connected_accounts::audit::ConnectedAccountAuditAction;
use myctx_database::connected_accounts::import_stats::{ConnectedAccountImportStats, import_stats};
use myctx_database::connected_accounts::imports::{
    AddedImport, FileToSave, ImportPreflight, ImportToSave, ImportedDocument, WantedImport,
    add_document, preflight_import, update_conversation,
};
use myctx_database::records::imports::{ImportLink, ImportedMessage, SavedImport};
use myctx_database::records::quotas::{UploadTarget, upload_budget};
use myctx_database::{AuthUser, Caller, ServiceError};
use myctx_hidden_text::mark_hidden;
use myctx_transfers::Staged;
use myctx_types::{
    AuditReason, ConnectedAccountItem, ConnectedAccountUuid, ConnectorKind, DocumentTitle,
    ExternalKey, ImportEmailStatus, MAX_THREAD_IMPORT_MESSAGES, RecordPrefix, RecordText,
    RecordUuid, SpaceName,
};

use crate::Connections;
use crate::error::ConnectedAccountError;
use crate::sync::item::open_item;
use crate::sync::{ConnectedAccountSyncEngine, SyncAuditContext, items_of};

/// Destination, metadata, and audit context for all on-demand imports.
#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// Defaults to the user's personal space.
    pub space: Option<SpaceName>,
    /// Of the document and its files.
    pub prefix: RecordPrefix,
    /// Optional override for the connected account title.
    pub title: Option<DocumentTitle>,
    pub tags: Vec<String>,
    pub link: Option<ImportLink>,
    pub reason: AuditReason,
}

/// What to import as one document.
#[derive(Debug, Clone)]
pub struct ImportRequest {
    /// One item, or the mails of one conversation.
    pub items: Vec<ConnectedAccountItem>,
    pub options: ImportOptions,
    /// Whether to save files, instead of what the connected account does.
    pub files: Option<bool>,
    /// Save only these files, by their place in the preview.
    pub only_files: Option<Vec<usize>>,
}

#[derive(Debug, Clone)]
pub struct ImportOutcome {
    pub kind: ConnectorKind,
    pub outcome: ImportEmailStatus,
    pub document_id: RecordUuid,
    pub space: SpaceName,
    pub title: String,
    pub external_key: ExternalKey,
    /// The files that this import saved.
    pub file_ids: Vec<RecordUuid>,
    /// Files left out, because the caller may not add files where the document is.
    pub attachments_not_allowed: Vec<String>,
    pub link_added: bool,
    /// For a conversation. Zero if there was nothing new.
    pub messages_imported: Option<usize>,
    /// For an item that stays in its own system.
    pub original: Option<Original>,
}

#[derive(Debug, Clone)]
pub struct Original {
    pub external_uri: String,
    /// Whether this import also saved the file.
    pub file_saved: bool,
}

impl ConnectedAccountSyncEngine {
    /// Import one item, or one conversation, as one document with its files.
    ///
    /// - It never overwrites a saved document. Only a conversation gets its new messages.
    /// - It never brings back an archived document.
    /// - It asks for all rights before it stores a file, so a refused import leaves nothing behind.
    pub async fn import_item(
        &self,
        auth: &AuthUser,
        request: ImportRequest,
        audit: SyncAuditContext<'_>,
    ) -> Result<ImportOutcome, ConnectedAccountError> {
        let ImportOptions {
            space,
            prefix,
            title,
            tags,
            link,
            reason,
        } = request.options;
        let space = match space {
            Some(space) => space,
            None => SpaceName::try_new(auth.db_role.as_str())
                .map_err(|err| ConnectedAccountError::Internal(err.into()))?,
        };
        let (connected_account_id, asked) = open_request(&request.items)?;
        if matches!(asked, Asked::Conversation(_)) && request.only_files.is_some() {
            return Err(ConnectedAccountError::invalid(
                "`attachment_indices` is only for a single mail.",
            ));
        }
        let (connected_account, system, login) = self
            .open_connected_account(auth, connected_account_id)
            .await?;
        let items = items_of(system)?;
        let kind = connected_account.kind;
        let connection = self.connection(&connected_account, &login);
        let wish = Wish {
            title,
            tags,
            files: request.files,
            only_files: request.only_files,
        };
        let draft = match items.fetch(&connection, &asked, &wish).await {
            Ok(draft) => draft,
            Err(err) => {
                // The reason can describe a mail, such as how many attachments it has. An assistant hears it only if
                // it may open the mail.
                if !auth.caller.scopes().is_console_full() {
                    let mut seen = HashSet::new();
                    for item in request
                        .items
                        .iter()
                        .filter(|item| seen.insert(item.as_str()))
                    {
                        self.preview_item(auth, item, 0).await?;
                    }
                }
                return Err(err.into());
            }
        };
        let keys: Vec<ExternalKey> = draft.messages.iter().map(|m| m.key.clone()).collect();
        let (label, is_conversation) = (draft.label, draft.is_conversation);
        let mut noted = draft.noted.clone();

        let wanted = WantedImport {
            external_key: &draft.external_key,
            label,
            saved_keys: &draft.saved_keys,
            member_keys: is_conversation.then(|| keys.iter().map(ToString::to_string).collect()),
            space: &space,
            link: link.as_ref(),
        };
        let preflight = preflight_import(&self.database, &auth.caller, wanted).await?;
        let updates = matches!(preflight, ImportPreflight::ReadyToUpdate { .. });
        let outcome = match preflight {
            ImportPreflight::Archived(saved) => {
                return Ok(found_outcome(
                    kind,
                    saved,
                    false,
                    draft.external_key,
                    draft.external_uri,
                    is_conversation,
                ));
            }
            ImportPreflight::Existing(saved) => {
                let link_added = self
                    .upsert_document_link_if_requested(auth, saved.id, link, reason.into_inner())
                    .await?;
                self.clear_dismissed_triage_keys(&auth.caller, connected_account.id, &keys, label)
                    .await;
                return Ok(found_outcome(
                    kind,
                    saved,
                    link_added,
                    draft.external_key,
                    draft.external_uri,
                    is_conversation,
                ));
            }
            ImportPreflight::ReadyToUpdate {
                id,
                revision,
                can_add_files,
            } => {
                let staged = self
                    .stage(
                        &auth.caller,
                        kind,
                        draft,
                        UploadTarget::Edit(id),
                        can_add_files,
                    )
                    .await?;
                let caller = auth.caller.with_reason(reason.into_inner());
                let updated = update_conversation(
                    &self.pools,
                    &self.keys,
                    &caller,
                    (id, revision),
                    &space,
                    &staged.to_save(),
                    link.as_ref(),
                )
                .await?;
                staged.saved(ImportEmailStatus::Existing, updated)
            }
            ImportPreflight::ReadyToCreate { can_add_files } => {
                let staged = self
                    .stage(
                        &auth.caller,
                        kind,
                        draft,
                        UploadTarget::NewDocument,
                        can_add_files,
                    )
                    .await?;
                let caller = auth.caller.with_reason(reason.into_inner());
                let added = add_document(
                    &self.pools,
                    &self.keys,
                    &caller,
                    (&space, &prefix),
                    &staged.to_save(),
                    link.as_ref(),
                )
                .await?;
                match added {
                    AddedImport::Created(document) => {
                        staged.saved(ImportEmailStatus::Created, document)
                    }
                    AddedImport::Found {
                        existing,
                        link_added,
                    } => found_outcome(
                        kind,
                        existing,
                        link_added,
                        staged.external_key,
                        staged.external_uri,
                        is_conversation,
                    ),
                }
            }
        };
        if outcome.outcome == ImportEmailStatus::ArchivedSkip {
            return Ok(outcome);
        }
        self.clear_dismissed_triage_keys(&auth.caller, connected_account.id, &keys, label)
            .await;
        if outcome.outcome != ImportEmailStatus::Created && !updates {
            // Another import was faster.
            return Ok(outcome);
        }

        noted.extend([
            (
                "document_id".to_owned(),
                outcome.document_id.to_string().into(),
            ),
            ("space".to_owned(), outcome.space.as_str().into()),
            (
                "attachments_saved".to_owned(),
                outcome.file_ids.len().into(),
            ),
            ("link_added".to_owned(), outcome.link_added.into()),
        ]);
        if updates {
            noted.insert("updated".to_owned(), true.into());
        }
        if is_conversation {
            noted.insert("messages_imported".to_owned(), keys.len().into());
        }
        if let Some(original) = &outcome.original {
            noted.insert("pdf_saved".to_owned(), original.file_saved.into());
        }
        self.record_audit(
            &auth.caller,
            auth.db_role.as_str(),
            connected_account.id,
            ConnectedAccountAuditAction::EmailImported,
            audit,
            noted.into(),
        )
        .await;
        Ok(outcome)
    }

    /// Store the files of a draft. The caller asked for all rights before.
    pub(super) async fn stage(
        &self,
        caller: &Caller,
        kind: ConnectorKind,
        draft: Draft<'_>,
        target: UploadTarget,
        can_add_files: bool,
    ) -> Result<StagedDraft, ConnectedAccountError> {
        // Nobody can correct a mail or a scan, so it is not refused.
        let title = mark_hidden(&draft.title);
        let body = RecordText::try_new(mark_hidden(&draft.body).into())
            .map_err(|err| ConnectedAccountError::invalid(err.to_string()))?;
        let (files, not_allowed) = if can_add_files {
            (draft.files, Vec::new())
        } else {
            let names = draft.files.into_iter().map(|file| file.filename);
            (Vec::new(), names.collect())
        };
        let sizes: Vec<u64> = files
            .iter()
            .filter_map(|file| match &file.content {
                Content::Bytes(bytes) => Some(bytes.len() as u64),
                // Nobody knows the size of a download before it is here. The database checks it when the file is saved.
                Content::Download(_) | Content::Elsewhere => None,
            })
            .collect();
        if !sizes.is_empty() {
            let budget = upload_budget(&self.database, caller, target).await?;
            budget.check_content(&title, body.as_ref().expose())?;
            budget.check_size(sizes.iter().sum())?;
        }
        let mut staged = Vec::with_capacity(files.len());
        for file in files {
            staged.push(self.stage_file(file).await?);
        }
        Ok(StagedDraft {
            kind,
            title,
            body,
            tags: draft.tags,
            starts_on: draft.starts_on,
            external_key: draft.external_key,
            external_uri: draft.external_uri,
            label: draft.label,
            messages: draft.messages,
            is_conversation: draft.is_conversation,
            files: staged,
            not_allowed,
        })
    }

    async fn stage_file(&self, file: DraftFile<'_>) -> Result<StagedFile, ConnectedAccountError> {
        let mut filename = file.filename;
        let bytes = match file.content {
            Content::Bytes(bytes) => Some(bytes),
            Content::Download(download) => {
                let (name, bytes) = download.await?;
                filename = name;
                Some(bytes)
            }
            Content::Elsewhere => None,
        };
        let blob = match bytes {
            Some(bytes) => Some(
                self.store
                    .stage(Box::pin(Cursor::new(bytes)), self.options.max_blob_bytes)
                    .await?,
            ),
            None => None,
        };
        Ok(StagedFile {
            filename,
            mime_type: file.mime_type,
            description: file.description,
            messages: file.messages,
            text: mark_hidden(&file.text),
            blob,
        })
    }
}

/// The connected account and the items that one import asks for.
fn open_request(
    items: &[ConnectedAccountItem],
) -> Result<(ConnectedAccountUuid, Asked), ConnectedAccountError> {
    let invalid = |text: String| ConnectedAccountError::invalid(text);
    let mut seen = HashSet::new();
    let items: Vec<_> = items
        .iter()
        .filter(|item| seen.insert(item.as_str()))
        .collect();
    if items.len() > MAX_THREAD_IMPORT_MESSAGES {
        return Err(invalid(format!(
            "One import takes at most {MAX_THREAD_IMPORT_MESSAGES} mails."
        )));
    }
    let opened = items
        .into_iter()
        .map(open_item)
        .collect::<Result<Vec<_>, _>>()?;
    let Some(&(connected_account, _)) = opened.first() else {
        return Err(invalid("`items` is empty.".to_owned()));
    };
    if opened.iter().any(|(id, _)| *id != connected_account) {
        return Err(invalid(
            "All `items` of one import must be mails of one conversation.".to_owned(),
        ));
    }
    let mut items: Vec<ItemRef> = opened.into_iter().map(|(_, item)| item).collect();
    let asked = match items.pop() {
        Some(only) if items.is_empty() => Asked::One(only),
        last => {
            items.extend(last);
            Asked::Conversation(items)
        }
    };
    Ok((connected_account, asked))
}

/// The answer about a document that was saved before, or by another import that was faster.
fn found_outcome(
    kind: ConnectorKind,
    found: SavedImport,
    link_added: bool,
    external_key: ExternalKey,
    external_uri: Option<String>,
    is_conversation: bool,
) -> ImportOutcome {
    let outcome = if found.archived {
        ImportEmailStatus::ArchivedSkip
    } else {
        ImportEmailStatus::Existing
    };
    ImportOutcome {
        kind,
        outcome,
        document_id: found.id,
        space: found.space,
        title: found.title,
        external_key,
        file_ids: Vec::new(),
        attachments_not_allowed: Vec::new(),
        link_added,
        messages_imported: is_conversation.then_some(0),
        original: external_uri.map(|external_uri| Original {
            external_uri,
            file_saved: false,
        }),
    }
}

/// A draft whose files are stored, for the transaction that saves it.
pub(super) struct StagedDraft {
    pub kind: ConnectorKind,
    pub title: String,
    pub body: RecordText,
    pub tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    pub external_key: ExternalKey,
    pub external_uri: Option<String>,
    pub label: &'static str,
    pub messages: Vec<DraftMessage>,
    pub is_conversation: bool,
    pub files: Vec<StagedFile>,
    pub not_allowed: Vec<String>,
}

pub(super) struct StagedFile {
    filename: String,
    mime_type: &'static str,
    description: &'static str,
    /// The places in [`StagedDraft::messages`].
    messages: Vec<usize>,
    text: String,
    /// `None` if the file stays in the other system.
    blob: Option<Staged>,
}

/// What was imported from each of these connected accounts, as far as the caller sees it.
pub async fn query_connected_account_import_stats(
    connections: &Connections,
    auth: &AuthUser,
    connected_account_ids: &[ConnectedAccountUuid],
) -> Result<HashMap<ConnectedAccountUuid, ConnectedAccountImportStats>, ServiceError> {
    let prefixes: Vec<_> = connections.systems.key_prefixes().collect();
    import_stats(
        &connections.database,
        auth,
        connected_account_ids,
        &prefixes,
    )
    .await
}

impl StagedDraft {
    pub fn to_save(&self) -> ImportToSave<'_> {
        ImportToSave {
            title: &self.title,
            body: &self.body,
            tags: &self.tags,
            starts_on: self.starts_on,
            external_key: &self.external_key,
            external_uri: self.external_uri.as_deref(),
            label: self.label,
            messages: self
                .messages
                .iter()
                .map(|message| ImportedMessage {
                    key: &message.key,
                    sender: message.sender.as_deref(),
                    sent_at: message.date,
                })
                .collect(),
            is_conversation: self.is_conversation,
            files: self
                .files
                .iter()
                .map(|file| FileToSave {
                    filename: &file.filename,
                    mime_type: file.mime_type,
                    description: file.description,
                    messages: &file.messages,
                    text: &file.text,
                    contents: file.blob.as_ref().map(Staged::stored),
                })
                .collect(),
        }
    }

    /// The answer about the document that this import has saved.
    fn saved(self, outcome: ImportEmailStatus, document: ImportedDocument) -> ImportOutcome {
        let file_saved = self.files.iter().any(|file| file.blob.is_some());
        ImportOutcome {
            kind: self.kind,
            outcome,
            document_id: document.id,
            space: document.space,
            title: self.title,
            external_key: self.external_key,
            file_ids: document.file_ids,
            attachments_not_allowed: self.not_allowed,
            link_added: document.link_added,
            messages_imported: self.is_conversation.then_some(self.messages.len()),
            original: self.external_uri.map(|external_uri| Original {
                external_uri,
                file_saved,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::sync::item::name_item;

    #[test]
    fn an_import_takes_the_items_of_one_connected_account() -> anyhow::Result<()> {
        let item =
            |connected_account: u128, number: usize| -> anyhow::Result<ConnectedAccountItem> {
                let connected_account =
                    ConnectedAccountUuid::from_non_nil(Uuid::from_u128(connected_account))?;
                Ok(name_item(connected_account, &ItemRef::of(&number)?)?)
            };
        // How many items the import asks for, and whether they are a conversation.
        let asks = |items: &[ConnectedAccountItem]| {
            open_request(items).ok().map(|(_, asked)| match asked {
                Asked::One(_) => (1, false),
                Asked::Conversation(items) => (items.len(), true),
            })
        };
        let many = |count: usize| -> anyhow::Result<Vec<_>> {
            (0..count).map(|number| item(1, number)).collect()
        };
        let most = MAX_THREAD_IMPORT_MESSAGES;
        [
            ("none", vec![], None),
            ("one", vec![item(1, 1)?], Some((1, false))),
            (
                "one twice",
                vec![item(1, 1)?, item(1, 1)?],
                Some((1, false)),
            ),
            ("several", many(3)?, Some((3, true))),
            ("the most", many(most)?, Some((most, true))),
            ("too many", many(most + 1)?, None),
            (
                "two connected accounts",
                vec![item(1, 1)?, item(2, 1)?],
                None,
            ),
        ]
        .into_iter()
        .for_each(|(name, items, expected)| assert_eq!(asks(&items), expected, "{name}"));
        Ok(())
    }
}
