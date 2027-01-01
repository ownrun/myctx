//! Store the files of a draft before the transaction that saves it.

use std::io::Cursor;

use jiff::Timestamp;
use myctx_connector_api::{Content, Draft, DraftFile, DraftMessage};
use myctx_database::Caller;
use myctx_database::connected_accounts::imports::{FileToSave, ImportToSave};
use myctx_database::records::imports::ImportedMessage;
use myctx_database::records::quotas::{UploadTarget, upload_budget};
use myctx_hidden_text::mark_hidden;
use myctx_transfers::Staged;
use myctx_types::{ConnectorKind, ExternalKey, RecordText};

use crate::error::ConnectedAccountError;
use crate::sync::ConnectedAccountSyncEngine;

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
    pub(super) blob: Option<Staged>,
}

impl ConnectedAccountSyncEngine {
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
}
