//! Upload exactly the current contents of one record, under the rights of the assistant.
use std::time::Duration;

use myctx_connector_api::Upload;
use myctx_database::access::MemberOrder;
use myctx_database::connected_accounts::file_changes::{
    begin_file_upload, check_file_change, end_file_changes,
};
use myctx_database::records::documents::{
    DocumentLookup, FoundRecord, GetDocumentParams, open_for_assistant,
};
use myctx_database::{AuthUser, Caller, ServiceError};
use myctx_transfers::{FileTransfers, TransferError};
use myctx_types::{
    AuthScope, ConnectedAccountUuid, ConnectedFileAction, DocumentTitle, FileChangeState, MimeType,
    RecordKind, RecordLevel, RecordUuid, UploadFilename, VersionUuid,
};
use tokio::time::{Instant, timeout_at};

use crate::error::ConnectedAccountError;
use crate::sync::ConnectedAccountSyncEngine;

impl ConnectedAccountSyncEngine {
    pub async fn save_connected_file(
        &self,
        auth: &AuthUser,
        transfers: &FileTransfers,
        id: RecordUuid,
        account_id: ConnectedAccountUuid,
        time: Duration,
    ) -> Result<FileChangeState, ConnectedAccountError> {
        if ConnectedFileAction::Upload.asks_first() {
            return Err(ConnectedAccountError::PersonRequired);
        }
        let deadline = Instant::now() + time;
        let (account, system, login) = self.open_connected_account(auth, account_id).await?;
        let files = system
            .file_changes()
            .ok_or_else(|| ConnectedAccountError::invalid("This account cannot accept files."))?;
        let caller = &auth.caller;
        check_file_change(&self.database, caller, account_id).await?;
        let (version, upload) = timeout_at(deadline, self.upload_contents(transfers, caller, id))
            .await
            .map_err(|_elapsed| {
                ConnectedAccountError::Failed("Reading the record timed out.".into())
            })??;
        let left = || deadline.saturating_duration_since(Instant::now());
        // Recheck the login, grants and current version after reading from the store.
        let change = begin_file_upload(
            &self.database,
            caller,
            account.revision(),
            id,
            version,
            left(),
        )
        .await?;
        let result = files
            .upload(&self.connection(&account, &login), upload, left())
            .await;
        let state = result.as_ref().copied().unwrap_or(FileChangeState::Failed);
        if let Err(error) = end_file_changes(&self.database, caller, &[(change, state)]).await {
            tracing::error!(%account_id, %error, "the result of an upload was not saved");
        }
        Ok(result?)
    }

    async fn upload_contents(
        &self,
        transfers: &FileTransfers,
        caller: &Caller,
        id: RecordUuid,
    ) -> Result<(VersionUuid, Upload), ConnectedAccountError> {
        let limit = self.limits.max_file_bytes;
        let params = GetDocumentParams {
            lookup: DocumentLookup::ById(id),
            body_offset: 0,
            max_body_chars: i32::try_from(limit).unwrap_or(i32::MAX),
            requested_version: None,
            member_order: MemberOrder::UsernameAsc,
            include_links: false,
        };
        let check_scope = |kind| {
            if kind == RecordKind::File && !caller.scopes().has(AuthScope::VaultRead) {
                return Err(ServiceError::insufficient_scope(&[AuthScope::VaultRead]));
            }
            Ok(())
        };
        let (record, text) = match open_for_assistant(&self.database, caller, params, false).await?
        {
            FoundRecord::Open { record, text } => (record, text),
            FoundRecord::NeedsApproval(record) => {
                check_scope(record.kind)?;
                return Err(ServiceError::approval_required(&[id], RecordLevel::Read).into());
            }
            FoundRecord::IsDocument => {
                return Err(ConnectedAccountError::invalid("Cannot open this document."));
            }
        };
        let too_large = || {
            ConnectedAccountError::TooLarge(format!(
                "This upload exceeds the limit of {limit} bytes."
            ))
        };
        let upload = match record.kind {
            RecordKind::Document => {
                if text.next_offset(0).is_some() || text.body.as_ref().expose().len() as u64 > limit
                {
                    return Err(too_large());
                }
                Upload::Text {
                    title: DocumentTitle::try_new(record.title)
                        .map_err(|err| ConnectedAccountError::invalid(err.to_string()))?,
                    text: text.body,
                }
            }
            RecordKind::File => {
                check_scope(record.kind)?;
                let file = transfers
                    .find_contents(caller, text.version_id)
                    .await?
                    .ok_or_else(|| {
                        ConnectedAccountError::NotFound("No readable file contents.".into())
                    })?;
                let bytes = file
                    .read_all(limit)
                    .await
                    .map_err(|error| match error {
                        TransferError::Store(err) => ConnectedAccountError::Store(err),
                        other => ConnectedAccountError::Internal(other.into()),
                    })?
                    .ok_or_else(too_large)?;
                Upload::File {
                    name: UploadFilename::try_from_path(&file.filename)
                        .map_err(|err| ConnectedAccountError::invalid(err.to_string()))?,
                    mime: MimeType::from_header(&file.mime_type)
                        .map_err(|err| ConnectedAccountError::invalid(err.to_string()))?,
                    bytes,
                }
            }
        };
        Ok((text.version_id, upload))
    }
}
