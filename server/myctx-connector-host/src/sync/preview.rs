//! Show one item before anybody imports it, and check who may see an original.

use myctx_connector_api::{ConnectorError, Preview};
use myctx_database::AuthUser;
use myctx_database::connected_accounts::originals::require_original;
use myctx_types::{
    ConnectedAccountItem, ConnectedAccountName, ConnectedAccountUuid, ConnectorKind,
    EmailImportStatus, RecordUuid, SpaceName,
};

use crate::accounts::list_user_connected_accounts;
use crate::error::ConnectedAccountError;
use crate::sync::import_status::{classify_email_status, resolve_email_statuses};
use crate::sync::item::open_item;
use crate::sync::{ConnectedAccountSyncEngine, items_of};

/// One item with its text, before anybody imports it.
#[derive(Debug, Clone)]
pub struct PreviewOutcome {
    pub connected_account_id: ConnectedAccountUuid,
    pub connected_account_name: ConnectedAccountName,
    pub kind: ConnectorKind,
    /// `text` is cut to the length that was asked for, from 100 to 50,000 characters.
    pub preview: Preview,
    pub total_chars: usize,
    pub truncated: bool,
    /// Whether an import saves files, if nobody says otherwise.
    pub saves_files: bool,
    pub import_status: EmailImportStatus,
    pub existing_document_id: Option<RecordUuid>,
    pub existing_space: Option<SpaceName>,
}

impl ConnectedAccountSyncEngine {
    /// Ask for an approval before an assistant sees the original of a sensitive record. Call it after the other system
    /// answered.
    pub(super) async fn require_original(
        &self,
        auth: &AuthUser,
        connected_account_id: ConnectedAccountUuid,
        saved_keys: Vec<String>,
        files: bool,
    ) -> Result<(), ConnectedAccountError> {
        require_original(&self.database, &auth.caller, &saved_keys, files).await?;
        self.require_accounts(auth, &[connected_account_id]).await
    }

    /// PostgreSQL finds the records of an account only for an assistant that may use it now. So this comes after each
    /// question about them, and not before.
    pub(super) async fn require_accounts(
        &self,
        auth: &AuthUser,
        connected_account_ids: &[ConnectedAccountUuid],
    ) -> Result<(), ConnectedAccountError> {
        if auth.caller.scopes().is_console_full() {
            return Ok(());
        }
        let usable = list_user_connected_accounts(&self.connections, &auth.caller).await?;
        let is_usable = |id: &ConnectedAccountUuid| usable.iter().any(|one| one.id == *id);
        match connected_account_ids.iter().all(is_usable) {
            true => Ok(()),
            false => Err(ConnectorError::NotFound.into()),
        }
    }

    /// Show one item before anybody imports it. Writes only the log of an approved read.
    pub async fn preview_item(
        &self,
        auth: &AuthUser,
        item: &ConnectedAccountItem,
        max_chars: usize,
    ) -> Result<PreviewOutcome, ConnectedAccountError> {
        let (connected_account_id, item) = open_item(item)?;
        let (connected_account, system, login) = self
            .open_connected_account(auth, connected_account_id)
            .await?;
        let mut preview = items_of(system)?
            .preview(&self.connection(&connected_account, &login), &item)
            .await?;

        let saved_keys = std::mem::take(&mut preview.saved_keys);
        self.require_original(auth, connected_account_id, saved_keys, preview.text_of_file)
            .await?;
        let keys = [preview.key.as_str().to_owned()];
        let statuses = resolve_email_statuses(self, auth, &keys).await?;
        let (import_status, existing_document_id, existing_space) =
            classify_email_status(Some(&keys[0]), &statuses.existing, &statuses.dismissed);

        let (text, total_chars, truncated) =
            truncate_preview_body(&preview.text, max_chars.clamp(100, 50_000));
        preview.text = text;
        Ok(PreviewOutcome {
            connected_account_id: connected_account.id,
            connected_account_name: connected_account.name,
            kind: connected_account.kind,
            preview,
            total_chars,
            truncated,
            saves_files: connected_account.settings.saves_files,
            import_status,
            existing_document_id,
            existing_space,
        })
    }
}

pub(super) fn truncate_preview_body(raw: &str, max_chars: usize) -> (String, usize, bool) {
    let trimmed = raw.trim();
    let total = trimmed.chars().count();
    if total <= max_chars {
        (trimmed.to_string(), total, false)
    } else {
        let truncated: String = trimmed.chars().take(max_chars).collect();
        (truncated, total, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_preview_is_cut() {
        let (body, total, trunc) = truncate_preview_body("  hello world  ", 20);
        assert_eq!(body, "hello world");
        assert_eq!(total, 11);
        assert!(!trunc);

        let (body_ru, total_ru, trunc_ru) = truncate_preview_body("Привет мир", 6);
        assert_eq!(body_ru, "Привет");
        assert_eq!(total_ru, 10);
        assert!(trunc_ru);

        // 100-char lower bound matches MCP get_email(max_body_chars: 100)
        let long_body = "x".repeat(250);
        let (short, total_long, trunc_long) =
            truncate_preview_body(&long_body, 100usize.clamp(100, 40_000));
        assert_eq!(short.len(), 100);
        assert_eq!(total_long, 250);
        assert!(trunc_long);
    }
}
