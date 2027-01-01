use myctx_connector_host::SyncAuditContext;
use myctx_connector_host::sync::{ImportOptions, ImportOutcome, ImportRequest, account_of_item};
use myctx_database::connected_accounts::audit::ConnectedAccountAuditActor;
use myctx_database::records::imports::ImportLink;
use myctx_database::{AuthUser, ErrorCode, ServiceError};
use myctx_types::{
    AuditReason, AuthScope, ConnectedAccountItem, ConnectorKind, DocumentTitle, RecordPrefix,
    SpaceName, Tag,
};
use rmcp::model::CallToolResult;

use crate::schema::connected_accounts::{
    GetConnectedItemInput, GetConnectedItemOutput, ImportConnectedItemsInput,
    ImportConnectedItemsOutput, ItemDetails,
};
use crate::schema::parse_opt_uuid;
use crate::schema::records::read::MAX_GET_TEXT_CHARS;
use crate::tools::connected_accounts::access::{WRITE, may_use};
use crate::tools::connected_accounts::errors::service_error;
use crate::tools::connected_accounts::{mail, paperless};
use crate::tools::{ToolDeps, json_success, reject_if};

pub(super) fn parse_items(items: Vec<String>) -> Result<Vec<ConnectedAccountItem>, ServiceError> {
    Ok(items
        .into_iter()
        .map(ConnectedAccountItem::try_new)
        .collect::<Result<_, _>>()?)
}

pub(crate) async fn get_connected_item(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetConnectedItemInput,
) -> Result<CallToolResult, ServiceError> {
    let (enabled, closed) = may_use(deps, auth, &[AuthScope::ContextRead]).await?;
    let item = ConnectedAccountItem::try_new(input.item)?;
    closed.check(account_of_item(&item).map_err(service_error)?)?;
    let whole_thread = input.thread == Some(true);
    let max_text_chars = input.max_text_chars.unwrap_or(match whole_thread {
        true => MAX_GET_TEXT_CHARS,
        false => 8_000,
    });
    if !(100..=MAX_GET_TEXT_CHARS).contains(&max_text_chars) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!(
                "`max_text_chars` must be between 100 and {MAX_GET_TEXT_CHARS}, not {max_text_chars}."
            ),
        ));
    }

    if whole_thread {
        let time = deps.options.slow_search_time;
        let thread = enabled
            .sync
            .read_thread(auth, &item, max_text_chars as usize, time)
            .await
            .map_err(service_error)?;
        return json_success(&mail::thread(thread));
    }
    let outcome = enabled
        .sync
        .preview_item(auth, &item, max_text_chars as usize)
        .await
        .map_err(service_error)?;
    let mut preview = outcome.preview;
    json_success(&GetConnectedItemOutput {
        account_id: outcome.connected_account_id,
        account_name: outcome.connected_account_name,
        kind: outcome.kind,
        text: std::mem::take(&mut preview.text),
        text_total_chars: outcome.total_chars,
        text_truncated: outcome.truncated,
        import_status: outcome.import_status,
        existing_document_id: outcome.existing_document_id,
        existing_space: outcome.existing_space.map(SpaceName::into_inner),
        details: match outcome.kind {
            ConnectorKind::Imap | ConnectorKind::Bitwarden => {
                ItemDetails::Mail(mail::item(preview))
            }
            ConnectorKind::Paperless => {
                ItemDetails::Scan(paperless::item(preview, outcome.saves_files)?)
            }
        },
    })
}

pub(crate) async fn import_connected_items(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ImportConnectedItemsInput,
) -> Result<CallToolResult, ServiceError> {
    let (enabled, closed) = may_use(deps, auth, &WRITE).await?;
    let items = parse_items(input.items)?;
    closed.check_items(&items)?;
    let space = SpaceName::try_optional(input.space.as_deref())?;
    let title = input.title.map(DocumentTitle::try_new).transpose()?;
    let tags = match input.tags.as_deref() {
        None => Vec::new(),
        Some(raw) => Tag::normalize_document_tags(raw)?,
    };
    let link_to_id = parse_opt_uuid(input.link_to_id.as_deref(), "link_to_id")?;
    let link = ImportLink::parse(
        link_to_id,
        input.link_relation.as_deref(),
        input.link_note.as_deref(),
    )?;
    let reason = AuditReason::try_new(input.reason)?;
    let options = ImportOptions {
        space,
        prefix: input
            .prefix
            .map(RecordPrefix::try_new)
            .transpose()?
            .unwrap_or_default(),
        title,
        tags,
        link,
        reason,
    };

    let audit_ctx = SyncAuditContext {
        actor: ConnectedAccountAuditActor::McpClient(auth.caller.actor()),
        auth_key_id: auth.caller.credential_id(),
        session_jti: None,
    };
    reject_if(
        input.attachment_indices.is_some() && input.save_files == Some(false),
        "`attachment_indices` does not go with `save_files: false`.",
    )?;
    let outcome = enabled
        .sync
        .import_item(
            auth,
            ImportRequest {
                items,
                options,
                files: input.save_files,
                only_files: input.attachment_indices,
            },
            audit_ctx,
        )
        .await
        .map_err(service_error)?;
    json_success(&map_import(outcome))
}

fn map_import(outcome: ImportOutcome) -> ImportConnectedItemsOutput {
    let (external_uri, pdf_saved) = outcome
        .original
        .map(|original| (original.external_uri, original.file_saved))
        .unzip();
    ImportConnectedItemsOutput {
        kind: outcome.kind,
        outcome: outcome.outcome,
        id: outcome.document_id,
        space: outcome.space.into_inner(),
        title: outcome.title,
        external_key: outcome.external_key,
        external_uri,
        pdf_saved,
        file_ids: outcome.file_ids,
        attachments_not_allowed: outcome.attachments_not_allowed,
        link_added: outcome.link_added,
        messages_imported: outcome.messages_imported,
    }
}
