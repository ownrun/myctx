use anyhow::Context as _;
use myctx_connector_host::sync::{
    EmailFeedConnectedAccountStatus, EmailFeedHit, EmailFeedOutcome, EmailThreadMember,
    ImportOutcome, PreviewOutcome,
};
use myctx_console_api::connected_accounts::{
    EmailAttachmentMetaView, EmailFeedConnectedAccountStatusView, EmailFeedCountsView,
    EmailFeedHitView, EmailFeedResponse, EmailThreadMemberView, GetEmailOutcomeView,
    ImportEmailOutcomeView, ItemPreviewView, PaperlessPreviewOutcomeView,
};
use myctx_database::ServiceError;
use myctx_types::ConnectorKind;

pub fn feed_view(row: EmailFeedOutcome) -> EmailFeedResponse {
    EmailFeedResponse {
        cached: row.cached,
        connected_accounts: row
            .connected_accounts
            .into_iter()
            .map(connected_account_status_view)
            .collect(),
        counts: EmailFeedCountsView {
            new: row.counts.new,
            imported: row.counts.imported,
            dismissed: row.counts.dismissed,
            archived: row.counts.archived,
            total: row.counts.total,
        },
        messages: row.messages.into_iter().map(feed_hit_view).collect(),
        next_cursor: row.next_cursor,
    }
}

fn connected_account_status_view(
    row: EmailFeedConnectedAccountStatus,
) -> EmailFeedConnectedAccountStatusView {
    EmailFeedConnectedAccountStatusView {
        connected_account_id: row.connected_account_id,
        connected_account_name: row.connected_account_name.into_inner(),
        kind: row.kind,
        folder: row.folder,
        ok: row.ok,
        error: row.error,
        hit_count: row.hit_count,
        new_count: row.new_count,
    }
}

fn feed_hit_view(row: EmailFeedHit) -> EmailFeedHitView {
    let mut view = EmailFeedHitView {
        connected_account_id: row.connected_account_id,
        connected_account_name: row.connected_account_name.into_inner(),
        kind: row.kind,
        item: row.item,
        from: row.from,
        to: row.to,
        subject: row.subject,
        date: row.date,
        message_id: row.message_id,
        size_bytes: row.size_bytes,
        unseen: row.unseen,
        has_attachments: row.has_attachments,
        external_key: row.external_key,
        import_status: row.import_status,
        existing_document_id: row.existing_document_id,
        existing_space: row.existing_space,
        correspondent: None,
        document_type: None,
        paperless_tags: None,
        original_file_name: None,
        external_uri: None,
        archive_serial_number: None,
        thread_id: row.thread_id,
        thread_count: row.thread_count,
        thread_participants: row.thread_participants,
        thread_messages: row
            .thread_messages
            .into_iter()
            .map(thread_member_view)
            .collect(),
    };
    if let Some(document) = row.document {
        view.correspondent = document.correspondent;
        view.document_type = document.document_type;
        view.paperless_tags = Some(document.tags);
        view.original_file_name = document.original_file_name;
        view.external_uri = Some(document.external_uri);
        view.archive_serial_number = document.archive_serial_number;
    }
    view
}

fn thread_member_view(row: EmailThreadMember) -> EmailThreadMemberView {
    EmailThreadMemberView {
        item: row.item,
        from: row.from,
        subject: row.subject,
        date: row.date,
        has_attachments: row.has_attachments,
        external_key: row.external_key,
        import_status: row.import_status,
        existing_document_id: row.existing_document_id,
        existing_space: row.existing_space,
        matched: row.matched,
    }
}

pub fn preview_view(row: PreviewOutcome) -> Result<ItemPreviewView, ServiceError> {
    Ok(match row.kind {
        ConnectorKind::Imap => ItemPreviewView::Imap(email_view(row)),
        ConnectorKind::Paperless => ItemPreviewView::Paperless(paperless_view(row)?),
        ConnectorKind::Bitwarden => {
            return Err(ServiceError::Internal(anyhow::anyhow!(
                "a password manager has no mails or documents"
            )));
        }
    })
}

fn email_view(row: PreviewOutcome) -> GetEmailOutcomeView {
    let mail = row.preview;
    GetEmailOutcomeView {
        connected_account_id: row.connected_account_id,
        connected_account_name: row.connected_account_name.into_inner(),
        folder: mail.folder,
        from: mail.from,
        to: mail.to,
        cc: mail.cc,
        reply_to: mail.reply_to,
        subject: mail.title,
        date: mail.date,
        message_id: mail.message_id,
        external_key: mail.key,
        import_status: row.import_status,
        existing_document_id: row.existing_document_id,
        existing_space: row.existing_space,
        body: mail.text,
        body_total_chars: row.total_chars,
        body_truncated: row.truncated,
        attachments: mail
            .files
            .into_iter()
            .map(|file| EmailAttachmentMetaView {
                filename: file.filename,
                mime_type: file.mime_type,
                size_bytes: file.size_bytes,
                importable: file.importable,
                is_inline: file.is_inline,
            })
            .collect(),
    }
}

fn paperless_view(row: PreviewOutcome) -> Result<PaperlessPreviewOutcomeView, ServiceError> {
    let scan = row.preview;
    let document = scan
        .document
        .context("a scan has no details of its document")
        .map_err(ServiceError::Internal)?;
    Ok(PaperlessPreviewOutcomeView {
        connected_account_id: row.connected_account_id,
        connected_account_name: row.connected_account_name.into_inner(),
        title: scan.title,
        correspondent: document.correspondent,
        document_type: document.document_type,
        tags: document.tags,
        created: scan.date,
        archive_serial_number: document.archive_serial_number,
        original_file_name: document.original_file_name,
        external_key: scan.key,
        external_uri: document.external_uri,
        default_save_pdf: row.saves_files,
        import_status: row.import_status,
        existing_document_id: row.existing_document_id,
        existing_space: row.existing_space,
        content: scan.text,
        content_total_chars: row.total_chars,
        content_truncated: row.truncated,
    })
}

pub fn imported_view(row: ImportOutcome) -> ImportEmailOutcomeView {
    let (external_uri, pdf_saved) = row
        .original
        .map(|original| (original.external_uri, original.file_saved))
        .unzip();
    ImportEmailOutcomeView {
        outcome: row.outcome,
        document_id: row.document_id,
        space: row.space,
        title: row.title,
        external_key: row.external_key,
        attachments_saved: u32::try_from(row.file_ids.len()).unwrap_or(u32::MAX),
        file_ids: row.file_ids,
        attachments_not_allowed: row.attachments_not_allowed,
        link_added: row.link_added,
        messages_imported: row.messages_imported,
        pdf_saved,
        external_uri,
    }
}
