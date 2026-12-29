use myctx_console_api::sources::{
    EmailAttachmentMetaView, EmailFeedCountsView, EmailFeedHitView, EmailFeedResponse,
    EmailFeedSourceStatusView, EmailThreadMemberView, GetEmailOutcomeView, ImportEmailOutcomeView,
    PaperlessPreviewOutcomeView,
};
use myctx_sources::sync::{
    EmailFeedHit, EmailFeedOutcome, EmailFeedSourceStatus, EmailThreadMember, GetEmailOutcome,
    ImportEmailOutcome, ImportEmailThreadOutcome, ImportPaperlessOutcome, PaperlessPreviewOutcome,
};
use myctx_types::RecordUuid;

pub fn feed_view(row: EmailFeedOutcome) -> EmailFeedResponse {
    EmailFeedResponse {
        cached: row.cached,
        sources: row.sources.into_iter().map(source_status_view).collect(),
        counts: EmailFeedCountsView {
            new: row.counts.new,
            imported: row.counts.imported,
            dismissed: row.counts.dismissed,
            archived: row.counts.archived,
            total: row.counts.total,
        },
        messages: row.messages.into_iter().map(feed_hit_view).collect(),
        next_before: row.next_before,
        has_more: row.has_more,
    }
}

fn source_status_view(row: EmailFeedSourceStatus) -> EmailFeedSourceStatusView {
    EmailFeedSourceStatusView {
        source_id: row.source_id,
        source_name: row.source_name.into_inner(),
        kind: row.kind,
        folder: row.folder,
        uidvalidity: row.uidvalidity,
        ok: row.ok,
        error: row.error,
        hit_count: row.hit_count,
        new_count: row.new_count,
    }
}

fn feed_hit_view(row: EmailFeedHit) -> EmailFeedHitView {
    EmailFeedHitView {
        source_id: row.source_id,
        source_name: row.source_name.into_inner(),
        kind: row.kind,
        folder: row.folder,
        uidvalidity: row.uidvalidity,
        uid: row.uid,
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
        doc_id: row.doc_id,
        correspondent: row.correspondent,
        document_type: row.document_type,
        paperless_tags: row.paperless_tags,
        original_file_name: row.original_file_name,
        external_uri: row.external_uri,
        archive_serial_number: row.archive_serial_number,
        thread_id: row.thread_id,
        thread_count: row.thread_count,
        thread_participants: row.thread_participants,
        thread_messages: row
            .thread_messages
            .into_iter()
            .map(thread_member_view)
            .collect(),
    }
}

fn thread_member_view(row: EmailThreadMember) -> EmailThreadMemberView {
    EmailThreadMemberView {
        uid: row.uid,
        uidvalidity: row.uidvalidity,
        folder: row.folder,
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

pub fn email_view(row: GetEmailOutcome) -> GetEmailOutcomeView {
    GetEmailOutcomeView {
        source_id: row.source_id,
        source_name: row.source_name.into_inner(),
        folder: row.folder,
        uid: row.uid,
        uidvalidity: row.uidvalidity,
        from: row.from,
        to: row.to,
        cc: row.cc,
        reply_to: row.reply_to,
        subject: row.subject,
        date: row.date,
        message_id: row.message_id,
        external_key: row.external_key,
        import_status: row.import_status,
        existing_document_id: row.existing_document_id,
        existing_space: row.existing_space,
        body: row.body,
        body_total_chars: row.body_total_chars,
        body_truncated: row.body_truncated,
        attachments: row
            .attachments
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

pub fn paperless_view(row: PaperlessPreviewOutcome) -> PaperlessPreviewOutcomeView {
    PaperlessPreviewOutcomeView {
        source_id: row.source_id,
        source_name: row.source_name.into_inner(),
        doc_id: row.doc_id,
        title: row.title,
        correspondent: row.correspondent,
        document_type: row.document_type,
        tags: row.tags,
        created: row.created,
        archive_serial_number: row.archive_serial_number,
        original_file_name: row.original_file_name,
        external_key: row.external_key,
        external_uri: row.external_uri,
        default_save_pdf: row.default_save_pdf,
        import_status: row.import_status,
        existing_document_id: row.existing_document_id,
        existing_space: row.existing_space,
        content: row.content,
        content_total_chars: row.content_total_chars,
        content_truncated: row.content_truncated,
    }
}

fn saved_count(files: &[RecordUuid]) -> u32 {
    u32::try_from(files.len()).unwrap_or(u32::MAX)
}

pub fn imported_email_view(row: ImportEmailOutcome) -> ImportEmailOutcomeView {
    ImportEmailOutcomeView {
        outcome: row.outcome,
        document_id: row.document_id,
        space: row.space,
        title: row.title,
        external_key: row.external_key,
        attachments_saved: saved_count(&row.file_ids),
        file_ids: row.file_ids,
        attachments_not_allowed: row.attachments_not_allowed,
        link_added: row.link_added,
        messages_imported: None,
        pdf_saved: None,
        external_uri: None,
    }
}

pub fn imported_thread_view(row: ImportEmailThreadOutcome) -> ImportEmailOutcomeView {
    ImportEmailOutcomeView {
        outcome: row.outcome,
        document_id: row.document_id,
        space: row.space,
        title: row.title,
        external_key: row.external_key,
        attachments_saved: saved_count(&row.file_ids),
        file_ids: row.file_ids,
        attachments_not_allowed: row.attachments_not_allowed,
        link_added: row.link_added,
        messages_imported: Some(row.messages_imported),
        pdf_saved: None,
        external_uri: None,
    }
}

pub fn imported_paperless_view(row: ImportPaperlessOutcome) -> ImportEmailOutcomeView {
    ImportEmailOutcomeView {
        outcome: row.outcome,
        document_id: row.document_id,
        space: row.space,
        title: row.title,
        external_key: row.external_key,
        attachments_saved: saved_count(&row.file_ids),
        file_ids: row.file_ids,
        attachments_not_allowed: row.attachments_not_allowed,
        link_added: row.link_added,
        messages_imported: None,
        pdf_saved: Some(row.pdf_saved),
        external_uri: Some(row.external_uri),
    }
}
