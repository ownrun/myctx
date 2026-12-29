use anyhow::Context as _;
use jiff::Timestamp;
use myctx_caller::ServiceError;
use myctx_console_api::sources::{
    EmailAttachmentMetaView, EmailFeedCountsView, EmailFeedHitView, EmailFeedResponse,
    EmailFeedSourceStatusView, EmailThreadMemberView, GetEmailOutcomeView, ImportEmailOutcomeView,
    PaperlessPreviewOutcomeView,
};
use myctx_plugins::sync::old_items::{mail_of, scan_of};
use myctx_plugins::sync::{
    EmailFeedHit, EmailFeedOutcome, EmailFeedSourceStatus, EmailThreadMember, ImportOutcome,
    PreviewOutcome, SearchOutcome,
};
use myctx_types::{
    EmailImportStatus, ExternalKey, ImapFolder, ImapUid, ImapUidValidity, RecordUuid, SourceName,
    SourceUuid, SpaceName,
};
use serde::Serialize;

/// The answer of `POST /api/sources/{id}/emails/search`. The console does not use it.
#[derive(Serialize)]
pub struct SearchView {
    source_id: SourceUuid,
    source_name: SourceName,
    folder: Option<ImapFolder>,
    uidvalidity: Option<ImapUidValidity>,
    total_matches: usize,
    messages: Vec<SearchHitView>,
    next_before_uid: Option<ImapUid>,
}

#[derive(Serialize)]
struct SearchHitView {
    uid: Option<ImapUid>,
    from: String,
    to: String,
    subject: String,
    date: Option<Timestamp>,
    message_id: Option<String>,
    size_bytes: u32,
    unseen: bool,
    has_attachments: bool,
    external_key: Option<ExternalKey>,
    import_status: EmailImportStatus,
    existing_document_id: Option<RecordUuid>,
    existing_space: Option<SpaceName>,
    thread_id: Option<String>,
    thread_count: usize,
    thread_participants: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    thread_messages: Vec<EmailThreadMemberView>,
}

pub fn search_view(row: SearchOutcome) -> SearchView {
    SearchView {
        source_id: row.source_id,
        source_name: row.source_name,
        folder: row.folder,
        uidvalidity: row.uidvalidity,
        total_matches: row.total_matches,
        messages: row.messages.into_iter().map(search_hit_view).collect(),
        next_before_uid: row.next_before_uid,
    }
}

fn search_hit_view(row: EmailFeedHit) -> SearchHitView {
    SearchHitView {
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
        thread_id: row.thread_id,
        thread_count: row.thread_count,
        thread_participants: row.thread_participants,
        thread_messages: thread_member_views(row.thread_messages),
    }
}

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
        thread_messages: thread_member_views(row.thread_messages),
    }
}

/// Every message of a mailbox has a folder and a number.
fn thread_member_views(rows: Vec<EmailThreadMember>) -> Vec<EmailThreadMemberView> {
    rows.into_iter()
        .filter_map(|row| {
            Some(EmailThreadMemberView {
                uid: row.uid?,
                uidvalidity: row.uidvalidity?,
                folder: row.folder?,
                from: row.from,
                subject: row.subject,
                date: row.date,
                has_attachments: row.has_attachments,
                external_key: row.external_key,
                import_status: row.import_status,
                existing_document_id: row.existing_document_id,
                existing_space: row.existing_space,
                matched: row.matched,
            })
        })
        .collect()
}

pub fn email_view(row: PreviewOutcome) -> Result<GetEmailOutcomeView, ServiceError> {
    let mail = row.preview;
    let place = mail_of(&mail.item)?;
    Ok(GetEmailOutcomeView {
        source_id: row.source_id,
        source_name: row.source_name.into_inner(),
        folder: place.folder,
        uid: place.uid,
        uidvalidity: place.uidvalidity,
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
    })
}

pub fn paperless_view(row: PreviewOutcome) -> Result<PaperlessPreviewOutcomeView, ServiceError> {
    let scan = row.preview;
    let document = scan
        .document
        .context("a scan has no details of its document")
        .map_err(ServiceError::Internal)?;
    Ok(PaperlessPreviewOutcomeView {
        source_id: row.source_id,
        source_name: row.source_name.into_inner(),
        doc_id: scan_of(&scan.item)?,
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
