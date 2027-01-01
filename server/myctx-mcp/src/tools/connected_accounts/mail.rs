use myctx_connector_host::sync::{ThreadMail, ThreadOutcome};
use myctx_connector_host::{EmailFeedHit, EmailThreadMember, Preview};
use myctx_database::{ErrorCode, ServiceError};
use myctx_types::SpaceName;

use super::{CheckedAddress, Entered};
use crate::schema::connected_accounts::{
    EmailAttachmentSummary, EmailSearchThreadMember, GetThreadOutput, MailHit, MailItem,
    ThreadMessage, ThreadMessageWithoutText,
};
use crate::tools::reject_if;

pub(super) const SECRET: &str = "password";

pub(super) fn hit(h: EmailFeedHit) -> MailHit {
    MailHit {
        from: h.from,
        subject: h.subject,
        message_id: h.message_id,
        size_bytes: h.size_bytes,
        unseen: h.unseen,
        has_attachments: h.has_attachments,
        thread_id: h.thread_id,
        thread_count: h.thread_count,
        thread_participants: h.thread_participants,
        thread_messages: h
            .thread_messages
            .into_iter()
            .map(map_thread_member)
            .collect(),
    }
}

fn map_thread_member(m: EmailThreadMember) -> EmailSearchThreadMember {
    EmailSearchThreadMember {
        item: m.item,
        from: m.from,
        subject: m.subject,
        date: m.date,
        has_attachments: m.has_attachments,
        import_status: m.import_status,
        existing_document_id: m.existing_document_id,
        existing_space: m.existing_space.map(SpaceName::into_inner),
        matched: m.matched,
    }
}

pub(super) fn item(preview: Preview) -> MailItem {
    MailItem {
        folder: preview.folder,
        from: preview.from,
        to: preview.to,
        subject: preview.title,
        date: preview.date,
        message_id: preview.message_id,
        attachments: preview
            .files
            .into_iter()
            .enumerate()
            .map(|(index, a)| EmailAttachmentSummary {
                index,
                filename: a.filename,
                mime_type: a.mime_type,
                size_bytes: a.size_bytes,
                importable: a.importable,
            })
            .collect(),
    }
}

pub(super) fn thread(outcome: ThreadOutcome) -> GetThreadOutput {
    let (with_text, without_text): (Vec<ThreadMail>, Vec<_>) =
        outcome.messages.into_iter().partition(|one| one.has_text);
    GetThreadOutput {
        account_id: outcome.connected_account_id,
        account_name: outcome.connected_account_name,
        kind: outcome.kind,
        messages: with_text
            .into_iter()
            .map(|mut one| ThreadMessage {
                item: one.item,
                text: std::mem::take(&mut one.preview.text),
                text_truncated: one.truncated,
                import_status: one.import_status,
                mail: item(one.preview),
            })
            .collect(),
        without_text: without_text
            .into_iter()
            .map(|one| ThreadMessageWithoutText {
                item: one.item,
                from: one.preview.from,
                subject: one.preview.title,
                date: one.preview.date,
            })
            .collect(),
        complete: outcome.complete,
    }
}

/// The host of a mailbox for a setup link.
pub(super) fn check(entered: &Entered<'_>) -> Result<CheckedAddress, ServiceError> {
    let host = entered.address.map(str::to_ascii_lowercase);
    let no_host = |host: &String| {
        host.len() > 253
            || host
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@'))
    };
    reject_if(
        host.as_ref().is_some_and(no_host),
        "Invalid `host_or_url`: for IMAP pass a hostname without scheme or path; for Paperless pass `kind: \"paperless\"` with an `http(s)://` URL.",
    )?;
    let too_long = |name: &str| name.len() > 254 || name.chars().any(char::is_control);
    if entered.username.is_some_and(too_long) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`username` is invalid or too long.",
        ));
    }
    Ok(CheckedAddress {
        host,
        ..CheckedAddress::default()
    })
}
