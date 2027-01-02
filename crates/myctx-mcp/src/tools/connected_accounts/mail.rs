use myctx_connector_host::sync::{
    ChangedMail, DraftFor, MailDelete, MailDeleteResult, NewDraft, ThreadMail, ThreadOutcome,
    account_of_item,
};
use myctx_connector_host::{
    ConnectedAccountError, Connections, EmailFeedHit, EmailThreadMember, Preview,
};
use myctx_database::{AuthUser, ErrorCode, ServiceError};
use myctx_types::{
    AuditReason, ConnectedAccountItem, ConnectorKind, MailAddress, MailSubject, MoveAction,
    RecordText, SpaceName,
};
use rmcp::model::CallToolResult;
use serde_json::json;

use crate::schema::connected_accounts::{
    EmailAttachmentSummary, EmailSearchThreadMember, GetThreadOutput, MailHit, MailItem,
    MailResult, ManageMailInput, ManageMailOutput, ManageMailResult, SaveMailDraftInput,
    SaveMailDraftOutput, ThreadMessage, ThreadMessageWithoutText,
};
use crate::schema::parse_opt_uuid;
use crate::tools::connected_accounts::access::{WRITE, for_reason, may_use};
use crate::tools::connected_accounts::errors::{service_error, text_of_one};
use crate::tools::connected_accounts::items::parse_items;
use crate::tools::connected_accounts::setup::{CheckedAddress, Entered};
use crate::tools::requests::{after_asking, denied, no_request, waits};
use crate::tools::{ToolDeps, invalid_input, json_success, reject_if};

pub(super) const SECRET: &str = "password";

const MAX_USERNAME_BYTES: usize = 254;

pub(crate) async fn manage_mail(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageMailInput,
) -> Result<CallToolResult, ServiceError> {
    let (enabled, closed) = may_use(deps, auth, &WRITE).await?;
    let sync = &enabled.sync;
    if let Some(id) = parse_opt_uuid(input.request_id.as_deref(), "request_id")? {
        reject_if(
            input.action != MoveAction::Delete,
            "Only `delete` has a `request_id`.",
        )?;
        return match sync
            .mail_delete_result(&auth.caller, id)
            .await
            .map_err(service_error)?
            .ok_or_else(no_request)?
        {
            MailDeleteResult::Pending(end) => Err(waits(deps, id, end)),
            MailDeleteResult::Running => Err(ServiceError::tool(
                ErrorCode::Unavailable,
                "The mailbox is still moving the chosen mails. Check the result later with the same `request_id`. Do not start another move.",
            )),
            MailDeleteResult::Denied(end) => Err(denied(deps, auth, end)),
            MailDeleteResult::Done(results) => mail_results(results),
        };
    }
    let items = parse_items(input.items)?;
    closed.check_items(&items)?;
    let time = deps.options.slow_search_time;
    if input.action == MoveAction::Delete {
        let why = AuditReason::try_new(input.reason)?;
        return Err(
            match sync
                .ask_mail_delete(auth, &items, &why, time)
                .await
                .map_err(service_error)?
            {
                MailDelete::Asked(asked) => after_asking(deps, auth, &[], &asked),
                MailDelete::Manual(mails) => ServiceError::tool_with_details(
                    ErrorCode::ConnectedAccountFailed,
                    "This mail server does not name a single trash folder or cannot move mails to it safely. Nothing moved. Give the person the list to use in their mail program.",
                    json!({ "mails": mails }),
                ),
            },
        );
    }
    let auth = for_reason(auth, input.reason)?;
    let changed = sync
        .change_mails(&auth, input.action, &items, time)
        .await
        .map_err(service_error)?;
    mail_results(items.into_iter().zip(changed.into_iter().map(Some)))
}

fn mail_results(
    results: impl IntoIterator<Item = (ConnectedAccountItem, Option<ChangedMail>)>,
) -> Result<CallToolResult, ServiceError> {
    let results = results
        .into_iter()
        .map(|(item, one)| match one {
            Some(one) => ManageMailResult {
                item,
                result: MailResult::Changed(one.state),
                new_item: one.new_item,
                error: one.error.map(text_of_one),
            },
            None => ManageMailResult {
                item,
                result: MailResult::Kept,
                new_item: None,
                error: None,
            },
        })
        .collect();
    json_success(&ManageMailOutput { results })
}

pub(crate) async fn save_mail_draft(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SaveMailDraftInput,
) -> Result<CallToolResult, ServiceError> {
    let (enabled, closed) = may_use(deps, auth, &WRITE).await?;
    let account_id = parse_opt_uuid(input.account_id.as_deref(), "account_id")?;
    let item = input.reply_to_item.map(ConnectedAccountItem::try_new);
    let is_for = match (account_id, item.transpose()?) {
        (Some(id), None) => {
            closed.check(id)?;
            DraftFor::Account(id)
        }
        (None, Some(item)) => {
            closed.check(account_of_item(&item).map_err(service_error)?)?;
            DraftFor::AnswerTo(item)
        }
        _ => {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                "Pass either `account_id` or `reply_to_item`.",
            ));
        }
    };
    let addresses = |list: Option<Vec<String>>| {
        let list = list.unwrap_or_default().into_iter();
        list.map(MailAddress::try_new).collect::<Result<_, _>>()
    };
    let draft = NewDraft {
        is_for,
        to: addresses(input.to)?,
        cc: addresses(input.cc)?,
        subject: input.subject.map(MailSubject::try_new).transpose()?,
        text: RecordText::try_entered(input.text)?,
    };
    let auth = for_reason(auth, input.reason)?;
    let saved = enabled
        .sync
        .save_draft(&auth, draft, deps.options.slow_search_time)
        .await
        .map_err(service_error)?;
    json_success(&SaveMailDraftOutput {
        account_name: saved.account_name,
        folder: saved.folder,
        from: saved.from,
        to: saved.to,
        cc: saved.cc,
        subject: saved.subject,
        result: saved.state,
        error: saved.error.map(text_of_one),
    })
}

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
pub(super) fn check(
    connections: &Connections,
    entered: &Entered<'_>,
) -> Result<CheckedAddress, ServiceError> {
    let host = entered
        .address
        .map(|host| connections.check_settings(ConnectorKind::Imap, json!({ "host": host })))
        .transpose()
        .map_err(|err| match err {
            ConnectedAccountError::Invalid(why) => invalid_input(format!(
                "Invalid `host_or_url`: {why} Leave out the port too. For Paperless pass `kind: \"paperless\"` with an `http(s)://` URL."
            )),
            err => service_error(err),
        })?
        .and_then(|settings| settings.saved["host"].as_str().map(str::to_owned));
    let username = entered.username.unwrap_or_default();
    reject_if(
        username.chars().any(char::is_control),
        "`username` must not have a control character.",
    )?;
    reject_if(
        username.len() > MAX_USERNAME_BYTES,
        format!(
            "`username` can have up to {MAX_USERNAME_BYTES} bytes, not {}.",
            username.len()
        ),
    )?;
    Ok(CheckedAddress {
        host,
        ..CheckedAddress::default()
    })
}
