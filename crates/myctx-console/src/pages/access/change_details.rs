use leptos::prelude::*;
use myctx_console_api::access::{ChangeView, ChangedRecordView, ConfirmView, FileLeftOutView};

use crate::routes::{ConsoleRoute, DocPanel, HistoryMode};
use crate::ui::format_day_time_ts;

/// What a change does, for the person who allows it: its records, who can do more or less afterwards, and what they
/// cannot take back.
pub(super) fn change_details(change: ChangeView) -> impl IntoView {
    view! {
        {(!change.records.is_empty()).then(|| view! {
            <ul class="question-records">
                {change.records.into_iter().map(changed_record).collect_view()}
            </ul>
        })}
        <ul class="question-effects">
            {change.effects.into_iter().map(|line| view! { <li><bdi>{line}</bdi></li> }).collect_view()}
        </ul>
        {(!change.lasting.is_empty()).then(|| view! {
            <div class="question-lasting">
                <strong>"You cannot take this back"</strong>
                <ul>
                    {change.lasting.into_iter().map(|line| view! { <li><bdi>{line}</bdi></li> }).collect_view()}
                </ul>
            </div>
        })}
    }
}

/// The same inside the dialog that confirms a change, with the files that it leaves out.
#[component]
pub(crate) fn ConfirmDetails(look: ConfirmView) -> impl IntoView {
    view! {
        <div id="confirm-modal-details" class="confirm-details">
            {change_details(look.change)}
            {(!look.files_left_out.is_empty()).then(|| view! {
                <div>
                    <strong>"Attached files that stay as they are"</strong>
                    <ul>{look.files_left_out.into_iter().map(file_left_out).collect_view()}</ul>
                </div>
            })}
        </div>
    }
}

/// A record of a change, with what the person may not know: that it is sensitive, and what an assistant did to it.
fn changed_record(record: ChangedRecordView) -> impl IntoView {
    let mut route = ConsoleRoute::record(record.id, record.kind);
    if let ConsoleRoute::Record {
        view,
        hmode,
        version,
        ..
    } = &mut route
        && record.version.is_some()
    {
        (*view, *hmode, *version) = (DocPanel::History, HistoryMode::Snapshot, record.version);
    }
    view! {
        <li class="question-record">
            <a
                href=route.to_href()
                target="_blank"
                rel="noopener noreferrer"
                aria-label=format!("Open {} in a new tab", record.title)
            >
                <bdi>{record.title.clone()}</bdi>
            </a>
            {sensitive_mark(record.sensitive)}
            {record.title_before.map(|title| view! {
                <p>"Earlier title: "<strong><bdi>{title}</bdi></strong></p>
            })}
            {record.by_assistant.map(|at| view! {
                <p><small>{format!("Last changed by an assistant on {}", format_day_time_ts(at))}</small></p>
            })}
        </li>
    }
}

fn file_left_out(left: FileLeftOutView) -> impl IntoView {
    view! {
        <li>
            <bdi>{left.file.title}</bdi>
            {sensitive_mark(left.file.sensitive)}
            {left.archived_at.map(|_| view! { <small>" \u{00B7} Archived"</small> })}
        </li>
    }
}

fn sensitive_mark(sensitive: bool) -> impl IntoView {
    sensitive.then(|| view! { <small>" \u{00B7} Sensitive"</small> })
}
