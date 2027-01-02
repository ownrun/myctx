//! What the assistants of the person changed, and a way back.
mod model;

use std::collections::BTreeMap;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::{
    ActionAssistantView, ActionMailView, ActionRecordView, ActionView, ActionsQuery,
    ActionsResponse,
};
use myctx_console_api::records::ChangeRecordsRequest;
use myctx_types::{
    AgentId, CallAction, CallUuid, FileChangeState, MailAddress, MailChangeState, RecordUuid,
};

use crate::api::{ApiClientError, ConsoleApi};
use crate::components::{LoadMore, Loaded, PageFrame, RouteLink};
use crate::pages::access::actions::model::Change;
use crate::routes::{CircleRouteTarget, ConsoleRoute, FeedStatusFilter, FlashMessage};
use crate::ui::{
    EmptyState, MascotScene, QuietCheckbox, format_relative_past_ts, format_ts_iso, try_focus,
};

/// How many records an entry names before the rest is folded.
const SHOWN_RECORDS: usize = 5;

#[component]
pub fn ActionsView(
    api: ConsoleApi,
    assistant: Signal<Option<AgentId>>,
    access_only: Signal<bool>,
    /// Counts and lists change with restored records.
    on_changed: Callback<()>,
    on_navigate: Callback<ConsoleRoute>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let api = StoredValue::new(api);
    let reload = RwSignal::new(0u32);
    let busy = RwSignal::new(false);
    // The button that the person pressed goes away with its list, so the next list takes the focus, once.
    let take_focus = StoredValue::new(false);
    let finish = move |res: Result<FlashMessage, ApiClientError>| {
        let _ = busy.try_set(false);
        match res {
            Ok(done) => {
                let _ = on_flash.try_run(done);
                let _ = on_changed.try_run(());
            }
            Err(err) if err.requires_auth_redirect() => {
                let _ = on_auth_err.try_run(err);
                return;
            }
            Err(err) => {
                let _ = on_flash.try_run(FlashMessage::err(err.message));
            }
        }
        // Also after an error: somebody else may have changed one of them.
        let _ = take_focus.try_set_value(true);
        let _ = reload.try_update(|n| *n += 1);
    };
    let restore = Callback::new(move |records: Vec<(RecordUuid, i32)>| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        let expected_revisions: BTreeMap<_, _> = records.into_iter().collect();
        let call = api.with_value(|api| {
            api.restore_records(&ChangeRecordsRequest {
                ids: expected_revisions.keys().copied().collect(),
                expected_revisions,
                reason: None,
            })
        });
        spawn_local(async move {
            finish(call.await.map(|done| {
                let count = done.records.iter().filter(|record| record.changed).count();
                FlashMessage::ok(match count {
                    0 => "Nothing to restore. All of them were back already.".to_string(),
                    count => format!("Restored {count} from the archive."),
                })
            }));
        });
    });
    let move_back = Callback::new(move |call: CallUuid| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        let call = api.with_value(|api| api.move_mails_back(call));
        spawn_local(async move {
            finish(call.await.map(|done| {
                let moved = format!("Moved back: {}.", done.moved);
                match done.errors.is_empty() {
                    true => FlashMessage::ok(moved),
                    false => FlashMessage::err(format!("{moved} {}", done.errors.join(" "))),
                }
            }));
        });
    });
    view! {
        <PageFrame title=Signal::stored("What assistants did".to_string())>
            <p class="hint">
                "What your assistants changed, also after you allowed it. What they only read is not here."
            </p>
            <div class="action-filters">
                <label class="check-label">
                    <QuietCheckbox
                        checked=access_only
                        aria_label="Only who can open what"
                        on_toggle=Callback::new(move |()| on_navigate.run(ConsoleRoute::Actions {
                            assistant: assistant.get_untracked(),
                            access_only: !access_only.get_untracked(),
                        }))
                    />
                    <span>"Only who can open what"</span>
                </label>
                {move || assistant.get().map(|_| view! {
                    <RouteLink
                        route=ConsoleRoute::Actions { assistant: None, access_only: access_only.get() }
                        on_navigate
                        class="btn btn-sm"
                    >
                        "Show all assistants"
                    </RouteLink>
                })}
            </div>
            // A new filter or a restore takes the old list away at once, with its buttons and its place in the pages.
            {move || {
                reload.track();
                // Used up here, also if this load fails or a new filter replaces it.
                let take_focus = take_focus.try_update_value(std::mem::take).unwrap_or_default();
                let query = StoredValue::new(ActionsQuery {
                    assistant: assistant.get(),
                    access_only: access_only.get().then_some(true),
                    cursor: None,
                });
                view! {
                    <Loaded
                        load=move || api.with_value(|api| query.with_value(|query| api.actions(query)))
                        on_auth_err
                        show=move |first: ActionsResponse| view! {
                            <ActionList first query api take_focus access_only busy restore move_back on_navigate on_auth_err />
                        }
                    />
                }
            }}
        </PageFrame>
    }
}

#[component]
fn ActionList(
    first: ActionsResponse,
    query: StoredValue<ActionsQuery>,
    api: StoredValue<ConsoleApi>,
    take_focus: bool,
    access_only: Signal<bool>,
    busy: RwSignal<bool>,
    restore: Callback<Vec<(RecordUuid, i32)>>,
    move_back: Callback<CallUuid>,
    on_navigate: Callback<ConsoleRoute>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let rows = RwSignal::new(first.actions);
    let next = RwSignal::new(first.next_cursor);
    let section = NodeRef::<leptos::html::Section>::new();
    Effect::new(move || {
        if let Some(section) = section.get()
            && take_focus
        {
            try_focus(&section);
        }
    });
    view! {
        <section aria-label="What assistants did" tabindex="-1" node_ref=section>
            <Show
                when=move || rows.with(|rows| !rows.is_empty())
                fallback=|| view! { <EmptyState scene=MascotScene::Empty title="Nothing here" /> }
            >
                <ul class="flush-list record-rows" aria-label="Changes">
                    <For
                        each=move || rows.get()
                        key=|action| action.id
                        children=move |action| view! {
                            <ActionRow action access_only busy restore move_back on_navigate />
                        }
                    />
                </ul>
            </Show>
            <LoadMore
                more=Signal::derive(move || next.get().is_some())
                load=move || {
                    let query = ActionsQuery { cursor: next.get(), ..query.get_value() };
                    api.with_value(|api| api.actions(&query))
                }
                on_page=move |page: ActionsResponse| {
                    rows.update(|rows| rows.extend(page.actions));
                    next.set(page.next_cursor);
                }
                on_auth_err
            />
        </section>
    }
}

#[component]
fn ActionRow(
    action: ActionView,
    access_only: Signal<bool>,
    busy: RwSignal<bool>,
    restore: Callback<Vec<(RecordUuid, i32)>>,
    move_back: Callback<CallUuid>,
    on_navigate: Callback<ConsoleRoute>,
) -> impl IntoView {
    let change = Change::of(&action);
    let restorable = StoredValue::new(change.restorable());
    let restore_label = change.restore_label();
    let restore_name = change.restore_name();
    let move_back_label = change.move_back_label();
    let feed = action.feed_account.map(|account| {
        let status = if action.action == CallAction::Dismiss {
            FeedStatusFilter::Dismissed
        } else {
            FeedStatusFilter::New
        };
        let route = ConsoleRoute::Feed {
            connected_account: Some(account),
            status,
            query: None,
            link: None,
        };
        view! {
            <span class="row-sub">
                "Open the feed under "
                <RouteLink route on_navigate class="inline-link">{status.label()}</RouteLink>
            </span>
        }
    });
    let call = action.id;
    let ActionAssistantView { id, name } = action.assistant;
    let only_this = ConsoleRoute::Actions {
        assistant: Some(id),
        access_only: access_only.get_untracked(),
    };
    view! {
        <li class="flush-row record-row action-row">
            <div class="row-main">
                <Sentence change on_navigate />
                {feed}
                {(!action.file_changes.is_empty()).then(|| view! {
                    <div class="row-sub">{file_results(&action.file_changes)}</div>
                })}
                {action.effects.into_iter().map(|effect| view! {
                    <div class="action-effect">
                        <Sentence change=Change::effect(effect) on_navigate />
                    </div>
                }).collect_view()}
                {action.reason.map(|reason| view! {
                    <span class="row-sub">"Reason: "<bdi>{reason}</bdi></span>
                })}
                <span class="row-sub">
                    <RouteLink route=only_this on_navigate class="inline-link">
                        <bdi>{name.unwrap_or_else(|| "An assistant that you forgot".to_string())}</bdi>
                    </RouteLink>
                    <span title=format_ts_iso(action.at)>
                        {format!(" \u{00B7} {}", format_relative_past_ts(action.at))}
                    </span>
                    {action.allowed.then_some(" \u{00B7} You allowed it")}
                </span>
            </div>
            {restorable.with_value(|records| !records.is_empty()).then(|| view! {
                <div class="record-row-actions">
                    <button
                        type="button"
                        class="btn btn-sm"
                        title=restore_name.clone()
                        aria-label=restore_name
                        disabled=move || busy.get()
                        on:click=move |_| restore.run(restorable.get_value())
                    >
                        {restore_label}
                    </button>
                </div>
            })}
            {move_back_label.map(|label| view! {
                <div class="record-row-actions">
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || busy.get()
                        on:click=move |_| move_back.run(call)
                    >
                        {label}
                    </button>
                </div>
            })}
        </li>
    }
}

#[component]
fn Sentence(change: Change, on_navigate: Callback<ConsoleRoute>) -> impl IntoView {
    let (before, after, action) = (change.before(), change.after(), change.action);
    let mut records = change.records;
    let rest = records.split_off(records.len().min(SHOWN_RECORDS));
    let more = rest.len();
    let mut mails = change.mails;
    let other_mails = mails.split_off(mails.len().min(SHOWN_RECORDS));
    let circle = change.circle.filter(|_| records.is_empty());
    view! {
        <div>
            {before}
            " "
            {circle.map(|name| {
                let route = ConsoleRoute::Circles {
                    circle: Some(CircleRouteTarget::Detail(name.clone())),
                };
                view! {
                    "the circle "
                    <RouteLink route on_navigate class="row-title">{name.to_string()}</RouteLink>
                }
            })}
            {record_links(records, on_navigate)}
            {(more > 0).then(|| format!(" and {more} more"))}
            {after}
            {change.other.map(|other| view! { " " <RecordLink record=other on_navigate /> })}
            {(more > 0).then(|| view! {
                <details>
                    <summary>"Show the others"</summary>
                    {record_links(rest, on_navigate)}
                </details>
            })}
            {mail_lines(action, mails)}
            {(!other_mails.is_empty()).then(|| view! {
                <details>
                    <summary>{format!("Show {} more", other_mails.len())}</summary>
                    {mail_lines(action, other_mails)}
                </details>
            })}
        </div>
    }
}

fn file_results(changes: &[FileChangeState]) -> String {
    let (done, failed, unknown) =
        changes
            .iter()
            .fold((0, 0, 0), |(done, failed, unknown), state| match state {
                FileChangeState::Done => (done + 1, failed, unknown),
                FileChangeState::Failed => (done, failed + 1, unknown),
                FileChangeState::Unknown => (done, failed, unknown + 1),
            });
    [
        (done, "completed"),
        (failed, "failed"),
        (unknown, "with unknown result"),
    ]
    .into_iter()
    .filter(|(count, _)| *count != 0)
    .map(|(count, what)| format!("{count} {what}"))
    .collect::<Vec<_>>()
    .join(", ")
}

fn mail_lines(action: CallAction, mails: Vec<ActionMailView>) -> impl IntoView {
    let (failed, unknown) = match action {
        CallAction::SendMail => (
            " (was not sent)",
            " (the server may have accepted this mail. Check before sending again.)",
        ),
        CallAction::DraftMail => (" (was not saved)", " (nobody knows if it was saved)"),
        _ => (" (did not move)", " (nobody knows if it moved)"),
    };
    let addresses = |word: &'static str, list: Vec<MailAddress>| {
        let list: Vec<_> = list.iter().map(ToString::to_string).collect();
        (!list.is_empty()).then(|| view! { {word} <bdi>{list.join(", ")}</bdi> })
    };
    mails
        .into_iter()
        .map(|mail| {
            let subject = mail.subject.map(|subject| match subject.is_empty() {
                true => "No subject".to_string(),
                false => subject,
            });
            view! {
                <div class="row-sub">
                    <bdi>{subject.unwrap_or_else(|| "The details are gone after 90 days".to_string())}</bdi>
                    {mail.sender.filter(|sender| !sender.is_empty()).map(|sender| view! { " \u{00B7} " <bdi>{sender}</bdi> })}
                    {addresses(" \u{00B7} to ", mail.to)}
                    {addresses(" \u{00B7} copy to ", mail.cc)}
                    {match mail.state {
                        MailChangeState::Done => None,
                        MailChangeState::Failed => Some(failed),
                        MailChangeState::Unknown => Some(unknown),
                    }}
                </div>
            }
        })
        .collect_view()
}

fn record_links(
    records: Vec<ActionRecordView>,
    on_navigate: Callback<ConsoleRoute>,
) -> impl IntoView {
    records
        .into_iter()
        .enumerate()
        .map(|(at, record)| {
            view! {
                {(at > 0).then_some(", ")}
                <RecordLink record on_navigate />
            }
        })
        .collect_view()
}

#[component]
fn RecordLink(record: ActionRecordView, on_navigate: Callback<ConsoleRoute>) -> impl IntoView {
    let Some(title) = record.title else {
        return "something that you cannot see any more".into_any();
    };
    let route = if record.in_trash {
        ConsoleRoute::Trash
    } else {
        ConsoleRoute::record(record.id, record.kind)
    };
    view! {
        <RouteLink route on_navigate class="row-title mono-wrap">
            <bdi>{title}</bdi>
        </RouteLink>
        {record.version.map(|version| format!(" (version {version})"))}
        {record.in_trash.then_some(" (in the trash)")}
    }
    .into_any()
}
