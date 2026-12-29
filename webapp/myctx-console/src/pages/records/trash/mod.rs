use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::records::{
    DeleteNowRequest, OverdueTrashView, RestoreFromTrashRequest, TrashEntryView,
};
use myctx_types::RecordKind;

use crate::api::{ApiClientError, ConsoleApi};
use crate::components::{Loaded, PageFrame};
use crate::routes::FlashMessage;
use crate::ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, EmptyState, Icon, IconName, IconSize, MascotScene,
    format_person, format_place, format_relative_future_ts, format_relative_past_ts,
    format_short_date_ts, format_ts_iso, try_focus,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Restore,
    DeleteNow,
}

/// For how many days the server keeps what is deleted. The console provides it to all pages.
#[derive(Clone, Copy)]
pub struct TrashDays(pub u16);

/// How long an owner can restore what is deleted, such as "30 days". Nothing if that is final.
pub(crate) fn kept_for() -> Option<String> {
    match use_context::<TrashDays>() {
        None | Some(TrashDays(0)) => None,
        Some(TrashDays(1)) => Some("1 day".to_string()),
        Some(TrashDays(days)) => Some(format!("{days} days")),
    }
}

/// Deleted records and earlier versions that the person can still restore.
#[component]
pub fn TrashView(
    api: ConsoleApi,
    /// Counts and prefixes change with a restored record.
    on_changed: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let api = StoredValue::new(api);
    let empty_hint = StoredValue::new(match kept_for() {
        Some(time) => format!("What you delete stays here for {time}, and you can restore it."),
        None => "This server has no trash. What you delete is gone for good.".to_string(),
    });
    let reload = RwSignal::new(0u32);
    let busy = RwSignal::new(false);
    // The server says who can open it. This disables no button, because a disabled one loses the focus.
    let asking = RwSignal::new(false);
    let alive = AliveGuard::new();
    // With who can open it after a restore, or nothing to delete it for good.
    let confirming = RwSignal::new(Option::<(TrashEntryView, Option<String>)>::None);

    let run = Callback::new(move |(action, entry): (Action, TrashEntryView)| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        let version_id = entry.version_id;
        let call = api.with_value(|api| match action {
            Action::Restore => {
                api.restore_from_trash(entry.id, &RestoreFromTrashRequest { version_id })
            }
            Action::DeleteNow => {
                let purge_at = entry.purge_at;
                api.delete_now(
                    entry.id,
                    &DeleteNowRequest {
                        version_id,
                        purge_at,
                    },
                )
            }
        });
        spawn_local(async move {
            let res = call.await;
            let _ = busy.try_set(false);
            let _ = confirming.try_set(None);
            match res {
                Ok(_) => {
                    let text = match (action, entry.version_id) {
                        (Action::DeleteNow, _) => "Deleted for good.",
                        (Action::Restore, Some(_)) => "Restored. It is in the history again.",
                        (Action::Restore, None) => {
                            "Restored as it was. The people it was shared with can see it again."
                        }
                    };
                    let _ = on_flash.try_run(FlashMessage::ok(text.to_string()));
                    let _ = on_changed.try_run(());
                }
                Err(err) if err.requires_auth_redirect() => {
                    let _ = on_auth_err.try_run(err);
                }
                Err(err) => {
                    let _ = on_flash.try_run(FlashMessage::err(err.message));
                }
            }
            // Also after an error: another tab may have restored or deleted it.
            let _ = reload.try_update(|n| *n += 1);
        });
    });

    let ask_restore = Callback::new(move |entry: TrashEntryView| {
        let Some(alive) = alive.token().filter(|_| !asking.get_untracked()) else {
            return;
        };
        asking.set(true);
        let version_id = entry.version_id;
        let call = api.with_value(|api| {
            api.who_can_open_restored(entry.id, &RestoreFromTrashRequest { version_id })
        });
        spawn_local(async move {
            let res = call.await;
            if !alive.load(Ordering::Acquire) {
                return;
            }
            let _ = asking.try_set(false);
            match res {
                Ok(found) => {
                    let _ = confirming.try_set(Some((entry, Some(found.who_can_open))));
                }
                Err(err) if err.requires_auth_redirect() => {
                    let _ = on_auth_err.try_run(err);
                }
                Err(err) => {
                    let _ = on_flash.try_run(FlashMessage::err(err.message));
                    let _ = reload.try_update(|n| *n += 1);
                }
            }
        });
    });

    let ask_delete = Callback::new(move |entry: TrashEntryView| {
        if !asking.get_untracked() {
            confirming.set(Some((entry, None)));
        }
    });

    view! {
        <PageFrame title=Signal::stored("Trash".to_string())>
            <Loaded
                load=move || {
                    reload.track();
                    api.with_value(ConsoleApi::trash)
                }
                on_auth_err=on_auth_err
                show=move |trash| {
                    let empty = trash.entries.is_empty();
                    // The button that the person pressed is gone.
                    let section = NodeRef::<leptos::html::Section>::new();
                    Effect::new(move || {
                        if let Some(section) = section.get()
                            && reload.get_untracked() > 0
                        {
                            // After the dialog, which gives the focus back when it closes.
                            request_animation_frame(move || {
                                try_focus(&section);
                            });
                        }
                    });
                    view! {
                        <section aria-label="Trash" tabindex="-1" node_ref=section>
                            <OverdueNote overdue=trash.overdue />
                            {empty.then(|| view! {
                                <EmptyState
                                    scene=MascotScene::Empty
                                    title="The trash is empty"
                                    description=empty_hint.get_value()
                                />
                            })}
                            {(!empty).then(|| view! {
                                <p class="hint">"Only owners see this. You can restore each one until its days are over."</p>
                            })}
                            <ul class="flush-list record-rows" aria-label="Deleted records">
                                {trash.entries.into_iter().map(|entry| view! {
                                    <TrashRow entry busy ask_restore ask_delete />
                                }).collect_view()}
                            </ul>
                        </section>
                    }
                }
            />
            {move || confirming.get().map(|(entry, who_can_open)| {
                let what = trash_title(&entry);
                let (action, spec) = match who_can_open {
                    Some(who_can_open) => {
                        let back = match entry.version_id {
                            Some(_) => "It is in the history again afterwards.",
                            None => "It comes back as it was.",
                        };
                        (Action::Restore, ConfirmDialogSpec {
                            title: format!("Restore \"{what}\"?"),
                            body: format!("{back} {who_can_open}"),
                            confirm_label: "Restore".to_string(),
                            danger: false,
                        })
                    }
                    None => (Action::DeleteNow, ConfirmDialogSpec {
                            title: format!("Delete \"{what}\" for good?"),
                            body: "Nobody can open or restore it afterwards. Backups keep a copy until they expire, and people or assistants may have copied it. A password that leaked must still be changed.".to_string(),
                            confirm_label: "Delete now".to_string(),
                            danger: true,
                        }),
                };
                view! {
                    <ConfirmModal
                        spec=spec
                        busy=busy.into()
                        on_confirm=Callback::new(move |()| run.run((action, entry.clone())))
                        on_cancel=Callback::new(move |()| confirming.set(None))
                    />
                }
            })}
        </PageFrame>
    }
}

fn trash_title(entry: &TrashEntryView) -> String {
    match entry.version {
        Some(version) => format!("{} (version {version})", entry.title),
        None => entry.title.clone(),
    }
}

/// The clean-up runs once a day, so what is overdue means that it does not run. Never names a record.
#[component]
fn OverdueNote(overdue: OverdueTrashView) -> impl IntoView {
    let count = |n: i64, one: &str, many: &str| {
        (n > 0).then(|| format!("{n} {}", if n == 1 { one } else { many }))
    };
    let parts: Vec<String> = [
        count(overdue.records, "record", "records"),
        count(overdue.versions, "earlier version", "earlier versions"),
    ]
    .into_iter()
    .flatten()
    .collect();
    let total = overdue.records + overdue.versions;
    (total > 0).then(|| {
        let since = overdue
            .since
            .map(|ts| format!(" since {}", format_short_date_ts(ts, None)))
            .unwrap_or_default();
        view! {
            <p class="flash" role="note">
                {format!(
                    "{} waiting to be removed from the server{since}. Nobody can open {} any more. If this stays for more than a day, ask your administrator to run the clean-up (myctx gc).",
                    parts.join(" and "),
                    if total == 1 { "it" } else { "them" },
                )}
            </p>
        }
    })
}

#[component]
fn TrashRow(
    entry: TrashEntryView,
    busy: RwSignal<bool>,
    ask_restore: Callback<TrashEntryView>,
    ask_delete: Callback<TrashEntryView>,
) -> impl IntoView {
    let title = trash_title(&entry);
    let (icon, kind) = match entry.kind {
        RecordKind::Document => (IconName::FileText, "Document"),
        RecordKind::File => (IconName::Paperclip, "File"),
    };
    let deleted = entry.deleted_at.map(|at| {
        format!(
            " \u{00B7} Deleted {} by {}",
            format_relative_past_ts(at),
            format_person(&entry.deleted_by)
        )
    });
    let place = format_place(&entry.space, &entry.prefix);
    let gone = format_relative_future_ts(entry.purge_at);
    let other_owners = entry.other_owners;
    let gone_iso = format_ts_iso(entry.purge_at);
    let restore_label = format!("Restore {title}");
    let delete_label = format!("Delete {title} now");
    let entry = StoredValue::new(entry);
    view! {
        <li class="flush-row record-row">
            <span role="img" aria-label=kind title=kind>
                <Icon name=icon size=IconSize::Sm />
            </span>
            <div class="row-main">
                <span class="row-title mono-wrap">{title}</span>
                <span class="row-sub">{place}{deleted}</span>
                <span class="row-sub" title=gone_iso>
                    {format!("Gone for good {gone}")}
                    {other_owners.then_some(". Until then its other owners can restore it too.")}
                </span>
            </div>
            <div class="record-row-actions">
                <button
                    type="button"
                    class="btn btn-sm"
                    aria-label=restore_label
                    disabled=move || busy.get()
                    on:click=move |_| ask_restore.run(entry.get_value())
                >
                    "Restore"
                </button>
                {(!other_owners).then(|| view! {
                    <button
                        type="button"
                        class="btn btn-sm btn-danger"
                        aria-label=delete_label
                        disabled=move || busy.get()
                        on:click=move |_| ask_delete.run(entry.get_value())
                    >
                        "Delete now"
                    </button>
                })}
            </div>
        </li>
    }
}
