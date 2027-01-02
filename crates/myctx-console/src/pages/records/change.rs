use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::ConfirmView;
use myctx_console_api::records::{
    AttachedRecordView, ChangeRecordsRequest, ContentDocumentDetailResponse, DeleteRecordsRequest,
};
use myctx_types::{AuditReason, RecordKind, RecordUuid, Sha256Hex};

use crate::api::{ApiClientError, ConsoleApi};
use crate::pages::access::change_details::ConfirmDetails;
use crate::pages::access::sharing::{LOOK_AGAIN, confirm_spec, not_confirmed};
use crate::pages::records::attachments::{AlsoFiles, Look, shown};
use crate::pages::records::trash::kept_for;
use crate::routes::FlashMessage;
use crate::ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, NotEncryptedHint, format_short_date_ts,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Archive,
    Restore,
    Delete,
}

/// What an owner is asked about a document or file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecordChange {
    action: Action,
    id: RecordUuid,
    kind: RecordKind,
    title: String,
    revision: i32,
}

impl RecordChange {
    fn new(action: Action, record: &ContentDocumentDetailResponse) -> Self {
        Self {
            action,
            id: record.id,
            kind: record.kind,
            title: record.title.clone(),
            revision: record.revision,
        }
    }

    /// Takes it out of the archive if it is there.
    pub(crate) fn archive(record: &ContentDocumentDetailResponse) -> Self {
        let action = if record.archived_at.is_some() {
            Action::Restore
        } else {
            Action::Archive
        };
        Self::new(action, record)
    }

    pub(crate) fn delete(record: &ContentDocumentDetailResponse) -> Self {
        Self::new(Action::Delete, record)
    }

    /// The dialog opens only after the server answered, so until then the button shows it.
    pub(crate) fn deletes(&self) -> bool {
        self.action == Action::Delete
    }

    /// Nothing until the server has said what a deletion changes.
    fn dialog(&self, look: Option<&Look>) -> Option<ConfirmDialogSpec> {
        let (title, kind) = (&self.title, self.kind.as_str());
        Some(match self.action {
            Action::Archive => ConfirmDialogSpec {
                title: format!("Archive \"{title}\"?"),
                body: format!(
                    "The lists and the search hide the {kind}. The filter Archived shows it, and you can restore it. Everybody who can open it still can."
                ),
                confirm_label: "Archive".to_string(),
                danger: false,
            },
            Action::Restore => ConfirmDialogSpec {
                title: format!("Restore \"{title}\"?"),
                body: format!("The lists and the search show the {kind} again."),
                confirm_label: "Restore".to_string(),
                danger: false,
            },
            Action::Delete => {
                let look = look?;
                let mut spec = confirm_spec(&look.view, "Delete");
                let it = if look.files.is_empty() { "it" } else { "them" };
                spec.body += &format!(
                    "\nBackups, copies and imports can keep {it}. A password that leaked must still be changed."
                );
                spec
            }
        })
    }
}

/// What the page of a record asks the server. Each answer can open a dialog, so only one can wait at a time.
#[derive(Clone, Copy, Default)]
pub(crate) struct Questions(RwSignal<Vec<Signal<bool>>>);

impl Questions {
    /// Those of the page around the caller.
    pub(crate) fn of_page() -> Self {
        use_context().unwrap_or_default()
    }

    /// Counts as long as the caller is on the page, because later its answer opens nothing.
    pub(crate) fn add(self, waits: impl Fn() -> bool + Send + Sync + 'static) {
        let waits = Signal::derive(waits);
        self.0.update(|all| all.push(waits));
        on_cleanup(move || {
            let _ = self.0.try_update(|all| all.retain(|one| *one != waits));
        });
    }

    pub(crate) fn any(self) -> bool {
        self.0
            .try_with(|all| all.iter().any(|waits| waits.try_get() == Some(true)))
            .unwrap_or_default()
    }
}

/// Archives, restores or deletes a document or file, and the files on it that the person ticks.
#[component]
pub(crate) fn RecordChangeDialog(
    api_store: StoredValue<ConsoleApi>,
    change: RwSignal<Option<RecordChange>>,
    /// The record is gone, so leave its page.
    on_deleted: Callback<()>,
    /// Lists show something else now, also if the person left the page before.
    on_changed: Callback<()>,
    /// The record changed, now or meanwhile, so load it again.
    on_reload: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let busy = RwSignal::new(false);
    let reason = RwSignal::new(String::new());
    let also = RwSignal::new(Vec::<AttachedRecordView>::new());
    let look = RwSignal::new(Option::<Look>::None);
    let kept_for = StoredValue::new(kept_for());
    Questions::of_page().add(move || change.with(Option::is_some));
    let close = move || {
        look.set(None);
        change.set(None);
    };
    let send =
        move |asked: RecordChange, files: Vec<AttachedRecordView>, seen: Option<Sha256Hex>| {
            let (Some(client), Some(alive_tok)) = (api_store.try_get_value(), alive.token()) else {
                return;
            };
            if busy.get_untracked() {
                return;
            }
            let reason = match reason.with_untracked(|text| AuditReason::try_optional(Some(text))) {
                Ok(reason) => reason,
                Err(err) => {
                    let _ = on_flash.try_run(FlashMessage::err(err.to_string()));
                    return;
                }
            };
            let kept = kept_for.with_value(Option::is_some);
            busy.set(true);
            spawn_local(async move {
                let (ids, expected_revisions) = shown((asked.id, asked.revision), &files);
                let confirmed = seen.is_some();
                let res = if asked.action == Action::Delete {
                    let req = DeleteRecordsRequest {
                        ids,
                        expected_revisions,
                        seen,
                        reason,
                    };
                    client.delete_records(&req).await.map(|deleted| {
                        if kept {
                            format!(
                                "Moved to the trash. You can restore it until {}.",
                                format_short_date_ts(deleted.purge_at, None)
                            )
                        } else {
                            "Deleted for good.".to_string()
                        }
                    })
                } else {
                    let req = ChangeRecordsRequest {
                        ids,
                        expected_revisions,
                        reason,
                    };
                    if asked.action == Action::Archive {
                        let archived = client.archive_records(&req).await;
                        archived.map(|_| "Archived. The filter Archived shows it.".to_string())
                    } else {
                        let restored = client.restore_records(&req).await;
                        restored.map(|_| "Restored.".to_string())
                    }
                };
                let on_page = alive_tok.load(Ordering::Acquire);
                if on_page {
                    busy.set(false);
                }
                if let Some(view) = res.as_ref().err().and_then(ApiClientError::to_confirm) {
                    if on_page {
                        if confirmed {
                            let _ = on_flash.try_run(FlashMessage::err(LOOK_AGAIN));
                        }
                        look.set(Some(Look { view, files }));
                    } else {
                        let _ = on_flash.try_run(FlashMessage::err(not_confirmed(&view)));
                    }
                    return;
                }
                if on_page {
                    close();
                }
                match res {
                    Ok(message) => {
                        let _ = on_flash.try_run(FlashMessage::ok(message));
                        let _ = on_changed.try_run(());
                        if on_page {
                            let next = if asked.action == Action::Delete {
                                on_deleted
                            } else {
                                on_reload
                            };
                            let _ = next.try_run(());
                        }
                    }
                    Err(err) if err.requires_auth_redirect() => {
                        let _ = on_auth_err.try_run(err);
                    }
                    Err(err) => {
                        let out_of_date = err.is_out_of_date();
                        let _ = on_flash.try_run(FlashMessage::err(err.message));
                        if out_of_date {
                            let _ = on_reload.try_run(());
                        }
                    }
                }
            });
        };
    let confirm = Callback::new(move |()| {
        let Some(asked) = change.get_untracked() else {
            return;
        };
        let ticked = also.get_untracked();
        let (files, seen) = match look.get_untracked() {
            Some(look) => look.confirmed(ticked),
            None => (ticked, None),
        };
        send(asked, files, seen);
    });
    Effect::new(move || {
        if let Some(asked) = change.get().filter(|asked| asked.action == Action::Delete) {
            reason.set(String::new());
            send(asked, Vec::new(), None);
        }
    });

    move || {
        change.get().and_then(|asked| {
            let look = look.get();
            let spec = asked.dialog(look.as_ref())?;
            also.set(Vec::new());
            reason.set(String::new());
            let with_files = look.as_ref().is_some_and(|look| !look.files.is_empty());
            // One of the effects names the files that stay.
            let details = look.map(|look| ConfirmView { files_left_out: Vec::new(), ..look.view });
            Some(view! {
                <ConfirmModal
                    spec=spec
                    busy=busy.into()
                    on_confirm=confirm
                    on_cancel=Callback::new(move |()| close())
                >
                    {details.map(|look| view! { <ConfirmDetails look /> })}
                    {(asked.action != Action::Delete).then(|| view! {
                        <form on:submit=move |ev: ev::SubmitEvent| {
                            ev.prevent_default();
                            confirm.run(());
                        }>
                            <label class="field">
                                <span>"Reason (optional)"</span>
                                <input
                                    type="text"
                                    maxlength="500"
                                    autocomplete="off"
                                    aria-describedby="archive-reason-note"
                                    disabled=move || busy.get()
                                    prop:value=move || reason.get()
                                    on:input=move |ev| reason.set(event_target_value(&ev))
                                />
                            </label>
                            <NotEncryptedHint id="archive-reason-note" />
                        </form>
                    })}
                    {(asked.kind == RecordKind::Document && !with_files).then(|| {
                        let (legend, keep): (_, fn(&AttachedRecordView) -> bool) = match asked.action {
                            Action::Archive => ("Archive its files too", |found| !found.archived),
                            Action::Restore => ("Restore its files too", |found| found.archived),
                            Action::Delete => ("Also delete its files. Otherwise they stay.", |_| true),
                        };
                        view! {
                            <AlsoFiles
                                api_store=api_store
                                document_id=asked.id
                                legend=legend
                                keep=keep
                                also=also
                                busy=busy
                                on_auth_err=on_auth_err
                            />
                        }
                    })}
                </ConfirmModal>
            })
        })
    }
}
