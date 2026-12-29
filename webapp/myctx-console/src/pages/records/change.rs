use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::records::{
    AttachedRecordView, ChangeRecordsRequest, ContentDocumentDetailResponse,
};
use myctx_types::{AuditReason, RecordKind, RecordUuid};

use crate::api::{ApiClientError, ConsoleApi};
use crate::pages::records::attachments::{AlsoFiles, shown};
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
    /// The titles of the documents that a file is on, as far as the person can see them.
    on_documents: Vec<String>,
}

impl RecordChange {
    fn new(action: Action, record: &ContentDocumentDetailResponse) -> Self {
        Self {
            action,
            id: record.id,
            kind: record.kind,
            title: record.title.clone(),
            revision: record.revision,
            on_documents: record
                .attached_to
                .iter()
                .map(|document| document.title.clone())
                .collect(),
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

    fn dialog(&self, kept_for: Option<&str>) -> ConfirmDialogSpec {
        let (title, kind) = (&self.title, self.kind.as_str());
        match self.action {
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
                let on_documents = if self.on_documents.is_empty() {
                    String::new()
                } else {
                    format!(" It is also taken off: {}.", self.on_documents.join(", "))
                };
                let (title, gone) = match kept_for {
                    Some(time) => (
                        format!("Delete \"{title}\"?"),
                        format!(
                            "It goes to the trash, and nobody can open it.{on_documents} You can restore it for {time}."
                        ),
                    ),
                    None => (
                        format!("Delete \"{title}\" for good?"),
                        format!(
                            "This server has no trash, so nobody can open or restore it.{on_documents}"
                        ),
                    ),
                };
                ConfirmDialogSpec {
                    title,
                    body: format!(
                        "{gone} Backups, copies and imports can keep it. A password that leaked must still be changed."
                    ),
                    confirm_label: "Delete".to_string(),
                    danger: true,
                }
            }
        }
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
    let kept_for = StoredValue::new(kept_for());
    let confirm = Callback::new(move |()| {
        let (Some(asked), Some(client), Some(alive_tok)) = (
            change.get_untracked(),
            api_store.try_get_value(),
            alive.token(),
        ) else {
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
        let ticked = also.get_untracked();
        let kept = kept_for.with_value(Option::is_some);
        busy.set(true);
        spawn_local(async move {
            let (ids, expected_revisions) = shown((asked.id, asked.revision), &ticked);
            let req = ChangeRecordsRequest {
                ids,
                expected_revisions,
                reason,
            };
            let res = match asked.action {
                Action::Archive => client
                    .archive_records(&req)
                    .await
                    .map(|_| "Archived. The filter Archived shows it.".to_string()),
                Action::Restore => client
                    .restore_records(&req)
                    .await
                    .map(|_| "Restored.".to_string()),
                Action::Delete => client.delete_records(&req).await.map(|deleted| {
                    if kept {
                        format!(
                            "Moved to the trash. You can restore it until {}.",
                            format_short_date_ts(deleted.purge_at, None)
                        )
                    } else {
                        "Deleted for good.".to_string()
                    }
                }),
            };
            let on_page = alive_tok.load(Ordering::Acquire);
            if on_page {
                busy.set(false);
                change.set(None);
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
    });

    move || {
        change.get().map(|asked| {
            also.set(Vec::new());
            reason.set(String::new());
            let spec = kept_for.with_value(|time| asked.dialog(time.as_deref()));
            view! {
                <ConfirmModal
                    spec=spec
                    busy=busy.into()
                    on_confirm=confirm
                    on_cancel=Callback::new(move |()| change.set(None))
                >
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
                    {(asked.kind == RecordKind::Document).then(|| {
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
            }
        })
    }
}
