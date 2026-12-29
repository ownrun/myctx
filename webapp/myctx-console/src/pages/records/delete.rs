use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::records::{AttachedRecordView, ChangeRecordsRequest};
use myctx_types::{RecordKind, RecordUuid};

use crate::api::{ApiClientError, ConsoleApi};
use crate::pages::records::attachments::{AlsoFiles, shown};
use crate::routes::FlashMessage;
use crate::ui::{AliveGuard, ConfirmDialogSpec, ConfirmModal, format_short_date_ts};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecordToDelete {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub title: String,
    pub revision: i32,
    /// The titles of the documents that a file is on, as far as the person can see them.
    pub on_documents: Vec<String>,
}

/// Moves a document or file to the trash, and the files on it that the person ticks.
#[component]
pub(crate) fn DeleteRecordDialog(
    api_store: StoredValue<ConsoleApi>,
    deleting: RwSignal<Option<RecordToDelete>>,
    /// The record is gone, so leave its page.
    on_deleted: Callback<()>,
    /// Also if the person left the page before.
    on_changed: Callback<()>,
    /// The record changed meanwhile, so load it again.
    on_reload: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let busy = RwSignal::new(false);
    let also = RwSignal::new(Vec::<AttachedRecordView>::new());
    let confirm = Callback::new(move |()| {
        let (Some(record), Some(client), Some(alive_tok)) = (
            deleting.get_untracked(),
            api_store.try_get_value(),
            alive.token(),
        ) else {
            return;
        };
        let ticked = also.get_untracked();
        busy.set(true);
        spawn_local(async move {
            let (ids, expected_revisions) = shown((record.id, record.revision), &ticked);
            let req = ChangeRecordsRequest {
                ids,
                expected_revisions,
                reason: None,
            };
            let res = client.delete_records(&req).await;
            let on_page = alive_tok.load(Ordering::Acquire);
            if on_page {
                busy.set(false);
                deleting.set(None);
            }
            match res {
                Ok(deleted) => {
                    let _ = on_flash.try_run(FlashMessage::ok(format!(
                        "Moved to the trash. You can restore it until {}.",
                        format_short_date_ts(deleted.purge_at, None)
                    )));
                    let _ = on_changed.try_run(());
                    if on_page {
                        let _ = on_deleted.try_run(());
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
        deleting.get().map(|record| {
            also.set(Vec::new());
            let on_documents = if record.on_documents.is_empty() {
                String::new()
            } else {
                format!(" It is also taken off: {}.", record.on_documents.join(", "))
            };
            let spec = ConfirmDialogSpec {
                title: format!("Delete \"{}\"?", record.title),
                body: format!(
                    "It goes to the trash, and nobody can open it.{on_documents} You can restore it for some days. Backups, copies and imports can keep it. A password that leaked must still be changed."
                ),
                confirm_label: "Delete".to_string(),
                danger: true,
            };
            view! {
                <ConfirmModal
                    spec=spec
                    busy=busy.into()
                    on_confirm=confirm
                    on_cancel=Callback::new(move |()| deleting.set(None))
                >
                    {(record.kind == RecordKind::Document).then(|| view! {
                        <AlsoFiles
                            api_store=api_store
                            document_id=record.id
                            legend="Also delete its files. Otherwise they stay."
                            keep=|_| true
                            also=also
                            busy=busy
                            on_auth_err=on_auth_err
                        />
                    })}
                </ConfirmModal>
            }
        })
    }
}
