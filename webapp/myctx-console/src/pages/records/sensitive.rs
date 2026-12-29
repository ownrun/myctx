use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::records::{AttachedRecordView, SetSensitiveRequest};
use myctx_types::{RecordKind, RecordUuid};

use super::attachments::{AlsoFiles, shown};
use super::page::clear_local_drafts_of;
use crate::api::{ApiClientError, ConsoleApi};
use crate::routes::FlashMessage;
use crate::ui::{AliveGuard, ConfirmDialogSpec, ConfirmModal};

/// The server reads text files again, but it cannot read PDFs and scans.
const LOST_TEXT: &str = "The saved text of PDFs and scans is deleted for good, also that of earlier versions. It does not come back if you mark the file as not sensitive later.";

/// The record that becomes sensitive, or ordinary if it is sensitive now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SensitiveChange {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub title: String,
    pub revision: i32,
    pub sensitive: bool,
}

#[component]
pub(crate) fn SensitiveDialog(
    api_store: StoredValue<ConsoleApi>,
    change: RwSignal<Option<SensitiveChange>>,
    on_done: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let busy = RwSignal::new(false);
    let also = RwSignal::new(Vec::<AttachedRecordView>::new());
    let confirm = Callback::new(move |()| {
        let (Some(record), Some(client), Some(alive_tok)) = (
            change.get_untracked(),
            api_store.try_get_value(),
            alive.token(),
        ) else {
            return;
        };
        let ticked = also.get_untracked();
        busy.set(true);
        spawn_local(async move {
            let (ids, expected_revisions) = shown((record.id, record.revision), &ticked);
            let req = SetSensitiveRequest {
                ids,
                expected_revisions,
                sensitive: !record.sensitive,
                reason: None,
            };
            let res = client.set_sensitive(&req).await;
            if req.sensitive && res.is_ok() {
                clear_local_drafts_of(&req.ids);
            }
            if !alive_tok.load(Ordering::Acquire) {
                crate::ui::report_browser_error(res, "change whether a record is sensitive");
                return;
            }
            busy.set(false);
            change.set(None);
            match res {
                Ok(_) => {
                    let _ = on_flash.try_run(FlashMessage::ok(format!(
                        "The {} is {} sensitive.",
                        record.kind.as_str(),
                        if record.sensitive { "no longer" } else { "now" }
                    )));
                    let _ = on_done.try_run(());
                }
                Err(err) if err.requires_auth_redirect() => {
                    let _ = on_auth_err.try_run(err);
                }
                Err(err) => {
                    let out_of_date = err.is_out_of_date();
                    let _ = on_flash.try_run(FlashMessage::err(err.message));
                    if out_of_date {
                        let _ = on_done.try_run(());
                    }
                }
            }
        });
    });

    move || {
        change.get().map(|record| {
            also.set(Vec::new());
            let kinds = match record.kind {
                RecordKind::Document => "documents",
                RecordKind::File => "files",
            };
            let spec = if record.sensitive {
                ConfirmDialogSpec {
                    title: format!("Mark {} as not sensitive?", record.title),
                    body: format!(
                        "Assistants that may read your {kinds} can then read it without asking."
                    ),
                    confirm_label: "Mark as not sensitive".to_string(),
                    danger: true,
                }
            } else {
                let lost = match record.kind {
                    RecordKind::Document => String::new(),
                    RecordKind::File => format!(" {LOST_TEXT}"),
                };
                ConfirmDialogSpec {
                    title: format!("Mark {} as sensitive?", record.title),
                    body: format!("Assistants then have to ask you before they read it. People it is shared with can still open it. The database keeps the text encrypted, so nobody finds it by its text any more, only by its title and tags. Whoever runs this server can read it.{lost}"),
                    confirm_label: "Mark as sensitive".to_string(),
                    danger: false,
                }
            };
            let was_sensitive = record.sensitive;
            view! {
                <ConfirmModal
                    spec=spec
                    busy=busy.into()
                    on_confirm=confirm
                    on_cancel=Callback::new(move |()| change.set(None))
                >
                    {(record.kind == RecordKind::Document).then(|| view! {
                        <AlsoFiles
                            api_store=api_store
                            document_id=record.id
                            legend="Also its files"
                            keep=if was_sensitive {
                                |found| found.record.sensitive
                            } else {
                                |found| !found.record.sensitive
                            }
                            also=also
                            busy=busy
                            on_auth_err=on_auth_err
                        />
                        <Show when=move || !was_sensitive && !also.with(Vec::is_empty)>
                            <p class="hint" role="status">{LOST_TEXT}</p>
                        </Show>
                    })}
                </ConfirmModal>
            }
        })
    }
}
