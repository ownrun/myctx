use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::records::{AttachedRecordView, SetSensitiveRequest};
use myctx_types::{RecordKind, RecordUuid, Sha256Hex};

use crate::api::{ApiClientError, ConsoleApi};
use crate::pages::access::change_details::ConfirmDetails;
use crate::pages::access::sharing::{LOOK_AGAIN, confirm_spec, not_confirmed};
use crate::pages::records::attachments::{AlsoFiles, Look, shown};
use crate::pages::records::change::Questions;
use crate::pages::records::page::clear_local_drafts_of;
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

/// The text of the button that opens the dialog. If the record is sensitive now, the server answers first.
pub(crate) fn sensitive_label(
    change: RwSignal<Option<SensitiveChange>>,
    id: RecordUuid,
    sensitive: bool,
) -> &'static str {
    let asks = change.with(|now| now.as_ref().is_some_and(|now| now.id == id));
    match (sensitive, asks) {
        (true, true) => "Checking...",
        (true, false) => "Mark as not sensitive",
        (false, _) => "Mark as sensitive",
    }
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
    let look = RwSignal::new(Option::<Look>::None);
    Questions::of_page().add(move || change.with(Option::is_some));
    let close = move || {
        look.set(None);
        change.set(None);
    };
    let send =
        move |record: SensitiveChange, files: Vec<AttachedRecordView>, seen: Option<Sha256Hex>| {
            let (Some(client), Some(alive_tok)) = (api_store.try_get_value(), alive.token()) else {
                return;
            };
            if busy.get_untracked() {
                return;
            }
            busy.set(true);
            spawn_local(async move {
                let (ids, expected_revisions) = shown((record.id, record.revision), &files);
                let confirmed = seen.is_some();
                let req = SetSensitiveRequest {
                    ids,
                    expected_revisions,
                    sensitive: !record.sensitive,
                    seen,
                    reason: None,
                };
                let res = client.set_sensitive(&req).await;
                if req.sensitive && res.is_ok() {
                    clear_local_drafts_of(&req.ids);
                }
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
        };
    let confirm = Callback::new(move |()| {
        let Some(record) = change.get_untracked() else {
            return;
        };
        let ticked = also.get_untracked();
        let (files, seen) = match look.get_untracked() {
            Some(look) => look.confirmed(ticked),
            None => (ticked, None),
        };
        send(record, files, seen);
    });
    // The server says first what it changes that a record is no longer sensitive.
    Effect::new(move || {
        if let Some(record) = change.get().filter(|record| record.sensitive) {
            send(record, Vec::new(), None);
        }
    });

    move || {
        change.get().and_then(|record| {
            let look = look.get();
            also.set(Vec::new());
            let spec = if record.sensitive {
                confirm_spec(&look.as_ref()?.view, "Mark as not sensitive")
            } else {
                let lost = match record.kind {
                    RecordKind::Document => String::new(),
                    RecordKind::File => format!(" {LOST_TEXT}"),
                };
                ConfirmDialogSpec {
                    title: format!("Mark {} as sensitive?", record.title),
                    body: format!("Assistants then have to ask you before they read it. Each document or file you mark loses its search aliases for good. All assistant approvals for it end. People it is shared with can still open it. The database keeps the text encrypted, so nobody finds it by its text any more, only by its title and tags. Whoever runs this server can read it.{lost}"),
                    confirm_label: "Mark as sensitive".to_string(),
                    danger: false,
                }
            };
            let was_sensitive = record.sensitive;
            let with_files = look.as_ref().is_some_and(|look| !look.files.is_empty());
            Some(view! {
                <ConfirmModal
                    spec=spec
                    busy=busy.into()
                    on_confirm=confirm
                    on_cancel=Callback::new(move |()| close())
                >
                    {look.map(|look| view! { <ConfirmDetails look=look.view /> })}
                    {(record.kind == RecordKind::Document && !with_files).then(|| view! {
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
            })
        })
    }
}
