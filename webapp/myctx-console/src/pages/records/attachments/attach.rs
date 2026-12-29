use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::RecordRef;
use myctx_console_api::records::{
    ContentFileView, CreateDocumentLinkRequest, DeleteDocumentLinkRequest,
};
use myctx_types::{LinkRelation, RecordKind, RecordUuid};

use crate::api::{ApiClientError, ConsoleApi};
use crate::components::{PickedRecord, RecordPicker};
use crate::pages::access::sharing::SharingOffer;
use crate::routes::FlashMessage;
use crate::ui::{AliveGuard, ConfirmDialogSpec, ConfirmModal, Icon, IconName, IconSize};

const ATTACHMENT: &str = "attachment";

/// Puts a file that is stored already on the document too.
#[component]
pub(super) fn AttachExisting(
    api_store: StoredValue<ConsoleApi>,
    document_id: RecordUuid,
    files: Signal<Vec<ContentFileView>>,
    offer: RwSignal<Option<SharingOffer>>,
    on_reload_doc: Callback<()>,
    /// Lists show something else now, also if the person left the page before.
    on_changed: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let open = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let attached = Signal::derive(move || files.with(|all| all.iter().map(|f| f.id).collect()));

    let attach = Callback::new(move |picked: PickedRecord| {
        let (Some(client), Some(alive_tok), Ok(relation)) = (
            api_store.try_get_value(),
            alive.token(),
            LinkRelation::try_new(ATTACHMENT),
        ) else {
            return;
        };
        busy.set(true);
        spawn_local(async move {
            let req = CreateDocumentLinkRequest {
                to_id: picked.id,
                relation,
                note: None,
                reason: None,
            };
            let res = client.create_document_link(document_id, &req).await;
            if res.is_ok() {
                let _ = on_changed.try_run(());
            }
            if !alive_tok.load(Ordering::Acquire) {
                crate::ui::report_browser_error(res, "attach a file");
                return;
            }
            busy.set(false);
            match res {
                Ok(link) => {
                    open.set(false);
                    let file = RecordRef {
                        id: picked.id,
                        title: picked.title,
                        sensitive: picked.sensitive,
                    };
                    let _ = on_flash.try_run(FlashMessage::ok(format!("Attached {}.", file.title)));
                    offer.set(
                        link.cannot_see
                            .and_then(|cannot_see| SharingOffer::share_file(&file, cannot_see)),
                    );
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) if err.requires_auth_redirect() => {
                    let _ = on_auth_err.try_run(err);
                }
                Err(err) => {
                    let out_of_date = err.is_out_of_date();
                    let _ = on_flash.try_run(FlashMessage::err(err.message));
                    if out_of_date {
                        let _ = on_reload_doc.try_run(());
                    }
                }
            }
        });
    });

    view! {
        <Show
            when=move || open.get()
            fallback=move || view! {
                <button type="button" class="btn btn-sm attach-existing-btn" on:click=move |_| open.set(true)>
                    <Icon name=IconName::Link size=IconSize::Sm />
                    <span>"Attach existing file"</span>
                </button>
            }
        >
            <div class="flush-form">
                <RecordPicker
                    api=api_store.get_value()
                    kind=RecordKind::File
                    placeholder="Search your files..."
                    aria_label="Find a file to attach"
                    newest_first=true
                    exclude=attached
                    disabled=busy
                    on_pick=attach
                    on_auth_err=on_auth_err
                />
                <div>
                    <button type="button" class="btn btn-sm" on:click=move |_| open.set(false)>"Cancel"</button>
                </div>
            </div>
        </Show>
    }
}

/// A file that comes off a document. The link belongs to the document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Detach {
    pub document: RecordUuid,
    pub file: RecordUuid,
    /// As the page names it, such as "lease.pdf" or "from Summer trip".
    pub what: String,
}

/// Takes a file off a document. The file itself stays.
#[component]
pub(crate) fn DetachDialog(
    api_store: StoredValue<ConsoleApi>,
    detach: RwSignal<Option<Detach>>,
    on_done: Callback<()>,
    /// Lists show something else now, also if the person left the page before.
    on_changed: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let busy = RwSignal::new(false);
    let confirm = Callback::new(move |()| {
        let (Some(asked), Some(client), Some(alive_tok), Ok(relation)) = (
            detach.get_untracked(),
            api_store.try_get_value(),
            alive.token(),
            LinkRelation::try_new(ATTACHMENT),
        ) else {
            return;
        };
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        spawn_local(async move {
            let req = DeleteDocumentLinkRequest {
                to_id: asked.file,
                relation,
                direction: None,
                reason: None,
            };
            let res = client.delete_document_link(asked.document, &req).await;
            if alive_tok.load(Ordering::Acquire) {
                busy.set(false);
                detach.set(None);
            }
            match res {
                Ok(_) => {
                    let _ = on_flash.try_run(FlashMessage::ok(format!("Detached {}.", asked.what)));
                    let _ = on_changed.try_run(());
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
        detach.get().map(|asked| {
            let spec = ConfirmDialogSpec {
                title: format!("Detach {}?", asked.what),
                body: "The file is not deleted. It stays where it is, and everybody it is shared with still sees it.".to_string(),
                confirm_label: "Detach".to_string(),
                danger: false,
            };
            view! {
                <ConfirmModal
                    spec=spec
                    busy=busy.into()
                    on_confirm=confirm
                    on_cancel=Callback::new(move |()| detach.set(None))
                />
            }
        })
    }
}
