use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::RecordRef;
use myctx_console_api::records::{CreateDocumentLinkRequest, DeleteDocumentLinkRequest};
use myctx_types::{LinkRelation, RecordKind, RecordUuid};

use crate::api::{ApiClientError, ConsoleApi};
use crate::components::{PickedRecord, RecordPicker};
use crate::pages::access::sharing::SharingOffer;
use crate::pages::records::change::Questions;
use crate::routes::FlashMessage;
use crate::ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, Icon, IconName, IconSize,
    restore_focus_or_fallback_deferred,
};

const ATTACHMENT: &str = "attachment";

/// The record on whose page the person attaches something.
#[derive(Clone, Copy)]
pub(super) enum AttachPage {
    Document(RecordUuid),
    File(Signal<RecordRef>),
}

/// Attaches a file that is stored already: to the document of this page, or the file of this page to a document.
#[component]
pub(super) fn AttachExisting(
    api_store: StoredValue<ConsoleApi>,
    page: AttachPage,
    /// What is attached already.
    attached: Signal<Vec<RecordUuid>>,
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
    // The answer can open the offer to share the file.
    let questions = Questions::of_page();
    questions.add(move || busy.get());
    let (label, placeholder, aria_label, kind) = match page {
        AttachPage::Document(_) => (
            "Attach existing file",
            "Search your files...",
            "Find a file to attach",
            RecordKind::File,
        ),
        AttachPage::File(_) => (
            "Attach to a document",
            "Search your documents...",
            "Find a document to attach the file to",
            RecordKind::Document,
        ),
    };

    let attach = Callback::new(move |picked: PickedRecord| {
        let (Some(client), Some(alive_tok), Ok(relation)) = (
            api_store.try_get_value(),
            alive.token(),
            LinkRelation::try_new(ATTACHMENT),
        ) else {
            return;
        };
        let (document, file, done) = match page {
            AttachPage::Document(document) => {
                let done = format!("Attached {}.", picked.title);
                let file = RecordRef {
                    id: picked.id,
                    title: picked.title,
                    sensitive: picked.sensitive,
                };
                (document, file, done)
            }
            AttachPage::File(file) => (
                picked.id,
                file.get_untracked(),
                format!("Attached to {}.", picked.title),
            ),
        };
        busy.set(true);
        spawn_local(async move {
            let req = CreateDocumentLinkRequest {
                to_id: file.id,
                relation,
                note: None,
                reason: None,
            };
            let res = client.create_document_link(document, &req).await;
            if res.is_ok() {
                let _ = on_changed.try_run(());
                // The page has it also after the person left this part.
                let _ = on_reload_doc.try_run(());
            }
            if !alive_tok.load(Ordering::Acquire) {
                crate::ui::report_browser_error(res, "attach a file");
                return;
            }
            busy.set(false);
            match res {
                Ok(link) => {
                    open.set(false);
                    let _ = on_flash.try_run(FlashMessage::ok(done));
                    offer.set(
                        link.cannot_see
                            .and_then(|cannot_see| SharingOffer::share_file(&file, cannot_see)),
                    );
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
                <button
                    type="button"
                    class="btn btn-sm attach-existing-btn"
                    disabled=move || questions.any()
                    on:click=move |_| open.set(true)
                >
                    <Icon name=IconName::Link size=IconSize::Sm />
                    <span>{label}</span>
                </button>
            }
        >
            <div class="flush-form">
                <RecordPicker
                    api=api_store.get_value()
                    kind=kind
                    placeholder=placeholder
                    aria_label=aria_label
                    newest_first=true
                    exclude=attached
                    disabled=Signal::derive(move || questions.any())
                    on_pick=attach
                    on_auth_err=on_auth_err
                />
                {matches!(page, AttachPage::File(_)).then(|| view! {
                    <p class="hint">"This shares the file with nobody."</p>
                })}
                <div>
                    <button type="button" class="btn btn-sm" on:click=move |_| open.set(false)>"Cancel"</button>
                </div>
            </div>
        </Show>
    }
}

/// A file that comes off a document. The link belongs to the document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Detach {
    pub document: RecordUuid,
    pub file: RecordUuid,
    /// As the page names it, such as "lease.pdf" or "from Summer trip".
    pub what: String,
}

/// Takes a file off a document. The file itself stays.
#[component]
pub(super) fn DetachDialog(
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
            let on_page = alive_tok.load(Ordering::Acquire);
            if on_page {
                busy.set(false);
                detach.set(None);
            }
            match res {
                Ok(_) => {
                    let _ = on_flash.try_run(FlashMessage::ok(format!("Detached {}.", asked.what)));
                    let _ = on_changed.try_run(());
                    let _ = on_done.try_run(());
                    if on_page {
                        // The dialog gives the focus back to a button that goes away with its row.
                        request_animation_frame(|| restore_focus_or_fallback_deferred(None));
                    }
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
