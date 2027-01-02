use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::records::CreateDocumentRequest;
use myctx_types::{DocumentTitle, RecordText, RecordUuid, ValidationError};

use crate::api::{ApiClientError, ConsoleApi};
use crate::ui::{AliveGuard, ConfirmDialogSpec, ConfirmModal, FlashError};

/// Always start in the personal space, even when looking at the records of a circle.
/// The document gets an ID before the person can give it a key, so this never updates another one.
fn new_document(
    title: String,
    text: String,
    sensitive: bool,
) -> Result<CreateDocumentRequest, ValidationError> {
    Ok(CreateDocumentRequest {
        title: DocumentTitle::try_new(title)?,
        text: RecordText::try_entered(text)?,
        space: None,
        sensitive,
        reason: None,
    })
}

#[component]
pub(super) fn CreateDocument(
    api: StoredValue<ConsoleApi>,
    on_close: Callback<()>,
    on_created: Callback<RecordUuid>,
    on_unsaved: Callback<bool>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let title = RwSignal::new(String::new());
    let text = RwSignal::new(String::new());
    let sensitive = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(None::<String>);
    let discard = RwSignal::new(false);
    let dirty = Memo::new(move |_| title.with(|s| !s.is_empty()) || text.with(|s| !s.is_empty()));
    Effect::new(move || on_unsaved.run(dirty.get()));
    on_cleanup(move || {
        let _ = on_unsaved.try_run(false);
    });

    let create = Callback::new(move |()| {
        if busy.get_untracked() {
            return;
        }
        let Some(alive) = alive.token() else {
            return;
        };
        let request = match new_document(
            title.get_untracked(),
            text.get_untracked(),
            sensitive.get_untracked(),
        ) {
            Ok(request) => request,
            Err(err) => {
                error.set(Some(err.to_string()));
                return;
            }
        };
        let call = api.with_value(|client| client.create_document(&request));
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = call.await;
            if !alive.load(Ordering::Acquire) {
                return;
            }
            match result {
                Ok(saved) => {
                    on_unsaved.run(false);
                    on_created.run(saved.id);
                }
                Err(err) if err.requires_auth_redirect() => on_auth_err.run(err),
                Err(err) => {
                    error.set(Some(if err.ambiguous {
                        "The document may have been saved. Check your records before creating another copy.".into()
                    } else {
                        err.message
                    }));
                    busy.set(false);
                }
            }
        });
    });

    move || {
        if discard.get() {
            let spec = ConfirmDialogSpec {
                title: "Discard this document?".into(),
                body: "The title and text will be lost.".into(),
                confirm_label: "Discard".into(),
                danger: true,
            };
            return view! {
                <ConfirmModal spec busy=busy.into() on_confirm=on_close cancel_label="Keep writing"
                    on_cancel=Callback::new(move |()| discard.set(false)) />
            }
            .into_any();
        }
        let spec = ConfirmDialogSpec {
            title: "New document".into(),
            body: "This starts in your personal space. You can share it later.".into(),
            confirm_label: "Create document".into(),
            danger: false,
        };
        view! {
            <ConfirmModal spec busy=busy.into()
                confirm_disabled=Signal::derive(move || title.with(|s| s.trim().is_empty()))
                on_confirm=create
                on_cancel=Callback::new(move |()| {
                    if dirty.get_untracked() {
                        discard.set(true);
                    } else {
                        on_close.run(());
                    }
                })
            >
                <div class="form-grid" id="confirm-modal-details">
                    <label class="field field-full">
                        <span>"Document title"</span>
                        <input type="text" autocomplete="off" disabled=move || busy.get()
                            prop:value=move || title.get()
                            on:input=move |ev| title.set(event_target_value(&ev)) />
                    </label>
                    <label class="field field-full">
                        <span>"Document text"</span>
                        <textarea rows="6" autocomplete="off" disabled=move || busy.get()
                            prop:value=move || text.get()
                            on:input=move |ev| text.set(event_target_value(&ev))></textarea>
                    </label>
                    <label class="field-full">
                        <input type="checkbox" disabled=move || busy.get()
                            prop:checked=move || sensitive.get()
                            on:change=move |ev| sensitive.set(event_target_checked(&ev)) />
                        " Mark as sensitive"
                    </label>
                    <small class="field-full hint">"Assistants need your approval to read sensitive text. The title stays visible."</small>
                </div>
                {move || error.get().map(|message| view! { <FlashError message /> })}
            </ConfirmModal>
        }.into_any()
    }
}
