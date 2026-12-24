use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::upload::{SINGLE_SHOT_CANCEL_WARNING, can_upload_private_file};
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::UploadFilename;
use myctx_ui::{
    AliveGuard, GenCounter, Icon, IconName, IconSize, SecretFileOption, TimerSlot, format_bytes,
};
use myctx_wire::auth::UploadCapabilitiesView;
use myctx_wire::content::{ContentDocumentSummary, DocumentsQuery};
use uuid::Uuid;
use wasm_bindgen::JsCast;

use super::model::{
    UploadTargetMode, can_upload_any, initial_upload_target_mode, validate_staged_file_size,
};
use crate::routes::FlashMessage;

#[derive(Clone, Copy)]
pub(super) struct UploadPickerState {
    api_store: StoredValue<ConsoleApi>,
    alive: AliveGuard,
    upload_gen: GenCounter,
    doc_search_gen: GenCounter,
    uploads_store: StoredValue<UploadCapabilitiesView>,
    can_access_vault: Signal<bool>,
    max_blob_bytes: u64,
    upload_abort: StoredValue<Option<web_sys::AbortController>, LocalStorage>,
    pending_file: StoredValue<Option<web_sys::File>, LocalStorage>,
    doc_picker_timer: TimerSlot,
    uploading: ReadSignal<bool>,
    set_uploading: WriteSignal<bool>,
    picking_upload: ReadSignal<bool>,
    set_picking_upload: WriteSignal<bool>,
    pending_meta: ReadSignal<Option<(String, u64)>>,
    set_pending_meta: WriteSignal<Option<(String, u64)>>,
    pending_filename: ReadSignal<String>,
    set_pending_filename: WriteSignal<String>,
    upload_mode: ReadSignal<UploadTargetMode>,
    set_upload_mode: WriteSignal<UploadTargetMode>,
    upload_secret: ReadSignal<bool>,
    set_upload_secret: WriteSignal<bool>,
    attach_doc_query: ReadSignal<String>,
    set_attach_doc_query: WriteSignal<String>,
    attach_doc_results: ReadSignal<Vec<ContentDocumentSummary>>,
    set_attach_doc_results: WriteSignal<Vec<ContentDocumentSummary>>,
    attach_doc_loading: ReadSignal<bool>,
    set_attach_doc_loading: WriteSignal<bool>,
    attach_target_doc: ReadSignal<Option<(Uuid, String, String)>>,
    set_attach_target_doc: WriteSignal<Option<(Uuid, String, String)>>,
    on_uploaded: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
}

impl UploadPickerState {
    pub(super) fn new(
        api_store: StoredValue<ConsoleApi>,
        alive: AliveGuard,
        can_access_vault: Signal<bool>,
        uploads: UploadCapabilitiesView,
        on_uploaded: Callback<()>,
        on_flash: Callback<FlashMessage>,
        on_auth_err: Callback<ApiClientError>,
    ) -> Self {
        let initial_upload_mode = initial_upload_target_mode(&uploads);
        let max_blob_bytes = uploads.max_blob_bytes;
        let uploads_store = StoredValue::new(uploads);
        let (uploading, set_uploading) = signal(false);
        let (picking_upload, set_picking_upload) = signal(false);
        let (pending_meta, set_pending_meta) = signal(Option::<(String, u64)>::None);
        let (pending_filename, set_pending_filename) = signal(String::new());
        let (upload_mode, set_upload_mode) = signal(initial_upload_mode);
        let (upload_secret, set_upload_secret) = signal(false);
        let (attach_doc_query, set_attach_doc_query) = signal(String::new());
        let (attach_doc_results, set_attach_doc_results) =
            signal(Vec::<ContentDocumentSummary>::new());
        let (attach_doc_loading, set_attach_doc_loading) = signal(false);
        let (attach_target_doc, set_attach_target_doc) =
            signal(Option::<(Uuid, String, String)>::None);

        Self {
            api_store,
            alive,
            upload_gen: GenCounter::new(),
            doc_search_gen: GenCounter::new(),
            uploads_store,
            can_access_vault,
            max_blob_bytes,
            upload_abort: StoredValue::new_local(Option::<web_sys::AbortController>::None),
            pending_file: StoredValue::new_local(Option::<web_sys::File>::None),
            doc_picker_timer: TimerSlot::new(),
            uploading,
            set_uploading,
            picking_upload,
            set_picking_upload,
            pending_meta,
            set_pending_meta,
            pending_filename,
            set_pending_filename,
            upload_mode,
            set_upload_mode,
            upload_secret,
            set_upload_secret,
            attach_doc_query,
            set_attach_doc_query,
            attach_doc_results,
            set_attach_doc_results,
            attach_doc_loading,
            set_attach_doc_loading,
            attach_target_doc,
            set_attach_target_doc,
            on_uploaded,
            on_flash,
            on_auth_err,
        }
    }

    pub(super) fn can_upload(self) -> bool {
        self.uploads_store
            .try_get_value()
            .is_some_and(|u| can_upload_any(self.can_access_vault.get(), &u))
    }

    pub(super) fn can_upload_untracked(self) -> bool {
        self.uploads_store
            .try_get_value()
            .is_some_and(|u| can_upload_any(self.can_access_vault.get_untracked(), &u))
    }

    pub(super) fn can_upload_private(self) -> bool {
        self.uploads_store
            .try_get_value()
            .is_some_and(|u| can_upload_private_file(self.can_access_vault.get(), Some(&u)))
    }

    pub(super) fn picking_upload(self) -> ReadSignal<bool> {
        self.picking_upload
    }

    pub(super) fn uploading(self) -> ReadSignal<bool> {
        self.uploading
    }

    pub(super) fn clear_staged(self) {
        self.pending_file.set_value(None);
        self.set_pending_meta.set(None);
        self.set_pending_filename.set(String::new());
        self.set_attach_target_doc.set(None);
    }

    pub(super) fn toggle_picking(self) {
        let next = !self.picking_upload.get_untracked();
        if !next {
            self.clear_staged();
        }
        self.set_picking_upload.set(next);
    }

    pub(super) fn abort_on_cleanup(self) {
        self.upload_gen.bump();
        if let Some(ctrl) = self.upload_abort.try_get_value().flatten() {
            self.upload_abort.set_value(None);
            ctrl.abort();
            let _ = self
                .on_flash
                .try_run(FlashMessage::err(SINGLE_SHOT_CANCEL_WARNING));
        }
    }

    pub(super) fn schedule_attach_doc_search(self, raw: String) {
        self.doc_picker_timer.clear();
        let trimmed = raw.trim().to_string();
        let delay = if trimmed.is_empty() { 0 } else { 250 };
        self.set_attach_doc_loading.set(true);
        let alive_tok = self.alive.token();
        self.doc_picker_timer.schedule(delay, move || {
            if alive_tok
                .as_ref()
                .is_some_and(|t| !t.load(Ordering::Acquire))
            {
                return;
            }
            let Some(client) = self.api_store.try_get_value() else {
                return;
            };
            let Some(alive_tok) = self.alive.token() else {
                return;
            };
            let Some((req_gen, gen_arc)) = self.doc_search_gen.next_token() else {
                return;
            };
            spawn_local(async move {
                let res = client
                    .documents(&DocumentsQuery {
                        q: (!trimmed.is_empty()).then_some(trimmed),
                        limit: Some("8".to_string()),
                        sort: Some("updated".to_string()),
                        ..DocumentsQuery::default()
                    })
                    .await;
                if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen
                {
                    return;
                }
                let _ = self.set_attach_doc_loading.try_set(false);
                match res {
                    Ok(resp) => {
                        let _ = self.set_attach_doc_results.try_set(resp.documents);
                    }
                    Err(err) => {
                        let _ = self.set_attach_doc_results.try_set(Vec::new());
                        if err.requires_auth_redirect() {
                            let _ = self.on_auth_err.try_run(err);
                        } else {
                            let _ = self.on_flash.try_run(FlashMessage::err(err.message));
                        }
                    }
                }
            });
        });
    }

    pub(super) fn accept_staged_file(self, file: web_sys::File) {
        if !self.can_upload_untracked() || self.uploading.get_untracked() {
            return;
        }
        let size_bytes = file.size() as u64;
        if let Some(msg) = validate_staged_file_size(size_bytes, self.max_blob_bytes) {
            let _ = self.on_flash.try_run(FlashMessage::err(msg));
            return;
        }
        let name = file.name();
        self.pending_file.set_value(Some(file));
        self.set_pending_meta.set(Some((name.clone(), size_bytes)));
        self.set_pending_filename.set(name);
        self.set_picking_upload.set(true);
        if !self.can_upload_private() {
            self.set_upload_mode.set(UploadTargetMode::AttachToDoc);
            self.schedule_attach_doc_search(self.attach_doc_query.get_untracked());
        }
    }

    pub(super) fn submit_staged_upload(self, target_doc: Option<(Uuid, String)>) {
        if !self.can_upload_untracked() || self.uploading.get_untracked() {
            return;
        }
        let Some(file) = self.pending_file.try_get_value().flatten() else {
            return;
        };
        let private_filename = if target_doc.is_none() {
            let name_trimmed = self.pending_filename.get_untracked().trim().to_string();
            match UploadFilename::try_new(name_trimmed) {
                Ok(valid) => Some(valid.into_inner()),
                Err(err) => {
                    let _ = self.on_flash.try_run(FlashMessage::err(err.to_string()));
                    return;
                }
            }
        } else {
            None
        };
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = self.upload_gen.next_token() else {
            return;
        };
        let Ok(ctrl) = web_sys::AbortController::new() else {
            let _ = self
                .on_flash
                .try_run(FlashMessage::err("Failed to initialize upload controller."));
            return;
        };
        let signal = ctrl.signal();
        self.upload_abort.set_value(Some(ctrl));
        let is_secret = self.upload_secret.get_untracked();
        let file_name_display = file.name();
        self.set_uploading.set(true);
        spawn_local(async move {
            let res = if let Some((doc_id, ref doc_title)) = target_doc {
                client
                    .upload_document_file(doc_id, &file)
                    .secret(is_secret)
                    .signal(&signal)
                    .await
                    .map(|u| format!("Attached {} to \"{doc_title}\".", u.filename))
            } else {
                client
                    .upload_private_file(&file)
                    .filename(private_filename.as_deref())
                    .secret(is_secret)
                    .signal(&signal)
                    .await
                    .map(|u| format!("Saved {} as a private document.", u.filename))
            };
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            self.upload_abort.set_value(None);
            let _ = self.set_uploading.try_set(false);
            match res {
                Ok(msg) => {
                    self.pending_file.set_value(None);
                    let _ = self.set_pending_meta.try_set(None);
                    let _ = self.set_pending_filename.try_set(String::new());
                    let _ = self.set_attach_target_doc.try_set(None);
                    let _ = self.set_picking_upload.try_set(false);
                    let _ = self.on_flash.try_run(FlashMessage::ok(msg));
                    let _ = self.on_uploaded.try_run(());
                }
                Err(err) => {
                    if err.aborted {
                        let _ = self
                            .on_flash
                            .try_run(FlashMessage::err(SINGLE_SHOT_CANCEL_WARNING));
                        return;
                    }
                    if err.requires_auth_redirect() {
                        let _ = self.on_auth_err.try_run(err);
                        return;
                    }
                    let _ = self.on_flash.try_run(FlashMessage::err(format!(
                        "Upload failed for '{file_name_display}': {}",
                        err.message
                    )));
                }
            }
        });
    }

    pub(super) fn cancel_upload(self) {
        self.upload_gen.bump();
        if let Some(ctrl) = self.upload_abort.try_get_value().flatten() {
            self.upload_abort.set_value(None);
            ctrl.abort();
            self.set_uploading.set(false);
            let _ = self
                .on_flash
                .try_run(FlashMessage::err(SINGLE_SHOT_CANCEL_WARNING));
        }
    }
}

#[component]
pub(super) fn FilesUploadPicker(
    state: UploadPickerState,
    drag_over: ReadSignal<bool>,
    secrets_enabled: bool,
) -> impl IntoView {
    let file_input_ref = NodeRef::<leptos::html::Input>::new();

    view! {
        <Show when=move || drag_over.get() && state.can_upload()>
            <div class="files-view-drop-banner" role="status">
                <Icon name=IconName::Upload size=IconSize::Sm />
                <span>"Drop file to upload"</span>
            </div>
        </Show>

        <Show when=move || state.picking_upload.get() && state.can_upload()>
            <div class="files-upload-panel">
                <section
                    class="upload-picker"
                    class:upload-picker-dragging=move || drag_over.get()
                    aria-label="Upload file"
                >
                    <input
                        node_ref=file_input_ref
                        type="file"
                        hidden=true
                        aria-label="Choose a file to upload"
                        disabled=move || state.uploading.get()
                        on:change=move |ev: ev::Event| {
                            if let Some(target) = ev.target()
                                && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                && let Some(list) = input.files()
                                && let Some(file) = list.get(0)
                            {
                                state.accept_staged_file(file);
                                input.set_value("");
                            }
                        }
                    />

                    {move || match state.pending_meta.get() {
                        None => {
                            let sub_text = if state.max_blob_bytes == 0 {
                                "Encrypt and store as a private file or attach to a document.".to_string()
                            } else {
                                format!(
                                    "Encrypt and store as a private file or attach to a document (up to {}).",
                                    format_bytes(state.max_blob_bytes)
                                )
                            };
                            view! {
                                <button
                                    type="button"
                                    class="dropzone"
                                    disabled=move || state.uploading.get()
                                    on:click=move |_| {
                                        if let Some(el) = file_input_ref.get_untracked() {
                                            el.click();
                                        }
                                    }
                                >
                                    <span class="dropzone-icon" aria-hidden="true">
                                        <Icon name=IconName::Upload size=IconSize::Sm />
                                    </span>
                                    <span class="dropzone-copy">
                                        <strong>"Drop a file here or click to select"</strong>
                                        <span class="dropzone-sub">{sub_text}</span>
                                    </span>
                                </button>
                            }.into_any()
                        }
                        Some((file_name, file_size)) => view! {
                            <>
                                <div class="picked-file-bar">
                                    <div class="picked-file-info">
                                        <Icon name=IconName::Paperclip size=IconSize::Sm />
                                        <strong class="picked-file-name">{file_name}</strong>
                                        <span class="picked-file-size tabular">{format_bytes(file_size)}</span>
                                    </div>
                                    <div class="picked-file-actions">
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            disabled=move || state.uploading.get()
                                            on:click=move |_| {
                                                if let Some(el) = file_input_ref.get_untracked() {
                                                    el.click();
                                                }
                                            }
                                        >
                                            "Replace"
                                        </button>
                                        <button
                                            type="button"
                                            class="btn btn-ghost btn-sm"
                                            disabled=move || state.uploading.get()
                                            on:click=move |_| state.clear_staged()
                                        >
                                            "Clear"
                                        </button>
                                    </div>
                                </div>

                                <Show when=move || state.can_upload_private()>
                                    <div class="dest-switch" role="tablist" aria-label="Upload destination">
                                        <button
                                            type="button"
                                            role="tab"
                                            aria-selected=move || if state.upload_mode.get() == UploadTargetMode::PrivateDoc { "true" } else { "false" }
                                            disabled=move || state.uploading.get()
                                            class="dest-tab"
                                            class:dest-tab-active=move || state.upload_mode.get() == UploadTargetMode::PrivateDoc
                                            on:click=move |_| {
                                                state.set_upload_mode.set(UploadTargetMode::PrivateDoc);
                                                state.set_attach_target_doc.set(None);
                                            }
                                        >
                                            "New private document"
                                        </button>
                                        <button
                                            type="button"
                                            role="tab"
                                            aria-selected=move || if state.upload_mode.get() == UploadTargetMode::AttachToDoc { "true" } else { "false" }
                                            disabled=move || state.uploading.get()
                                            class="dest-tab"
                                            class:dest-tab-active=move || state.upload_mode.get() == UploadTargetMode::AttachToDoc
                                            on:click=move |_| {
                                                state.set_upload_mode.set(UploadTargetMode::AttachToDoc);
                                                state.schedule_attach_doc_search(state.attach_doc_query.get_untracked());
                                            }
                                        >
                                            "Attach to document"
                                        </button>
                                    </div>
                                </Show>

                                {move || {
                                    let private_mode = state.upload_mode.get() == UploadTargetMode::PrivateDoc && state.can_upload_private();
                                    if private_mode {
                                        let valid_name = move || {
                                            let raw = state.pending_filename.get();
                                            let stripped = raw.trim().trim_start_matches(['.', ' ']);
                                            !stripped.is_empty() && !raw.contains(['/', '\\'])
                                        };
                                        view! {
                                            <form
                                                class="dest-form"
                                                on:submit=move |ev: ev::SubmitEvent| {
                                                    ev.prevent_default();
                                                    state.submit_staged_upload(None);
                                                }
                                            >
                                                <label class="field-label">
                                                    <span>"Filename"</span>
                                                    <input
                                                        type="text"
                                                        required=true
                                                        disabled=move || state.uploading.get()
                                                        aria-describedby="private-note"
                                                        prop:value=move || state.pending_filename.get()
                                                        on:input=move |ev| state.set_pending_filename.set(event_target_value(&ev))
                                                    />
                                                </label>
                                                <p id="private-note" class="dest-note">
                                                    "Only you have access. The filename becomes the document title."
                                                </p>
                                                <Show when=move || !valid_name()>
                                                    <p class="dest-err" role="alert">"Enter a filename without slashes."</p>
                                                </Show>
                                                {secrets_enabled.then(|| view! {
                                                    <SecretFileOption
                                                        checked=state.upload_secret
                                                        disabled=state.uploading
                                                        on_change=Callback::new(move |val| state.set_upload_secret.set(val))
                                                    />
                                                })}
                                                <div class="dest-actions">
                                                    <button
                                                        class="btn btn-primary btn-sm"
                                                        type="submit"
                                                        disabled=move || state.uploading.get() || !valid_name()
                                                    >
                                                        {move || if state.uploading.get() {
                                                            "Uploading..."
                                                        } else if state.upload_secret.get() {
                                                            "Upload secret file"
                                                        } else {
                                                            "Upload privately"
                                                        }}
                                                    </button>
                                                    <Show when=move || state.uploading.get()>
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            on:click=move |_| state.cancel_upload()
                                                        >
                                                            "Cancel"
                                                        </button>
                                                    </Show>
                                                </div>
                                            </form>
                                        }.into_any()
                                    } else if let Some((did, title, sp)) = state.attach_target_doc.get() {
                                        let title_submit = title.clone();
                                        view! {
                                            <>
                                                <div class="destination">
                                                    <div class="destination-copy">
                                                        <strong>{title}</strong>
                                                        <small>{format!("{sp} \u{00B7} People with access to this document can open this file.")}</small>
                                                    </div>
                                                    <button
                                                        type="button"
                                                        class="btn btn-sm"
                                                        disabled=move || state.uploading.get()
                                                        on:click=move |_| state.set_attach_target_doc.set(None)
                                                    >
                                                        "Change"
                                                    </button>
                                                </div>
                                                {secrets_enabled.then(|| view! {
                                                    <SecretFileOption
                                                        checked=state.upload_secret
                                                        disabled=state.uploading
                                                        on_change=Callback::new(move |val| state.set_upload_secret.set(val))
                                                    />
                                                })}
                                                <div class="dest-actions">
                                                    <button
                                                        type="button"
                                                        class="btn btn-primary btn-sm"
                                                        disabled=move || state.uploading.get()
                                                        on:click=move |_| state.submit_staged_upload(Some((did, title_submit.clone())))
                                                    >
                                                        {move || if state.uploading.get() {
                                                            "Uploading..."
                                                        } else if state.upload_secret.get() {
                                                            "Attach secret file"
                                                        } else {
                                                            "Attach file"
                                                        }}
                                                    </button>
                                                    <Show when=move || state.uploading.get()>
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            on:click=move |_| state.cancel_upload()
                                                        >
                                                            "Cancel"
                                                        </button>
                                                    </Show>
                                                </div>
                                            </>
                                        }.into_any()
                                    } else {
                                        view! {
                                            <div class="doc-picker">
                                                <input
                                                    type="search"
                                                    placeholder="Search documents to attach to..."
                                                    aria-label="Find a document"
                                                    maxlength="200"
                                                    prop:value=move || state.attach_doc_query.get()
                                                    on:input=move |ev| {
                                                        let val = event_target_value(&ev);
                                                        state.set_attach_doc_query.set(val.clone());
                                                        state.schedule_attach_doc_search(val);
                                                    }
                                                />
                                                {move || {
                                                    if state.attach_doc_loading.get() {
                                                        return view! { <p class="dest-note" role="status">"Loading documents..."</p> }.into_any();
                                                    }
                                                    let docs = state.attach_doc_results.get();
                                                    if docs.is_empty() {
                                                        return view! { <p class="dest-note">"No matching documents."</p> }.into_any();
                                                    }
                                                    view! {
                                                        <div class="doc-choices">
                                                            {docs.into_iter().map(|doc| {
                                                                let did = doc.id;
                                                                let writable = doc.archived_at.is_none()
                                                                    && matches!(doc.my_access.as_str(), "owner" | "write");
                                                                let title = doc.title.clone();
                                                                let title_pick = doc.title;
                                                                let sp_display = if writable {
                                                                    doc.space.clone()
                                                                } else {
                                                                    format!("{} (read only)", doc.space)
                                                                };
                                                                let sp_pick = doc.space;
                                                                view! {
                                                                    <button
                                                                        type="button"
                                                                        class="choice"
                                                                        disabled=move || !writable || state.uploading.get()
                                                                        on:click=move |_| {
                                                                            state.set_attach_target_doc.set(Some((did, title_pick.clone(), sp_pick.clone())));
                                                                        }
                                                                    >
                                                                        <span class="choice-title">{title}</span>
                                                                        <small>{sp_display}</small>
                                                                    </button>
                                                                }
                                                            }).collect_view()}
                                                        </div>
                                                    }.into_any()
                                                }}
                                            </div>
                                        }.into_any()
                                    }
                                }}
                            </>
                        }.into_any(),
                    }}
                </section>
            </div>
        </Show>
    }
}
