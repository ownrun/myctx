use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::search::{ContentDocumentSummary, RecordsQuery};
use myctx_types::{RecordKind, RecordUuid, SpaceName, format_bytes};
use wasm_bindgen::JsCast;

use super::model::{UploadTargetMode, validate_staged_file_size};
use crate::components::{NewFileFields, Place, PlacePicker};
use crate::pages::transfers::engine::UploadController;
use crate::pages::transfers::upload_ui::UploadStagingAndProgress;
use crate::routes::FlashMessage;
use crate::ui::{
    DocPickerOption, DocumentSearchPicker, GenCounter, Icon, IconName, IconSize,
    SensitiveFileOption, TimerSlot,
};

/// The document that the new file will be attached to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AttachDocument {
    pub id: RecordUuid,
    title: String,
    pub place: Place,
    sensitive: bool,
}

/// Chooses a file, its name and its place. `upload` then sends it.
#[derive(Clone, Copy)]
pub(super) struct UploadPickerState {
    pub upload: UploadController,
    attach_to: RwSignal<Option<AttachDocument>>,
    doc_search_gen: GenCounter,
    max_blob_bytes: u64,
    pending_file: StoredValue<Option<web_sys::File>, LocalStorage>,
    doc_picker_timer: TimerSlot,
    picking_upload: ReadSignal<bool>,
    set_picking_upload: WriteSignal<bool>,
    reopen: Callback<()>,
    pending_meta: ReadSignal<Option<(String, u64)>>,
    set_pending_meta: WriteSignal<Option<(String, u64)>>,
    upload_mode: ReadSignal<UploadTargetMode>,
    set_upload_mode: WriteSignal<UploadTargetMode>,
    upload_sensitive: ReadSignal<bool>,
    set_upload_sensitive: WriteSignal<bool>,
    attach_doc_query: ReadSignal<String>,
    set_attach_doc_query: WriteSignal<String>,
    attach_doc_results: ReadSignal<Vec<ContentDocumentSummary>>,
    set_attach_doc_results: WriteSignal<Vec<ContentDocumentSummary>>,
    attach_doc_loading: ReadSignal<bool>,
    set_attach_doc_loading: WriteSignal<bool>,
}

impl UploadPickerState {
    pub(super) fn new(
        upload: UploadController,
        attach_to: RwSignal<Option<AttachDocument>>,
        max_blob_bytes: u64,
    ) -> Self {
        let (picking_upload, set_picking_upload) = signal(false);
        let (pending_meta, set_pending_meta) = signal(Option::<(String, u64)>::None);
        let (upload_mode, set_upload_mode) = signal(UploadTargetMode::Alone);
        let (upload_sensitive, set_upload_sensitive) = signal(false);
        let (attach_doc_query, set_attach_doc_query) = signal(String::new());
        let (attach_doc_results, set_attach_doc_results) =
            signal(Vec::<ContentDocumentSummary>::new());
        let (attach_doc_loading, set_attach_doc_loading) = signal(false);
        // A sent file stays here, so that the form can open again after a refusal.
        Effect::new(move || {
            upload
                .chosen_in_list
                .set(picking_upload.get() && pending_meta.with(Option::is_some));
        });

        Self {
            upload,
            attach_to,
            doc_search_gen: GenCounter::new(),
            max_blob_bytes,
            pending_file: StoredValue::new_local(Option::<web_sys::File>::None),
            doc_picker_timer: TimerSlot::new(),
            picking_upload,
            set_picking_upload,
            reopen: Callback::new(move |()| set_picking_upload.set(true)),
            pending_meta,
            set_pending_meta,
            upload_mode,
            set_upload_mode,
            upload_sensitive,
            set_upload_sensitive,
            attach_doc_query,
            set_attach_doc_query,
            attach_doc_results,
            set_attach_doc_results,
            attach_doc_loading,
            set_attach_doc_loading,
        }
    }

    pub(super) fn can_upload(self) -> bool {
        self.upload.can_upload()
    }

    fn clear_staged(self) {
        self.doc_picker_timer.clear();
        self.doc_search_gen.bump();
        self.set_attach_doc_loading.set(false);
        self.set_attach_doc_query.set(String::new());
        self.set_attach_doc_results.set(Vec::new());
        self.set_upload_mode.set(UploadTargetMode::Alone);
        self.pending_file.set_value(None);
        self.set_pending_meta.set(None);
        self.upload.new_file.reset(String::new());
        self.set_upload_sensitive.set(false);
        self.choose_document(None);
    }

    fn choose_document(self, document: Option<AttachDocument>) {
        self.upload.place.reset(document.as_ref().map(|d| &d.place));
        // As on the page of the document. The person can still untick it.
        if document.as_ref().is_some_and(|d| d.sensitive) {
            self.set_upload_sensitive.set(true);
        }
        self.attach_to.set(document);
    }

    fn toggle_picking(self) {
        self.clear_staged();
        self.set_picking_upload.update(|open| *open = !*open);
    }

    fn schedule_attach_doc_search(self, raw: String) {
        self.doc_picker_timer.clear();
        let trimmed = raw.trim().to_string();
        let delay = if trimmed.is_empty() {
            Duration::ZERO
        } else {
            Duration::from_millis(200)
        };
        self.set_attach_doc_loading.set(true);
        let alive_tok = self.upload.alive.token();
        // From here on, an answer to the words before is too late.
        let Some((req_gen, gen_arc)) = self.doc_search_gen.next_token() else {
            return;
        };
        self.doc_picker_timer.schedule(delay, move || {
            if alive_tok
                .as_ref()
                .is_some_and(|t| !t.load(Ordering::Acquire))
            {
                return;
            }
            let Some(client) = self.upload.api_store.try_get_value() else {
                return;
            };
            let Some(alive_tok) = self.upload.alive.token() else {
                return;
            };
            spawn_local(async move {
                let res = client
                    .records(&RecordsQuery {
                        // With words, the best matches come first.
                        sort: trimmed
                            .is_empty()
                            .then_some(myctx_console_api::search::DocumentSortOrder::Updated),
                        query: (!trimmed.is_empty()).then_some(trimmed),
                        kind: Some(RecordKind::Document),
                        limit: Some(8),
                        ..RecordsQuery::default()
                    })
                    .await;
                if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen
                {
                    return;
                }
                let _ = self.set_attach_doc_loading.try_set(false);
                match res {
                    Ok(resp) => {
                        let _ = self.set_attach_doc_results.try_set(resp.records);
                    }
                    Err(err) => {
                        let _ = self.set_attach_doc_results.try_set(Vec::new());
                        if err.requires_auth_redirect() {
                            let _ = self.upload.on_auth_err.try_run(err);
                        } else {
                            let _ = self.upload.on_flash.try_run(FlashMessage::err(err.message));
                        }
                    }
                }
            });
        });
    }

    pub(super) fn accept_staged_file(self, file: web_sys::File) {
        if !self.upload.can_upload_untracked()
            || self.upload.upload_state.get_untracked().phase.is_busy()
        {
            return;
        }
        let size_bytes = file.size() as u64;
        if let Some(msg) = validate_staged_file_size(size_bytes, self.max_blob_bytes) {
            let _ = self.upload.on_flash.try_run(FlashMessage::err(msg));
            return;
        }
        // What was typed for the last file is still there.
        if !self.picking_upload.get_untracked() {
            self.clear_staged();
        }
        let name = file.name();
        self.pending_file.set_value(Some(file));
        self.upload.new_file.reset(name.clone());
        self.set_pending_meta.set(Some((name, size_bytes)));
        self.set_picking_upload.set(true);
    }

    fn submit(self) {
        let sensitive = self.upload_sensitive.get_untracked();
        let attach_to = self.attach_to.get_untracked().map(|document| document.id);
        let Some((target, description)) = self.upload.new_target(attach_to, sensitive) else {
            return;
        };
        let Some(file) = self.pending_file.try_get_value().flatten() else {
            return;
        };
        // The offer to share the file names it as sensitive.
        self.upload.set_choice_sensitive.set(sensitive);
        self.set_picking_upload.set(false);
        self.upload
            .start(file, target, None, description, None, Some(self.reopen));
    }
}

#[component]
pub(super) fn UploadToggleButton(state: UploadPickerState) -> impl IntoView {
    let picking_upload = state.picking_upload;
    view! {
        <Show when=move || state.can_upload()>
            <button
                type="button"
                class="btn btn-sm"
                class:btn-primary=move || !picking_upload.get()
                aria-expanded=move || if picking_upload.get() { "true" } else { "false" }
                disabled=move || state.upload.upload_state.get().phase.is_busy()
                on:click=move |_| state.toggle_picking()
            >
                {move || if picking_upload.get() {
                    view! { <Icon name=IconName::Close size=IconSize::Sm /> }.into_any()
                } else {
                    view! { <Icon name=IconName::Upload size=IconSize::Sm /> }.into_any()
                }}
                <span>{move || if picking_upload.get() { "Cancel" } else { "Upload" }}</span>
            </button>
        </Show>
    }
}

#[component]
pub(super) fn UploadPicker(
    state: UploadPickerState,
    spaces: Signal<Vec<SpaceName>>,
    drag_over: ReadSignal<bool>,
) -> impl IntoView {
    let file_input_ref = NodeRef::<leptos::html::Input>::new();
    let attach_doc_options = Signal::derive(move || {
        state
            .attach_doc_results
            .get()
            .into_iter()
            .map(|doc| {
                let can_attach = doc.archived_at.is_none() && doc.my_access.can_write();
                let badge = if doc.archived_at.is_some() {
                    Some("archived".to_string())
                } else if !can_attach {
                    Some("read only".to_string())
                } else {
                    None
                };
                DocPickerOption {
                    id: doc.id,
                    title: doc.title,
                    meta: doc.space.into_inner(),
                    badge,
                    disabled: !can_attach,
                }
            })
            .collect::<Vec<_>>()
    });

    let choosing_document = move || {
        state.upload_mode.get() == UploadTargetMode::Attach && state.attach_to.get().is_none()
    };
    let submit_label = move || {
        let attach = state.upload_mode.get() == UploadTargetMode::Attach;
        match (attach, state.upload_sensitive.get()) {
            (false, false) => "Upload file",
            (false, true) => "Upload sensitive file",
            (true, false) => "Attach file",
            (true, true) => "Attach sensitive file",
        }
    };

    view! {
        <Show when=move || drag_over.get() && state.can_upload()>
            <div class="files-view-drop-banner" role="status">
                <Icon name=IconName::Upload size=IconSize::Sm />
                <span>"Drop file to upload"</span>
            </div>
        </Show>

        <UploadStagingAndProgress upload=state.upload spaces=spaces />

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
                            let sub_text = (state.max_blob_bytes > 0)
                                .then(|| format!("Up to {}", format_bytes(state.max_blob_bytes)));
                            view! {
                                <button
                                    type="button"
                                    class="dropzone"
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
                                        {sub_text.map(|text| view! {
                                            <span class="dropzone-sub">{text}</span>
                                        })}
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
                                            on:click=move |_| {
                                                if let Some(el) = file_input_ref.get_untracked() {
                                                    el.click();
                                                }
                                            }
                                        >
                                            "Choose another"
                                        </button>
                                        <button
                                            type="button"
                                            class="btn btn-ghost btn-sm"
                                            on:click=move |_| state.clear_staged()
                                        >
                                            "Clear"
                                        </button>
                                    </div>
                                </div>

                                    <div class="dest-switch" role="tablist" aria-label="Upload destination">
                                        <button
                                            type="button"
                                            role="tab"
                                            aria-selected=move || if state.upload_mode.get() == UploadTargetMode::Alone { "true" } else { "false" }
                                            class="dest-tab"
                                            class:dest-tab-active=move || state.upload_mode.get() == UploadTargetMode::Alone
                                            on:click=move |_| {
                                                state.set_upload_mode.set(UploadTargetMode::Alone);
                                                state.choose_document(None);
                                            }
                                        >
                                            "On its own"
                                        </button>
                                        <button
                                            type="button"
                                            role="tab"
                                            aria-selected=move || if state.upload_mode.get() == UploadTargetMode::Attach { "true" } else { "false" }
                                            class="dest-tab"
                                            class:dest-tab-active=move || state.upload_mode.get() == UploadTargetMode::Attach
                                            on:click=move |_| {
                                                state.set_upload_mode.set(UploadTargetMode::Attach);
                                                state.schedule_attach_doc_search(state.attach_doc_query.get_untracked());
                                            }
                                        >
                                            "Attach to document"
                                        </button>
                                    </div>


                                <Show when=choosing_document>
                                            <div class="doc-picker">
                                                <DocumentSearchPicker
                                                    query=state.attach_doc_query
                                                    options=attach_doc_options
                                                    loading=state.attach_doc_loading
                                                    placeholder="Search documents..."
                                                    aria_label="Find a document"
                                                    listbox_label="Documents to attach to"
                                                    loading_label="Loading documents..."
                                                    empty_label="No matching documents."
                                                    results_class="doc-choices"
                                                    option_class="choice"
                                                    on_input=Callback::new(move |val: String| {
                                                        state.set_attach_doc_query.set(val.clone());
                                                        state.schedule_attach_doc_search(val);
                                                    })
                                                    on_select=Callback::new(move |did: RecordUuid| {
                                                        if let Some(doc) = state
                                                            .attach_doc_results
                                                            .get_untracked()
                                                            .into_iter()
                                                            .find(|d| d.id == did)
                                                        {
                                                            state.choose_document(Some(AttachDocument {
                                                                id: did,
                                                                title: doc.title,
                                                                place: Place {
                                                                    space: doc.space,
                                                                    prefix: doc.prefix,
                                                                },
                                                                sensitive: doc.sensitive,
                                                            }));
                                                        }
                                                    })
                                                />
                                            </div>
                                </Show>

                                {move || state.attach_to.get().map(|document| view! {
                                    <div class="destination">
                                        <div class="destination-copy">
                                            <strong>{document.title}</strong>
                                            <small>{document.place.to_string()}</small>
                                        </div>
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            on:click=move |_| state.choose_document(None)
                                        >
                                            "Change"
                                        </button>
                                    </div>
                                })}

                                <Show when=move || !choosing_document()>
                                    <form
                                        class="dest-form"
                                        on:submit=move |ev: ev::SubmitEvent| {
                                            ev.prevent_default();
                                            state.submit();
                                        }
                                    >
                                        <NewFileFields
                                            choice=state.upload.new_file
                                            sensitive=state.upload_sensitive.into()
                                        />
                                        <PlacePicker
                                            choice=state.upload.place
                                            spaces=spaces
                                            document=Signal::derive(move || state.attach_to.get().map(|d| d.place))
                                        />
                                        <SensitiveFileOption
                                            checked=state.upload_sensitive
                                            on_change=Callback::new(move |val| state.set_upload_sensitive.set(val))
                                        />
                                        <div class="dest-actions">
                                            <button
                                                class="btn btn-primary btn-sm"
                                                type="submit"
                                                disabled=move || !state.upload.is_new_file_ready(state.upload_sensitive.get())
                                            >
                                                {submit_label}
                                            </button>
                                        </div>
                                    </form>
                                </Show>
                            </>
                        }.into_any()
                    }}
                </section>
            </div>
        </Show>
    }
}
