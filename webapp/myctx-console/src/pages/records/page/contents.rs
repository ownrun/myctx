use leptos::prelude::*;
use myctx_console_api::auth::UploadCapabilitiesView;
use myctx_console_api::records::ContentDocumentDetailResponse;
use myctx_types::{RecordUuid, SpaceName, UserId};
use wasm_bindgen::JsCast;

use crate::api::transfers::build_file_download_url;
use crate::api::transfers::upload::UploadPhase;
use crate::api::{ApiClientError, ConsoleApi};
use crate::pages::transfers::ReplaceTarget;
use crate::pages::transfers::engine::{UploadController, UploadInputs};
use crate::pages::transfers::upload_ui::UploadStagingAndProgress;
use crate::routes::FlashMessage;
use crate::ui::{AliveGuard, PreviewTarget, format_bytes};

/// What a file has and a document does not: contents to look at, download and replace.
#[component]
pub(super) fn FileContents(
    id: RecordUuid,
    user_id: UserId,
    api_store: StoredValue<ConsoleApi>,
    doc_state: ReadSignal<Option<Result<ContentDocumentDetailResponse, ApiClientError>>>,
    uploads: UploadCapabilitiesView,
    /// The personal space.
    home: SpaceName,
    /// Where the person can add records.
    spaces: Signal<Vec<SpaceName>>,
    on_upload_busy: Callback<bool>,
    on_preview: Callback<PreviewTarget>,
    on_reload_doc: Callback<()>,
    /// Lists show something else now.
    on_changed: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let file = Memo::new(move |_| doc_state.get().and_then(Result::ok));
    let contents = Memo::new(move |_| file.get().and_then(|file| file.contents));
    let shown = Memo::new(move |_| contents.get().filter(|contents| contents.downloadable));
    let can_preview = Memo::new(move |_| {
        shown.with(|shown| {
            shown
                .as_ref()
                .is_some_and(|contents| contents.preview_kind.is_some())
        })
    });
    let upload = UploadController::new(UploadInputs {
        api_store,
        alive: AliveGuard::new(),
        page: Some(id),
        document: Signal::stored(None),
        home,
        user_id,
        can_write: Signal::derive(move || {
            file.with(|file| {
                file.as_ref()
                    .is_some_and(|file| file.my_access.can_write() && file.archived_at.is_none())
            })
        }),
        uploads,
        on_upload_busy,
        on_reload_doc: Callback::new(move |()| {
            on_changed.run(());
            on_reload_doc.run(());
        }),
        on_flash,
        on_auth_err,
    });
    // The next try needs the revision that somebody else made.
    let failed = Memo::new(move |_| {
        upload
            .upload_state
            .with(|state| state.phase == UploadPhase::Error)
    });
    Effect::new(move || {
        if failed.get() {
            let _ = on_reload_doc.try_run(());
        }
    });
    let chooser = NodeRef::<leptos::html::Input>::new();
    let choose_replacement = move |ev: leptos::ev::Event| {
        let Some(input) = ev
            .target()
            .and_then(|target| target.dyn_into::<web_sys::HtmlInputElement>().ok())
        else {
            return;
        };
        if let (Some(chosen), Some(file)) = (
            input.files().and_then(|files| files.get(0)),
            file.get_untracked(),
        ) {
            let replaces = ReplaceTarget {
                id,
                filename: file.title,
                revision: file.revision,
            };
            upload.stage_choice(chosen, Some(replaces), None);
        }
        // The same file can be chosen again.
        input.set_value("");
    };

    view! {
        <section class="file-contents" aria-label="Contents">
            <div class="file-actions">
                <Show when=move || can_preview.get()>
                    <button
                        type="button"
                        class="btn btn-primary"
                        on:click=move |_| {
                            if let Some(contents) = shown.get_untracked() {
                                let _ = on_preview.try_run(PreviewTarget::new(contents));
                            }
                        }
                    >
                        "Preview"
                    </button>
                </Show>
                <Show when=move || shown.with(Option::is_some)>
                    <a class="btn" href=build_file_download_url(id, false, None) download="">
                        "Download"
                    </a>
                </Show>
                <Show when=move || upload.can_upload()>
                    <button
                        type="button"
                        class="btn"
                        disabled=move || upload.upload_state.with(|state| state.phase.is_busy())
                        on:click=move |_| {
                            if let Some(input) = chooser.get_untracked() {
                                input.click();
                            }
                        }
                    >
                        "Replace"
                    </button>
                    <input
                        node_ref=chooser
                        type="file"
                        class="u-hidden"
                        aria-label="Choose the new contents"
                        on:change=choose_replacement
                    />
                </Show>
                {move || {
                    contents
                        .get()
                        .and_then(|contents| contents.size_bytes)
                        .map(|size| view! { <span class="hint tabular">{format_bytes(size)}</span> })
                }}
            </div>
            <UploadStagingAndProgress upload spaces />
        </section>
    }
}
