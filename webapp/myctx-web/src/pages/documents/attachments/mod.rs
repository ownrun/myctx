mod engine;
mod list;
mod model;
mod run_tracker;
mod sensitive;
#[cfg(test)]
mod tests;
mod upload_ui;

use leptos::ev;
use leptos::prelude::*;
use myctx_types::{RecordUuid, SpaceName, UserId};
use myctx_wire::auth::UploadCapabilitiesView;
use myctx_wire::content::ContentFileView;

pub(crate) use self::engine::UploadController;
use self::list::{AttachmentFilterToolbar, AttachmentsTable};
use self::model::AttachmentKind;
use self::sensitive::{ConfirmSensitive, SensitiveToggle};
use self::upload_ui::UploadHeaderSection;
pub(crate) use self::upload_ui::UploadStagingAndProgress;
use crate::api::{ApiClientError, ConsoleApi};
use crate::components::Place;
use crate::routes::FlashMessage;
use crate::ui::{AliveGuard, FileDropTracker, PreviewTarget, format_bytes};

#[component]
pub fn AttachmentsPanel(
    api: ConsoleApi,
    document_id: RecordUuid,
    /// Where the document is.
    place: Signal<Option<Place>>,
    /// The personal space.
    home: SpaceName,
    /// Where the person can add records.
    spaces: Signal<Vec<SpaceName>>,
    user_id: UserId,
    files: Signal<Vec<ContentFileView>>,
    #[prop(into)] can_write: Signal<bool>,
    #[prop(into)] is_owner: Signal<bool>,
    uploads: UploadCapabilitiesView,
    on_upload_busy: Callback<bool>,
    on_preview: Callback<PreviewTarget>,
    on_reload_doc: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let api_store = StoredValue::new(api);

    let max_upload_label =
        (uploads.max_blob_bytes > 0).then(|| format_bytes(uploads.max_blob_bytes));

    let upload = UploadController::new(
        api_store,
        alive,
        Some(document_id),
        Signal::derive(move || place.get().map(|place| (document_id, place))),
        home,
        user_id,
        can_write,
        uploads,
        on_upload_busy,
        on_reload_doc,
        on_flash,
        on_auth_err,
    );

    let toggle = SensitiveToggle::new();

    let drop_tracker = FileDropTracker::new();
    let drag_over = drop_tracker.signal();
    let (file_filter, set_file_filter) = signal(String::new());
    let (file_kind_filter, set_file_kind_filter) = signal(Option::<AttachmentKind>::None);
    let upload_input_ref = NodeRef::<leptos::html::Input>::new();

    view! {
        <section
            class="files-view"
            class:files-view-dragging=move || drag_over.get()
            aria-label="Attached files"
            on:dragenter=move |ev: ev::DragEvent| drop_tracker.on_dragenter(&ev, upload.can_upload_untracked())
            on:dragover=move |ev: ev::DragEvent| drop_tracker.on_dragover(&ev, upload.can_upload_untracked())
            on:dragleave=move |ev: ev::DragEvent| drop_tracker.on_dragleave(&ev, upload.can_upload_untracked())
            on:drop=move |ev: ev::DragEvent| {
                if let Some(file) = drop_tracker.on_drop(&ev, upload.can_upload_untracked()) {
                    upload.stage_choice(file, None, None);
                }
            }
        >
            <UploadHeaderSection
                upload=upload
                files=files
                upload_input_ref=upload_input_ref
            />

            <UploadStagingAndProgress
                upload=upload
                spaces=spaces
            />

            <AttachmentFilterToolbar
                files=files
                file_filter=file_filter
                set_file_filter=set_file_filter
                file_kind_filter=file_kind_filter
                set_file_kind_filter=set_file_kind_filter
            />

            {move || {
                let is_owner_now = is_owner.get();
                view! {
                    <AttachmentsTable
                        files=files
                        file_filter=file_filter
                        set_file_filter=set_file_filter
                        file_kind_filter=file_kind_filter
                        set_file_kind_filter=set_file_kind_filter
                        toggle=toggle
                        upload=upload
                        upload_input_ref=upload_input_ref
                        is_owner=is_owner_now
                        max_upload_label=max_upload_label.clone()
                        on_preview=on_preview
                        on_flash=on_flash
                    />
                }
            }}

            <ConfirmSensitive
                toggle=toggle
                api_store=api_store
                alive=alive
                on_reload_doc=on_reload_doc
                on_flash=on_flash
                on_auth_err=on_auth_err
            />
        </section>
    }
}
