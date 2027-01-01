mod also;
mod attach;
mod documents;
mod list;
mod model;
#[cfg(test)]
mod tests;

use leptos::ev;
use leptos::prelude::*;
use myctx_console_api::access::RecordRef;
use myctx_console_api::auth::UploadCapabilitiesView;
use myctx_console_api::records::ContentFileView;
use myctx_types::{RecordUuid, SpaceName, UserId, format_bytes};

pub(crate) use self::also::{AlsoFiles, Look, shown};
use self::attach::{AttachExisting, AttachPage, Detach, DetachDialog};
pub use self::documents::DocumentsPanel;
use self::list::{AttachmentFilterToolbar, AttachmentsTable};
use self::model::AttachmentKind;
use crate::api::{ApiClientError, ConsoleApi};
use crate::components::Place;
use crate::pages::access::sharing::{SharingOffer, SharingOfferDialog};
use crate::pages::records::sensitive::SensitiveDialog;
use crate::pages::transfers::engine::{UploadController, UploadInputs};
use crate::pages::transfers::upload_ui::{UploadHeaderSection, UploadStagingAndProgress};
use crate::routes::FlashMessage;
use crate::ui::{AliveGuard, FileDropTracker, PreviewTarget};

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
    /// The document is sensitive.
    #[prop(into)]
    sensitive: Signal<bool>,
    uploads: UploadCapabilitiesView,
    on_upload_busy: Callback<bool>,
    on_preview: Callback<PreviewTarget>,
    on_reload_doc: Callback<()>,
    /// Lists show something else now.
    on_changed: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let api_store = StoredValue::new(api);

    let max_upload_label =
        (uploads.max_blob_bytes > 0).then(|| format_bytes(uploads.max_blob_bytes));

    let upload = UploadController::new(UploadInputs {
        api_store,
        alive,
        page: Some(document_id),
        document: Signal::derive(move || place.get().map(|place| (document_id, place))),
        home,
        user_id,
        can_write,
        uploads,
        on_upload_busy,
        on_reload_doc: Callback::new(move |()| {
            on_changed.run(());
            on_reload_doc.run(());
        }),
        on_flash,
        on_auth_err,
    });

    let change = RwSignal::new(None);
    let detach = RwSignal::new(Option::<Detach>::None);
    let offer = RwSignal::new(Option::<SharingOffer>::None);
    Effect::new(move || upload.sensitive_by_default.set(sensitive.get()));
    Effect::new(move || {
        if let Some(done) = upload.uploaded.get()
            && let Some(cannot_see) = done.cannot_see
        {
            let file = RecordRef {
                id: done.file_id,
                title: done.filename,
                sensitive: upload.choice_sensitive.get_untracked(),
            };
            offer.set(SharingOffer::share_file(&file, cannot_see));
        }
    });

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

            <Show when=move || can_write.get()>
                <AttachExisting
                    api_store=api_store
                    page=AttachPage::Document(document_id)
                    attached=Signal::derive(move || {
                        files.with(|all| all.iter().map(|file| file.id).collect())
                    })
                    offer=offer
                    on_reload_doc=on_reload_doc
                    on_changed=on_changed
                    on_flash=on_flash
                    on_auth_err=on_auth_err
                />
            </Show>

            <AttachmentFilterToolbar
                files=files
                file_filter=file_filter
                set_file_filter=set_file_filter
                file_kind_filter=file_kind_filter
                set_file_kind_filter=set_file_kind_filter
            />

            <AttachmentsTable
                files=files
                file_filter=file_filter
                set_file_filter=set_file_filter
                file_kind_filter=file_kind_filter
                set_file_kind_filter=set_file_kind_filter
                change=change
                on_detach=Callback::new(move |(file, what)| {
                    detach.set(Some(Detach { document: document_id, file, what }));
                })
                can_detach=can_write
                upload=upload
                upload_input_ref=upload_input_ref
                max_upload_label=max_upload_label
                on_preview=on_preview
                on_flash=on_flash
            />

            <SensitiveDialog
                api_store=api_store
                change=change
                on_done=on_reload_doc
                on_flash=on_flash
                on_auth_err=on_auth_err
            />
            <DetachDialog
                api_store=api_store
                detach=detach
                on_done=on_reload_doc
                on_changed=on_changed
                on_flash=on_flash
                on_auth_err=on_auth_err
            />
            <SharingOfferDialog
                api_store=api_store
                offer=offer
                on_done=on_reload_doc
                on_flash=on_flash
                on_auth_err=on_auth_err
            />
        </section>
    }
}
