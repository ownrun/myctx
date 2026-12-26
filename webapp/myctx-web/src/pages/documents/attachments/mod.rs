mod engine;
mod history;
mod list;
mod model;
mod run_tracker;
#[cfg(test)]
mod tests;
mod upload_ui;

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_types::{DocumentUuid, FileUuid, UserId};
use myctx_wire::agents::{ApprovalDecision, SecretApprovalView};
use myctx_wire::auth::UploadCapabilitiesView;
use myctx_wire::content::ContentFileView;

use self::engine::UploadController;
use self::history::{FileHistoryAndModals, FileHistoryState};
use self::list::{AttachmentFilterToolbar, AttachmentsTable};
use self::model::AttachmentKind;
use self::upload_ui::{UploadHeaderSection, UploadStagingAndProgress};
use crate::api::{ApiClientError, ConsoleApi};
use crate::routes::FlashMessage;
use crate::ui::{AliveGuard, FileDropTracker, GenCounter, PreviewTarget, format_bytes};

#[component]
pub fn AttachmentsPanel(
    api: ConsoleApi,
    document_id: DocumentUuid,
    user_id: UserId,
    files: Signal<Vec<ContentFileView>>,
    highlight_file_id: Signal<Option<FileUuid>>,
    #[prop(into)] can_write: Signal<bool>,
    #[prop(into)] is_owner: Signal<bool>,
    secrets_enabled: bool,
    can_access_vault: Signal<bool>,
    uploads: UploadCapabilitiesView,
    on_upload_busy: Callback<bool>,
    on_preview: Callback<PreviewTarget>,
    on_reload_doc: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let approvals_gen = GenCounter::new();
    let api_store = StoredValue::new(api);

    // Scroll highlighted attachment match into view once rendered.
    Effect::new(move || {
        let Some(target_id) = highlight_file_id.get() else {
            return;
        };
        let _ = files.get();
        let dom_id = format!("attachment-row-{target_id}");
        crate::ui::scroll_into_view_deferred(dom_id);
    });

    let max_upload_label =
        (uploads.max_blob_bytes > 0).then(|| format_bytes(uploads.max_blob_bytes));

    let upload = UploadController::new(
        api_store,
        alive,
        document_id,
        user_id,
        can_write,
        can_access_vault,
        uploads,
        on_upload_busy,
        on_reload_doc,
        on_flash,
        on_auth_err,
    );

    let history = FileHistoryState::new(api_store, alive, on_reload_doc, on_flash, on_auth_err);

    let drop_tracker = FileDropTracker::new();
    let drag_over = drop_tracker.signal();
    let (file_filter, set_file_filter) = signal(String::new());
    let (file_kind_filter, set_file_kind_filter) = signal(Option::<AttachmentKind>::None);
    let upload_input_ref = NodeRef::<leptos::html::Input>::new();
    let (file_approvals, set_file_approvals) = signal(Vec::<SecretApprovalView>::new());

    // Fetch document secret approvals so secret files can display approved agent access badges
    // (for any user with vault access, not only owners).
    Effect::new(move || {
        if !secrets_enabled || !can_access_vault.get() {
            approvals_gen.bump();
            set_file_approvals.set(Vec::new());
            return;
        }
        let has_secret_file = files.get().iter().any(|f| f.is_secret);
        if !has_secret_file {
            approvals_gen.bump();
            set_file_approvals.set(Vec::new());
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = approvals_gen.next_token() else {
            return;
        };
        spawn_local(async move {
            let res = client.secret_approvals(Some(document_id)).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(list) => {
                    let _ = set_file_approvals.try_set(list);
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        crate::ui::report_browser_error(Err::<(), _>(err), "load secret approvals");
                    }
                }
            }
        });
    });

    let file_agents_map = Memo::new(move |_| {
        let mut map: BTreeMap<FileUuid, Vec<String>> = BTreeMap::new();
        file_approvals.get().into_iter().for_each(|row| {
            let Some(fid) = row.file_id else {
                return;
            };
            if !matches!(
                row.decision,
                ApprovalDecision::Always | ApprovalDecision::Once
            ) {
                return;
            }
            let name = row
                .custom_name
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| row.default_name.as_deref().filter(|s| !s.trim().is_empty()))
                .or_else(|| {
                    row.reported_name
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                })
                .unwrap_or(&row.client_id)
                .to_string();
            let list = map.entry(fid).or_default();
            if !list.contains(&name) {
                list.push(name);
            }
        });
        map
    });

    let on_toggle_history = Callback::new(move |fid| history.toggle_history(fid));
    let on_request_protect = Callback::new(move |req| history.set_confirm_protect.set(Some(req)));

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
                secrets_enabled=secrets_enabled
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
                        file_agents_map=file_agents_map
                        highlight_file_id=highlight_file_id
                        busy_file=history.busy_file
                        upload=upload
                        upload_input_ref=upload_input_ref
                        is_owner=is_owner_now
                        secrets_enabled=secrets_enabled
                        can_access_vault=can_access_vault
                        max_upload_label=max_upload_label.clone()
                        on_preview=on_preview
                        on_toggle_history=on_toggle_history
                        on_request_protect=on_request_protect
                        on_flash=on_flash
                    />
                }
            }}

            {move || {
                let can_write_now = can_write.get();
                view! {
                    <FileHistoryAndModals
                        history=history
                        can_write=can_write_now
                        can_access_vault=can_access_vault
                    />
                }
            }}
        </section>
    }
}
