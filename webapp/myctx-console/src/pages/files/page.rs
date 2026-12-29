mod details;
mod documents;
mod versions;

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::auth::UploadCapabilitiesView;
use myctx_console_api::records::{ChangeRecordsRequest, ContentDocumentDetailResponse};
use myctx_types::{RecordKind, RecordUuid, SpaceName, UserId, Username};
use wasm_bindgen::JsCast;

use self::details::DetailsForm;
use self::documents::DocumentsSection;
use self::versions::VersionsSection;
use crate::api::transfers::build_file_download_url;
use crate::api::transfers::upload::UploadPhase;
use crate::api::{ApiCall, ApiClientError, ConsoleApi};
use crate::components::{Loaded, PageFrame, RouteLink};
use crate::pages::access::sharing::AccessPanel;
use crate::pages::records::delete::{DeleteRecordDialog, RecordToDelete};
use crate::pages::transfers::ReplaceTarget;
use crate::pages::transfers::engine::{UploadController, UploadInputs};
use crate::pages::transfers::upload_ui::UploadStagingAndProgress;
use crate::routes::{ConsoleRoute, DocPanel, FlashMessage};
use crate::ui::{
    AliveGuard, CopyButton, CopyFeedback, FilePreviewModal, GenCounter, IconName, PreviewTarget,
    date_text, format_bytes, format_place,
};

/// The open file, and how its page changes it.
#[derive(Clone, Copy)]
struct FilePage {
    api: StoredValue<ConsoleApi>,
    record: RwSignal<ContentDocumentDetailResponse>,
    /// One change at a time.
    busy: RwSignal<bool>,
    alive: AliveGuard,
    reload: Callback<()>,
    /// Lists show something else now.
    on_changed: Callback<()>,
    on_navigate: Callback<ConsoleRoute>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
}

impl FilePage {
    fn can_change(self) -> bool {
        self.record
            .with(|record| record.my_access.can_write() && record.archived_at.is_none())
    }

    /// Send one change. After an error the page shows the file as it is now.
    fn run<T: 'static>(
        self,
        send: impl FnOnce(&ConsoleApi) -> ApiCall<T>,
        success: &'static str,
        done: impl FnOnce(T) + 'static,
    ) {
        let (Some(api), Some(alive)) = (self.api.try_get_value(), self.alive.token()) else {
            return;
        };
        if self.busy.get_untracked() {
            return;
        }
        self.busy.set(true);
        let call = send(&api);
        spawn_local(async move {
            let res = call.await;
            let still_here = alive.load(Ordering::Acquire);
            if still_here {
                self.busy.set(false);
            }
            match res {
                Ok(value) => {
                    let _ = self.on_flash.try_run(FlashMessage::ok(success));
                    let _ = self.on_changed.try_run(());
                    if still_here {
                        done(value);
                    }
                }
                Err(err) if err.requires_auth_redirect() => {
                    let _ = self.on_auth_err.try_run(err);
                }
                Err(err) => {
                    let message = if err.is_version_conflict() {
                        "Somebody changed this file in the meantime. It is shown as it is now. Try again if you still want to.".to_string()
                    } else {
                        err.message
                    };
                    let _ = self.on_flash.try_run(FlashMessage::err(message));
                    if still_here {
                        self.reload.run(());
                    }
                }
            }
        });
    }
}

/// One file: what it is, the documents it is on, its versions, and who can see it.
#[component]
pub fn FilePageView(
    api: ConsoleApi,
    id: RecordUuid,
    view: Signal<DocPanel>,
    user_id: UserId,
    username: Username,
    uploads: UploadCapabilitiesView,
    /// The personal space.
    home: SpaceName,
    /// Where the person can add records.
    spaces: Signal<Vec<SpaceName>>,
    on_navigate: Callback<ConsoleRoute>,
    on_replace_route: Callback<ConsoleRoute>,
    on_unsaved: Callback<bool>,
    on_changed: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let api = StoredValue::new(api);
    let gone = RwSignal::new(0u32);
    view! {
        <PageFrame title=Signal::stored("File".to_string())>
            <Loaded
                load=move || {
                    gone.track();
                    load_file(api.get_value(), id)
                }
                missing="This file does not exist, or you have no access to it."
                on_auth_err=on_auth_err
                show=move |record| {
                    if record.kind == RecordKind::Document {
                        let _ = on_replace_route.try_run(ConsoleRoute::document(id));
                        return ().into_any();
                    }
                    let record = RwSignal::new(record);
                    let alive = AliveGuard::new();
                    let latest = GenCounter::new();
                    let reload = Callback::new(move |()| {
                        let (Some(alive), Some((seq, latest))) = (alive.token(), latest.next_token()) else {
                            return;
                        };
                        let call = load_file(api.get_value(), id);
                        spawn_local(async move {
                            let res = call.await;
                            if !alive.load(Ordering::Acquire) || latest.load(Ordering::Acquire) != seq {
                                return;
                            }
                            match res {
                                Ok(now) => record.set(now),
                                // Show the same page as for a file that never existed.
                                Err(err) if err.status == 404 => gone.update(|n| *n += 1),
                                Err(err) if err.requires_auth_redirect() => {
                                    let _ = on_auth_err.try_run(err);
                                }
                                Err(err) => {
                                    let _ = on_flash.try_run(FlashMessage::err(err.message));
                                }
                            }
                        });
                    });
                    let file = FilePage {
                        api,
                        record,
                        busy: RwSignal::new(false),
                        alive,
                        reload,
                        on_changed,
                        on_navigate,
                        on_flash,
                        on_auth_err,
                    };
                    view! {
                        <FileDetails
                            file
                            view
                            user_id
                            username=username.clone()
                            uploads=uploads.clone()
                            home=home.clone()
                            spaces
                            on_unsaved
                        />
                    }
                    .into_any()
                }
            />
        </PageFrame>
    }
}

/// With the whole description, because the form sends all of it.
async fn load_file(
    api: ConsoleApi,
    id: RecordUuid,
) -> Result<ContentDocumentDetailResponse, ApiClientError> {
    api.document_full(id, None, None).await
}

#[component]
fn FileDetails(
    file: FilePage,
    view: Signal<DocPanel>,
    user_id: UserId,
    username: Username,
    uploads: UploadCapabilitiesView,
    home: SpaceName,
    spaces: Signal<Vec<SpaceName>>,
    on_unsaved: Callback<bool>,
) -> impl IntoView {
    let record = file.record;
    let id = record.with_untracked(|record| record.id);
    let editing = RwSignal::new(false);
    let deleting = RwSignal::new(Option::<RecordToDelete>::None);
    let (details_changed, uploading) = (RwSignal::new(false), RwSignal::new(false));
    Effect::new(move || {
        let _ = on_unsaved.try_run(details_changed.get() || uploading.get());
    });
    on_cleanup(move || {
        let _ = on_unsaved.try_run(false);
    });
    let blocked = Signal::derive(move || file.busy.get() || editing.get() || uploading.get());
    let preview = RwSignal::new(Option::<PreviewTarget>::None);
    let can_change = Memo::new(move |_| file.can_change());
    let is_owner = Memo::new(move |_| record.with(|record| record.my_access.is_owner()));
    let archived = Memo::new(move |_| record.with(|record| record.archived_at.is_some()));
    let mutation = move || ChangeRecordsRequest {
        ids: vec![id],
        expected_revisions: BTreeMap::from([(id, record.with_untracked(|record| record.revision))]),
        reason: None,
    };

    let upload = UploadController::new(UploadInputs {
        api_store: file.api,
        alive: file.alive,
        page: Some(id),
        document: Signal::stored(None),
        home,
        user_id,
        can_write: can_change.into(),
        uploads,
        on_upload_busy: Callback::new(move |busy| {
            let _ = uploading.try_set(busy);
        }),
        on_reload_doc: file.reload,
        on_flash: file.on_flash,
        on_auth_err: file.on_auth_err,
    });
    // The next try needs the revision that somebody else made.
    let failed = Memo::new(move |_| {
        upload
            .upload_state
            .with(|state| state.phase == UploadPhase::Error)
    });
    Effect::new(move || {
        if failed.get() {
            file.reload.run(());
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
        if let Some(chosen) = input.files().and_then(|files| files.get(0)) {
            let replaces = record.with_untracked(|record| ReplaceTarget {
                id,
                filename: record.title.clone(),
                revision: record.revision,
            });
            upload.stage_choice(chosen, Some(replaces), None);
        }
        // The same file can be chosen again.
        input.set_value("");
    };

    let link_copy = CopyFeedback::new();
    let copy_link = Callback::new(move |()| {
        let origin = web_sys::window()
            .and_then(|w| w.location().origin().ok())
            .unwrap_or_default();
        let link = format!("{origin}{}", ConsoleRoute::file(id).to_href());
        link_copy.copy(&link, move || {
            let _ = file
                .on_flash
                .try_run(FlashMessage::err("Could not copy the link."));
        });
    });
    let archive = move |_| {
        let req = mutation();
        file.run(
            move |api| api.archive_records(&req),
            "Archived. You find it among the archived files.",
            move |_| file.reload.run(()),
        );
    };
    let restore = move |_| {
        let req = mutation();
        file.run(
            move |api| api.restore_records(&req),
            "Restored.",
            move |_| file.reload.run(()),
        );
    };
    let shown = Memo::new(move |_| {
        record
            .with(|record| record.contents.clone())
            .filter(|contents| contents.downloadable)
    });

    view! {
        <div class="file-page">
            <h2 class="file-title mono-wrap">{move || record.with(|record| record.title.clone())}</h2>
            <p class="file-facts">
                {move || record.with(|record| view! {
                    <span>{format_place(&record.space, &record.prefix)}</span>
                    {record
                        .contents
                        .as_ref()
                        .and_then(|contents| contents.size_bytes)
                        .map(|size| view! { <span>{format_bytes(size)}</span> })}
                    <span>{format!("Version {}", record.version)}</span>
                    {record.sensitive.then(|| view! { <span class="badge badge-warn">"Sensitive"</span> })}
                    {record.archived_at.map(|_| view! { <span class="badge">"Archived"</span> })}
                })}
            </p>
            <div class="file-actions">
                <Show when=move || shown.with(|c| c.as_ref().is_some_and(|c| c.preview_kind.is_some()))>
                    <button
                        type="button"
                        class="btn btn-primary"
                        on:click=move |_| preview.set(shown.get_untracked().map(PreviewTarget::new))
                    >
                        "Preview"
                    </button>
                </Show>
                <Show when=move || shown.with(Option::is_some)>
                    <a class="btn" href=build_file_download_url(id, false, None) download="">
                        "Download"
                    </a>
                </Show>
                <CopyButton
                    copied=link_copy.signal()
                    icon=IconName::Share
                    class="btn"
                    label="Copy link"
                    copied_label="Link copied"
                    on_click=copy_link
                />
                <Show when=move || can_change.get()>
                    <button
                        type="button"
                        class="btn"
                        disabled=move || editing.get()
                        on:click=move |_| editing.set(true)
                    >
                        "Edit details"
                    </button>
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
                <Show when=move || is_owner.get()>
                    <Show
                        when=move || archived.get()
                        fallback=move || view! {
                            <button type="button" class="btn" disabled=move || blocked.get() on:click=archive>
                                "Archive"
                            </button>
                        }
                    >
                        <button type="button" class="btn" disabled=move || blocked.get() on:click=restore>
                            "Restore"
                        </button>
                    </Show>
                    <button
                        type="button"
                        class="btn btn-danger"
                        disabled=move || blocked.get()
                        on:click=move |_| {
                            deleting.set(Some(record.with_untracked(|record| RecordToDelete {
                                id,
                                kind: RecordKind::File,
                                title: record.title.clone(),
                                revision: record.revision,
                                on_documents: record
                                    .attached_to
                                    .iter()
                                    .map(|document| document.title.clone())
                                    .collect(),
                            })));
                        }
                    >
                        "Delete"
                    </button>
                </Show>
            </div>

            <UploadStagingAndProgress upload spaces />

            <Show
                when=move || editing.get()
                fallback=move || view! { <Properties file /> }
            >
                <DetailsForm
                    file
                    on_unsaved=Callback::new(move |changed| {
                        let _ = details_changed.try_set(changed);
                    })
                    on_close=Callback::new(move |()| editing.set(false))
                />
            </Show>

            <DocumentsSection file />

            <Show
                when=move || view.get() == DocPanel::History
                fallback=move || view! {
                    <p class="file-versions-link">
                        <RouteLink
                            route=ConsoleRoute::File { id, view: DocPanel::History }
                            on_navigate=file.on_navigate
                            class="inline-link"
                        >
                            "Versions"
                        </RouteLink>
                    </p>
                }
            >
                <VersionsSection file preview />
            </Show>

            <AccessPanel
                api=file.api.get_value()
                doc=record.into()
                current_username=username
                allowed_spaces=spaces
                on_navigate=file.on_navigate
                on_reload_doc=file.reload
                on_flash=file.on_flash
                on_auth_err=file.on_auth_err
            />
        </div>
        {move || preview.get().map(|target| view! {
            <FilePreviewModal
                api=file.api.get_value()
                target=target
                on_close=Callback::new(move |()| preview.set(None))
                on_auth_err=file.on_auth_err
            />
        })}
        <DeleteRecordDialog
            api_store=file.api
            deleting
            on_deleted=Callback::new(move |()| {
                let _ = file.on_navigate.try_run(ConsoleRoute::all_records());
            })
            on_changed=file.on_changed
            on_reload=file.reload
            on_flash=file.on_flash
            on_auth_err=file.on_auth_err
        />
    }
}

#[component]
fn Properties(file: FilePage) -> impl IntoView {
    move || {
        file.record.with(|record| {
            let rows: Vec<_> = [
                ("Description", record.text.clone()),
                ("Tags", record.tags.join(", ")),
                ("Starts on", date_text(record.starts_on)),
                ("Ends on", date_text(record.ends_on)),
            ]
            .into_iter()
            .filter(|(_, value)| !value.is_empty())
            .collect();
            (!rows.is_empty()).then(|| {
                view! {
                    <dl class="file-properties">
                        {rows.into_iter().map(|(name, value)| view! {
                            <div>
                                <dt>{name}</dt>
                                <dd>{value}</dd>
                            </div>
                        }).collect_view()}
                    </dl>
                }
            })
        })
    }
}
