use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::ConfirmView;
use myctx_console_api::records::{
    ContentDocumentDetailResponse, DeleteVersionRequest, VersionMutationRequest,
};
use myctx_types::{RecordKind, RecordUuid, Sha256Hex};

use crate::api::transfers::build_file_download_url;
use crate::api::{ApiClientError, ConsoleApi};
use crate::pages::access::change_details::ConfirmDetails;
use crate::pages::access::sharing::{LOOK_AGAIN, confirm_spec, not_confirmed};
use crate::pages::records::change::Questions;
use crate::pages::records::trash::kept_for;
use crate::routes::FlashMessage;
use crate::ui::{AliveGuard, ConfirmDialogSpec, ConfirmModal, PreviewTarget, format_short_date_ts};

/// Opens the contents of the version of a file, or leads back to the record as it is now.
pub(super) fn version_buttons(
    kind: RecordKind,
    detail: &ContentDocumentDetailResponse,
    on_preview: Callback<PreviewTarget>,
    on_close: Callback<()>,
) -> impl IntoView + use<> {
    let (id, number) = (detail.id, detail.version);
    let contents = detail.contents.clone().filter(|now| now.downloadable);
    let downloadable = contents.is_some();
    // The name and the description of this version, not of today.
    let preview = contents
        .filter(|contents| contents.preview_kind.is_some())
        .map(|mut contents| {
            contents.filename.clone_from(&detail.title);
            contents.description.clone_from(&detail.text);
            PreviewTarget::new(contents)
        });
    view! {
        <div class="history-doc-bar-actions">
            {preview.map(|target| view! {
                <button
                    type="button"
                    class="btn btn-sm"
                    aria-label=format!("Preview version {number}")
                    on:click=move |_| {
                        let _ = on_preview.try_run(target.clone());
                    }
                >
                    "Preview"
                </button>
            })}
            {downloadable.then(|| view! {
                <a
                    class="btn btn-sm"
                    aria-label=format!("Download version {number}")
                    href=build_file_download_url(id, false, Some(number))
                    download=""
                >
                    "Download"
                </a>
            })}
            <button
                type="button"
                class="btn btn-sm"
                on:click=move |_| {
                    let _ = on_close.try_run(());
                }
            >
                {format!("Back to {}", kind.as_str())}
            </button>
        </div>
    }
}

/// An earlier version that becomes the current one again, or that goes to the trash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VersionChange {
    pub record_id: RecordUuid,
    pub version: i32,
    /// Of the record.
    pub revision: i32,
    pub delete: bool,
    /// Who can open it after a restore, in the words of the server.
    pub readers: String,
}

/// Whether a version is being deleted. The dialog opens only after the server answered, so until then the button shows it.
pub(crate) fn deletes_version(change: RwSignal<Option<VersionChange>>, version: i32) -> bool {
    change.with(|now| {
        now.as_ref()
            .is_some_and(|now| now.delete && now.version == version)
    })
}

#[component]
pub(crate) fn VersionChangeDialog(
    api_store: StoredValue<ConsoleApi>,
    change: RwSignal<Option<VersionChange>>,
    /// Runs also if the person left the history before the answer.
    on_restored: Callback<()>,
    /// Gets the number of the version.
    on_deleted: Callback<i32>,
    /// The record changed meanwhile, so load its versions again.
    on_reload: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let busy = RwSignal::new(false);
    let kept_for = StoredValue::new(kept_for());
    let look = RwSignal::new(Option::<ConfirmView>::None);
    Questions::of_page().add(move || change.with(Option::is_some));
    let close = move || {
        look.set(None);
        change.set(None);
    };
    let send = move |asked: VersionChange, seen: Option<Sha256Hex>| {
        let (Some(client), Some(alive_tok)) = (api_store.try_get_value(), alive.token()) else {
            return;
        };
        let VersionChange {
            record_id,
            version,
            revision,
            delete,
            ..
        } = asked;
        let kept = kept_for.with_value(Option::is_some);
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        spawn_local(async move {
            let confirmed = seen.is_some();
            let res = if delete {
                let req = DeleteVersionRequest {
                    expected_revision: revision,
                    seen,
                    reason: None,
                };
                client
                    .delete_version(record_id, version, &req)
                    .await
                    .map(|deleted| {
                        if kept {
                            format!(
                                "Version {version} is in the trash. You can restore it until {}.",
                                format_short_date_ts(deleted.purge_at, None)
                            )
                        } else {
                            format!("Deleted version {version} for good.")
                        }
                    })
            } else {
                let req = VersionMutationRequest {
                    expected_revision: revision,
                    reason: None,
                };
                client
                    .restore_version(record_id, version, &req)
                    .await
                    .map(|restored| {
                        if restored.changed {
                            format!("Restored version {version} as a new version.")
                        } else {
                            format!(
                                "Nothing changed. The current version is like version {version}."
                            )
                        }
                    })
            };
            let on_page = alive_tok.load(Ordering::Acquire);
            if on_page {
                busy.set(false);
            }
            if let Some(view) = res.as_ref().err().and_then(ApiClientError::to_confirm) {
                if on_page {
                    if confirmed {
                        let _ = on_flash.try_run(FlashMessage::err(LOOK_AGAIN));
                    }
                    look.set(Some(view));
                } else {
                    let _ = on_flash.try_run(FlashMessage::err(not_confirmed(&view)));
                }
                return;
            }
            if on_page {
                close();
            }
            match res {
                Ok(message) => {
                    let _ = on_flash.try_run(FlashMessage::ok(message));
                    if delete {
                        let _ = on_deleted.try_run(version);
                    } else {
                        let _ = on_restored.try_run(());
                    }
                }
                Err(err) if err.requires_auth_redirect() => {
                    let _ = on_auth_err.try_run(err);
                }
                Err(err) => {
                    let out_of_date = err.is_out_of_date();
                    let _ = on_flash.try_run(FlashMessage::err(err.message));
                    if out_of_date {
                        let _ = on_reload.try_run(());
                    }
                }
            }
        });
    };
    let confirm = Callback::new(move |()| {
        if let Some(asked) = change.get_untracked() {
            send(
                asked,
                look.get_untracked().and_then(|look| look.change.seen),
            );
        }
    });
    // The server says first what a deletion changes.
    Effect::new(move || {
        if let Some(asked) = change.get().filter(|asked| asked.delete) {
            send(asked, None);
        }
    });
    move || {
        change.get().and_then(|asked| {
            let look = look.get();
            let spec = if asked.delete {
                let mut spec = confirm_spec(look.as_ref()?, "Delete");
                spec.body += "\nBackups and copies can keep it.";
                spec
            } else {
                ConfirmDialogSpec {
                    title: format!("Restore version {}?", asked.version),
                    body: format!(
                        "It becomes a new version. The current one stays in the history. {}",
                        asked.readers
                    ),
                    confirm_label: "Restore".to_string(),
                    danger: false,
                }
            };
            Some(view! {
                <ConfirmModal
                    spec=spec
                    busy=busy.into()
                    on_confirm=confirm
                    on_cancel=Callback::new(move |()| close())
                >
                    {look.map(|look| view! { <ConfirmDetails look /> })}
                </ConfirmModal>
            })
        })
    }
}
