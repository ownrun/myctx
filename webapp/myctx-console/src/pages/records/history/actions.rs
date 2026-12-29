use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::records::{ContentDocumentDetailResponse, VersionMutationRequest};
use myctx_types::{RecordKind, RecordUuid};

use crate::api::transfers::build_file_download_url;
use crate::api::{ApiClientError, ConsoleApi};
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
    let confirm = Callback::new(move |()| {
        let (Some(asked), Some(client), Some(alive_tok)) = (
            change.get_untracked(),
            api_store.try_get_value(),
            alive.token(),
        ) else {
            return;
        };
        let VersionChange {
            record_id,
            version,
            revision,
            delete,
            ..
        } = asked;
        let req = VersionMutationRequest {
            expected_revision: revision,
            reason: None,
        };
        let kept = kept_for.with_value(Option::is_some);
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        spawn_local(async move {
            let res = if delete {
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
            if alive_tok.load(Ordering::Acquire) {
                busy.set(false);
                change.set(None);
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
    });
    move || {
        change.get().map(|asked| {
            let spec = if asked.delete {
                let (title, gone) = match kept_for.get_value() {
                    Some(time) => (
                        format!("Delete version {}?", asked.version),
                        format!("It goes to the trash, where you can restore it for {time}."),
                    ),
                    None => (
                        format!("Delete version {} for good?", asked.version),
                        "This server has no trash, so nobody can restore it.".to_string(),
                    ),
                };
                ConfirmDialogSpec {
                    title,
                    body: format!(
                        "{gone} Backups and copies can keep it. The other versions stay."
                    ),
                    confirm_label: "Delete".to_string(),
                    danger: true,
                }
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
            view! {
                <ConfirmModal
                    spec=spec
                    busy=busy.into()
                    on_confirm=confirm
                    on_cancel=Callback::new(move |()| change.set(None))
                />
            }
        })
    }
}
