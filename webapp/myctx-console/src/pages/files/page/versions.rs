use leptos::prelude::*;
use myctx_console_api::records::{
    ContentDocumentVersionsResponse, ContentVersionSummary, VersionMutationRequest,
};

use super::FilePage;
use crate::api::transfers::build_file_download_url;
use crate::components::Loaded;
use crate::ui::{
    ConfirmDialogSpec, ConfirmModal, PreviewTarget, SectionHead, format_bytes, format_person,
    format_relative_past_ts, format_ts_iso,
};

/// All versions that the person can see, the current one first.
#[component]
pub(super) fn VersionsSection(
    file: FilePage,
    preview: RwSignal<Option<PreviewTarget>>,
) -> impl IntoView {
    let deleting = RwSignal::new(Option::<i32>::None);
    // Deleting an earlier version does not change the revision of the file.
    let deleted = RwSignal::new(0u32);
    let current = Memo::new(move |_| file.record.with(|record| (record.id, record.revision)));
    let request = move || VersionMutationRequest {
        expected_revision: current.get_untracked().1,
        reason: None,
    };

    let restore = Callback::new(move |version: i32| {
        let req = request();
        file.run(
            move |api| api.restore_version(current.get_untracked().0, version, &req),
            "Restored as a new version.",
            move |_| file.reload.run(()),
        );
    });
    let delete = move |version: i32| {
        let req = request();
        file.run(
            move |api| api.delete_version(current.get_untracked().0, version, &req),
            "Moved the version to the trash.",
            move |_| {
                deleting.set(None);
                deleted.update(|count| *count += 1);
            },
        );
    };

    view! {
        <section class="section-block" aria-label="Versions">
            <SectionHead title="Versions" />
            <Loaded
                load=move || {
                    deleted.track();
                    file.api.get_value().document_versions(current.get().0)
                }
                // The person lost the file, so the whole page says so.
                on_missing=file.reload
                on_auth_err=file.on_auth_err
                show=move |history: ContentDocumentVersionsResponse| {
                    let latest = history.current_version;
                    view! {
                        <div class="flush-list">
                            {history.versions.into_iter().map(|version| view! {
                                <VersionRow file version latest preview restore deleting />
                            }).collect_view()}
                            {history.hidden_earlier_versions.then(|| view! {
                                <div class="flush-note">
                                    "Versions from before you got access are not shown."
                                </div>
                            })}
                        </div>
                    }
                }
            />
        </section>
        {move || deleting.get().map(|version| view! {
            <ConfirmModal
                spec=ConfirmDialogSpec {
                    title: format!("Delete version {version}?"),
                    body: "Only this version goes to the trash. An owner can restore it from there until its days are over. Backups keep a copy until they expire, and people or assistants may have copied it. A password that leaked must still be changed.".to_string(),
                    confirm_label: "Delete version".to_string(),
                    danger: true,
                }
                busy=file.busy.into()
                on_confirm=Callback::new(move |()| delete(version))
                on_cancel=Callback::new(move |()| deleting.set(None))
            />
        })}
    }
}

#[component]
fn VersionRow(
    file: FilePage,
    version: ContentVersionSummary,
    latest: i32,
    preview: RwSignal<Option<PreviewTarget>>,
    restore: Callback<i32>,
    deleting: RwSignal<Option<i32>>,
) -> impl IntoView {
    let number = version.version;
    let earlier = number != latest;
    let id = file.record.with_untracked(|record| record.id);
    let may_change = Memo::new(move |_| file.can_change());
    let is_owner = Memo::new(move |_| file.record.with(|record| record.my_access.is_owner()));
    let contents = version.contents;
    let downloadable = contents
        .as_ref()
        .is_some_and(|contents| contents.downloadable);
    let size = contents
        .as_ref()
        .and_then(|contents| contents.size_bytes)
        .map(format_bytes);
    // The contents of the file as they were in this version.
    let shown = contents
        .filter(|c| c.downloadable && c.preview_kind.is_some())
        .and_then(|then| {
            file.record
                .with_untracked(|record| record.contents.clone())
                .map(|now| {
                    let mut contents = now;
                    contents.version = number;
                    contents.version_id = version.version_id;
                    contents.filename.clone_from(&version.title);
                    contents.mime_type = then.mime_type;
                    contents.size_bytes = then.size_bytes;
                    contents.preview_kind = then.preview_kind;
                    PreviewTarget::new(contents)
                })
        });
    let shown = StoredValue::new(shown);

    view! {
        <div class="flush-row record-row">
            <div class="row-main">
                <div class="row-title-line">
                    <span class="row-title mono-wrap">
                        {format!("Version {number} \u{00B7} {}", version.title)}
                    </span>
                    {(!earlier).then(|| view! { <span class="badge">"Current"</span> })}
                </div>
                <div class="row-sub" title=format_ts_iso(version.changed_at)>
                    {format!(
                        "{} by {}",
                        format_relative_past_ts(version.changed_at),
                        format_person(&version.changed_by),
                    )}
                    {size.map(|size| format!(" \u{00B7} {size}"))}
                </div>
            </div>
            <div class="record-row-actions">
                {shown.with_value(Option::is_some).then(|| view! {
                    <button
                        type="button"
                        class="btn btn-sm"
                        aria-label=format!("Preview version {number}")
                        on:click=move |_| preview.set(shown.get_value())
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
                <Show when=move || earlier && may_change.get()>
                    <button
                        type="button"
                        class="btn btn-sm"
                        aria-label=format!("Restore version {number}")
                        disabled=move || file.busy.get()
                        on:click=move |_| restore.run(number)
                    >
                        "Restore"
                    </button>
                </Show>
                <Show when=move || earlier && is_owner.get()>
                    <button
                        type="button"
                        class="btn btn-sm btn-danger"
                        aria-label=format!("Delete version {number}")
                        disabled=move || file.busy.get()
                        on:click=move |_| deleting.set(Some(number))
                    >
                        "Delete"
                    </button>
                </Show>
            </div>
        </div>
    }
}
