use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::Timestamp;
use myctx_console_api::records::{ContentDocumentVersionsResponse, ContentVersionSummary};

use super::FilePage;
use crate::api::transfers::build_file_download_url;
use crate::components::Loaded;
use crate::pages::records::history::{VersionChange, VersionChangeDialog};
use crate::routes::FlashMessage;
use crate::ui::{
    AliveGuard, PreviewTarget, SectionHead, date_text, format_bytes, format_person,
    format_relative_past_ts, format_ts_iso,
};

/// All versions that the person can see, the current one first.
#[component]
pub(super) fn VersionsSection(
    file: FilePage,
    preview: RwSignal<Option<PreviewTarget>>,
) -> impl IntoView {
    let change = RwSignal::new(Option::<VersionChange>::None);
    // Deleting an earlier version does not change the revision of the file.
    let deleted = RwSignal::new(0u32);
    // The version whose description is on its way. If the person opens or closes a preview meanwhile, it comes too late.
    let awaited = StoredValue::new(Option::<i32>::None);
    Effect::new(move |_| {
        preview.track();
        awaited.set_value(None);
    });
    let current = Memo::new(move |_| file.record.with(|record| (record.id, record.revision)));
    let ask = Callback::new(move |(version, delete)| {
        let (record_id, revision) = current.get_untracked();
        change.set(Some(VersionChange {
            record_id,
            version,
            revision,
            delete,
        }));
    });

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
                                <VersionRow file version latest preview awaited ask />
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
        <VersionChangeDialog
            api_store=file.api
            change=change
            on_done=Callback::new(move |done: VersionChange| {
                if done.delete {
                    deleted.update(|count| *count += 1);
                } else {
                    file.reload.run(());
                }
            })
            on_reload=file.reload
            on_flash=file.on_flash
            on_auth_err=file.on_auth_err
        />
    }
}

/// What a version changed, and its tags and dates, so that the person can tell versions with the same contents apart.
fn version_details(
    changed: &[String],
    tags: &[String],
    starts_on: Option<Timestamp>,
    ends_on: Option<Timestamp>,
) -> Option<String> {
    let changed: Vec<&str> = [
        ("contents", "contents"),
        ("title", "name"),
        ("body", "description"),
        ("tags", "tags"),
        ("starts_on", "start date"),
        ("ends_on", "end date"),
    ]
    .into_iter()
    .filter(|(field, _)| changed.iter().any(|name| name == field))
    .map(|(_, label)| label)
    .collect();
    let parts: Vec<String> = [
        ("Changed", changed.join(", ")),
        ("Tags:", tags.join(", ")),
        ("Starts on", date_text(starts_on)),
        ("Ends on", date_text(ends_on)),
    ]
    .into_iter()
    .filter(|(_, value)| !value.is_empty())
    .map(|(label, value)| format!("{label} {value}"))
    .collect();
    (!parts.is_empty()).then(|| parts.join(" \u{00B7} "))
}

#[component]
fn VersionRow(
    file: FilePage,
    version: ContentVersionSummary,
    latest: i32,
    preview: RwSignal<Option<PreviewTarget>>,
    awaited: StoredValue<Option<i32>>,
    /// Asks before it goes back to a version, or deletes it if that is `true`.
    ask: Callback<(i32, bool)>,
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
    // Somebody can have changed the file since the page loaded it.
    let loaded = file.record.with_untracked(|record| {
        let now = record.contents.as_ref();
        now.is_some_and(|now| now.version_id == version.version_id)
    });
    let alive = AliveGuard::new();
    let open = move |_| {
        let (Some(mut target), Some(alive_tok)) = (shown.get_value(), alive.token()) else {
            return;
        };
        if loaded {
            preview.set(Some(target));
            return;
        }
        // The list has no descriptions, and the one of today can say something else.
        let client = file.api.get_value();
        awaited.set_value(Some(number));
        spawn_local(async move {
            let then = client.document_full(id, Some(number), None).await;
            if !alive_tok.load(Ordering::Acquire) || awaited.get_value() != Some(number) {
                return;
            }
            match then {
                Ok(then) => {
                    target.file.description = then.text;
                    preview.set(Some(target));
                }
                Err(err) if err.requires_auth_redirect() => file.on_auth_err.run(err),
                Err(err) => file.on_flash.run(FlashMessage::err(err.message)),
            }
        });
    };
    let details = version_details(
        &version.changed_fields,
        version.tags.as_deref().unwrap_or_default(),
        version.starts_on,
        version.ends_on,
    );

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
                {details.map(|details| view! { <div class="row-sub">{details}</div> })}
            </div>
            <div class="record-row-actions">
                {shown.with_value(Option::is_some).then(|| view! {
                    <button
                        type="button"
                        class="btn btn-sm"
                        aria-label=format!("Preview version {number}")
                        on:click=open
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
                        on:click=move |_| ask.run((number, false))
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
                        on:click=move |_| ask.run((number, true))
                    >
                        "Delete"
                    </button>
                </Show>
            </div>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_version_says_what_it_changed() {
        assert_eq!(version_details(&[], &[], None, None), None);
        let changed = ["tags", "title"].map(str::to_string);
        assert_eq!(
            version_details(
                &changed,
                &["home".to_string(), "rent".to_string()],
                None,
                Some(Timestamp::UNIX_EPOCH)
            )
            .as_deref(),
            Some("Changed name, tags \u{00B7} Tags: home, rent \u{00B7} Ends on 1970-01-01")
        );
    }
}
