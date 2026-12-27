use leptos::prelude::*;
use myctx_types::{RecordKind, RecordUuid};
use myctx_wire::content::{ContentDocumentDetailResponse, DocumentDetailQuery};

use crate::api::{ApiClientError, ConsoleApi, build_file_download_url};
use crate::components::{Loaded, PageFrame, RouteLink};
use crate::routes::{ConsoleRoute, DocPanel, FlashMessage};
use crate::ui::{
    CopyButton, CopyFeedback, FilePreviewModal, IconName, PreviewTarget, format_bytes,
    format_relative_past_ts, format_ts_iso,
};

/// One file: what it is, the documents it is on, and its versions.
#[component]
pub fn FilePageView(
    api: ConsoleApi,
    id: RecordUuid,
    view: Signal<DocPanel>,
    on_navigate: Callback<ConsoleRoute>,
    on_replace_route: Callback<ConsoleRoute>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let load_api = api.clone();
    let query = DocumentDetailQuery {
        include_archived: Some(true),
        ..DocumentDetailQuery::default()
    };
    view! {
        <PageFrame title=Signal::stored("File".to_string())>
            <Loaded
                load=move || load_api.document(id, &query)
                missing="This file does not exist, or you have no access to it."
                on_auth_err=on_auth_err
                show=move |record| {
                    if record.kind == RecordKind::Document {
                        let _ = on_replace_route.try_run(ConsoleRoute::document(id));
                        return ().into_any();
                    }
                    view! {
                        <FileDetails api=api.clone() record view on_navigate on_flash on_auth_err />
                    }
                    .into_any()
                }
            />
        </PageFrame>
    }
}

#[component]
fn FileDetails(
    api: ConsoleApi,
    record: ContentDocumentDetailResponse,
    view: Signal<DocPanel>,
    on_navigate: Callback<ConsoleRoute>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let id = record.id;
    let previewing = RwSignal::new(false);
    let link_copy = CopyFeedback::new();
    let copy_link = Callback::new(move |()| {
        let origin = web_sys::window()
            .and_then(|w| w.location().origin().ok())
            .unwrap_or_default();
        let link = format!("{origin}{}", ConsoleRoute::file(id).to_href());
        link_copy.copy(&link, move || {
            let _ = on_flash.try_run(FlashMessage::err("Could not copy the link."));
        });
    });
    let place = if record.prefix.as_str().is_empty() {
        record.space.to_string()
    } else {
        format!("{} / {}", record.space, record.prefix.as_str())
    };
    let contents = record.contents;
    let size = contents.as_ref().and_then(|file| file.size_bytes).map(format_bytes);
    let download = contents.as_ref().is_some_and(|file| file.downloadable);
    let preview = contents.filter(|file| file.downloadable && file.preview_kind.is_some());
    let versions_api = api.clone();

    view! {
        <h2>{record.title}</h2>
        <p class="muted">
            {place}
            {size.map(|size| format!(" \u{00B7} {size}"))}
            {format!(" \u{00B7} v{}", record.version)}
            {record.sensitive.then_some(" \u{00B7} Sensitive")}
            {record.archived_at.map(|_| " \u{00B7} Archived")}
        </p>
        <div class="row">
            {preview.is_some().then(|| view! {
                <button type="button" class="btn btn-primary" on:click=move |_| previewing.set(true)>
                    "Preview"
                </button>
            })}
            {download.then(|| view! {
                <a class="btn" href=build_file_download_url(id, false, None) download="">
                    "Download"
                </a>
            })}
            <CopyButton
                copied=link_copy.signal()
                icon=IconName::Share
                class="btn"
                label="Copy link"
                copied_label="Link copied"
                on_click=copy_link
            />
        </div>
        {(!record.attached_to.is_empty()).then(|| view! {
            <h3>"On these documents"</h3>
            <div class="flush-list">
                {record.attached_to.into_iter().map(|document| view! {
                    <div class="flush-row">
                        <RouteLink route=ConsoleRoute::document(document.id) on_navigate=on_navigate>
                            {document.title}
                        </RouteLink>
                    </div>
                }).collect_view()}
            </div>
        })}
        <Show
            when=move || view.get() == DocPanel::History
            fallback=move || view! {
                <p>
                    <RouteLink
                        route=ConsoleRoute::File { id, view: DocPanel::History }
                        on_navigate=on_navigate
                    >
                        "Versions"
                    </RouteLink>
                </p>
            }
        >
            <h3>"Versions"</h3>
            <Loaded
                load={
                    let api = versions_api.clone();
                    move || api.document_versions(id)
                }
                on_auth_err=on_auth_err
                show=move |history| view! {
                    <div class="flush-list">
                        {history.versions.into_iter().map(|version| view! {
                            <div class="flush-row">
                                <a href=build_file_download_url(id, false, Some(version.version)) download="">
                                    {format!("v{} \u{00B7} {}", version.version, version.title)}
                                </a>
                                <span class="row-sub" title=format_ts_iso(version.changed_at)>
                                    {format_relative_past_ts(version.changed_at)}
                                </span>
                            </div>
                        }).collect_view()}
                    </div>
                }
            />
        </Show>
        {move || previewing.get().then(|| preview.clone()).flatten().map(|file| view! {
            <FilePreviewModal
                api=api.clone()
                target=PreviewTarget::new(file)
                on_close=Callback::new(move |()| previewing.set(false))
                on_auth_err=on_auth_err
            />
        })}
    }
}
