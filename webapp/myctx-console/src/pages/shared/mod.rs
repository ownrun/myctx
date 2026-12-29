use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::content::{
    ContentDocumentSummary, SharedRecordsQuery, SharedRecordsResponse,
};
use myctx_types::{RecordKind, SpaceName};

use crate::api::{ApiClientError, ConsoleApi};
use crate::components::{Loaded, PageFrame, RouteLink};
use crate::routes::{ConsoleRoute, DocPanel, HistoryMode};
use crate::ui::{
    EmptyState, FlashError, Icon, IconName, IconSize, MascotScene, format_place,
    format_relative_past_ts, format_ts_iso,
};

/// What others share with me, or with a name what this person or circle can see.
#[component]
pub fn SharedView(
    api: ConsoleApi,
    with: Signal<Option<SpaceName>>,
    on_navigate: Callback<ConsoleRoute>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let api = StoredValue::new(api);
    let title = Signal::derive(move || match with.get() {
        Some(name) => format!("What {name} can see"),
        None => "Shared with me".to_string(),
    });
    view! {
        <PageFrame title=title>
            <p class="hint">
                {move || match with.get() {
                    Some(name) => format!(
                        "Documents and files that you and {name} can both open, also through a circle. What only {name} can see is not listed."
                    ),
                    None => "Single documents and files from spaces that are not yours. What is shared with a circle is in the space of the circle.".to_string(),
                }}
            </p>
            <Loaded
                load=move || {
                    api.with_value(|api| api.shared_records(&page_query(with.get(), None)))
                }
                on_auth_err=on_auth_err
                show=move |first| view! {
                    <SharedRows api with=with.get_untracked() first on_navigate on_auth_err />
                }
            />
        </PageFrame>
    }
}

fn page_query(with: Option<SpaceName>, offset: Option<i64>) -> SharedRecordsQuery {
    SharedRecordsQuery {
        with,
        offset,
        ..SharedRecordsQuery::default()
    }
}

#[component]
fn SharedRows(
    api: StoredValue<ConsoleApi>,
    with: Option<SpaceName>,
    first: SharedRecordsResponse,
    on_navigate: Callback<ConsoleRoute>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let rows = RwSignal::new(first.records);
    let next = RwSignal::new(first.next_offset);
    let loading = RwSignal::new(false);
    let error = RwSignal::new(Option::<String>::None);
    let show_access = with.is_some();
    let with = StoredValue::new(with);
    let load_more = Callback::new(move |()| {
        if loading.get_untracked() {
            return;
        }
        loading.set(true);
        error.set(None);
        let query = page_query(with.get_value(), next.get_untracked());
        let call = api.with_value(|api| api.shared_records(&query));
        spawn_local(async move {
            match call.await {
                Ok(page) => {
                    let _ = rows.try_update(|all| {
                        // A change in between can move a record to the next page.
                        let more = page.records.into_iter();
                        let new: Vec<_> =
                            more.filter(|r| all.iter().all(|a| a.id != r.id)).collect();
                        all.extend(new);
                    });
                    let _ = next.try_set(page.next_offset);
                }
                Err(err) if err.requires_auth_redirect() => {
                    let _ = on_auth_err.try_run(err);
                }
                Err(err) => {
                    let _ = error.try_set(Some(err.message));
                }
            }
            let _ = loading.try_set(false);
        });
    });
    view! {
        <Show
            when=move || rows.with(|r| !r.is_empty())
            fallback=|| view! { <EmptyState scene=MascotScene::Empty title="Nothing is shared" /> }
        >
            <ul class="flush-list record-rows" aria-label="Shared records">
                <For
                    each=move || rows.get()
                    key=|record| record.id
                    children=move |record| view! { <SharedRow record show_access on_navigate /> }
                />
            </ul>
        </Show>
        {move || error.get().map(|message| view! { <FlashError message on_retry=load_more /> })}
        <Show when=move || next.get().is_some()>
            <div class="collection-footer">
                <button
                    type="button"
                    class="btn"
                    disabled=move || loading.get()
                    on:click=move |_| load_more.run(())
                >
                    {move || if loading.get() { "Loading..." } else { "Load more" }}
                </button>
            </div>
        </Show>
    }
}

#[component]
fn SharedRow(
    record: ContentDocumentSummary,
    show_access: bool,
    on_navigate: Callback<ConsoleRoute>,
) -> impl IntoView {
    let (icon, kind) = match record.kind {
        RecordKind::Document => (IconName::FileText, "Document"),
        RecordKind::File => (IconName::Paperclip, "File"),
    };
    let access = match record.kind {
        RecordKind::Document => ConsoleRoute::Document {
            id: record.id,
            view: DocPanel::Access,
            hmode: HistoryMode::Diff,
            version: None,
            compare_from: None,
        },
        RecordKind::File => ConsoleRoute::File {
            id: record.id,
            view: DocPanel::Access,
        },
    };
    view! {
        <li class="flush-row record-row">
            <span role="img" aria-label=kind title=kind>
                <Icon name=icon size=IconSize::Sm />
            </span>
            <div class="row-main">
                <span class="row-title-line">
                    <RouteLink
                        route=ConsoleRoute::record(record.id, record.kind)
                        on_navigate=on_navigate
                        class="row-title mono-wrap"
                    >
                        {record.title}
                    </RouteLink>
                    {record.sensitive.then(|| view! {
                        <span class="row-cue" title="Sensitive" aria-label="Sensitive" role="img">
                            <Icon name=IconName::Lock size=IconSize::Sm />
                        </span>
                    })}
                    {record.archived_at.is_some().then(|| view! {
                        <span class="archived-badge">"Archived"</span>
                    })}
                </span>
                <span class="row-sub">
                    {format_place(&record.space, &record.prefix)}
                    <span title=format_ts_iso(record.updated_at)>
                        {format!(" \u{00B7} {}", format_relative_past_ts(record.updated_at))}
                    </span>
                </span>
            </div>
            // Only an owner can change who sees it.
            {(show_access && record.my_access.is_owner()).then(|| view! {
                <RouteLink route=access on_navigate class="btn btn-sm">
                    "Access"
                </RouteLink>
            })}
        </li>
    }
}
