use leptos::prelude::*;
use myctx_types::{RecordKind, SpaceName};
use myctx_wire::content::SharedRecordsQuery;

use crate::api::{ApiClientError, ConsoleApi};
use crate::components::{Loaded, PageFrame, RouteLink};
use crate::routes::ConsoleRoute;
use crate::ui::{
    EmptyState, Icon, IconName, IconSize, MascotScene, format_relative_past_ts, format_ts_iso,
};

/// What others share with me, or with a name what this person or circle can see.
#[component]
pub fn SharedView(
    api: ConsoleApi,
    with: Signal<Option<SpaceName>>,
    on_navigate: Callback<ConsoleRoute>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let title = Signal::derive(move || match with.get() {
        Some(name) => format!("What {name} can see"),
        None => "Shared with me".to_string(),
    });
    view! {
        <PageFrame title=title>
            // shortcut: only the first page, add "Load more" when the page gets its filters
            <Loaded
                load=move || {
                    api.shared_records(&SharedRecordsQuery {
                        with: with.get(),
                        ..SharedRecordsQuery::default()
                    })
                }
                on_auth_err=on_auth_err
                show=move |shared| {
                    if shared.records.is_empty() {
                        return view! {
                            <EmptyState scene=MascotScene::Empty title="Nothing is shared" />
                        }
                        .into_any();
                    }
                    view! {
                        <div class="flush-list">
                            {shared.records.into_iter().map(|record| {
                                let icon = match record.kind {
                                    RecordKind::Document => IconName::FileText,
                                    RecordKind::File => IconName::Paperclip,
                                };
                                view! {
                                    <div class="flush-row">
                                        <Icon name=icon size=IconSize::Sm />
                                        <div class="row-main">
                                            <RouteLink
                                                route=ConsoleRoute::record(record.id, record.kind)
                                                on_navigate=on_navigate
                                                class="row-title"
                                            >
                                                {record.title}
                                            </RouteLink>
                                            <span class="row-sub">{record.space.into_inner()}</span>
                                        </div>
                                        <span class="row-sub" title=format_ts_iso(record.updated_at)>
                                            {format_relative_past_ts(record.updated_at)}
                                        </span>
                                    </div>
                                }
                            }).collect_view()}
                        </div>
                    }
                    .into_any()
                }
            />
        </PageFrame>
    }
}
