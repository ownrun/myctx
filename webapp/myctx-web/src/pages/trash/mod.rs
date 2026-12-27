use leptos::prelude::*;
use myctx_types::RecordKind;

use crate::api::{ApiClientError, ConsoleApi};
use crate::components::{Loaded, PageFrame};
use crate::ui::{
    EmptyState, Icon, IconName, IconSize, MascotScene, format_relative_future_ts, format_ts_iso,
};

/// Deleted records and versions that the person can still restore.
#[component]
pub fn TrashView(api: ConsoleApi, on_auth_err: Callback<ApiClientError>) -> impl IntoView {
    view! {
        <PageFrame title=Signal::stored("Trash".to_string())>
            <Loaded
                load=move || api.trash()
                on_auth_err=on_auth_err
                show=|trash| {
                    if trash.entries.is_empty() {
                        return view! {
                            <EmptyState scene=MascotScene::Empty title="The trash is empty" />
                        }
                        .into_any();
                    }
                    view! {
                        <div class="flush-list">
                            {trash.entries.into_iter().map(|entry| {
                                let icon = match entry.kind {
                                    RecordKind::Document => IconName::FileText,
                                    RecordKind::File => IconName::Paperclip,
                                };
                                view! {
                                    <div class="flush-row">
                                        <Icon name=icon size=IconSize::Sm />
                                        <div class="row-main">
                                            <span class="row-title">
                                                {entry.title}
                                                {entry.version.map(|n| format!(" \u{00B7} v{n}"))}
                                            </span>
                                            <span class="row-sub">{entry.space.into_inner()}</span>
                                        </div>
                                        <span class="row-sub" title=format_ts_iso(entry.purge_at)>
                                            {format!("Deleted for good {}", format_relative_future_ts(entry.purge_at))}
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
