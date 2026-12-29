mod actions;
mod model;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::records::{ContentDocumentDetailResponse, ContentDocumentVersionsResponse};
use myctx_types::{RecordKind, RecordUuid};

use self::actions::{VersionChange, VersionChangeDialog, deletes_version, version_buttons};
use self::model::{
    BaseVersionState, changed_text, contents_change, knows_details, resolve_compare_base,
    resolve_initial_version_selection,
};
pub use self::model::{HistoryMode, HistoryStateUpdate};
use crate::api::{ApiClientError, ConsoleApi};
use crate::diff::{VersionMetaSnapshot, compute_line_diff, compute_metadata_changes};
use crate::pages::records::change::Questions;
use crate::routes::{ConsoleRoute, FlashMessage};
use crate::ui::{
    AliveGuard, DiffView, DropdownAlign, DropdownMenu, DropdownOption, DropdownSize,
    DropdownVariant, FlashError, GenCounter, Icon, IconName, IconSize, InspectorDrawerShell,
    LoadingBox, MarkdownBodyView, PreviewTarget, date_text, format_bytes, format_person,
    format_relative_past_ts, format_ts_iso,
};

/// For a record or version without a text.
pub(crate) const fn no_text(kind: RecordKind) -> &'static str {
    match kind {
        RecordKind::Document => "No content.",
        RecordKind::File => "No description.",
    }
}

#[component]
pub fn HistoryPanel(
    api: ConsoleApi,
    document_id: RecordUuid,
    kind: RecordKind,
    /// The person can make an earlier version the current one again.
    can_restore: Signal<bool>,
    /// The person can move an earlier version to the trash.
    can_delete: Signal<bool>,
    /// Of the record on the page. The list loads again when it changes.
    revision: Memo<Option<i32>>,
    initial_mode: HistoryMode,
    initial_version: Option<i32>,
    initial_compare_from: Option<i32>,
    #[prop(optional)] inspector_open: Option<Signal<bool>>,
    #[prop(optional)] is_wide_inspector: Option<Signal<bool>>,
    #[prop(optional)] on_close_inspector: Option<Callback<()>>,
    #[prop(optional)] on_history_state: Option<Callback<HistoryStateUpdate>>,
    on_navigate_href: Callback<String>,
    /// Opens the contents of a version of a file.
    on_preview: Callback<PreviewTarget>,
    on_close: Callback<()>,
    /// After a version was restored, so that the page shows it.
    on_restored: Callback<()>,
    /// Somebody else changed the record meanwhile.
    on_reload: Callback<()>,
    /// The document was deleted, or the person lost it.
    on_gone: Callback<ApiClientError>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let change = RwSignal::new(Option::<VersionChange>::None);
    let questions = Questions::of_page();
    let alive = AliveGuard::new();
    let ver_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let snapshot_cache =
        StoredValue::new_local(BTreeMap::<i32, ContentDocumentDetailResponse>::new());

    let (versions_res, set_versions_res) =
        signal(Option::<Result<ContentDocumentVersionsResponse, ApiClientError>>::None);
    let (selected_ver, set_selected_ver) = signal(initial_version);
    let (compare_from, set_compare_from) = signal(initial_compare_from);
    let (view_mode, set_view_mode) = signal(initial_mode);
    let (selected_detail, set_selected_detail) =
        signal(Option::<Result<ContentDocumentDetailResponse, ApiClientError>>::None);
    let (base_state, set_base_state) = signal(BaseVersionState::Initial);
    let (loading_ver, set_loading_ver) = signal(false);
    let (retry_tick, set_retry_tick) = signal(0u64);

    let load_versions_list = move || {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_versions_res.set(None);
        spawn_local(async move {
            let res = client.document_versions(document_id).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(mut resp) => {
                    let asked = [selected_ver.get_untracked(), compare_from.get_untracked()];
                    let missing: Vec<i32> = asked
                        .into_iter()
                        .flatten()
                        .filter(|asked| !resp.versions.iter().any(|row| row.version == *asked))
                        .collect();
                    let notice = match missing.as_slice() {
                        [] => None,
                        [one] => Some(format!(
                            "Version {one} is not in the list, so another one is shown."
                        )),
                        [first, .., last] => Some(format!(
                            "Versions {first} and {last} are not in the list, so others are shown."
                        )),
                    };
                    if let Some(notice) = notice {
                        let _ = on_flash.try_run(FlashMessage::err(notice));
                    }
                    let sel = resolve_initial_version_selection(
                        &mut resp.versions,
                        selected_ver.get_untracked(),
                        compare_from.get_untracked(),
                    );
                    if sel.force_snapshot {
                        let _ = set_view_mode.try_set(HistoryMode::Snapshot);
                    }
                    let _ = set_versions_res.try_set(Some(Ok(resp)));
                    let _ = set_compare_from.try_set(sel.compare_from);
                    if let Some(v) = sel.selected_version {
                        let _ = set_selected_ver.try_set(Some(v));
                    }
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else if err.status == 404 {
                        let _ = on_gone.try_run(err);
                    } else {
                        let _ = set_versions_res.try_set(Some(Err(err)));
                    }
                }
            }
        });
    };

    Effect::new(load_versions_list);
    Effect::new(move || {
        let now = revision.get();
        if versions_res.with_untracked(
            |list| matches!(list, Some(Ok(list)) if now.is_some_and(|now| now != list.revision)),
        ) {
            load_versions_list();
        }
    });

    // Notify parent when history state changes so URL query params stay in sync.
    Effect::new(move || {
        let m = view_mode.get();
        let v = selected_ver.get();
        let c = compare_from.get();
        if let Some(cb) = on_history_state {
            let _ = cb.try_run((m, v, c));
        }
    });

    // Load selected version and chosen base version (using in-memory snapshot cache).
    Effect::new(move || {
        let _tick = retry_tick.get();
        let Some(ver) = selected_ver.get() else {
            return;
        };
        let explicit_cmp = compare_from.get();
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = ver_gen.next_token() else {
            return;
        };
        let (prev_ver, hidden_earlier) = versions_res
            .get_untracked()
            .and_then(Result::ok)
            .map(|list| {
                let pv = resolve_compare_base(&list.versions, ver, explicit_cmp);
                (pv, list.hidden_earlier_versions)
            })
            .unwrap_or((None, false));

        let cached_target = snapshot_cache
            .try_get_value()
            .and_then(|map| map.get(&ver).cloned());
        let cached_prev = prev_ver.and_then(|pv| {
            snapshot_cache
                .try_get_value()
                .and_then(|map| map.get(&pv).cloned())
        });

        if let Some(target_doc) = cached_target.clone()
            && (prev_ver.is_none() || cached_prev.is_some())
        {
            let next_base = match (prev_ver, cached_prev) {
                (Some(_), Some(p)) => BaseVersionState::Loaded(Box::new(p)),
                (None, _) if hidden_earlier || ver > 1 => BaseVersionState::HiddenEarlier,
                _ => BaseVersionState::Initial,
            };
            set_base_state.set(next_base);
            set_selected_detail.set(Some(Ok(target_doc)));
            set_loading_ver.set(false);
            return;
        }

        set_loading_ver.set(true);
        spawn_local(async move {
            let target = match cached_target {
                Some(doc) => Ok(doc),
                None => client.document_full(document_id, Some(ver), None).await,
            };
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match target {
                Ok(detail) => {
                    snapshot_cache.update_value(|m| {
                        m.insert(ver, detail.clone());
                    });
                    let prev_state = match prev_ver {
                        Some(pv) => {
                            let prev_res = match cached_prev {
                                Some(p) => Ok(p),
                                None => client.document_full(document_id, Some(pv), None).await,
                            };
                            if !alive_tok.load(Ordering::Acquire)
                                || gen_arc.load(Ordering::Acquire) != req_gen
                            {
                                return;
                            }
                            match prev_res {
                                Ok(prev_doc) => {
                                    let _ = snapshot_cache.try_update_value(|m| {
                                        m.insert(pv, prev_doc.clone());
                                    });
                                    BaseVersionState::Loaded(Box::new(prev_doc))
                                }
                                Err(err) => {
                                    if err.requires_auth_redirect() {
                                        let _ = on_auth_err.try_run(err);
                                        return;
                                    }
                                    BaseVersionState::Failed {
                                        version: pv,
                                        message: err.message,
                                    }
                                }
                            }
                        }
                        None if hidden_earlier || ver > 1 => BaseVersionState::HiddenEarlier,
                        None => BaseVersionState::Initial,
                    };
                    if !alive_tok.load(Ordering::Acquire)
                        || gen_arc.load(Ordering::Acquire) != req_gen
                    {
                        return;
                    }
                    let _ = set_base_state.try_set(prev_state);
                    let _ = set_selected_detail.try_set(Some(Ok(detail)));
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = set_selected_detail.try_set(Some(Err(err)));
                    }
                }
            }
            let _ = set_loading_ver.try_set(false);
        });
    });

    let select_revision = move |vnum: i32| {
        if view_mode.get_untracked() == HistoryMode::Diff {
            let list_opt = versions_res.get_untracked().and_then(Result::ok);
            let default_prev = list_opt.as_ref().and_then(|list| {
                list.versions
                    .iter()
                    .find(|row| row.version < vnum)
                    .map(|row| row.version)
            });
            if let Some(prev) = default_prev {
                set_compare_from.set(Some(prev));
                set_selected_ver.set(Some(vnum));
            } else if let Some(next_up) = list_opt.as_ref().and_then(|list| {
                list.versions
                    .iter()
                    .rev()
                    .find(|row| row.version > vnum)
                    .map(|row| row.version)
            }) {
                // Clicking the earliest revision in Compare mode compares v1 -> v2.
                set_compare_from.set(Some(vnum));
                set_selected_ver.set(Some(next_up));
            } else {
                set_compare_from.set(None);
                set_selected_ver.set(Some(vnum));
            }
        } else {
            set_selected_ver.set(Some(vnum));
        }
        if is_wide_inspector.is_some_and(|s| !s.get_untracked())
            && let Some(cb) = on_close_inspector
        {
            let _ = cb.try_run(());
        }
    };

    let to_version_options = Signal::derive(move || {
        let cur_sel = selected_ver.get();
        versions_res
            .get()
            .and_then(Result::ok)
            .map(|resp| {
                resp.versions
                    .into_iter()
                    .map(|v| {
                        let suffix = if v.version == resp.current_version {
                            " (current)"
                        } else {
                            ""
                        };
                        let when = format_relative_past_ts(v.changed_at);
                        DropdownOption::new(
                            v.version.to_string(),
                            format!("v{}{suffix}", v.version),
                        )
                        .detail(when)
                        .checked(cur_sel == Some(v.version))
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    });

    let from_version_options = Signal::derive(move || {
        let cur_from = compare_from.get();
        versions_res
            .get()
            .and_then(Result::ok)
            .map(|resp| {
                resp.versions
                    .into_iter()
                    .map(|v| {
                        let suffix = if v.version == resp.current_version {
                            " (current)"
                        } else {
                            ""
                        };
                        let when = format_relative_past_ts(v.changed_at);
                        DropdownOption::new(
                            v.version.to_string(),
                            format!("v{}{suffix}", v.version),
                        )
                        .detail(when)
                        .checked(cur_from == Some(v.version))
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    });

    let version_count = Signal::derive(move || {
        versions_res
            .get()
            .and_then(Result::ok)
            .map(|r| r.versions.len())
            .unwrap_or(0)
    });
    let can_compare = Signal::derive(move || version_count.get() >= 2);
    let diff_stats = Signal::derive(move || {
        if view_mode.get() != HistoryMode::Diff {
            return None;
        }
        let Ok(detail) = selected_detail.get()? else {
            return None;
        };
        let prev = match base_state.get() {
            BaseVersionState::Loaded(p) => Some(*p),
            _ => None,
        };
        let before_body = prev.as_ref().map(|p| p.text.as_str()).unwrap_or("");
        let diff = compute_line_diff(before_body, &detail.text);
        if diff.too_large {
            None
        } else {
            Some((diff.added, diff.removed))
        }
    });

    let switch_to_compare = move || {
        set_view_mode.set(HistoryMode::Diff);
        let Some(Ok(list)) = versions_res.get_untracked() else {
            return;
        };
        if list.versions.len() < 2 {
            return;
        }
        let cur_sel = selected_ver.get_untracked();
        let cur_cmp = compare_from.get_untracked();
        if cur_cmp.is_none() || cur_cmp == cur_sel {
            let sel = cur_sel.unwrap_or(list.versions[0].version);
            let older = list
                .versions
                .iter()
                .find(|v| v.version < sel)
                .map(|v| v.version);
            if let Some(prev) = older {
                set_compare_from.set(Some(prev));
            } else {
                // Selected is earliest version: compare earliest -> latest (or next newer)
                set_compare_from.set(Some(sel));
                set_selected_ver.set(Some(list.versions[0].version));
            }
        }
    };

    let drawer_open = Signal::derive(move || inspector_open.is_none_or(|sig| sig.get()));
    let drawer_is_wide = Signal::derive(move || is_wide_inspector.is_none_or(|sig| sig.get()));
    let drawer_on_close = Callback::new(move |()| {
        if let Some(cb) = on_close_inspector {
            let _ = cb.try_run(());
        }
    });

    view! {
        <>
            <div class="reader-canvas">
                <div class="reader-measure">
                    <div class="reader-doc-sheet">
                        {move || match versions_res.get() {
                            None => view! {
                                <LoadingBox message="Loading history..." />
                            }.into_any(),
                            Some(Err(err)) => view! {
                                <FlashError
                                    message=err.message
                                    on_retry=Callback::new(move |()| load_versions_list())
                                    retry_icon=true
                                />
                            }.into_any(),
                            Some(Ok(list)) => {
                                let current = list.current_version;
                                let hidden_earlier = list.hidden_earlier_versions;
                                let is_empty_list = list.versions.is_empty();
                                view! {
                                    <>
                                        {hidden_earlier.then(|| view! {
                                            <div class="history-inline-notice">
                                                <Icon name=IconName::Lock size=IconSize::Sm />
                                                <span>"Earlier versions from before you got access are hidden."</span>
                                            </div>
                                        })}
                                        {if is_empty_list {
                                            view! {
                                                <p class="hint">
                                                    {format!("At v{current}. No earlier versions.")}
                                                </p>
                                            }.into_any()
                                        } else {
                                            view! {
                        <Show
                            when=move || !loading_ver.get()
                            fallback=|| view! { <LoadingBox message="Loading..." /> }
                        >
                            {move || match selected_detail.get() {
                                None => view! { <p class="hint">"Select a version."</p> }.into_any(),
                                Some(Err(err)) => view! {
                                    <FlashError
                                        message=err.message
                                        on_retry=Callback::new(move |()| set_retry_tick.update(|n| *n += 1))
                                        retry_icon=true
                                    />
                                }.into_any(),
                                Some(Ok(mut detail)) => {
                                    let known = |numbers: &[i32]| {
                                        versions_res.with_untracked(|list| {
                                            matches!(list, Some(Ok(list)) if knows_details(&list.versions, numbers))
                                        })
                                    };
                                    if !known(&[detail.version]) {
                                        detail.tags.clear();
                                        (detail.starts_on, detail.ends_on) = (None, None);
                                    }
                                    let base = base_state.get();
                                    let mode = view_mode.get();
                                    let reason = detail.change.as_ref().and_then(|change| change.change_reason.clone());
                                    let is_cur = detail.version == current;
                                    if mode == HistoryMode::Snapshot {
                                        let empty = detail.text.trim().is_empty();
                                        let body_sig = Signal::stored(detail.text.clone());
                                        let facts: Vec<String> = [
                                            detail
                                                .contents
                                                .as_ref()
                                                .map(|contents| contents.mime_type.clone()),
                                            detail
                                                .contents
                                                .as_ref()
                                                .and_then(|contents| contents.size_bytes)
                                                .map(format_bytes),
                                            detail
                                                .starts_on
                                                .map(|day| format!("Starts on {}", date_text(Some(day)))),
                                            detail
                                                .ends_on
                                                .map(|day| format!("Ends on {}", date_text(Some(day)))),
                                        ]
                                        .into_iter()
                                        .flatten()
                                        .collect();
                                        view! {
                                            <>
                                                <div class="history-doc-bar">
                                                    <div class="history-doc-bar-meta tabular">
                                                        <strong>{format!("v{}", detail.version)}</strong>
                                                        {is_cur.then(|| view! { <span class="history-rev-badge">"Current"</span> })}
                                                        <span aria-hidden="true">"\u{00B7}"</span>
                                                        {detail.change.as_ref().map(|change| view! {
                                                            <span title=format_ts_iso(change.changed_at)>
                                                                {format!(
                                                                    "{} by {}",
                                                                    format_relative_past_ts(change.changed_at),
                                                                    format_person(&change.changed_by),
                                                                )}
                                                            </span>
                                                        })}
                                                        {reason.map(|reason| view! {
                                                            <span aria-hidden="true">"\u{00B7}"</span>
                                                            <span class="history-doc-bar-reason">{reason}</span>
                                                        })}
                                                    </div>
                                                    {version_buttons(kind, &detail, on_preview, on_close)}
                                                </div>

                                                <header class="reader-doc-header">
                                                    <div class="reader-title-row">
                                                        <h1>{detail.title.clone()}</h1>
                                                    </div>
                                                    {(!detail.tags.is_empty()).then(|| view! {
                                                        <div class="history-doc-tags">
                                                            {detail.tags.iter().map(|t| view! {
                                                                <span class="history-doc-tag">{format!("#{t}")}</span>
                                                            }).collect_view()}
                                                        </div>
                                                    })}
                                                    {(!facts.is_empty()).then(|| view! {
                                                        <p class="hint tabular">{facts.join(" \u{00B7} ")}</p>
                                                    })}
                                                </header>

                                                <article class="reader-prose">
                                                    {if empty {
                                                        view! { <p class="hint">{no_text(kind)}</p> }.into_any()
                                                    } else {
                                                        view! {
                                                            <MarkdownBodyView
                                                                source=body_sig
                                                                on_navigate_href=on_navigate_href
                                                                canonicalize_internal=ConsoleRoute::canonicalize_search
                                                            />
                                                        }
                                                        .into_any()
                                                    }}
                                                </article>
                                            </>
                                        }.into_any()
                                    } else {
                                        match base {
                                            BaseVersionState::Failed { version: pv, message } => view! {
                                                <FlashError
                                                    message=format!("Could not load v{pv}: {message}")
                                                    on_retry=Callback::new(move |()| set_retry_tick.update(|n| *n += 1))
                                                />
                                            }.into_any(),
                                            BaseVersionState::HiddenEarlier => view! {
                                                <div class="history-inline-notice">
                                                    <Icon name=IconName::Lock size=IconSize::Sm />
                                                    <span>{format!("Revisions before v{} are hidden. Switch to Version view.", detail.version)}</span>
                                                </div>
                                            }.into_any(),
                                            BaseVersionState::Initial | BaseVersionState::Loaded(_) => {
                                                let mut prev = match base {
                                                    BaseVersionState::Loaded(p) => Some(*p),
                                                    _ => None,
                                                };
                                                // What one of them does not know is not a difference.
                                                if let Some(p) = &mut prev
                                                    && !known(&[p.version, detail.version])
                                                {
                                                    p.tags.clone_from(&detail.tags);
                                                    (p.starts_on, p.ends_on) = (detail.starts_on, detail.ends_on);
                                                }
                                                let before_body = prev.as_ref().map(|p| p.text.as_str()).unwrap_or("");
                                                let diff = compute_line_diff(before_body, &detail.text);
                                                let added = diff.added;
                                                let removed = diff.removed;
                                                let mut meta_changes = prev.as_ref().map(|p| {
                                                    let p_starts = p.starts_on.map(format_ts_iso);
                                                    let p_ends = p.ends_on.map(format_ts_iso);
                                                    let d_starts = detail.starts_on.map(format_ts_iso);
                                                    let d_ends = detail.ends_on.map(format_ts_iso);
                                                    compute_metadata_changes(
                                                        match kind {
                                                            RecordKind::Document => "Title",
                                                            RecordKind::File => "Name",
                                                        },
                                                        &VersionMetaSnapshot {
                                                            title: &p.title,
                                                            tags: &p.tags,
                                                            starts_on: p_starts.as_deref(),
                                                            ends_on: p_ends.as_deref(),
                                                        },
                                                        &VersionMetaSnapshot {
                                                            title: &detail.title,
                                                            tags: &detail.tags,
                                                            starts_on: d_starts.as_deref(),
                                                            ends_on: d_ends.as_deref(),
                                                        },
                                                    )
                                                }).unwrap_or_default();
                                                if kind == RecordKind::File && let Some(p) = &prev {
                                                    let sized = |of: &ContentDocumentDetailResponse| {
                                                        (of.version, of.contents.as_ref().and_then(|contents| contents.size_bytes))
                                                    };
                                                    meta_changes.extend(versions_res.with_untracked(|list| {
                                                        let list = list.as_ref()?.as_ref().ok()?;
                                                        contents_change(&list.versions, sized(p), sized(&detail))
                                                    }));
                                                }
                                                let heading_text = match prev.as_ref() {
                                                    Some(p) => format!("Comparing v{} \u{2192} v{}", p.version, detail.version),
                                                    None => format!("First version v{}", detail.version),
                                                };
                                                let comparison_lbl = match prev.as_ref() {
                                                    Some(p) => format!("v{} and v{}", p.version, detail.version),
                                                    None => format!("v{}", detail.version),
                                                };
                                                let show_stats = !diff.too_large;
                                                view! {
                                                    <>
                                                        <div class="history-doc-bar">
                                                            <div class="history-doc-bar-meta tabular">
                                                                <strong>{heading_text}</strong>
                                                                {show_stats.then(|| view! {
                                                                    <>
                                                                        <span aria-hidden="true">"\u{00B7}"</span>
                                                                        <span class="diff-summary">
                                                                            <span class="diff-stat-add">{format!("+{added}")}</span>
                                                                            <span class="diff-stat-del">{format!("\u{2212}{removed}")}</span>
                                                                        </span>
                                                                    </>
                                                                })}
                                                                {reason.map(|reason| view! {
                                                                    <span aria-hidden="true">"\u{00B7}"</span>
                                                                    <span class="history-doc-bar-reason">{reason}</span>
                                                                })}
                                                            </div>
                                                            {version_buttons(kind, &detail, on_preview, on_close)}
                                                        </div>

                                                        <header class="reader-doc-header">
                                                            <div class="reader-title-row">
                                                                <h1>{detail.title}</h1>
                                                            </div>
                                                        </header>

                                                        <section class="flush-diff diff-card">
                                                            <DiffView diff=diff meta_changes=meta_changes comparison_label=comparison_lbl />
                                                        </section>
                                                    </>
                                                }.into_any()
                                            }
                                        }
                                    }
                                }
                            }}
                        </Show>
                                            }.into_any()
                                        }}
                                    </>
                                }.into_any()
                            }
                        }}
                    </div>
                </div>
            </div>

            <InspectorDrawerShell
                open=drawer_open
                is_wide=drawer_is_wide
                title="Version history"
                aria_label="Version history"
                scrim_label="Close version history"
                close_label="Close version history"
                on_close=drawer_on_close
            >
                <div class="history-rail-inner">
                    <div class="history-rail-head">
                        <div class="history-rail-title-row">
                            <span class="insp-label">"Version history"</span>
                            <Show when=move || version_count.get() != 0>
                                <span class="insp-count tabular">{move || version_count.get()}</span>
                            </Show>
                        </div>

                        <Show when=move || can_compare.get()>
                            <div class="reader-mode-switch history-rail-switch" role="group" aria-label="History view mode">
                                <button
                                    type="button"
                                    class="reader-mode-btn"
                                    class:reader-mode-btn-active=move || view_mode.get() == HistoryMode::Snapshot
                                    aria-pressed=move || if view_mode.get() == HistoryMode::Snapshot { "true" } else { "false" }
                                    on:click=move |_| set_view_mode.set(HistoryMode::Snapshot)
                                >
                                    "Version"
                                </button>
                                <button
                                    type="button"
                                    class="reader-mode-btn"
                                    class:reader-mode-btn-active=move || view_mode.get() == HistoryMode::Diff
                                    aria-pressed=move || if view_mode.get() == HistoryMode::Diff { "true" } else { "false" }
                                    on:click=move |_| switch_to_compare()
                                >
                                    "Compare"
                                </button>
                            </div>
                        </Show>

                        <Show when=move || view_mode.get() == HistoryMode::Diff && can_compare.get()>
                            <div class="history-rail-compare-bar">
                                <DropdownMenu
                                    label=Signal::derive(move || compare_from.get().map_or_else(|| "Select".to_string(), |v| format!("v{v}")))
                                    aria_label="Base version"
                                    sheet_title="Base version"
                                    options=from_version_options
                                    on_select=Callback::new(move |val: String| {
                                        if let Ok(v) = val.parse::<i32>() {
                                            set_compare_from.set(Some(v));
                                        }
                                    })
                                    variant=DropdownVariant::Select
                                    size=DropdownSize::Sm
                                    align=DropdownAlign::Left
                                />
                                <span class="version-arrow" aria-hidden="true">"\u{2192}"</span>
                                <DropdownMenu
                                    label=Signal::derive(move || selected_ver.get().map_or_else(|| "Target".to_string(), |v| format!("v{v}")))
                                    aria_label="Target version"
                                    options=to_version_options
                                    on_select=Callback::new(move |val: String| {
                                        if let Ok(v) = val.parse::<i32>() {
                                            set_selected_ver.set(Some(v));
                                        }
                                    })
                                    variant=DropdownVariant::Select
                                    size=DropdownSize::Sm
                                    align=DropdownAlign::Right
                                />
                                {move || diff_stats.get().map(|(a, d)| view! {
                                    <span class="diff-summary tabular history-rail-diff-stat">
                                        <span class="diff-stat-add">{format!("+{a}")}</span>
                                        <span class="diff-stat-del">{format!("\u{2212}{d}")}</span>
                                    </span>
                                })}
                            </div>
                        </Show>
                    </div>

                    <div class="history-rail-list" role="list" aria-label="Versions">
                        {move || match versions_res.get() {
                            None => view! { <div class="history-rail-empty">"Loading..."</div> }.into_any(),
                            Some(Err(err)) => view! {
                                <div class="history-rail-empty">
                                    <span>{err.message}</span>
                                    <button
                                        type="button"
                                        class="btn btn-sm u-mt-6"
                                        on:click=move |_| load_versions_list()
                                    >
                                        "Retry"
                                    </button>
                                </div>
                            }.into_any(),
                            Some(Ok(resp)) => {
                                let current = resp.current_version;
                                let revision = resp.revision;
                                let who_can_open = resp.who_can_open;
                                let version_nums: Vec<i32> =
                                    resp.versions.iter().map(|v| v.version).collect();
                                view! {
                                <>
                                    {resp.versions.into_iter().enumerate().map(|(r_idx, ver)| {
                                        let vnum = ver.version;
                                        let prev_vnum = version_nums.get(r_idx + 1).copied();
                                        let is_current = vnum == current;
                                        let readers = StoredValue::new(
                                            [Some(who_can_open.clone()), ver.new_readers.clone()]
                                                .into_iter()
                                                .flatten()
                                                .collect::<Vec<_>>()
                                                .join(" "),
                                        );
                                        let when = format_relative_past_ts(ver.changed_at);
                                        let changed_iso = format_ts_iso(ver.changed_at);
                                        let changed = changed_text(kind, &ver);
                                        let reason = ver.change_reason;
                                        let body_chars = ver.body_chars;
                                        let is_selected = move || {
                                            if view_mode.get() == HistoryMode::Snapshot {
                                                selected_ver.get() == Some(vnum)
                                            } else {
                                                selected_ver.get() == Some(vnum)
                                                    || compare_from.get() == Some(vnum)
                                            }
                                        };
                                        let is_base = move || {
                                            view_mode.get() == HistoryMode::Diff
                                                && compare_from.get() == Some(vnum)
                                                && selected_ver.get() != Some(vnum)
                                        };
                                        view! {
                                            <div
                                                class="history-rev-item"
                                                class:history-rev-item-active=is_selected
                                                role="listitem"
                                            >
                                                <button
                                                    type="button"
                                                    class="history-rev-btn"
                                                    aria-current=move || (selected_ver.get() == Some(vnum)).then_some("true")
                                                    on:click=move |_| select_revision(vnum)
                                                >
                                                    <span class="history-rev-top">
                                                        <span class="history-rev-ver tabular">
                                                            <strong>{format!("v{vnum}")}</strong>
                                                            {is_current.then(|| view! {
                                                                <span class="history-rev-badge">"Current"</span>
                                                            })}
                                                            <Show when=move || !is_current && is_base()>
                                                                <span class="history-rev-badge">"Base"</span>
                                                            </Show>
                                                        </span>
                                                        <span class="history-rev-when tabular" title=changed_iso>{when}</span>
                                                    </span>
                                                    <span class="history-rev-meta">
                                                        <span>{format_person(&ver.changed_by).to_string()}</span>
                                                        {ver.actor_app.map(|a| view! {
                                                            <span aria-hidden="true">"\u{00B7}"</span>
                                                            <span>{a}</span>
                                                        })}
                                                        {(body_chars > 0).then(|| {
                                                            let chars_lbl = if body_chars >= 1000 {
                                                                format!("{:.1}k chars", f64::from(body_chars) / 1000.0)
                                                            } else {
                                                                format!("{body_chars} chars")
                                                            };
                                                            view! {
                                                                <span aria-hidden="true">"\u{00B7}"</span>
                                                                <span class="tabular">{chars_lbl}</span>
                                                            }
                                                        })}
                                                    </span>
                                                    {changed.map(|changed| view! {
                                                        <span class="history-rev-meta">{changed}</span>
                                                    })}
                                                    {reason.map(|r| view! {
                                                        <span class="history-rev-reason">{r}</span>
                                                    })}
                                                </button>
                                                {prev_vnum.map(|pv| view! {
                                                    <Show when=move || can_compare.get() && view_mode.get() == HistoryMode::Snapshot && is_selected()>
                                                        <div class="history-rev-quick">
                                                            <button
                                                                type="button"
                                                                class="history-rev-diff-link"
                                                                on:click=move |_| {
                                                                    set_compare_from.set(Some(pv));
                                                                    set_selected_ver.set(Some(vnum));
                                                                    set_view_mode.set(HistoryMode::Diff);
                                                                    if is_wide_inspector.is_some_and(|s| !s.get_untracked())
                                                                        && let Some(cb) = on_close_inspector
                                                                    {
                                                                        let _ = cb.try_run(());
                                                                    }
                                                                }
                                                            >
                                                                {format!("Compare with v{pv}")}
                                                            </button>
                                                        </div>
                                                    </Show>
                                                })}
                                                {(!is_current).then(|| view! {
                                                    // On a phone, choosing a version closes this list.
                                                    <Show when=move || {
                                                        (can_restore.get() || can_delete.get())
                                                            && (is_selected() || !drawer_is_wide.get())
                                                    }>
                                                        <div class="history-rev-quick">
                                                            {move || can_restore.get().then(|| view! {
                                                                <button
                                                                    type="button"
                                                                    class="history-rev-diff-link"
                                                                    aria-label=format!("Restore version {vnum}")
                                                                    disabled=move || questions.any()
                                                                    on:click=move |_| change.set(Some(VersionChange {
                                                                        record_id: document_id,
                                                                        version: vnum,
                                                                        revision,
                                                                        delete: false,
                                                                        readers: readers.get_value(),
                                                                    }))
                                                                >
                                                                    "Restore"
                                                                </button>
                                                            })}
                                                            {move || can_delete.get().then(|| view! {
                                                                <button
                                                                    type="button"
                                                                    class="history-rev-diff-link"
                                                                    aria-label=format!("Delete version {vnum}")
                                                                    aria-busy=move || deletes_version(change, vnum).then_some("true")
                                                                    disabled=move || questions.any()
                                                                    on:click=move |_| change.set(Some(VersionChange {
                                                                        record_id: document_id,
                                                                        version: vnum,
                                                                        revision,
                                                                        delete: true,
                                                                        readers: String::new(),
                                                                    }))
                                                                >
                                                                    {move || if deletes_version(change, vnum) { "Checking..." } else { "Delete" }}
                                                                </button>
                                                            })}
                                                        </div>
                                                    </Show>
                                                })}
                                            </div>
                                        }
                                    }).collect_view()}
                                </>
                            }.into_any()
                            }
                        }}
                    </div>
                </div>
            </InspectorDrawerShell>

            <VersionChangeDialog
                api_store=api_store
                change=change
                on_restored=on_restored
                on_deleted=Callback::new(move |version: i32| {
                    // Nothing on the page may still show or compare with the deleted version.
                    snapshot_cache.update_value(|kept| {
                        kept.remove(&version);
                    });
                    set_compare_from.set(None);
                    set_selected_ver.set(None);
                    set_selected_detail.set(None);
                    load_versions_list();
                })
                on_reload=Callback::new(move |()| {
                    load_versions_list();
                    let _ = on_reload.try_run(());
                })
                on_flash=on_flash
                on_auth_err=on_auth_err
            />
        </>
    }
}
