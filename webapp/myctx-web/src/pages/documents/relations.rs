use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::{LinkRelation, ShortDescription};
use myctx_ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, DropdownAlign, DropdownMenu, DropdownOption,
    DropdownSize, DropdownVariant, GenCounter, Icon, IconName, IconSize, JsTimeoutHandle,
    format_relative_past, set_js_timeout,
};
use myctx_wire::content::{
    ContentDocumentRelationsResponse, ContentDocumentSummary, CreateDocumentLinkRequest,
    DeleteDocumentLinkRequest, DocumentLinkDirection, DocumentsQuery, RelatedDocumentView,
};
use uuid::Uuid;

const RELATION_OPTIONS: &[(&str, &str, &str)] = &[
    (
        "related_to",
        "related to",
        "General association between documents",
    ),
    (
        "part_of",
        "part of",
        "This document belongs to a parent dossier or trip",
    ),
    (
        "evidence_for",
        "evidence for",
        "Supports a claim, application, or filing",
    ),
    (
        "supersedes",
        "supersedes",
        "Replaces an older physical or legal document",
    ),
];

fn relation_label(raw: &str) -> String {
    match raw {
        "related_to" => "related to".to_string(),
        "part_of" => "part of".to_string(),
        "evidence_for" => "evidence for".to_string(),
        "supersedes" => "supersedes".to_string(),
        other => other.replace('_', " "),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingUnlink {
    to_id: Uuid,
    title: String,
    relation: String,
    direction: String,
}

#[component]
pub fn RelationsPanel(
    api: ConsoleApi,
    document_id: Uuid,
    can_write: bool,
    #[prop(optional)] can_import_email: bool,
    #[prop(optional)] on_import_email: Option<Callback<()>>,
    #[prop(optional)] on_links_mutated: Option<Callback<()>>,
    on_open_doc: Callback<Uuid>,
    on_flash: Callback<String>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let search_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let search_timer = StoredValue::new_local(Option::<JsTimeoutHandle>::None);
    on_cleanup(move || {
        search_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
        });
    });

    let (data, set_data) =
        signal(Option::<Result<ContentDocumentRelationsResponse, ApiClientError>>::None);
    let (picker_query, set_picker_query) = signal(String::new());
    let (picker_results, set_picker_results) = signal(Vec::<ContentDocumentSummary>::new());
    let (picker_searching, set_picker_searching) = signal(false);
    let (picker_searched, set_picker_searched) = signal(false);
    let (search_error, set_search_error) = signal(Option::<String>::None);
    let (submit_error, set_submit_error) = signal(Option::<String>::None);
    let (selected_target, set_selected_target) = signal(Option::<(Uuid, String, String)>::None);
    let (relation_input, set_relation_input) = signal("related_to".to_string());
    let (note_input, set_note_input) = signal(String::new());
    let (busy, set_busy) = signal(false);
    let (link_form_open, set_link_form_open) = signal(false);
    let (pending_unlink, set_pending_unlink) = signal(Option::<PendingUnlink>::None);

    let reload_impl = move |silent: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        if !silent {
            set_data.set(None);
        }
        spawn_local(async move {
            let res = client.document_relations(document_id).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = set_data.try_set(Some(Ok(resp)));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else if !silent {
                        let _ = set_data.try_set(Some(Err(err)));
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
        });
    };

    let reload = move || reload_impl(false);

    Effect::new(reload);

    let fetch_candidates = move |trimmed: String| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = search_gen.next_token() else {
            return;
        };
        let _ = set_picker_searching.try_set(true);
        let _ = set_search_error.try_set(None);
        let is_empty_q = trimmed.is_empty();
        spawn_local(async move {
            let res = client
                .documents(&DocumentsQuery {
                    q: (!is_empty_q).then_some(trimmed),
                    sort: is_empty_q.then(|| "updated".to_string()),
                    limit: Some("8".to_string()),
                    ..DocumentsQuery::default()
                })
                .await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            let _ = set_picker_searching.try_set(false);
            let _ = set_picker_searched.try_set(true);
            match res {
                Ok(resp) => {
                    let filtered = resp
                        .documents
                        .into_iter()
                        .filter(|d| d.id != document_id)
                        .collect();
                    let _ = set_picker_results.try_set(filtered);
                }
                Err(err) => {
                    let _ = set_picker_results.try_set(Vec::new());
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = set_search_error.try_set(Some(err.message));
                    }
                }
            }
        });
    };

    let schedule_doc_search = move |raw: String| {
        search_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
        });
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            fetch_candidates(String::new());
            return;
        }
        if let Ok(parsed_id) = Uuid::parse_str(&trimmed)
            && parsed_id != document_id
        {
            set_selected_target.set(Some((parsed_id, trimmed, String::new())));
            set_picker_query.set(String::new());
            set_picker_results.set(Vec::new());
            set_picker_searching.set(false);
            return;
        }
        set_picker_searching.set(true);
        let alive_tok = alive.token();
        if let Some(handle) = set_js_timeout(
            move || {
                if alive_tok
                    .as_ref()
                    .is_some_and(|t| !t.load(Ordering::Acquire))
                {
                    return;
                }
                let _ = search_timer.try_set_value(None);
                fetch_candidates(trimmed);
            },
            200,
        ) {
            search_timer.set_value(Some(handle));
        }
    };

    Effect::new(move || {
        if link_form_open.get()
            && selected_target.get_untracked().is_none()
            && picker_query.get_untracked().trim().is_empty()
            && picker_results.get_untracked().is_empty()
        {
            fetch_candidates(String::new());
        }
    });

    let add_link = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        set_submit_error.set(None);
        let to_id = if let Some((id, _, _)) = selected_target.get() {
            id
        } else if let Ok(id) = Uuid::parse_str(picker_query.get().trim()) {
            id
        } else {
            set_submit_error.set(Some(
                "Select a target document from search results.".to_string(),
            ));
            return;
        };
        if to_id == document_id {
            set_submit_error.set(Some("Cannot link a document to itself.".to_string()));
            return;
        }
        let relation = match LinkRelation::try_new(relation_input.get()) {
            Ok(rel) => rel,
            Err(err) => {
                set_submit_error.set(Some(err.to_string()));
                return;
            }
        };
        let raw_note = note_input.get();
        let note = if raw_note.trim().is_empty() {
            None
        } else {
            match ShortDescription::try_new(raw_note) {
                Ok(n) => Some(n),
                Err(err) => {
                    set_submit_error.set(Some(err.to_string()));
                    return;
                }
            }
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let req = CreateDocumentLinkRequest {
            to_id,
            relation,
            note,
            reason: None,
        };
        set_busy.set(true);
        spawn_local(async move {
            let res = client.create_document_link(document_id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(_) => {
                    let _ = set_selected_target.try_set(None);
                    let _ = set_picker_query.try_set(String::new());
                    let _ = set_picker_results.try_set(Vec::new());
                    let _ = set_note_input.try_set(String::new());
                    let _ = set_relation_input.try_set("related_to".to_string());
                    let _ = set_link_form_open.try_set(false);
                    let _ = set_submit_error.try_set(None);
                    let _ = on_flash.try_run("Link added.".to_string());
                    if let Some(cb) = on_links_mutated {
                        let _ = cb.try_run(());
                    }
                    reload_impl(true);
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = set_submit_error.try_set(Some(err.message));
                    }
                }
            }
            let _ = set_busy.try_set(false);
        });
    };

    let confirm_unlink = Callback::new(move |()| {
        let Some(target) = pending_unlink.get_untracked() else {
            return;
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Ok(relation) = LinkRelation::try_new(target.relation) else {
            let _ = on_flash.try_run("Invalid link relation.".to_string());
            set_pending_unlink.set(None);
            return;
        };
        let direction = target
            .direction
            .parse::<DocumentLinkDirection>()
            .unwrap_or_default();
        let req = DeleteDocumentLinkRequest {
            to_id: target.to_id,
            relation,
            direction: Some(direction),
            reason: None,
        };
        set_busy.set(true);
        spawn_local(async move {
            let res = client.delete_document_link(document_id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = set_busy.try_set(false);
            let _ = set_pending_unlink.try_set(None);
            match res {
                Ok(_) => {
                    let _ = on_flash.try_run("Link removed.".to_string());
                    if let Some(cb) = on_links_mutated {
                        let _ = cb.try_run(());
                    }
                    reload_impl(true);
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
        });
    });

    let relation_dropdown_options = Signal::derive(move || {
        let cur = relation_input.get();
        RELATION_OPTIONS
            .iter()
            .map(|(val, lbl, hint)| {
                DropdownOption::new(*val, *lbl)
                    .hint(*hint)
                    .checked(cur == *val)
            })
            .collect::<Vec<_>>()
    });
    let confirm_spec = Signal::derive(move || {
        pending_unlink.get().map(|p| ConfirmDialogSpec {
            title: format!("Remove link to \"{}\"?", p.title),
            body: format!(
                "Remove the \"{}\" link to \"{}\"? The linked document itself will not be deleted.",
                relation_label(&p.relation),
                p.title
            ),
            confirm_label: "Remove Link".to_string(),
            danger: true,
        })
    });

    view! {
        <div class="relations-panel">
            {move || match data.get() {
                None => view! { <div class="loading-box" role="status">"Loading links..."</div> }.into_any(),
                Some(Err(err)) => view! {
                    <div class="flush-error-block">
                        <div class="flash flash-err" role="alert">
                            <span class="flash-content">
                                <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                                <span>{err.message}</span>
                            </span>
                        </div>
                        <button type="button" class="btn btn-sm" on:click=move |_| reload()>
                            <Icon name=IconName::Refresh size=IconSize::Sm />
                            <span>"Retry"</span>
                        </button>
                    </div>
                }.into_any(),
                Some(Ok(resp)) => {
                    let mut superseded: Vec<RelatedDocumentView> = Vec::new();
                    let mut mentioned: Vec<RelatedDocumentView> = Vec::new();
                    let mut similar: Vec<RelatedDocumentView> = Vec::new();
                    resp.related.into_iter().for_each(|item| {
                        match item.relation_kind.as_str() {
                            "predecessor" | "supersedes" | "superseded_by" => superseded.push(item),
                            "reference" | "mention" | "mentioned_in" | "backlink" => {
                                mentioned.push(item);
                            }
                            "shared_tags" => similar.push(item),
                            _ => {}
                        }
                    });

                    view! {
                        <>
                            <section class="section-block">
                                <div class="section-head">
                                    <h2>"Linked documents"</h2>
                                    <div class="section-head-actions">
                                        {can_write.then(|| view! {
                                            <Show when=move || !link_form_open.get()>
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    on:click=move |_| set_link_form_open.set(true)
                                                >
                                                    <Icon name=IconName::Plus size=IconSize::Sm />
                                                    <span>"Link document"</span>
                                                </button>
                                            </Show>
                                        })}
                                        {if can_import_email {
                                            on_import_email.map(|cb| view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    on:click=move |_| {
                                                        let _ = cb.try_run(());
                                                    }
                                                >
                                                    <Icon name=IconName::Mail size=IconSize::Sm />
                                                    <span>"Import email"</span>
                                                </button>
                                            })
                                        } else {
                                            None
                                        }}
                                    </div>
                                </div>

                                <Show when=move || can_write && link_form_open.get()>
                                    <form on:submit=add_link class="flush-form link-create-form">
                                        {move || submit_error.get().map(|err| view! {
                                            <div class="flash flash-err" role="alert">
                                                <span class="flash-content">
                                                    <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                                                    <span>{err}</span>
                                                </span>
                                            </div>
                                        })}
                                        <div class="link-form-target">
                                            {move || match selected_target.get() {
                                                Some((_, title, sp)) => view! {
                                                    <div class="link-selected-chip">
                                                        <span class="link-selected-main">
                                                            <span class="row-title">{title}</span>
                                                            {(!sp.is_empty()).then(|| view! {
                                                                <code class="item-space">{sp}</code>
                                                            })}
                                                        </span>
                                                        <button
                                                            type="button"
                                                            class="icon-btn"
                                                            aria-label="Choose a different document"
                                                            disabled=move || busy.get()
                                                            on:click=move |_| {
                                                                set_selected_target.set(None);
                                                                fetch_candidates(picker_query.get_untracked().trim().to_string());
                                                            }
                                                        >
                                                            <Icon name=IconName::Close size=IconSize::Sm />
                                                        </button>
                                                    </div>
                                                }.into_any(),
                                                None => view! {
                                                    <>
                                                        <input
                                                            type="text"
                                                            placeholder="Search documents to link..."
                                                            aria-label="Search documents to link"
                                                            class="link-search-input"
                                                            autocomplete="off"
                                                            disabled=move || busy.get()
                                                            prop:value=move || picker_query.get()
                                                            on:input=move |ev| {
                                                                let val = event_target_value(&ev);
                                                                set_picker_query.set(val.clone());
                                                                schedule_doc_search(val);
                                                            }
                                                        />
                                                        {move || search_error.get().map(|err| view! {
                                                            <p class="hint text-danger" role="alert">{err}</p>
                                                        })}
                                                        <Show when=move || picker_searching.get() || !picker_results.get().is_empty() || (picker_searched.get() && search_error.get().is_none())>
                                                            <div class="link-search-results" role="listbox" aria-label="Matching documents">
                                                                <Show when=move || picker_searching.get()>
                                                                    <p class="hint u-p-4-8">"Searching..."</p>
                                                                </Show>
                                                                <Show when=move || !picker_searching.get() && picker_results.get().is_empty() && picker_searched.get()>
                                                                    <p class="hint u-p-4-8">"No matching documents found."</p>
                                                                </Show>
                                                                {move || picker_results.get().into_iter().map(|doc| {
                                                                    let did = doc.id;
                                                                    let title = doc.title.clone();
                                                                    let title_pick = doc.title.clone();
                                                                    let sp = doc.space.clone();
                                                                    let sp_pick = doc.space;
                                                                    let ver = doc.version;
                                                                    view! {
                                                                        <button
                                                                            type="button"
                                                                            class="link-search-hit"
                                                                            role="option"
                                                                            disabled=move || busy.get()
                                                                            on:click=move |_| {
                                                                                set_selected_target.set(Some((did, title_pick.clone(), sp_pick.clone())));
                                                                                set_picker_query.set(String::new());
                                                                                set_picker_results.set(Vec::new());
                                                                                set_picker_searched.set(false);
                                                                            }
                                                                        >
                                                                            <span class="link-hit-title">{title}</span>
                                                                            <span class="link-hit-meta tabular">
                                                                                <code>{sp}</code>
                                                                                <span>{format!("v{ver}")}</span>
                                                                            </span>
                                                                        </button>
                                                                    }
                                                                }).collect_view()}
                                                            </div>
                                                        </Show>
                                                    </>
                                                }.into_any(),
                                            }}
                                        </div>

                                        <div class="link-form-controls">
                                            <DropdownMenu
                                                label=Signal::derive(move || relation_label(&relation_input.get()))
                                                aria_label="Link relation"
                                                sheet_title="Relation"
                                                options=relation_dropdown_options
                                                disabled=Signal::derive(move || busy.get())
                                                on_select=Callback::new(move |val: String| set_relation_input.set(val))
                                                variant=DropdownVariant::Select
                                                size=DropdownSize::Md
                                                align=DropdownAlign::Left
                                            />
                                            <input
                                                type="text"
                                                placeholder="Optional note..."
                                                aria-label="Link note (optional)"
                                                maxlength="300"
                                                class="link-note-input"
                                                disabled=move || busy.get()
                                                prop:value=move || note_input.get()
                                                on:input=move |ev| set_note_input.set(event_target_value(&ev))
                                            />
                                            <div class="link-form-actions">
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    disabled=move || busy.get()
                                                    on:click=move |_| {
                                                        search_timer.update_value(|slot| {
                                                            if let Some(h) = slot.take() {
                                                                h.clear();
                                                            }
                                                        });
                                                        set_link_form_open.set(false);
                                                        set_selected_target.set(None);
                                                        set_picker_query.set(String::new());
                                                        set_picker_results.set(Vec::new());
                                                        set_picker_searched.set(false);
                                                        set_relation_input.set("related_to".to_string());
                                                        set_note_input.set(String::new());
                                                        set_search_error.set(None);
                                                        set_submit_error.set(None);
                                                    }
                                                >
                                                    "Cancel"
                                                </button>
                                                <button
                                                    type="submit"
                                                    class="btn btn-primary btn-sm"
                                                    disabled=move || busy.get() || (selected_target.get().is_none() && picker_query.get().trim().is_empty())
                                                >
                                                    {move || if busy.get() { "Linking..." } else { "Link" }}
                                                </button>
                                            </div>
                                        </div>
                                    </form>
                                </Show>

                                {if resp.links.is_empty() {
                                    view! {
                                        <Show when=move || !link_form_open.get()>
                                            <div class="flush-empty">"No linked documents yet."</div>
                                        </Show>
                                    }.into_any()
                                } else {
                                    view! {
                                        <div class="flush-list">
                                            {resp.links.into_iter().map(|link| {
                                                let tid = link.document.id;
                                                let title = link.document.title.clone();
                                                let title_unlink = link.document.title.clone();
                                                let title_aria = link.document.title.clone();
                                                let title_open_aria = link.document.title;
                                                let rel = link.relation.clone();
                                                let rel_pill = format!(
                                                    "{} {}",
                                                    if link.direction == "outgoing" { "\u{2192}" } else { "\u{2190}" },
                                                    relation_label(&link.relation).to_ascii_lowercase()
                                                );
                                                let dir = link.direction.clone();
                                                let is_outgoing = link.direction == "outgoing";
                                                let is_email = link
                                                    .document
                                                    .external_key
                                                    .as_deref()
                                                    .is_some_and(|k| k.starts_with("email:"));
                                                let is_archived = link.document.archived_at.is_some();
                                                let updated_rel = format_relative_past(
                                                    Some(&link.document.updated_at),
                                                    &link.document.updated_at,
                                                );
                                                let updated_iso = link.document.updated_at;
                                                let ver = link.document.version;
                                                let sp = link.document.space;
                                                let note_text = link.note;
                                                let created_by = link.created_by;
                                                let created_at = link.created_at;
                                                view! {
                                                    <div class="flush-row related-row doc-link-row">
                                                        <button
                                                            type="button"
                                                            class="related-row-trigger"
                                                            on:click=move |_| {
                                                                let _ = on_open_doc.try_run(tid);
                                                            }
                                                        >
                                                            <span class="item-row-head doc-link-row-head">
                                                                <span class="relation-pill">{rel_pill}</span>
                                                                <span class="doc-link-title-line">
                                                                    {is_email.then(|| view! {
                                                                        <span class="row-cue" aria-label="Imported email">
                                                                            <Icon name=IconName::Mail size=IconSize::Sm />
                                                                        </span>
                                                                    })}
                                                                    <span class="item-row-title">{title}</span>
                                                                </span>
                                                                <span class="item-row-right tabular">
                                                                    {is_archived.then(|| view! {
                                                                        <span class="archived-badge">"Archived"</span>
                                                                    })}
                                                                    <span class="item-updated" title=updated_iso>
                                                                        {format!("v{ver} \u{00B7} {updated_rel}")}
                                                                    </span>
                                                                </span>
                                                            </span>
                                                            {(!note_text.trim().is_empty()).then(|| view! {
                                                                <span class="doc-link-note">{note_text}</span>
                                                            })}
                                                            <span class="item-meta">
                                                                <code class="item-space">{sp}</code>
                                                                {(!created_by.trim().is_empty()).then(|| view! {
                                                                    <>
                                                                        <span class="meta-sep" aria-hidden="true">" \u{00B7} "</span>
                                                                        <span title=created_at>{format!("linked by {created_by}")}</span>
                                                                    </>
                                                                })}
                                                            </span>
                                                        </button>

                                                        {(can_write && is_outgoing).then(|| view! {
                                                            <button
                                                                type="button"
                                                                class="icon-btn"
                                                                aria-label=format!("Unlink {title_aria}")
                                                                title="Remove link"
                                                                disabled=move || busy.get()
                                                                on:click=move |_| {
                                                                    set_pending_unlink.set(Some(PendingUnlink {
                                                                        to_id: tid,
                                                                        title: title_unlink.clone(),
                                                                        relation: rel.clone(),
                                                                        direction: dir.clone(),
                                                                    }));
                                                                }
                                                            >
                                                                <Icon name=IconName::Close size=IconSize::Sm />
                                                            </button>
                                                        })}

                                                        <button
                                                            type="button"
                                                            class="icon-btn chevron-btn"
                                                            aria-label=format!("Open {title_open_aria}")
                                                            on:click=move |_| {
                                                                let _ = on_open_doc.try_run(tid);
                                                            }
                                                        >
                                                            <Icon name=IconName::Chevron size=IconSize::Sm />
                                                        </button>
                                                    </div>
                                                }
                                            }).collect_view()}
                                        </div>
                                    }.into_any()
                                }}
                            </section>

                            {render_related_group("Replaced documents", superseded, on_open_doc)}
                            {render_related_group("Mentioned in", mentioned, on_open_doc)}
                            {render_related_group("Similar documents", similar, on_open_doc)}
                        </>
                    }.into_any()
                }
            }}

            {move || confirm_spec.get().map(|spec| view! {
                <ConfirmModal
                    spec=spec
                    busy=Signal::derive(move || busy.get())
                    on_confirm=confirm_unlink
                    on_cancel=Callback::new(move |()| set_pending_unlink.set(None))
                />
            })}
        </div>
    }
}

fn render_related_group(
    heading: &'static str,
    items: Vec<RelatedDocumentView>,
    on_open_doc: Callback<Uuid>,
) -> AnyView {
    if items.is_empty() {
        return ().into_any();
    }
    view! {
        <section class="section-block">
            <div class="section-head">
                <h2>{heading}</h2>
            </div>
            <div class="flush-list">
                {items.into_iter().map(|r| {
                    let rid = r.id;
                    let title = r.title.clone();
                    let title_aria = r.title;
                    let is_email = r
                        .external_key
                        .as_deref()
                        .is_some_and(|k| k.starts_with("email:"));
                    let is_archived = r.archived_at.is_some();
                    let dir_label = if r.relation_kind == "reference" {
                        match r.direction.as_deref() {
                            Some("outgoing") => Some("References"),
                            Some("incoming") => Some("Referenced by"),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    let ver = r.version;
                    let updated = format_relative_past(Some(&r.updated_at), "");
                    let shared_tags = r.shared_tags;
                    view! {
                        <div class="flush-row related-row">
                            <button
                                type="button"
                                class="related-row-trigger"
                                on:click=move |_| {
                                    let _ = on_open_doc.try_run(rid);
                                }
                            >
                                <span class="item-row-head">
                                    <span class="doc-link-title-line">
                                        {is_email.then(|| view! {
                                            <span class="row-cue" aria-label="Imported email">
                                                <Icon name=IconName::Mail size=IconSize::Sm />
                                            </span>
                                        })}
                                        <span class="item-row-title">{title}</span>
                                    </span>
                                    <span class="item-row-right tabular">
                                        {is_archived.then(|| view! {
                                            <span class="archived-badge">"Archived"</span>
                                        })}
                                        {dir_label.map(|dl| view! {
                                            <span class="relation-dir">{dl}</span>
                                        })}
                                        <span class="item-updated" title=r.updated_at>
                                            {format!("v{ver} \u{00B7} {updated}")}
                                        </span>
                                    </span>
                                </span>
                                <span class="item-meta">
                                    <code class="item-space">{r.space}</code>
                                    {(!shared_tags.is_empty()).then(|| view! {
                                        " "
                                        <span class="meta-sep" aria-hidden="true">"\u{00B7}"</span>
                                        " "
                                        <span class="shared-tags-inline">
                                            {shared_tags.into_iter().map(|t| view! {
                                                <span class="shared-tag-muted">{format!("#{t}")}</span>
                                            }).collect_view()}
                                        </span>
                                    })}
                                </span>
                            </button>
                            <button
                                type="button"
                                class="icon-btn chevron-btn"
                                aria-label=format!("Open {title_aria}")
                                on:click=move |_| {
                                    let _ = on_open_doc.try_run(rid);
                                }
                            >
                                <Icon name=IconName::Chevron size=IconSize::Sm />
                            </button>
                        </div>
                    }
                }).collect_view()}
            </div>
        </section>
    }
    .into_any()
}
