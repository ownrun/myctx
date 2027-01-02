mod model;
#[cfg(test)]
mod tests;

use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::records::{
    CreateDocumentLinkRequest, DeleteDocumentLinkRequest, DocumentLinkDirection,
};
use myctx_console_api::search::{
    ContentDocumentRelationsResponse, ContentDocumentSummary, RecordsQuery, RelatedDocumentKind,
    RelatedDocumentView,
};
use myctx_types::{DocumentSortOrder, RecordKind, RecordUuid, ShortDescription};
use strum::VariantArray;

use self::model::{PendingUnlink, group_related_documents, relation_label};
use crate::api::{ApiClientError, ConsoleApi};
use crate::routes::{FlashMessage, LinkRelationPreset};
use crate::ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, DocPickerOption, DocumentSearchPicker,
    DropdownAlign, DropdownMenu, DropdownOption, DropdownSize, DropdownVariant, FlashError,
    GenCounter, Icon, IconName, IconSize, LoadingBox, NotEncryptedHint, SectionHead, TimerSlot,
    format_relative_past_ts, format_ts_iso,
};

#[component]
pub fn RelationsPanel(
    api: ConsoleApi,
    document_id: RecordUuid,
    #[prop(into)] can_write: Signal<bool>,
    #[prop(optional, into)] can_import_email: Signal<bool>,
    #[prop(optional)] on_import_email: Option<Callback<()>>,
    #[prop(optional)] on_links_mutated: Option<Callback<()>>,
    on_open_doc: Callback<RecordUuid>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let reload_gen = GenCounter::new();
    let search_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let search_timer = TimerSlot::new();

    let (data, set_data) =
        signal(Option::<Result<ContentDocumentRelationsResponse, ApiClientError>>::None);
    let (picker_query, set_picker_query) = signal(String::new());
    let (picker_results, set_picker_results) = signal(Vec::<ContentDocumentSummary>::new());
    let (picker_searching, set_picker_searching) = signal(false);
    let (picker_searched, set_picker_searched) = signal(false);
    let (search_error, set_search_error) = signal(Option::<String>::None);
    let (submit_error, set_submit_error) = signal(Option::<String>::None);
    let (selected_target, set_selected_target) =
        signal(Option::<(RecordUuid, String, String)>::None);
    let (relation_input, set_relation_input) = signal(LinkRelationPreset::RelatedTo);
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
        let Some((req_gen, gen_arc)) = reload_gen.next_token() else {
            return;
        };
        if !silent {
            set_data.set(None);
        }
        spawn_local(async move {
            let res = client.document_relations(document_id).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = set_data.try_set(Some(Ok(resp)));
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else if !silent {
                        let _ = set_data.try_set(Some(Err(err)));
                    } else {
                        let _ = on_flash.try_run(FlashMessage::err(err.message));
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
                .records(&RecordsQuery {
                    query: (!is_empty_q).then_some(trimmed),
                    kind: Some(RecordKind::Document),
                    sort: is_empty_q.then_some(DocumentSortOrder::Updated),
                    limit: Some(8),
                    ..RecordsQuery::default()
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
                        .records
                        .into_iter()
                        .filter(|d| d.id != document_id)
                        .collect();
                    let _ = set_picker_results.try_set(filtered);
                }
                Err(err) => {
                    let _ = set_picker_results.try_set(Vec::new());
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = set_search_error.try_set(Some(err.message));
                    }
                }
            }
        });
    };

    let schedule_doc_search = move |raw: String| {
        search_timer.clear();
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            fetch_candidates(String::new());
            return;
        }
        if let Ok(parsed_id) = RecordUuid::parse(&trimmed)
            && parsed_id != document_id
        {
            search_gen.bump();
            set_selected_target.set(Some((parsed_id, trimmed, String::new())));
            set_picker_query.set(String::new());
            set_picker_results.set(Vec::new());
            set_picker_searching.set(false);
            set_picker_searched.set(false);
            return;
        }
        set_picker_searching.set(true);
        let alive_tok = alive.token();
        search_timer.schedule(Duration::from_millis(200), move || {
            if alive_tok
                .as_ref()
                .is_some_and(|t| !t.load(Ordering::Acquire))
            {
                return;
            }
            fetch_candidates(trimmed);
        });
    };

    Effect::new(move || {
        if can_write.get()
            && link_form_open.get()
            && selected_target.get_untracked().is_none()
            && picker_query.get_untracked().trim().is_empty()
            && picker_results.get_untracked().is_empty()
        {
            fetch_candidates(String::new());
        }
    });

    let add_link = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        if !can_write.get_untracked() {
            return;
        }
        set_submit_error.set(None);
        let to_id = if let Some((id, _, _)) = selected_target.get() {
            id
        } else if let Ok(id) = RecordUuid::parse(picker_query.get().trim()) {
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
        let relation = match relation_input.get().to_link_relation() {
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
                    search_timer.clear();
                    search_gen.bump();
                    let _ = set_selected_target.try_set(None);
                    let _ = set_picker_query.try_set(String::new());
                    let _ = set_picker_results.try_set(Vec::new());
                    let _ = set_picker_searching.try_set(false);
                    let _ = set_picker_searched.try_set(false);
                    let _ = set_note_input.try_set(String::new());
                    let _ = set_relation_input.try_set(LinkRelationPreset::RelatedTo);
                    let _ = set_link_form_open.try_set(false);
                    let _ = set_submit_error.try_set(None);
                    let _ = on_flash.try_run(FlashMessage::ok("Link added."));
                    if let Some(cb) = on_links_mutated {
                        let _ = cb.try_run(());
                    }
                    reload_impl(true);
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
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
        let req = DeleteDocumentLinkRequest {
            to_id: target.to_id,
            relation: target.relation,
            direction: Some(target.direction),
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
                    let _ = on_flash.try_run(FlashMessage::ok("Link removed."));
                    if let Some(cb) = on_links_mutated {
                        let _ = cb.try_run(());
                    }
                    reload_impl(true);
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(FlashMessage::err(err.message));
                    }
                }
            }
        });
    });

    let picker_options = Signal::derive(move || {
        picker_results
            .get()
            .into_iter()
            .map(|doc| DocPickerOption {
                id: doc.id,
                title: doc.title,
                meta: doc.space.into_inner(),
                badge: None,
                disabled: false,
            })
            .collect::<Vec<_>>()
    });
    let show_picker_dropdown = Signal::derive(move || {
        picker_searching.get() || !picker_results.get().is_empty() || picker_searched.get()
    });

    let relation_dropdown_options = Signal::derive(move || {
        let cur = relation_input.get();
        LinkRelationPreset::VARIANTS
            .iter()
            .copied()
            .map(|preset| {
                DropdownOption::new(preset.as_str(), preset.label())
                    .hint(preset.hint())
                    .checked(cur == preset)
            })
            .collect::<Vec<_>>()
    });
    let confirm_spec = Signal::derive(move || {
        pending_unlink.get().map(|p| ConfirmDialogSpec {
            title: format!("Remove link to \"{}\"?", p.title),
            body: format!(
                "Removes the \"{}\" link. The document is not deleted.",
                relation_label(p.relation.as_str())
            ),
            confirm_label: "Remove Link".to_string(),
            danger: true,
        })
    });

    view! {
        <div class="relations-panel">
            {move || match data.get() {
                None => view! { <LoadingBox message="Loading links..." /> }.into_any(),
                Some(Err(err)) => view! {
                    <FlashError
                        message=err.message
                        on_retry=Callback::new(move |()| reload())
                        retry_icon=true
                    />
                }.into_any(),
                Some(Ok(resp)) => {
                    let grouped = group_related_documents(resp.related);
                    let superseded = grouped.superseded;
                    let mentioned = grouped.mentioned;
                    let similar = grouped.similar;

                    view! {
                        <>
                            <section class="section-block">
                                <SectionHead title="Linked documents">
                                    <div class="section-head-actions">
                                        <Show when=move || can_write.get() && !link_form_open.get()>
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                on:click=move |_| set_link_form_open.set(true)
                                            >
                                                <Icon name=IconName::Plus size=IconSize::Sm />
                                                <span>"Link document"</span>
                                            </button>
                                        </Show>
                                        {move || if can_import_email.get() {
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
                                </SectionHead>

                                <Show when=move || can_write.get() && link_form_open.get()>
                                    <form on:submit=add_link class="flush-form link-create-form">
                                        {move || submit_error.get().map(|err| view! {
                                            <FlashError message=err />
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
                                                    <DocumentSearchPicker
                                                        query=picker_query
                                                        options=picker_options
                                                        loading=picker_searching
                                                        error=search_error
                                                        disabled=busy
                                                        show_dropdown=show_picker_dropdown
                                                        placeholder="Search documents..."
                                                        aria_label="Search documents to link"
                                                        listbox_label="Matching documents"
                                                        loading_label="Searching..."
                                                        empty_label="No matches."
                                                        on_input=Callback::new(move |val: String| {
                                                            set_picker_query.set(val.clone());
                                                            schedule_doc_search(val);
                                                        })
                                                        on_select=Callback::new(move |did: RecordUuid| {
                                                            let picked = picker_results
                                                                .get_untracked()
                                                                .into_iter()
                                                                .find(|d| d.id == did)
                                                                .map(|d| (d.id, d.title, d.space.into_inner()));
                                                            if let Some(target) = picked {
                                                                search_timer.clear();
                                                                search_gen.bump();
                                                                set_selected_target.set(Some(target));
                                                                set_picker_query.set(String::new());
                                                                set_picker_results.set(Vec::new());
                                                                set_picker_searching.set(false);
                                                                set_picker_searched.set(false);
                                                            }
                                                        })
                                                    />
                                                }.into_any(),
                                            }}
                                        </div>

                                        <div class="link-form-controls">
                                            <DropdownMenu
                                                label=Signal::derive(move || relation_input.get().label().to_string())
                                                aria_label="Link relation"
                                                sheet_title="Relation"
                                                options=relation_dropdown_options
                                                disabled=Signal::derive(move || busy.get())
                                                on_select=Callback::new(move |val: String| {
                                                    if let Some(preset) = LinkRelationPreset::parse_str(&val) {
                                                        set_relation_input.set(preset);
                                                    }
                                                })
                                                variant=DropdownVariant::Select
                                                size=DropdownSize::Md
                                                align=DropdownAlign::Left
                                            />
                                            <input
                                                type="text"
                                                placeholder="Note (optional)"
                                                aria-label="Link note (optional)"
                                                aria-describedby="link-note-hint"
                                                maxlength="300"
                                                class="link-note-input"
                                                disabled=move || busy.get()
                                                prop:value=move || note_input.get()
                                                on:input=move |ev| set_note_input.set(event_target_value(&ev))
                                            />
                                            <NotEncryptedHint id="link-note-hint" />
                                            <div class="link-form-actions">
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    disabled=move || busy.get()
                                                    on:click=move |_| {
                                                        search_timer.clear();
                                                        search_gen.bump();
                                                        set_link_form_open.set(false);
                                                        set_selected_target.set(None);
                                                        set_picker_query.set(String::new());
                                                        set_picker_results.set(Vec::new());
                                                        set_picker_searching.set(false);
                                                        set_picker_searched.set(false);
                                                        set_relation_input.set(LinkRelationPreset::RelatedTo);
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
                                            <div class="flush-empty">"No links."</div>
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
                                                    if link.direction == DocumentLinkDirection::Outgoing { "\u{2192}" } else { "\u{2190}" },
                                                    relation_label(link.relation.as_str()).to_ascii_lowercase()
                                                );
                                                let dir = link.direction;
                                                let is_outgoing = link.direction == DocumentLinkDirection::Outgoing;
                                                let is_email = link
                                                    .document
                                                    .external_key
                                                    .as_deref()
                                                    .is_some_and(|k| k.starts_with("email:"));
                                                let is_archived = link.document.archived_at.is_some();
                                                let updated_rel =
                                                    format_relative_past_ts(link.document.updated_at);
                                                let updated_iso = format_ts_iso(link.document.updated_at);
                                                let sp = link.document.space.into_inner();
                                                let note_text = link.note;
                                                let created_by = link.created_by;
                                                let created_at = format_ts_iso(link.created_at);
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
                                                                        {updated_rel}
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

                                                        <Show when=move || can_write.get() && is_outgoing>
                                                            {
                                                                let title_aria = title_aria.clone();
                                                                let title_unlink = title_unlink.clone();
                                                                let rel = rel.clone();
                                                                view! {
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
                                                                                direction: dir,
                                                                            }));
                                                                        }
                                                                    >
                                                                        <Icon name=IconName::Close size=IconSize::Sm />
                                                                    </button>
                                                                }
                                                            }
                                                        </Show>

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
    on_open_doc: Callback<RecordUuid>,
) -> AnyView {
    if items.is_empty() {
        return ().into_any();
    }
    view! {
        <section class="section-block">
            <SectionHead title=heading />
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
                    let dir_label = if r.relation_kind == RelatedDocumentKind::Reference {
                        match r.direction {
                            Some(DocumentLinkDirection::Outgoing) => Some("References"),
                            Some(DocumentLinkDirection::Incoming) => Some("Referenced by"),
                            None => None,
                        }
                    } else {
                        None
                    };
                    let updated = format_relative_past_ts(r.updated_at);
                    let updated_iso = format_ts_iso(r.updated_at);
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
                                        <span class="item-updated" title=updated_iso>
                                            {updated}
                                        </span>
                                    </span>
                                </span>
                                <span class="item-meta">
                                    <code class="item-space">{r.space.into_inner()}</code>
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
