use leptos::prelude::*;
use myctx_ui::{
    DropdownAlign, DropdownMenu, DropdownOption, DropdownSize, DropdownVariant, FlashError,
    FlushRadioRow, Icon, IconName, IconSize, MarkdownBodyView, QuietCheckbox, SectionHead,
    format_bytes, format_email_date, format_relative_past,
};
use myctx_wire::sources::{
    EmailFeedHitView, EmailImportStatusWire, GetEmailOutcomeView, PaperlessPreviewOutcomeView,
};

use super::model::{extract_sender_display, format_thread_member_date, member_preview_key};
use super::state::FeedState;
use crate::routes::{ConsoleRoute, FlashMessage};

const FEED_LINK_RELATIONS: &[(&str, &str, &str)] = &[
    (
        "evidence_for",
        "Evidence for",
        "Supports a claim, application, or filing",
    ),
    (
        "part_of",
        "Part of",
        "This document belongs to a parent dossier or trip",
    ),
    (
        "related_to",
        "Related to",
        "General association between documents",
    ),
    (
        "supersedes",
        "Supersedes",
        "Replaces an older physical or legal document",
    ),
];

fn feed_relation_label(raw: &str) -> String {
    FEED_LINK_RELATIONS
        .iter()
        .find(|(val, _, _)| *val == raw)
        .map_or_else(|| raw.replace('_', " "), |(_, lbl, _)| (*lbl).to_string())
}

#[component]
pub(super) fn FeedCustomizeForm(state: FeedState, hit: EmailFeedHitView) -> impl IntoView {
    let relation_dropdown_options = Signal::derive(move || {
        let cur = state.link_relation.get();
        FEED_LINK_RELATIONS
            .iter()
            .map(|(val, lbl, hint)| {
                DropdownOption::new(*val, *lbl)
                    .hint(*hint)
                    .checked(cur == *val)
            })
            .collect::<Vec<_>>()
    });

    view! {
        <form
            class="flush-form feed-customize-form"
            on:submit=move |ev| {
                ev.prevent_default();
                state.run_import(hit.clone(), true, true);
            }
        >
            <div class="feed-customize-head">
                <strong>"Customize & link"</strong>
                <button
                    type="button"
                    class="btn btn-ghost btn-compact"
                    disabled=move || state.mutating.get()
                    on:click=move |_| state.set_customize_open.set(false)
                >
                    "Close"
                </button>
            </div>
            <div class="feed-customize-grid">
                <div class="field">
                    <label for="feed-import-title">"Document title"</label>
                    <input
                        id="feed-import-title"
                        type="text"
                        maxlength="240"
                        disabled=move || state.mutating.get()
                        prop:value=move || state.import_title.get()
                        on:input=move |ev| state.set_import_title.set(event_target_value(&ev))
                    />
                </div>
                <div class="field">
                    <label for="feed-import-tags">"Extra tags"</label>
                    <input
                        id="feed-import-tags"
                        type="text"
                        maxlength="200"
                        placeholder="travel, receipts"
                        disabled=move || state.mutating.get()
                        prop:value=move || state.import_tags.get()
                        on:input=move |ev| state.set_import_tags.set(event_target_value(&ev))
                    />
                </div>
            </div>
            <div class="field">
                <label>"Link to existing document (optional)"</label>
                {move || match state.link_target_id.get() {
                    Some(lid) => {
                        let label = state
                            .link_target_label
                            .get()
                            .unwrap_or_else(|| lid.to_string());
                        view! {
                            <>
                                <div class="link-selected-chip">
                                    <span class="link-selected-title">{label}</span>
                                    <button
                                        type="button"
                                        class="btn btn-ghost btn-compact"
                                        disabled=move || state.mutating.get()
                                        on:click=move |_| {
                                            state.set_link_target_id.set(None);
                                            state.set_link_target_label.set(None);
                                            state.doc_search_timer.clear();
                                            state.doc_search_gen.bump();
                                            state.set_doc_search_q.set(String::new());
                                            state.set_doc_search_results.set(Vec::new());
                                            state.set_doc_search_loading.set(false);
                                            state.set_doc_search_error.set(None);
                                        }
                                    >
                                        "Clear"
                                    </button>
                                </div>
                                <div class="link-form-controls u-mt-6">
                                    <DropdownMenu
                                        label=Signal::derive(move || feed_relation_label(&state.link_relation.get()))
                                        aria_label="Link relation"
                                        sheet_title="Relation"
                                        options=relation_dropdown_options
                                        disabled=Signal::derive(move || state.mutating.get())
                                        on_select=Callback::new(move |val: String| state.set_link_relation.set(val))
                                        variant=DropdownVariant::Select
                                        size=DropdownSize::Md
                                        align=DropdownAlign::Left
                                    />
                                    <input
                                        type="text"
                                        class="link-note-input"
                                        aria-label="Link note"
                                        placeholder="Optional link note..."
                                        disabled=move || state.mutating.get()
                                        prop:value=move || state.link_note.get()
                                        on:input=move |ev| state.set_link_note.set(event_target_value(&ev))
                                    />
                                </div>
                            </>
                        }
                        .into_any()
                    }
                    None => view! {
                        <>
                            <input
                                type="text"
                                class="link-search-input"
                                aria-label="Search documents to link"
                                placeholder="Search documents to link..."
                                disabled=move || state.mutating.get()
                                prop:value=move || state.doc_search_q.get()
                                on:input=move |ev| {
                                    let next_q = event_target_value(&ev);
                                    state.set_doc_search_q.set(next_q.clone());
                                    state.doc_search_timer.clear();
                                    if next_q.trim().is_empty() {
                                        state.doc_search_gen.bump();
                                        state.set_doc_search_results.set(Vec::new());
                                        state.set_doc_search_loading.set(false);
                                        state.set_doc_search_error.set(None);
                                        return;
                                    }
                                    state.doc_search_timer.schedule(220, move || {
                                        state.run_doc_search(next_q);
                                    });
                                }
                            />
                            {move || {
                                if let Some(err) = state.doc_search_error.get() {
                                    return Some(
                                        view! {
                                            <div class="field-error" role="alert">{err}</div>
                                        }
                                        .into_any(),
                                    );
                                }
                                if state.doc_search_loading.get() {
                                    return Some(
                                        view! {
                                            <div class="hint u-mt-6" role="status">"Searching documents..."</div>
                                        }
                                        .into_any(),
                                    );
                                }
                                let docs = state.doc_search_results.get();
                                if docs.is_empty() {
                                    let q_now = state.doc_search_q.get();
                                    if !q_now.trim().is_empty() {
                                        return Some(
                                            view! {
                                                <div class="hint u-mt-6">"No matching documents."</div>
                                            }
                                            .into_any(),
                                        );
                                    }
                                    return None;
                                }
                                Some(view! {
                                    <div class="link-search-results" role="listbox" aria-label="Document link results">
                                        {docs
                                            .into_iter()
                                            .map(|d| {
                                                let id = d.id;
                                                let title = d.title.clone();
                                                let sp = d.space.clone();
                                                let lbl_click = format!("{} ({})", d.title, d.space);
                                                view! {
                                                    <button
                                                        type="button"
                                                        class="link-search-hit"
                                                        role="option"
                                                        disabled=move || state.mutating.get()
                                                        on:click=move |_| {
                                                            state.set_link_target_id.set(Some(id));
                                                            state.set_link_target_label.set(Some(lbl_click.clone()));
                                                            state.doc_search_timer.clear();
                                                            state.doc_search_gen.bump();
                                                            state.set_doc_search_q.set(String::new());
                                                            state.set_doc_search_results.set(Vec::new());
                                                            state.set_doc_search_loading.set(false);
                                                            state.set_doc_search_error.set(None);
                                                        }
                                                    >
                                                        <span class="link-hit-title">{title}</span>
                                                        <span class="link-hit-meta tabular"><code>{sp}</code></span>
                                                    </button>
                                                }
                                            })
                                            .collect_view()}
                                    </div>
                                }.into_any())
                            }}
                        </>
                    }
                    .into_any(),
                }}
            </div>
            <div class="feed-customize-actions">
                <button
                    type="button"
                    class="btn btn-sm"
                    disabled=move || state.mutating.get()
                    on:click=move |_| state.set_customize_open.set(false)
                >
                    "Cancel"
                </button>
                <button
                    type="submit"
                    class="btn btn-primary btn-sm"
                    disabled=move || state.mutating.get()
                >
                    {move || format!("Import to {}", state.import_space.get())}
                </button>
            </div>
        </form>
    }
}

#[component]
pub(super) fn PaperlessPreviewBody(
    state: FeedState,
    pl: PaperlessPreviewOutcomeView,
    hit_source_name: String,
    hit_date_fallback: Option<String>,
    is_already_saved: bool,
) -> impl IntoView {
    let pl_tags = pl.tags;
    let pl_created_label = pl
        .created
        .as_deref()
        .map(format_email_date)
        .or_else(|| {
            hit_date_fallback
                .as_deref()
                .map(|d| format_relative_past(Some(d), "Unknown"))
        })
        .unwrap_or_else(|| "Unknown".to_string());
    let pl_source = if pl.source_name.trim().is_empty() {
        hit_source_name
    } else {
        pl.source_name
    };
    let pl_uri = pl.external_uri;
    let pl_uri_radio = pl_uri.clone();

    view! {
        <div class="feed-flush-envelope" aria-label="Document metadata">
            <div class="feed-kv-row">
                <span class="feed-kv-label">"Correspondent"</span>
                <span class="feed-kv-val">{pl.correspondent.unwrap_or_else(|| "Unassigned".to_string())}</span>
            </div>
            {pl.document_type.map(|dt| view! {
                <div class="feed-kv-row">
                    <span class="feed-kv-label">"Type"</span>
                    <span class="feed-kv-val feed-kv-muted">{dt}</span>
                </div>
            })}
            {pl.original_file_name.map(|f| view! {
                <div class="feed-kv-row">
                    <span class="feed-kv-label">"File"</span>
                    <span class="feed-kv-val feed-kv-muted">{f}</span>
                </div>
            })}
            {(!pl_tags.is_empty()).then(|| view! {
                <div class="feed-kv-row">
                    <span class="feed-kv-label">"Tags"</span>
                    <span class="feed-kv-val feed-kv-muted">
                        {pl_tags
                            .into_iter()
                            .map(|tag| view! {
                                <>
                                    <span class="feed-pl-tag">{format!("#{tag}")}</span>
                                    " "
                                </>
                            })
                            .collect_view()}
                    </span>
                </div>
            })}
            <div class="feed-kv-row">
                <span class="feed-kv-label">"Created"</span>
                <span class="feed-kv-val feed-kv-muted tabular">
                    {format!("{pl_created_label} \u{00B7} {pl_source}")}
                </span>
            </div>
            <div class="feed-kv-row">
                <span class="feed-kv-label">"Reference"</span>
                <span class="feed-kv-val"><code>{pl_uri}</code></span>
            </div>
        </div>
        <article class="reader-prose feed-reader-prose">
            {if pl.content.trim().is_empty() {
                view! { <p class="hint">"No OCR text extracted for this document."</p> }.into_any()
            } else {
                view! { <div class="feed-paperless-ocr">{pl.content.clone()}</div> }.into_any()
            }}
            {pl.content_truncated.then(|| {
                let shown_chars = pl.content.chars().count();
                view! {
                    <p class="hint tabular">
                        {format!("Showing {shown_chars} of {} characters in preview.", pl.content_total_chars)}
                    </p>
                }
            })}
        </article>
        {(!is_already_saved).then(|| view! {
            <section class="section-block" aria-label="Attachment mode">
                <SectionHead title="Attachment mode" />
                <div class="flush-list" role="radiogroup" aria-label="Paperless PDF storage">
                    <FlushRadioRow
                        selected=Signal::derive(move || !state.paperless_save_pdf.get())
                        subtitle="Zero-copy link to Paperless-ngx without duplicating PDF bytes."
                        disabled=state.mutating
                        on_select=Callback::new(move |()| state.set_paperless_save_pdf.set(false))
                    >
                        "Reference only ("<code>{pl_uri_radio}</code>")"
                    </FlushRadioRow>
                    <FlushRadioRow
                        selected=state.paperless_save_pdf
                        subtitle="Downloads and stores an inline copy of the PDF inside myctx vault."
                        disabled=state.mutating
                        on_select=Callback::new(move |()| state.set_paperless_save_pdf.set(true))
                    >
                        "Also save PDF copy to vault"
                    </FlushRadioRow>
                </div>
            </section>
        })}
    }
}

#[component]
pub(super) fn EmailThreadPreviewBody(state: FeedState, hit: EmailFeedHitView) -> impl IntoView {
    let hit_for_chain = hit.clone();
    let members = hit.thread_messages;
    let total_members = members.len();
    let src_id = hit.source_id;
    let has_search = state
        .route_query
        .get()
        .is_some_and(|q| !q.trim().is_empty());

    view! {
        <div class="feed-thread-stack" aria-label="Email thread messages">
            {members
                .into_iter()
                .enumerate()
                .map(|(m_idx, member)| {
                    let m_key = member_preview_key(src_id, &member);
                    let m_key_exp = m_key.clone();
                    let m_key_open = m_key.clone();
                    let m_key_aria = m_key.clone();
                    let m_key_chev = m_key.clone();
                    let m_key_click = m_key.clone();
                    let m_click = member.clone();
                    let m_retry = member.clone();
                    let m_imp = member.clone();
                    let h_imp = hit_for_chain.clone();
                    let m_status = member.import_status;
                    let m_doc = member.existing_document_id;
                    let m_space = member.existing_space.clone();
                    let m_has_att = member.has_attachments;
                    let m_matched = has_search && member.matched;
                    let m_saved = matches!(
                        m_status,
                        EmailImportStatusWire::Imported | EmailImportStatusWire::Archived
                    );
                    let m_status_cue = match m_status {
                        EmailImportStatusWire::Imported => Some("Imported"),
                        EmailImportStatusWire::Dismissed => Some("Skipped"),
                        EmailImportStatusWire::Archived => Some("Archived"),
                        EmailImportStatusWire::New => None,
                    };
                    let m_date_title = member.date.clone().unwrap_or_default();
                    let m_date = format_thread_member_date(member.date.as_deref());
                    let m_aria_label = format!("Message {} of {total_members}", m_idx + 1);
                    view! {
                        <section
                            class="feed-thread-item"
                            class:feed-thread-item-open=move || state.expanded_members.get().contains(&m_key_open)
                            class:feed-thread-item-matched=m_matched
                        >
                            <button
                                type="button"
                                class="feed-thread-header"
                                aria-expanded=move || if state.expanded_members.get().contains(&m_key_aria) { "true" } else { "false" }
                                aria-label=m_aria_label
                                on:click=move |_| {
                                    let already = state.expanded_members.get_untracked().contains(&m_key_click);
                                    if already {
                                        state.set_expanded_members.update(|s| {
                                            s.remove(&m_key_click);
                                        });
                                    } else {
                                        state.set_expanded_members.update(|s| {
                                            s.insert(m_key_click.clone());
                                        });
                                        state.load_thread_member_preview(src_id, m_click.clone());
                                    }
                                }
                            >
                                <span class="feed-thread-header-left">
                                    <span class="feed-thread-chevron" aria-hidden="true">
                                        {move || if state.expanded_members.get().contains(&m_key_chev) {
                                            view! { <Icon name=IconName::ChevronDown size=IconSize::Sm /> }.into_any()
                                        } else {
                                            view! { <Icon name=IconName::Chevron size=IconSize::Sm /> }.into_any()
                                        }}
                                    </span>
                                    <span class="feed-thread-sender">{extract_sender_display(&member.from)}</span>
                                    {m_matched.then(|| view! {
                                        <span class="feed-thread-cue feed-thread-cue-match">"Matched"</span>
                                    })}
                                    {m_status_cue.map(|cue| view! {
                                        <span class="feed-thread-cue">{cue}</span>
                                    })}
                                </span>
                                <span class="feed-thread-header-right">
                                    {m_has_att.then(|| view! {
                                        <span class="feed-attach-inline" aria-label="Has attachments">
                                            <Icon name=IconName::Paperclip size=IconSize::Sm />
                                        </span>
                                    })}
                                    <span class="feed-thread-date tabular" title=m_date_title>{m_date}</span>
                                </span>
                            </button>
                            {move || state.expanded_members.get().contains(&m_key_exp).then(|| {
                                let mk = m_key.clone();
                                let m_retry_inner = m_retry.clone();
                                let m_imp_inner = m_imp.clone();
                                let h_imp_inner = h_imp.clone();
                                let m_sp_inner = m_space.clone();
                                let is_load = state.thread_loading.get().contains(&mk);
                                let err_opt = state.thread_errors.get().get(&mk).cloned();
                                let prev_opt = state.thread_previews.get().get(&mk).cloned();
                                view! {
                                    <div class="feed-thread-body">
                                        {if is_load {
                                            view! { <p class="hint feed-thread-loading">"Loading message..."</p> }.into_any()
                                        } else if let Some(err) = err_opt {
                                            view! {
                                                <FlashError
                                                    message=err
                                                    extra_class="feed-thread-error"
                                                    on_retry=Callback::new(move |()| {
                                                        state.load_thread_member_preview(src_id, m_retry_inner.clone());
                                                    })
                                                />
                                            }
                                            .into_any()
                                        } else if let Some(prev) = prev_opt {
                                            let env_from = prev.from.clone();
                                            let env_to = prev.to.clone().unwrap_or_default();
                                            let env_cc = prev.cc.clone().unwrap_or_default();
                                            let env_date = prev.date.as_deref().map(format_email_date).unwrap_or_default();
                                            let body_empty = prev.body.trim().is_empty();
                                            let body_chars = prev.body.chars().count();
                                            let body_trunc = prev.body_truncated;
                                            let body_total = prev.body_total_chars;
                                            let atts = prev.attachments.clone();
                                            view! {
                                                <>
                                                    <div class="feed-thread-envelope">
                                                        {(!env_from.trim().is_empty()).then(|| view! {
                                                            <div class="feed-kv-row"><span class="feed-kv-label">"From"</span><span class="feed-kv-val">{env_from}</span></div>
                                                        })}
                                                        {(!env_to.trim().is_empty()).then(|| view! {
                                                            <div class="feed-kv-row"><span class="feed-kv-label">"To"</span><span class="feed-kv-val">{env_to}</span></div>
                                                        })}
                                                        {(!env_cc.trim().is_empty()).then(|| view! {
                                                            <div class="feed-kv-row"><span class="feed-kv-label">"Cc"</span><span class="feed-kv-val">{env_cc}</span></div>
                                                        })}
                                                        {(!env_date.is_empty()).then(|| view! {
                                                            <div class="feed-kv-row"><span class="feed-kv-label">"Date"</span><span class="feed-kv-val tabular">{env_date}</span></div>
                                                        })}
                                                    </div>
                                                    <article class="reader-prose feed-thread-prose">
                                                        {if body_empty {
                                                            view! { <p class="hint">"This message has no text body."</p> }.into_any()
                                                        } else {
                                                            view! {
                                                                <MarkdownBodyView
                                                                    source=Signal::derive({ let body = prev.body; move || body.clone() })
                                                                    canonicalize_internal=ConsoleRoute::canonicalize_search
                                                                    on_navigate_href=Callback::new(move |href: String| {
                                                                        if let ConsoleRoute::Document { id, .. } = ConsoleRoute::from_search(href.trim_start_matches('/')) {
                                                                            let _ = state.on_open_doc.try_run(id);
                                                                        } else if !web_sys::window().is_some_and(|w| w.location().assign(&href).is_ok()) {
                                                                            let _ = state.on_flash.try_run(FlashMessage::err("Could not open the link."));
                                                                        }
                                                                    })
                                                                />
                                                            }
                                                            .into_any()
                                                        }}
                                                        {body_trunc.then(|| view! {
                                                            <p class="hint tabular">{format!("Showing {body_chars} of {body_total} characters in preview.")}</p>
                                                        })}
                                                    </article>
                                                    {(!atts.is_empty()).then(|| view! {
                                                        <div class="feed-thread-attachments" aria-label="Message attachments">
                                                            {atts
                                                                .into_iter()
                                                                .map(|att| view! {
                                                                    <div class="feed-thread-attach-row">
                                                                        <span class="feed-thread-attach-left">
                                                                            <Icon name=IconName::Paperclip size=IconSize::Sm />
                                                                            <span class="feed-attach-name">{att.filename}</span>
                                                                            <span class="feed-attach-meta">{att.mime_type}</span>
                                                                        </span>
                                                                        <span class="feed-attach-meta tabular">{format_bytes(att.size_bytes as u64)}</span>
                                                                    </div>
                                                                })
                                                                .collect_view()}
                                                        </div>
                                                    })}
                                                    <div class="feed-thread-msg-footer">
                                                        {if !m_saved {
                                                            view! {
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-ghost btn-compact"
                                                                    disabled=move || state.mutating.get()
                                                                    on:click=move |_| state.run_import_single_member(h_imp_inner.clone(), m_imp_inner.clone())
                                                                >
                                                                    "Import this message"
                                                                </button>
                                                            }
                                                            .into_any()
                                                        } else if let Some(doc_id) = m_doc {
                                                            view! {
                                                                <span class="feed-thread-msg-status">
                                                                    {m_sp_inner.map(|sp| view! { <>"Imported in "<code>{sp}</code>" "</> })}
                                                                    <button
                                                                        type="button"
                                                                        class="inline-link"
                                                                        on:click=move |_| {
                                                                            let _ = state.on_open_doc.try_run(doc_id);
                                                                        }
                                                                    >
                                                                        "Open document"
                                                                    </button>
                                                                </span>
                                                            }
                                                            .into_any()
                                                        } else {
                                                            view! { <span class="u-hidden"></span> }.into_any()
                                                        }}
                                                    </div>
                                                </>
                                            }
                                            .into_any()
                                        } else {
                                            view! { <span class="u-hidden"></span> }.into_any()
                                        }}
                                    </div>
                                }
                            })}
                        </section>
                    }
                })
                .collect_view()}
        </div>
    }
}

#[component]
pub(super) fn SingleEmailPreviewBody(
    state: FeedState,
    prev: GetEmailOutcomeView,
    hit_source_name: String,
    hit_date_fallback: Option<String>,
    is_already_saved: bool,
) -> impl IntoView {
    let has_details =
        !prev.folder.is_empty() || prev.reply_to.is_some() || prev.message_id.is_some();
    let date_display = prev
        .date
        .as_deref()
        .or(hit_date_fallback.as_deref())
        .map(format_email_date)
        .unwrap_or_else(|| "Unknown".to_string());
    let total_atts = prev.attachments.len();

    view! {
        <div class="feed-flush-envelope" aria-label="Email headers">
            <div class="feed-kv-row">
                <span class="feed-kv-label">"From"</span>
                <span class="feed-kv-val">{prev.from}</span>
            </div>
            {prev.to.map(|t| view! {
                <div class="feed-kv-row">
                    <span class="feed-kv-label">"To"</span>
                    <span class="feed-kv-val feed-kv-muted">{t}</span>
                </div>
            })}
            {prev.cc.map(|c| view! {
                <div class="feed-kv-row">
                    <span class="feed-kv-label">"Cc"</span>
                    <span class="feed-kv-val feed-kv-muted">{c}</span>
                </div>
            })}
            <div class="feed-kv-row">
                <span class="feed-kv-label">"Date"</span>
                <span class="feed-kv-val feed-kv-muted tabular">
                    {format!("{date_display} \u{00B7} {hit_source_name}")}
                </span>
            </div>
            {has_details.then(|| view! {
                <details class="feed-envelope-details">
                    <summary>"Details"</summary>
                    <div class="feed-envelope-extra">
                        {(!prev.folder.is_empty()).then(|| view! {
                            <div class="feed-kv-row">
                                <span class="feed-kv-label">"Folder"</span>
                                <span class="feed-kv-val feed-kv-muted">{prev.folder}</span>
                            </div>
                        })}
                        {prev.reply_to.map(|r| view! {
                            <div class="feed-kv-row">
                                <span class="feed-kv-label">"Reply-To"</span>
                                <span class="feed-kv-val feed-kv-muted">{r}</span>
                            </div>
                        })}
                        {prev.message_id.map(|mid| view! {
                            <div class="feed-kv-row">
                                <span class="feed-kv-label">"Message-ID"</span>
                                <span class="feed-kv-val feed-kv-muted"><code>{mid}</code></span>
                            </div>
                        })}
                    </div>
                </details>
            })}
        </div>

        <article class="reader-prose feed-reader-prose">
            <MarkdownBodyView
                source=Signal::derive({
                    let body = prev.body;
                    move || body.clone()
                })
                canonicalize_internal=ConsoleRoute::canonicalize_search
                on_navigate_href=Callback::new(move |href: String| {
                    if let ConsoleRoute::Document { id, .. } = ConsoleRoute::from_search(href.trim_start_matches('/')) {
                        let _ = state.on_open_doc.try_run(id);
                    } else if !web_sys::window().is_some_and(|w| w.location().assign(&href).is_ok()) {
                        let _ = state.on_flash.try_run(FlashMessage::err("Could not open the link."));
                    }
                })
            />
            {prev.body_truncated.then(|| view! {
                <p class="hint tabular">
                    {format!("Preview truncated (total {} chars). Full body is saved on import.", prev.body_total_chars)}
                </p>
            })}
        </article>

        {(total_atts > 0).then(|| view! {
            <section class="section-block" aria-label="Email attachments">
                <SectionHead title="Attachments">
                    {(!is_already_saved).then(|| view! {
                        <span class="section-head-state tabular">
                            {move || format!("{} of {total_atts} selected", state.selected_attachments.get().len())}
                        </span>
                    })}
                </SectionHead>
                <div class="flush-list">
                    {prev
                        .attachments
                        .into_iter()
                        .enumerate()
                        .map(|(idx, att)| {
                            let importable = att.importable;
                            let is_inline = att.is_inline;
                            let mime = att.mime_type;
                            let sz = format_bytes(att.size_bytes as u64);
                            let fname = att.filename;
                            let fname_aria = fname.clone();
                            let can_toggle = importable && !is_already_saved;
                            view! {
                                <div
                                    class="flush-row feed-attach-row"
                                    class:feed-attach-row-unchecked=move || {
                                        can_toggle && !state.selected_attachments.get().contains(&idx)
                                    }
                                >
                                    <div class="feed-attach-left">
                                        {if !is_already_saved {
                                            view! {
                                                <QuietCheckbox
                                                    checked=Signal::derive(move || {
                                                        importable && state.selected_attachments.get().contains(&idx)
                                                    })
                                                    aria_label=format!("Include {fname_aria}")
                                                    disabled=Signal::derive(move || !importable || state.mutating.get())
                                                    on_toggle=Callback::new(move |()| {
                                                        state.set_selected_attachments.update(|set| {
                                                            if !set.remove(&idx) {
                                                                set.insert(idx);
                                                            }
                                                        });
                                                    })
                                                />
                                            }
                                            .into_any()
                                        } else {
                                            view! {
                                                <span class="row-cue" aria-hidden="true">
                                                    <Icon name=IconName::Paperclip size=IconSize::Sm />
                                                </span>
                                            }
                                            .into_any()
                                        }}
                                        <div class="row-main">
                                            <span class="row-title feed-attach-name">{fname}</span>
                                            <span class="row-sub">
                                                {move || if !importable {
                                                    "Skipped (unsupported type or exceeds size limit)".to_string()
                                                } else if is_inline {
                                                    if state.selected_attachments.get().contains(&idx) {
                                                        format!("{mime} (inline image)")
                                                    } else {
                                                        "Inline image - skipped by default".to_string()
                                                    }
                                                } else {
                                                    mime.clone()
                                                }}
                                            </span>
                                        </div>
                                    </div>
                                    <span class="feed-attach-size tabular">{sz}</span>
                                </div>
                            }
                        })
                        .collect_view()}
                </div>
            </section>
        })}
    }
}
