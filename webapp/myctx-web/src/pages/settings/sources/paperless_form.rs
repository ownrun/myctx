use leptos::ev;
use leptos::prelude::*;
use myctx_ui::{Icon, IconName, IconSize};
use myctx_wire::sources::{SourceDraftView, SourcePayload, SourceView};
use uuid::Uuid;

use super::model::*;
use crate::app::ShellContext;

#[component]
pub(super) fn PaperlessSourceEditor(
    initial_source: Option<SourceView>,
    live_source: Signal<Option<SourceView>>,
    draft: Option<SourceDraftView>,
    show_draft_banner: Signal<bool>,
    clear_secret_nonce: ReadSignal<u64>,
    focus_secret: bool,
    saving: ReadSignal<bool>,
    server_error: ReadSignal<Option<String>>,
    busy: Signal<Option<BusyAction>>,
    discovered_tags: Signal<Option<Vec<String>>>,
    on_back: Callback<()>,
    on_submit: Callback<(Option<Uuid>, SourcePayload)>,
    on_test: Callback<SourceView>,
    on_toggle: Callback<SourceView>,
    on_delete: Callback<SourceView>,
    on_dismiss_draft: Callback<()>,
) -> impl IntoView {
    let is_edit = initial_source.is_some();
    let edit_id = initial_source.as_ref().map(|s| s.id);
    let existing_base_url = initial_source.as_ref().and_then(|s| s.base_url.clone());

    let mut init_name = initial_source
        .as_ref()
        .map(|s| s.name.clone())
        .unwrap_or_else(|| "Home Paperless".to_string());
    let mut init_base_url = existing_base_url.clone().unwrap_or_default();
    let mut init_default_tags = initial_source
        .as_ref()
        .map(|s| s.default_tags.join(", "))
        .unwrap_or_else(|| "paperless".to_string());
    let mut init_include_tags = initial_source
        .as_ref()
        .and_then(|s| s.include_tags.as_ref())
        .map(|v| v.join(", "))
        .unwrap_or_default();
    let mut init_save_pdf = initial_source
        .as_ref()
        .and_then(|s| s.save_pdf)
        .unwrap_or(false);
    let mut init_enabled = initial_source.as_ref().map(|s| s.enabled).unwrap_or(true);

    if let Some(d) = &draft {
        if let Some(n) = d.name.as_ref().filter(|n| !n.trim().is_empty()) {
            init_name = n.clone();
        }
        // Only apply endpoint URL from creation drafts (edit setup links cannot change endpoints).
        if !is_edit && let Some(u) = &d.base_url {
            init_base_url = u.clone();
        }
        if let Some(t) = &d.default_tags {
            init_default_tags = t.join(", ");
        }
        if let Some(inc) = &d.include_tags {
            init_include_tags = inc.join(", ");
        }
        if let Some(sp) = d.save_pdf {
            init_save_pdf = sp;
        }
        if let Some(en) = d.enabled {
            init_enabled = en;
        }
    }

    let (name, set_name) = signal(init_name);
    let (base_url, set_base_url) = signal(init_base_url);
    let (api_token, set_api_token) = signal(String::new());
    let (default_tags, set_default_tags) = signal(init_default_tags);
    let (include_tags, set_include_tags) = signal(init_include_tags);
    let (save_pdf, set_save_pdf) = signal(init_save_pdf);
    let (enabled, set_enabled) = signal(init_enabled);
    let (validation_error, set_validation_error) = signal(Option::<String>::None);
    let token_input_ref = NodeRef::<leptos::html::Input>::new();

    Effect::new(move || {
        if focus_secret && let Some(el) = token_input_ref.get() {
            myctx_ui::hooks::try_focus(&el);
        }
    });

    // Sync enabled flag when toggled from action bar without discarding dirty inputs.
    Effect::new(move || {
        if let Some(src) = live_source.get() {
            set_enabled.set(src.enabled);
        }
    });

    // Clear secret input signal after a successful save.
    let mut last_clear_nonce = clear_secret_nonce.get_untracked();
    Effect::new(move || {
        let next = clear_secret_nonce.get();
        if next != last_clear_nonce {
            last_clear_nonce = next;
            set_api_token.set(String::new());
        }
    });

    let toggle_discovered_tag = move |tag: String| {
        let lower = tag.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return;
        }
        let mut current = parse_csv_list(&include_tags.get_untracked(), true);
        if let Some(pos) = current.iter().position(|t| t == &lower) {
            current.remove(pos);
        } else {
            current.push(lower);
        }
        set_include_tags.set(current.join(", "));
    };

    let existing_url_store = StoredValue::new_local(existing_base_url);
    let is_busy = move || saving.get() || busy.get().is_some();

    let handle_submit = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        set_validation_error.set(None);
        let input = PaperlessFormInput {
            is_edit,
            existing_base_url: existing_url_store.try_get_value().flatten(),
            name: name.get(),
            base_url: base_url.get(),
            api_token: api_token.get(),
            default_tags_csv: default_tags.get(),
            include_tags_csv: include_tags.get(),
            save_pdf: save_pdf.get(),
            enabled: enabled.get(),
        };
        match build_paperless_payload(&input) {
            Ok(payload) => {
                let _ = on_submit.try_run((edit_id, payload));
            }
            Err(err) => set_validation_error.set(Some(err.to_string())),
        }
    };

    let shell = use_context::<ShellContext>();
    let is_desktop_rail = move || shell.is_none_or(|s| s.is_desktop_rail.get());

    view! {
        <>
            <Show when=is_desktop_rail>
                <div class="settings-d2-editor-crumb">
                    <button
                        type="button"
                        class="settings-d2-back-btn"
                        disabled=move || saving.get()
                        on:click=move |_| {
                            let _ = on_back.try_run(());
                        }
                    >
                        <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                        <span>"Connectors"</span>
                    </button>
                    <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                    <span class="topbar-crumb-title">
                        {move || live_source.get().map(|s| s.name).unwrap_or_else(|| "Add Paperless-ngx".to_string())}
                    </span>
                </div>
            </Show>

            <div class="paperless-editor">
                <div class="settings-d2-pane-head">
                    <div class="settings-d2-pane-copy">
                        <h1>
                            {move || live_source.get().map(|s| s.name).unwrap_or_else(|| "Add Paperless-ngx".to_string())}
                        </h1>
                        <p class="settings-d2-pane-sub">
                            "Browse OCR documents from your Paperless-ngx instance and import selected documents with zero-copy "
                            <code>"paperless:doc/<id>"</code>" references."
                        </p>
                    </div>
                </div>

                {move || validation_error.get().or_else(|| server_error.get()).map(|err| view! {
                    <div class="flash flash-err paperless-editor-flash" role="alert">
                        <span class="flash-content">
                            <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                            <span>{err}</span>
                        </span>
                    </div>
                })}

                {move || show_draft_banner.get().then(|| view! {
                    <div class="flash paperless-editor-flash" role="status">
                        <span class="flash-content">
                            <span class="flash-icon"><Icon name=IconName::Key size=IconSize::Sm /></span>
                            <span>"Pre-filled by your AI agent - review settings and enter your API token to save."</span>
                        </span>
                        <button
                            type="button"
                            class="flash-dismiss"
                            aria-label="Dismiss notice"
                            on:click=move |_| {
                                let _ = on_dismiss_draft.try_run(());
                            }
                        >
                            <Icon name=IconName::Close size=IconSize::Sm />
                        </button>
                    </div>
                })}

                {move || live_source.get().and_then(|s| s.last_error).map(|e| view! {
                    <div class="flash flash-err paperless-editor-flash" role="alert">
                        <span class="flash-content">
                            <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                            <span>{format!("Last connection error: {e}")}</span>
                        </span>
                    </div>
                })}

                <form class="paperless-form" on:submit=handle_submit>
                    <div class="paperless-field-grid">
                        <div class="field">
                            <label for="pl-name">"Name"</label>
                            <input
                                id="pl-name"
                                type="text"
                                maxlength="80"
                                placeholder="Home Paperless"
                                disabled=is_busy
                                prop:value=move || name.get()
                                on:input=move |ev| set_name.set(event_target_value(&ev))
                            />
                        </div>
                        <div class="field">
                            <label for="pl-url">"Server URL"</label>
                            <input
                                id="pl-url"
                                type="text"
                                maxlength="300"
                                placeholder="https://paperless.example.com"
                                autocomplete="off"
                                disabled=is_busy
                                prop:value=move || base_url.get()
                                on:input=move |ev| set_base_url.set(event_target_value(&ev))
                            />
                        </div>
                    </div>

                    <div class="field">
                        <label for="pl-token">"API Token"</label>
                        <input
                            id="pl-token"
                            node_ref=token_input_ref
                            type="password"
                            maxlength="256"
                            placeholder=if is_edit {
                                "Leave blank to keep existing token"
                            } else {
                                "Paste token from Paperless-ngx My Profile"
                            }
                            autocomplete="off"
                            disabled=is_busy
                            prop:value=move || api_token.get()
                            on:input=move |ev| set_api_token.set(event_target_value(&ev))
                        />
                        <p class="hint">
                            "Encrypted with AES-256-GCM and never readable by AI agents."
                        </p>
                    </div>

                    <div class="paperless-field-grid">
                        <div class="field">
                            <label for="pl-default-tags">"Default tags"</label>
                            <input
                                id="pl-default-tags"
                                type="text"
                                maxlength="200"
                                placeholder="paperless"
                                disabled=is_busy
                                prop:value=move || default_tags.get()
                                on:input=move |ev| set_default_tags.set(event_target_value(&ev))
                            />
                            <p class="hint">"Added to every document imported from this connector."</p>
                        </div>
                        <div class="field">
                            <label for="pl-include-tags">"Include Paperless tags (optional)"</label>
                            <input
                                id="pl-include-tags"
                                type="text"
                                maxlength="200"
                                placeholder="Leave blank to show all documents"
                                disabled=is_busy
                                prop:value=move || include_tags.get()
                                on:input=move |ev| set_include_tags.set(event_target_value(&ev))
                            />
                            <p class="hint">"Only show documents matching at least one tag."</p>
                        </div>
                    </div>

                    {move || {
                        let Some(tags) = discovered_tags.get() else {
                            return ().into_any();
                        };
                        if tags.is_empty() {
                            return ().into_any();
                        }
                        let active = parse_csv_list(&include_tags.get(), true);
                        view! {
                            <div class="paperless-discovered-tags">
                                <span class="hint">"Tap discovered tags to filter:"</span>
                                <div class="tag-pill-row">
                                    {tags.into_iter().take(24).map(|tag| {
                                        let lower = tag.to_ascii_lowercase();
                                        let is_active = active.contains(&lower);
                                        let t_click = tag.clone();
                                        view! {
                                            <button
                                                type="button"
                                                class="filter-chip"
                                                class:filter-chip-active=is_active
                                                on:click=move |_| toggle_discovered_tag(t_click.clone())
                                            >
                                                {format!("#{tag}")}
                                            </button>
                                        }
                                    }).collect_view()}
                                </div>
                            </div>
                        }.into_any()
                    }}

                    <section class="section-block" aria-label="Attachment storage mode">
                        <div class="section-head">
                            <h2>"Attachment storage"</h2>
                        </div>
                        <div class="flush-list" role="radiogroup" aria-label="Default attachment storage">
                            <button
                                type="button"
                                role="radio"
                                aria-checked=move || if !save_pdf.get() { "true" } else { "false" }
                                class="flush-row flush-radio-row"
                                disabled=is_busy
                                on:click=move |_| set_save_pdf.set(false)
                            >
                                <span class="flush-radio-left">
                                    <span class="quiet-radio" class:quiet-radio-checked=move || !save_pdf.get() aria-hidden="true"></span>
                                    <span class="row-main">
                                        <span class="row-title">"Reference only ("<code>"paperless:doc/<id>"</code>")"</span>
                                        <span class="row-sub">
                                            "Keep the PDF in Paperless. Search its text in myctx with file access."
                                        </span>
                                    </span>
                                </span>
                            </button>

                            <button
                                type="button"
                                role="radio"
                                aria-checked=move || if save_pdf.get() { "true" } else { "false" }
                                class="flush-row flush-radio-row"
                                disabled=is_busy
                                on:click=move |_| set_save_pdf.set(true)
                            >
                                <span class="flush-radio-left">
                                    <span class="quiet-radio" class:quiet-radio-checked=move || save_pdf.get() aria-hidden="true"></span>
                                    <span class="row-main">
                                        <span class="row-title">"Also save PDF copy to vault"</span>
                                        <span class="row-sub">
                                            "Downloads and stores an encrypted copy of the PDF (up to 25 MB) inside myctx vault."
                                        </span>
                                    </span>
                                </span>
                            </button>
                        </div>
                    </section>

                    <div class="paperless-form-footer">
                        <button
                            type="button"
                            class="btn"
                            disabled=move || saving.get()
                            on:click=move |_| {
                                let _ = on_back.try_run(());
                            }
                        >
                            "Cancel"
                        </button>
                        <button type="submit" class="btn btn-primary" disabled=is_busy>
                            {move || if saving.get() {
                                "Saving..."
                            } else if is_edit {
                                "Save changes"
                            } else {
                                "Connect Paperless-ngx"
                            }}
                        </button>
                    </div>
                </form>

                {move || live_source.get().map(|src| {
                    let src_test = src.clone();
                    let src_toggle = src.clone();
                    let src_delete = src.clone();
                    let is_enabled = src.enabled;
                    view! {
                        <section class="section-block" aria-label="Connector actions">
                            <div class="section-head">
                                <h2>"Manage connector"</h2>
                            </div>
                            <div class="flush-list">
                                <div class="flush-row">
                                    <div class="row-main">
                                        <span class="row-title">"Test connection"</span>
                                        <span class="row-sub">"Verify API token and discover Paperless-ngx tags."</span>
                                    </div>
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        disabled=is_busy
                                        on:click=move |_| {
                                            let _ = on_test.try_run(src_test.clone());
                                        }
                                    >
                                        {move || if busy.get() == Some(BusyAction::Test) { "Testing..." } else { "Test connection" }}
                                    </button>
                                </div>

                                <div class="flush-row">
                                    <div class="row-main">
                                        <span class="row-title">{if is_enabled { "Pause connector" } else { "Resume connector" }}</span>
                                        <span class="row-sub">
                                            {if is_enabled {
                                                "Hide this connector from Feed without deleting its credentials."
                                            } else {
                                                "Re-enable this connector in Feed."
                                            }}
                                        </span>
                                    </div>
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        disabled=is_busy
                                        on:click=move |_| {
                                            let _ = on_toggle.try_run(src_toggle.clone());
                                        }
                                    >
                                        {move || if busy.get() == Some(BusyAction::Toggle) {
                                            "Updating..."
                                        } else if is_enabled {
                                            "Pause"
                                        } else {
                                            "Resume"
                                        }}
                                    </button>
                                </div>

                                <div class="flush-row">
                                    <div class="row-main">
                                        <span class="row-title">"Delete connector"</span>
                                        <span class="row-sub">
                                            "Removes saved credentials. Already-imported documents stay in your spaces."
                                        </span>
                                    </div>
                                    <button
                                        type="button"
                                        class="btn btn-sm btn-danger"
                                        disabled=is_busy
                                        on:click=move |_| {
                                            let _ = on_delete.try_run(src_delete.clone());
                                        }
                                    >
                                        "Delete"
                                    </button>
                                </div>
                            </div>
                        </section>
                    }
                })}
            </div>
        </>
    }
}
