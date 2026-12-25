use std::collections::HashSet;

use leptos::ev;
use leptos::prelude::*;
use myctx_ui::{
    DropdownAlign, DropdownMenu, DropdownOption, DropdownSize, DropdownVariant, FlashError, Icon,
    IconName, IconSize, QuietCheckbox,
};
use myctx_wire::sources::{
    ImapTlsModeWire, SourceDefaultsView, SourceDraftView, SourcePayload, SourceView, SyncModeWire,
};
use strum::VariantArray;
use uuid::Uuid;
use wasm_bindgen::JsCast;

use super::model::*;
use crate::app::ShellContext;

#[component]
pub(super) fn ImapSourceEditor(
    initial_source: Option<SourceView>,
    live_source: Signal<Option<SourceView>>,
    draft: Option<SourceDraftView>,
    show_draft_banner: Signal<bool>,
    clear_secret_nonce: ReadSignal<u64>,
    focus_secret: bool,
    defaults: SourceDefaultsView,
    target_space: String,
    saving: ReadSignal<bool>,
    server_error: ReadSignal<Option<String>>,
    busy: Signal<Option<BusyAction>>,
    discovered_folders: Signal<Option<Vec<String>>>,
    on_back: Callback<()>,
    on_submit: Callback<(Option<Uuid>, SourcePayload)>,
    on_test: Callback<SourceView>,
    on_sync: Callback<SourceView>,
    on_toggle: Callback<SourceView>,
    on_delete: Callback<SourceView>,
    on_dismiss_draft: Callback<()>,
    on_unsaved: Callback<bool>,
) -> impl IntoView {
    let is_edit = initial_source.is_some();
    let edit_id = initial_source.as_ref().map(|s| s.id);

    let orig_host = initial_source
        .as_ref()
        .map(|s| s.host.clone())
        .unwrap_or_default();
    let orig_port = initial_source.as_ref().map(|s| s.port).unwrap_or(993);
    let orig_tls = initial_source
        .as_ref()
        .map(|s| s.tls_mode)
        .unwrap_or(ImapTlsModeWire::Implicit);

    let mut init_name = initial_source
        .as_ref()
        .map(|s| s.name.clone())
        .unwrap_or_else(|| {
            if draft.is_some() {
                String::new()
            } else {
                ImapPreset::Gmail.suggested_name().to_string()
            }
        });
    let mut init_host = initial_source
        .as_ref()
        .map(|s| s.host.clone())
        .unwrap_or_else(|| {
            if draft.is_some() {
                String::new()
            } else {
                ImapPreset::Gmail.host().to_string()
            }
        });
    let mut init_port = orig_port;
    let mut init_tls = orig_tls;
    let mut init_username = initial_source
        .as_ref()
        .map(|s| s.username.clone())
        .unwrap_or_default();
    let mut init_folders = initial_source
        .as_ref()
        .map(|s| s.folders.join(", "))
        .unwrap_or_else(|| "INBOX".to_string());
    let mut init_tags = initial_source
        .as_ref()
        .map(|s| s.default_tags.join(", "))
        .unwrap_or_else(|| "email".to_string());
    let mut init_rules = initial_source
        .as_ref()
        .map(|s| parse_rules_text_to_rows(&s.sender_rules_text))
        .unwrap_or_default();
    let mut init_only_matching = initial_source
        .as_ref()
        .map(|s| s.only_matching_rules)
        .unwrap_or(false);
    let mut init_save_attachments = initial_source
        .as_ref()
        .map(|s| s.save_attachments)
        .unwrap_or(true);
    let mut init_max_initial = initial_source
        .as_ref()
        .map(|s| s.max_initial_messages)
        .unwrap_or(defaults.max_initial_messages);
    let mut init_poll_interval = initial_source
        .as_ref()
        .map(|s| s.poll_interval_secs)
        .unwrap_or(defaults.poll_interval_secs);
    let mut init_sync_mode = initial_source
        .as_ref()
        .map(|s| s.sync_mode)
        .unwrap_or(SyncModeWire::Manual);
    let mut init_enabled = initial_source.as_ref().map(|s| s.enabled).unwrap_or(true);
    let mut init_name_touched = is_edit;

    if let Some(d) = &draft {
        if let Some(n) = d.name.as_ref().filter(|n| !n.trim().is_empty()) {
            init_name = n.clone();
            init_name_touched = true;
        }
        // Only apply endpoint connection fields from creation drafts (edit setup links cannot
        // modify server endpoints).
        if !is_edit {
            if let Some(h) = &d.host {
                init_host = h.clone();
            }
            if let Some(p) = d.port {
                init_port = p;
            }
            if let Some(t) = d.tls_mode {
                init_tls = t;
            }
        }
        if let Some(u) = &d.username {
            init_username = u.clone();
        }
        if let Some(f) = &d.folders {
            init_folders = f.join(", ");
        }
        if let Some(t) = &d.default_tags {
            init_tags = t.join(", ");
        }
        if let Some(rt) = &d.sender_rules_text {
            init_rules = parse_rules_text_to_rows(rt);
        }
        if let Some(om) = d.only_matching_rules {
            init_only_matching = om;
        }
        if let Some(sa) = d.save_attachments {
            init_save_attachments = sa;
        }
        if let Some(mi) = d.max_initial_messages {
            init_max_initial = mi;
        }
        if let Some(pi) = d.poll_interval_secs {
            init_poll_interval = pi;
        }
        if let Some(sm) = d.sync_mode {
            init_sync_mode = sm;
        }
        if let Some(en) = d.enabled {
            init_enabled = en;
        }
    }

    let init_preset = detect_preset_from_host(&init_host);
    let init_advanced = !init_rules.is_empty()
        || init_only_matching
        || !init_save_attachments
        || init_sync_mode == SyncModeWire::Auto
        || init_max_initial != defaults.max_initial_messages
        || init_poll_interval != defaults.poll_interval_secs;
    let next_rule_seed = init_rules.iter().map(|r| r.id).max().unwrap_or(0) + 1;

    let base_name = init_name.clone();
    let base_host = init_host.clone();
    let base_port_raw = init_port.to_string();
    let base_tls_mode = init_tls;
    let base_username = init_username.clone();
    let base_folders_csv = init_folders.clone();
    let base_default_tags_csv = init_tags.clone();
    let base_rules = init_rules.clone();
    let base_only_matching = init_only_matching;
    let base_save_attachments = init_save_attachments;
    let base_max_initial_raw = init_max_initial.to_string();
    let base_poll_interval_raw = init_poll_interval.to_string();
    let base_sync_mode = init_sync_mode;
    let base_enabled = init_enabled;

    let (preset, set_preset) = signal(init_preset);
    let (manual_preset, set_manual_preset) = signal(false);
    let (name_touched, set_name_touched) = signal(init_name_touched);
    let (name, set_name) = signal(init_name);
    let (host, set_host) = signal(init_host);
    let (port_raw, set_port_raw) = signal(init_port.to_string());
    let (tls_mode, set_tls_mode) = signal(init_tls);
    let (username, set_username) = signal(init_username);
    let (password, set_password) = signal(String::new());
    let (folders_csv, set_folders_csv) = signal(init_folders);
    let (default_tags_csv, set_default_tags_csv) = signal(init_tags);
    let (rules, set_rules) = signal(init_rules);
    let (next_rule_id, set_next_rule_id) = signal(next_rule_seed);
    let (only_matching, set_only_matching) = signal(init_only_matching);
    let (save_attachments, set_save_attachments) = signal(init_save_attachments);
    let (max_initial_raw, set_max_initial_raw) = signal(init_max_initial.to_string());
    let (poll_interval_raw, set_poll_interval_raw) = signal(init_poll_interval.to_string());
    let (sync_mode, set_sync_mode) = signal(init_sync_mode);
    let (enabled, set_enabled) = signal(init_enabled);
    let (advanced_open, set_advanced_open) = signal(init_advanced);
    let (validation_error, set_validation_error) = signal(Option::<String>::None);

    on_cleanup(move || {
        let _ = on_unsaved.try_run(false);
    });

    Effect::new(move || {
        let baseline_enabled = live_source.get().map_or(base_enabled, |s| s.enabled);
        let dirty = name.get() != base_name
            || host.get() != base_host
            || port_raw.get() != base_port_raw
            || tls_mode.get() != base_tls_mode
            || username.get() != base_username
            || !password.get().is_empty()
            || folders_csv.get() != base_folders_csv
            || default_tags_csv.get() != base_default_tags_csv
            || rules.get() != base_rules
            || only_matching.get() != base_only_matching
            || save_attachments.get() != base_save_attachments
            || max_initial_raw.get() != base_max_initial_raw
            || poll_interval_raw.get() != base_poll_interval_raw
            || sync_mode.get() != base_sync_mode
            || enabled.get() != baseline_enabled;
        let _ = on_unsaved.try_run(dirty);
    });

    let orig_host_store = StoredValue::new_local(orig_host);
    let max_initial_bound = defaults.max_initial_messages.max(init_max_initial).max(1);
    let default_max_initial = defaults.max_initial_messages;
    let default_poll_secs = defaults.poll_interval_secs;
    let password_input_ref = NodeRef::<leptos::html::Input>::new();
    let is_busy = move || saving.get() || busy.get().is_some();

    let live_connection_changed = Memo::new(move |_| {
        if !is_edit {
            return false;
        }
        let orig_h = orig_host_store.try_get_value().unwrap_or_default();
        let cur_port = port_raw.get().trim().parse::<u16>().unwrap_or(0);
        host.get().trim() != orig_h || cur_port != orig_port || tls_mode.get() != orig_tls
    });

    Effect::new(move || {
        if focus_secret && let Some(el) = password_input_ref.get() {
            myctx_ui::hooks::try_focus(&el);
        }
    });

    Effect::new(move || {
        if let Some(src) = live_source.get() {
            set_enabled.set(src.enabled);
        }
    });

    let mut last_clear_nonce = clear_secret_nonce.get_untracked();
    Effect::new(move || {
        let next = clear_secret_nonce.get();
        if next != last_clear_nonce {
            last_clear_nonce = next;
            set_password.set(String::new());
        }
    });

    let apply_preset = move |next: ImapPreset, from_user: bool| {
        set_preset.set(next);
        if from_user {
            set_manual_preset.set(true);
        }
        if next != ImapPreset::Custom {
            set_host.set(next.host().to_string());
            set_port_raw.set(next.port().to_string());
            set_tls_mode.set(next.tls_mode());
        } else if !is_edit {
            let cur = host.get_untracked();
            if ImapPreset::VARIANTS
                .iter()
                .filter(|p| **p != ImapPreset::Custom)
                .any(|p| p.host() == cur.trim())
            {
                set_host.set(String::new());
            }
        }
        if !is_edit && !name_touched.get_untracked() {
            set_name.set(suggest_name_from_email(&username.get_untracked(), next));
        }
    };

    let toggle_folder = move |folder: String| {
        let mut current = parse_csv_list(&folders_csv.get_untracked(), false);
        if let Some(pos) = current.iter().position(|f| f == &folder) {
            current.remove(pos);
        } else {
            current.push(folder);
        }
        set_folders_csv.set(current.join(", "));
    };

    let (server_settings_open, set_server_settings_open) =
        signal(init_preset == ImapPreset::Custom);
    let handle_submit = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        set_validation_error.set(None);
        let cur_host = host.get();
        let cur_port = port_raw.get().trim().parse::<u16>().unwrap_or(0);
        let orig_h = orig_host_store.try_get_value().unwrap_or_default();
        let connection_changed = is_edit
            && (cur_host.trim() != orig_h || cur_port != orig_port || tls_mode.get() != orig_tls);

        let input = ImapFormInput {
            is_edit,
            connection_changed,
            preset: preset.get(),
            name: name.get(),
            host: cur_host,
            port_raw: port_raw.get(),
            tls_mode: tls_mode.get(),
            username: username.get(),
            password: password.get(),
            folders_csv: folders_csv.get(),
            default_tags_csv: default_tags_csv.get(),
            rules: rules.get(),
            only_matching_rules: only_matching.get(),
            save_attachments: save_attachments.get(),
            max_initial_raw: max_initial_raw.get(),
            poll_interval_raw: poll_interval_raw.get(),
            sync_mode: sync_mode.get(),
            enabled: enabled.get(),
        };
        match build_imap_payload(&input) {
            Ok(payload) => {
                let _ = on_submit.try_run((edit_id, payload));
            }
            Err(err) => {
                if matches!(
                    err,
                    SourceFormError::MissingHost
                        | SourceFormError::InvalidPort
                        | SourceFormError::MissingPasswordForConnectionChange
                ) {
                    set_server_settings_open.set(true);
                }
                set_validation_error.set(Some(err.to_string()));
            }
        }
    };

    let shell = use_context::<ShellContext>();
    let is_desktop_rail = move || shell.is_none_or(|s| s.is_desktop_rail.get());
    let (subject_visible_ids, set_subject_visible_ids) = signal(
        rules
            .get_untracked()
            .iter()
            .filter(|r| !r.subject.trim().is_empty())
            .map(|r| r.id)
            .collect::<HashSet<u32>>(),
    );
    let server_summary = Memo::new(move |_| {
        let h = host.get();
        let trimmed = h.trim();
        if trimmed.is_empty() {
            "Custom server".to_string()
        } else {
            let p = port_raw.get();
            let tls_suffix = if tls_mode.get() == ImapTlsModeWire::StartTls {
                " \u{00B7} STARTTLS"
            } else {
                ""
            };
            format!("{trimmed} \u{00B7} {p}{tls_suffix}")
        }
    });
    let tls_options = Signal::derive(move || {
        let cur = tls_mode.get();
        vec![
            DropdownOption::new("implicit", "Implicit TLS (993)")
                .hint("Encrypted from connection start (recommended)")
                .checked(cur == ImapTlsModeWire::Implicit),
            DropdownOption::new("starttls", "STARTTLS (143)")
                .hint("Upgrades connection to TLS after greeting")
                .checked(cur == ImapTlsModeWire::StartTls),
        ]
    });
    let sync_mode_options = Signal::derive(move || {
        let cur = sync_mode.get();
        vec![
            DropdownOption::new("manual", "Triage in Feed (recommended)")
                .hint("Browse live emails in Feed and import only what you choose. Nothing is saved automatically.")
                .checked(cur == SyncModeWire::Manual),
            DropdownOption::new("auto", "Auto-import to Documents")
                .hint("Saves every new email in the folders above directly into Documents (skips Feed review).")
                .checked(cur == SyncModeWire::Auto),
        ]
    });
    let target_space_header = target_space.clone();
    let target_space_note = target_space;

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
                        {move || live_source.get().map(|s| s.name).unwrap_or_else(|| "Add email".to_string())}
                    </span>
                </div>
            </Show>

            <div class="editor-view">
                <div class="page-header editor-header">
                    <div>
                        <div class="editor-title-row">
                            <h1>
                                {move || live_source.get().map(|s| s.name).unwrap_or_else(|| "Connect email".to_string())}
                            </h1>
                            <span class="micro-label">"IMAP"</span>
                        </div>
                        {move || match live_source.get() {
                            Some(src) => view! {
                                <p class="page-subtitle">
                                    <code>{src.username}</code>
                                    {format!(" \u{00B7} {}", if src.enabled { "Active" } else { "Paused" })}
                                </p>
                            }.into_any(),
                            None => view! {
                                <p class="page-subtitle">
                                    "Connect a read-only mailbox for on-demand search and selective import into "
                                    <code>{target_space_header.clone()}</code>"."
                                </p>
                            }.into_any(),
                        }}
                    </div>

                    {move || live_source.get().map(|src| {
                        let src_sync = src.clone();
                        let src_test = src.clone();
                        let src_toggle = src.clone();
                        let is_auto = src.sync_mode == SyncModeWire::Auto;
                        let is_enabled = src.enabled;
                        view! {
                            <div class="editor-actions">
                                {is_auto.then(|| view! {
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        disabled=is_busy
                                        on:click=move |_| {
                                            let _ = on_sync.try_run(src_sync.clone());
                                        }
                                    >
                                        <Icon name=IconName::Sync size=IconSize::Sm />
                                        <span>{move || if busy.get() == Some(BusyAction::Sync) { "Syncing..." } else { "Sync now" }}</span>
                                    </button>
                                })}
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    disabled=is_busy
                                    on:click=move |_| {
                                        let _ = on_test.try_run(src_test.clone());
                                    }
                                >
                                    <Icon name=IconName::Test size=IconSize::Sm />
                                    <span>{move || if busy.get() == Some(BusyAction::Test) { "Testing..." } else { "Test connection" }}</span>
                                </button>
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    disabled=is_busy
                                    on:click=move |_| {
                                        let _ = on_toggle.try_run(src_toggle.clone());
                                    }
                                >
                                    <Icon name=if is_enabled { IconName::Pause } else { IconName::Play } size=IconSize::Sm />
                                    <span>
                                        {move || if busy.get() == Some(BusyAction::Toggle) {
                                            "Updating..."
                                        } else if is_enabled {
                                            "Pause"
                                        } else {
                                            "Resume"
                                        }}
                                    </span>
                                </button>
                            </div>
                        }
                    })}
                </div>

                {move || show_draft_banner.get().then(|| view! {
                    <div class="flash" role="status">
                        <span class="flash-content">
                            <span class="flash-icon"><Icon name=IconName::Key size=IconSize::Sm /></span>
                            <span>"Pre-filled by your AI agent - review settings and enter your password to save."</span>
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

                {move || validation_error.get().or_else(|| server_error.get()).map(|err| view! {
                    <FlashError message=err />
                })}

                {move || live_source.get().and_then(|s| s.last_error).map(|e| view! {
                    <FlashError message=format!("Last sync error: {e}") />
                })}

                <form class="surface-box" on:submit=handle_submit novalidate=true>
                    <section class="editor-section">
                        <div class="provider-row" role="group" aria-label="Email provider">
                            {ImapPreset::VARIANTS.iter().copied().map(|p| {
                                view! {
                                    <button
                                        type="button"
                                        class="provider-chip"
                                        class:provider-chip-active=move || preset.get() == p
                                        disabled=is_busy
                                        on:click=move |_| {
                                            apply_preset(p, true);
                                            set_server_settings_open.set(p == ImapPreset::Custom);
                                        }
                                    >
                                        {p.label()}
                                    </button>
                                }
                            }).collect_view()}
                        </div>

                        <div class="form-grid">
                            <div class="field field-full">
                                <label for="src-username">
                                    "Email address "<span class="req">"*"</span>
                                </label>
                                <input
                                    id="src-username"
                                    type="text"
                                    placeholder="you@gmail.com"
                                    autocomplete="username"
                                    disabled=is_busy
                                    prop:value=move || username.get()
                                    on:input=move |ev| {
                                        let val = event_target_value(&ev);
                                        set_username.set(val.clone());
                                        if !is_edit {
                                            if let Some(det) = detect_preset_from_email(&val)
                                                && !manual_preset.get_untracked()
                                            {
                                                apply_preset(det, false);
                                                set_server_settings_open.set(det == ImapPreset::Custom);
                                            } else if !name_touched.get_untracked() {
                                                let suggestion = suggest_name_from_email(&val, preset.get_untracked());
                                                if !suggestion.is_empty() {
                                                    set_name.set(suggestion);
                                                }
                                            }
                                        }
                                    }
                                />
                            </div>

                            <div class="field field-full">
                                <label for="src-password">
                                    "Password / App Password"
                                    {move || (!is_edit || live_connection_changed.get()).then(|| view! {
                                        <span class="req">" *"</span>
                                    })}
                                </label>
                                <input
                                    id="src-password"
                                    node_ref=password_input_ref
                                    type="password"
                                    placeholder=move || if is_edit {
                                        if live_connection_changed.get() {
                                            "Required because server settings changed"
                                        } else {
                                            "Leave blank to keep saved password"
                                        }
                                    } else {
                                        "16-character App Password"
                                    }
                                    autocomplete="current-password"
                                    disabled=is_busy
                                    prop:value=move || password.get()
                                    on:input=move |ev| set_password.set(event_target_value(&ev))
                                />
                                {move || if is_edit && live_connection_changed.get() {
                                    view! {
                                        <span class="hint hint-warn">
                                            "Re-enter password because host, port, or TLS mode changed."
                                        </span>
                                    }.into_any()
                                } else {
                                    view! {
                                        <span class="hint">{preset.get().hint()}</span>
                                    }.into_any()
                                }}
                            </div>

                            <div class="field field-full">
                                <label for="src-name">"Name"</label>
                                <input
                                    id="src-name"
                                    type="text"
                                    placeholder="Personal Gmail"
                                    maxlength="120"
                                    disabled=is_busy
                                    prop:value=move || name.get()
                                    on:input=move |ev| {
                                        set_name_touched.set(true);
                                        set_name.set(event_target_value(&ev));
                                    }
                                />
                            </div>
                        </div>

                        <details
                            class="disclosure"
                            prop:open=move || server_settings_open.get()
                            on:toggle=move |ev| {
                                if let Some(target) = ev.target()
                                    && let Ok(el) = target.dyn_into::<web_sys::HtmlDetailsElement>()
                                {
                                    set_server_settings_open.set(el.open());
                                }
                            }
                        >
                            <summary>
                                <span class="disclosure-chevron">
                                    <Icon name=IconName::Chevron size=IconSize::Sm />
                                </span>
                                <span>{move || format!("Server settings ({})", server_summary.get())}</span>
                            </summary>
                            <div class="disclosure-body">
                                <div class="form-grid">
                                    <div class="field field-full">
                                        <label for="src-host">
                                            "IMAP Host "<span class="req">"*"</span>
                                        </label>
                                        <input
                                            id="src-host"
                                            type="text"
                                            placeholder="imap.example.com"
                                            disabled=is_busy
                                            prop:value=move || host.get()
                                            on:input=move |ev| {
                                                let v = event_target_value(&ev);
                                                set_preset.set(detect_preset_from_host(&v));
                                                set_host.set(v);
                                            }
                                        />
                                    </div>
                                    <div class="field">
                                        <label for="src-port">
                                            "Port "<span class="req">"*"</span>
                                        </label>
                                        <input
                                            id="src-port"
                                            type="number"
                                            min="1"
                                            max="65535"
                                            disabled=is_busy
                                            prop:value=move || port_raw.get()
                                            on:input=move |ev| set_port_raw.set(event_target_value(&ev))
                                        />
                                    </div>
                                    <div class="field">
                                        <label>"TLS Mode"</label>
                                        <DropdownMenu
                                            label=Signal::derive(move || {
                                                if tls_mode.get() == ImapTlsModeWire::StartTls {
                                                    "STARTTLS (143)".to_string()
                                                } else {
                                                    "Implicit TLS (993)".to_string()
                                                }
                                            })
                                            aria_label="TLS Mode".to_string()
                                            sheet_title="TLS Mode".to_string()
                                            variant=DropdownVariant::Select
                                            size=DropdownSize::Md
                                            full_width=true
                                            align=DropdownAlign::Left
                                            options=tls_options
                                            disabled=Signal::derive(is_busy)
                                            on_select=Callback::new(move |v: String| {
                                                if v == "starttls" {
                                                    set_tls_mode.set(ImapTlsModeWire::StartTls);
                                                    if port_raw.get_untracked().trim() == "993" {
                                                        set_port_raw.set("143".to_string());
                                                    }
                                                } else {
                                                    set_tls_mode.set(ImapTlsModeWire::Implicit);
                                                    if port_raw.get_untracked().trim() == "143" {
                                                        set_port_raw.set("993".to_string());
                                                    }
                                                }
                                            })
                                        />
                                    </div>
                                </div>
                            </div>
                        </details>

                        <p class="security-note">
                            <span class="security-note-icon"><Icon name=IconName::Lock size=IconSize::Sm /></span>
                            <span>
                                "Encrypted with AES-256-GCM and never readable by AI agents. Syncs read-only (IMAP "
                                <code>"EXAMINE"</code>") into "<code>{target_space_note}</code>"."
                            </span>
                        </p>
                    </section>

                    <section class="editor-section">
                        <div class="form-grid">
                            <div class="field">
                                <label for="src-folders">"Folders"</label>
                                <input
                                    id="src-folders"
                                    type="text"
                                    placeholder="INBOX, myctx"
                                    disabled=is_busy
                                    prop:value=move || folders_csv.get()
                                    on:input=move |ev| set_folders_csv.set(event_target_value(&ev))
                                />
                                {move || {
                                    let noisy = noisy_selected_folders(&folders_csv.get());
                                    (sync_mode.get() == SyncModeWire::Auto && !noisy.is_empty()).then(|| view! {
                                        <span class="hint hint-warn">
                                            {format!("Auto-import is enabled with noisy folders ({}) - every message in them will be saved directly to Documents.", noisy.join(", "))}
                                        </span>
                                    })
                                }}
                            </div>
                            <div class="field">
                                <label for="src-tags">"Default tags"</label>
                                <input
                                    id="src-tags"
                                    type="text"
                                    placeholder="email, personal"
                                    disabled=is_busy
                                    prop:value=move || default_tags_csv.get()
                                    on:input=move |ev| set_default_tags_csv.set(event_target_value(&ev))
                                />
                            </div>
                        </div>

                        {move || {
                            let Some(folders) = discovered_folders.get() else {
                                return ().into_any();
                            };
                            let selected: HashSet<String> = parse_csv_list(&folders_csv.get(), false).into_iter().collect();
                            view! {
                                <div class="discovered-box">
                                    <span class="hint">
                                        {format!("Discovered folders ({}) - click to toggle:", folders.len())}
                                    </span>
                                    {if folders.is_empty() {
                                        view! { <span class="hint">"No selectable IMAP folders returned."</span> }.into_any()
                                    } else {
                                        view! {
                                            <div class="pill-list">
                                                {folders.into_iter().map(|folder| {
                                                    let active = selected.contains(&folder);
                                                    let f_click = folder.clone();
                                                    view! {
                                                        <button
                                                            type="button"
                                                            class="pill"
                                                            class:pill-selected=active
                                                            disabled=is_busy
                                                            on:click=move |_| toggle_folder(f_click.clone())
                                                        >
                                                            <Icon name=if active { IconName::Check } else { IconName::Plus } size=IconSize::Sm />
                                                            <span>{folder}</span>
                                                        </button>
                                                    }
                                                }).collect_view()}
                                            </div>
                                        }.into_any()
                                    }}
                                </div>
                            }.into_any()
                        }}

                        <div class="rules-section">
                            <div class="rules-head">
                                <div class="rules-head-copy">
                                    <span class="rules-title">"Auto-tagging & filter rules"</span>
                                    <span class="hint">
                                        "Optional - automatically tag or filter emails by sender or subject."
                                    </span>
                                </div>
                                <button
                                    type="button"
                                    class="btn"
                                    disabled=is_busy
                                    on:click=move |_| {
                                        let id = next_rule_id.get_untracked();
                                        set_next_rule_id.set(id.saturating_add(1));
                                        set_rules.update(|list| {
                                            list.push(RuleRow {
                                                id,
                                                from: String::new(),
                                                subject: String::new(),
                                                tags: String::new(),
                                            });
                                        });
                                    }
                                >
                                    <Icon name=IconName::Plus size=IconSize::Sm />
                                    <span>"Add rule"</span>
                                </button>
                            </div>

                            <Show when=move || !rules.with(Vec::is_empty)>
                                <div class="rule-list">
                                    <For
                                        each=move || rules.get()
                                        key=|row| row.id
                                        children=move |row| {
                                            let row_id = row.id;
                                            view! {
                                                <div class="rule-card">
                                                    <div class="rule-primary">
                                                        <div class="field">
                                                            <label for=format!("rule-from-{row_id}")>"When from"</label>
                                                            <input
                                                                id=format!("rule-from-{row_id}")
                                                                type="text"
                                                                placeholder="school-portal.example"
                                                                disabled=is_busy
                                                                prop:value=row.from
                                                                on:input=move |ev| {
                                                                    let v = event_target_value(&ev);
                                                                    set_rules.update(|list| {
                                                                        if let Some(r) = list.iter_mut().find(|r| r.id == row_id) {
                                                                            r.from = v;
                                                                        }
                                                                    });
                                                                }
                                                            />
                                                        </div>
                                                        <div class="field">
                                                            <label for=format!("rule-tags-{row_id}")>"Tag with"</label>
                                                            <input
                                                                id=format!("rule-tags-{row_id}")
                                                                type="text"
                                                                placeholder="school, kids"
                                                                disabled=is_busy
                                                                prop:value=row.tags
                                                                on:input=move |ev| {
                                                                    let v = event_target_value(&ev);
                                                                    set_rules.update(|list| {
                                                                        if let Some(r) = list.iter_mut().find(|r| r.id == row_id) {
                                                                            r.tags = v;
                                                                        }
                                                                    });
                                                                }
                                                            />
                                                        </div>
                                                        <button
                                                            type="button"
                                                            class="icon-btn rule-remove"
                                                            aria-label="Remove rule"
                                                            disabled=is_busy
                                                            on:click=move |_| {
                                                                set_rules.update(|list| list.retain(|r| r.id != row_id));
                                                            }
                                                        >
                                                            <Icon name=IconName::Close size=IconSize::Sm />
                                                        </button>
                                                    </div>

                                                    {move || if subject_visible_ids.with(|s| s.contains(&row_id)) {
                                                        view! {
                                                            <div class="field rule-subject">
                                                                <label for=format!("rule-subject-{row_id}")>"And subject contains (optional)"</label>
                                                                <input
                                                                    id=format!("rule-subject-{row_id}")
                                                                    type="text"
                                                                    placeholder="field trip"
                                                                    disabled=is_busy
                                                                    prop:value=move || {
                                                                        rules
                                                                            .with(|list| list.iter().find(|r| r.id == row_id).map(|r| r.subject.clone()))
                                                                            .unwrap_or_default()
                                                                    }
                                                                    on:input=move |ev| {
                                                                        let v = event_target_value(&ev);
                                                                        set_rules.update(|list| {
                                                                            if let Some(r) = list.iter_mut().find(|r| r.id == row_id) {
                                                                                r.subject = v;
                                                                            }
                                                                        });
                                                                    }
                                                                />
                                                            </div>
                                                        }.into_any()
                                                    } else {
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="inline-link"
                                                                disabled=is_busy
                                                                on:click=move |_| {
                                                                    set_subject_visible_ids.update(|s| {
                                                                        s.insert(row_id);
                                                                    });
                                                                }
                                                            >
                                                                "+ Add subject filter"
                                                            </button>
                                                        }.into_any()
                                                    }}
                                                </div>
                                            }
                                        }
                                    />
                                </div>
                                <label class="check-label">
                                    <QuietCheckbox
                                        checked=only_matching
                                        aria_label="Only import emails matching rules above"
                                        disabled=Signal::derive(is_busy)
                                        on_toggle=Callback::new(move |()| {
                                            set_only_matching.update(|v| *v = !*v);
                                        })
                                    />
                                    <span>"Only import emails matching rules above"</span>
                                </label>
                            </Show>
                        </div>

                        <details
                            class="disclosure"
                            prop:open=move || advanced_open.get()
                            on:toggle=move |ev| {
                                if let Some(target) = ev.target()
                                    && let Ok(el) = target.dyn_into::<web_sys::HtmlDetailsElement>()
                                {
                                    set_advanced_open.set(el.open());
                                }
                            }
                        >
                            <summary>
                                <span class="disclosure-chevron">
                                    <Icon name=IconName::Chevron size=IconSize::Sm />
                                </span>
                                <span>"Import mode & sync options"</span>
                            </summary>
                            <div class="disclosure-body">
                                <div class="field">
                                    <label>"Import mode"</label>
                                    <DropdownMenu
                                        label=Signal::derive(move || {
                                            if sync_mode.get() == SyncModeWire::Auto {
                                                "Auto-import to Documents".to_string()
                                            } else {
                                                "Triage in Feed (recommended)".to_string()
                                            }
                                        })
                                        aria_label="Import mode".to_string()
                                        sheet_title="Import mode".to_string()
                                        variant=DropdownVariant::Select
                                        size=DropdownSize::Md
                                        full_width=true
                                        align=DropdownAlign::Left
                                        options=sync_mode_options
                                        disabled=Signal::derive(is_busy)
                                        on_select=Callback::new(move |v: String| {
                                            if v == "auto" {
                                                set_sync_mode.set(SyncModeWire::Auto);
                                                set_advanced_open.set(true);
                                            } else {
                                                set_sync_mode.set(SyncModeWire::Manual);
                                            }
                                        })
                                    />
                                    {move || {
                                        let noisy = noisy_selected_folders(&folders_csv.get());
                                        if sync_mode.get() == SyncModeWire::Manual {
                                            view! {
                                                <span class="hint">
                                                    "Browse live emails in Feed and import only what you choose. Nothing is saved automatically."
                                                </span>
                                            }.into_any()
                                        } else if !noisy.is_empty() {
                                            view! {
                                                <span class="hint hint-warn">
                                                    {format!("Auto-import is enabled with noisy folders ({}) - every message in them will be saved directly to Documents.", noisy.join(", "))}
                                                </span>
                                            }.into_any()
                                        } else if only_matching.get() {
                                            view! {
                                                <span class="hint">
                                                    {format!("Saves rule-matching emails directly into Documents (skips Feed -> New). Polls every {}s.", poll_interval_raw.get())}
                                                </span>
                                            }.into_any()
                                        } else {
                                            view! {
                                                <span class="hint">
                                                    {format!("Saves every new email in the folders above directly into Documents (skips Feed -> New). Polls every {}s.", poll_interval_raw.get())}
                                                </span>
                                            }.into_any()
                                        }
                                    }}
                                </div>

                                <div class="checks">
                                    <label class="check-label">
                                        <QuietCheckbox
                                            checked=save_attachments
                                            aria_label="Save PDF & image attachments to vault.files"
                                            disabled=Signal::derive(is_busy)
                                            on_toggle=Callback::new(move |()| {
                                                set_save_attachments.update(|v| *v = !*v);
                                            })
                                        />
                                        <span>"Save PDF & image attachments to vault.files"</span>
                                    </label>
                                    <label class="check-label">
                                        <QuietCheckbox
                                            checked=enabled
                                            aria_label="Enabled (allow on-demand AI search & syncing)"
                                            disabled=Signal::derive(is_busy)
                                            on_toggle=Callback::new(move |()| {
                                                set_enabled.update(|v| *v = !*v);
                                            })
                                        />
                                        <span>"Enabled (allow on-demand AI search & syncing)"</span>
                                    </label>
                                </div>

                                <div class="form-grid">
                                    <div class="field">
                                        <label for="src-max-init">"Initial sync limit"</label>
                                        <input
                                            id="src-max-init"
                                            type="number"
                                            min="1"
                                            max=max_initial_bound.to_string()
                                            disabled=is_busy
                                            prop:value=move || max_initial_raw.get()
                                            on:input=move |ev| set_max_initial_raw.set(event_target_value(&ev))
                                        />
                                        <span class="hint">{format!("Max {default_max_initial} messages per folder.")}</span>
                                    </div>
                                    <div class="field">
                                        <label for="src-poll">"Poll interval (seconds)"</label>
                                        <input
                                            id="src-poll"
                                            type="number"
                                            min="60"
                                            max="86400"
                                            disabled=is_busy
                                            prop:value=move || poll_interval_raw.get()
                                            on:input=move |ev| set_poll_interval_raw.set(event_target_value(&ev))
                                        />
                                        <span class="hint">{format!("Default {default_poll_secs}s.")}</span>
                                    </div>
                                </div>
                            </div>
                        </details>
                    </section>

                    <div class="editor-footer">
                        <button
                            type="button"
                            class="btn"
                            disabled=move || saving.get()
                            on:click=move |_| {
                                let _ = on_unsaved.try_run(false);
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
                                "Connect"
                            }}
                        </button>
                    </div>
                </form>

                {move || live_source.get().map(|src| {
                    let src_delete = src;
                    view! {
                        <section class="surface-box danger-card">
                            <div class="danger-zone-copy">
                                <span class="danger-zone-title">"Danger zone"</span>
                                <span class="hint">
                                    "Stop syncing and permanently remove encrypted credentials for this connector."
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
                                <Icon name=IconName::Trash size=IconSize::Sm />
                                <span>"Delete connector"</span>
                            </button>
                        </section>
                    }
                })}
            </div>
        </>
    }
}
