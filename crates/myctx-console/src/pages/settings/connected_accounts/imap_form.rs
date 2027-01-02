use std::collections::HashSet;

use leptos::ev;
use leptos::prelude::*;
use myctx_console_api::connected_accounts::{
    ConnectedAccountDefaultsView, ConnectedAccountDraftView, ConnectedAccountPayload,
    ConnectedAccountView, ImapTlsModeWire, SyncModeWire,
};
use myctx_types::{ConnectedAccountUuid, ImapFolder, MailSettings, SpaceName};
use strum::VariantArray;
use wasm_bindgen::JsCast;

use crate::app::ShellContext;
use crate::pages::settings::connected_accounts::model::*;
use crate::ui::{
    DropdownAlign, DropdownMenu, DropdownOption, DropdownSize, DropdownVariant, FlashError, Icon,
    IconName, IconSize, QuietCheckbox,
};

fn folder_list(folders: &[ImapFolder]) -> String {
    folders
        .iter()
        .map(ImapFolder::as_str)
        .collect::<Vec<_>>()
        .join("\n")
}

fn toggled_folders(mut current: Vec<ImapFolder>, folder: &ImapFolder) -> String {
    if let Some(pos) = current.iter().position(|f| f == folder) {
        current.remove(pos);
    } else {
        current.push(folder.clone());
    }
    folder_list(&current)
}

fn noisy_selected_folders(folders: &[ImapFolder]) -> Vec<&str> {
    const NOISY: [&str; 4] = ["junk", "spam", "trash", "drafts"];
    folders
        .iter()
        .map(ImapFolder::as_str)
        .filter(|folder| {
            let lower = folder.to_ascii_lowercase();
            NOISY.iter().any(|pat| lower.contains(pat))
        })
        .collect()
}

#[component]
pub(super) fn ImapConnectedAccountEditor(
    initial: Option<(ConnectedAccountView, MailSettings)>,
    live_connected_account: Signal<Option<ConnectedAccountView>>,
    draft: Option<ConnectedAccountDraftView>,
    show_draft_banner: Signal<bool>,
    clear_secret_nonce: ReadSignal<u64>,
    focus_secret: bool,
    defaults: ConnectedAccountDefaultsView,
    target_space: SpaceName,
    saving: ReadSignal<bool>,
    server_error: ReadSignal<Option<String>>,
    busy: Signal<Option<BusyAction>>,
    discovered_folders: Signal<Option<Vec<String>>>,
    on_back: Callback<()>,
    on_submit: Callback<(Option<ConnectedAccountUuid>, ConnectedAccountPayload)>,
    on_test: Callback<ConnectedAccountView>,
    on_sync: Callback<ConnectedAccountView>,
    on_toggle: Callback<ConnectedAccountView>,
    on_delete: Callback<ConnectedAccountView>,
    on_dismiss_draft: Callback<()>,
    on_unsaved: Callback<bool>,
    /// What a new account needs besides the login, above the buttons.
    #[prop(optional)]
    children: Option<Children>,
) -> impl IntoView {
    let is_edit = initial.is_some();
    let edit_id = initial.as_ref().map(|(src, _)| src.id);
    let (init_name, init_name_touched, init_username, init_enabled, mail) = match initial {
        Some((src, mail)) => (src.name, true, src.username, src.enabled, mail),
        // Only a new mailbox takes what an assistant filled in.
        None => {
            let preset = if draft.is_some() {
                ImapPreset::Custom
            } else {
                ImapPreset::Gmail
            };
            let draft = draft.unwrap_or_default();
            let name = draft.name.filter(|name| !name.trim().is_empty());
            let name_touched = name.is_some();
            let mail = MailSettings {
                host: draft.host.unwrap_or_else(|| preset.host().to_string()),
                port: preset.port(),
                tls_mode: preset.tls_mode(),
                folders: ImapFolder::try_new("INBOX").into_iter().collect(),
                default_tags: vec!["email".to_string()],
                sender_rules: Vec::new(),
                only_matching_rules: false,
                save_attachments: true,
                max_initial_messages: defaults.max_initial_messages,
                poll_interval: defaults.poll_interval,
                sync_mode: draft.sync_mode.unwrap_or(SyncModeWire::Manual),
            };
            (
                name.unwrap_or_else(|| preset.suggested_name().to_string()),
                name_touched,
                draft.username.unwrap_or_default(),
                draft.enabled.unwrap_or(true),
                mail,
            )
        }
    };
    let (orig_host, orig_port, orig_tls) = (mail.host.clone(), mail.port, mail.tls_mode);
    let init_host = mail.host;
    let init_port = mail.port;
    let init_tls = mail.tls_mode;
    let init_folders = folder_list(&mail.folders);
    let init_tags = mail.default_tags.join(", ");
    let init_rules = rows_of(&mail.sender_rules);
    let init_only_matching = mail.only_matching_rules;
    let init_save_attachments = mail.save_attachments;
    let init_max_initial = mail.max_initial_messages;
    let init_poll_interval = mail.poll_interval.as_secs();
    let init_sync_mode = mail.sync_mode;

    let init_preset = detect_preset_from_host(&init_host);
    let init_advanced = !init_rules.is_empty()
        || init_only_matching
        || !init_save_attachments
        || init_sync_mode == SyncModeWire::Auto
        || init_max_initial != defaults.max_initial_messages
        || init_poll_interval != defaults.poll_interval.as_secs();
    let next_rule_seed = init_rules.iter().map(|r| r.id).max().unwrap_or(0) + 1;

    let base_name = init_name.clone();
    let base_host = init_host.clone();
    let base_port_raw = init_port.to_string();
    let base_tls_mode = init_tls;
    let base_username = init_username.clone();
    let base_folders_raw = init_folders.clone();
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
    let (folders_raw, set_folders_raw) = signal(init_folders);
    let selected_folders = Memo::new(move |_| parse_folders(&folders_raw.get()));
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
        let baseline_enabled = live_connected_account
            .get()
            .map_or(base_enabled, |s| s.enabled);
        let dirty = name.get() != base_name
            || host.get() != base_host
            || port_raw.get() != base_port_raw
            || tls_mode.get() != base_tls_mode
            || username.get() != base_username
            || !password.get().is_empty()
            || folders_raw.get() != base_folders_raw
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
            crate::ui::try_focus(&el);
        }
    });

    // Only a new value counts. Another change of the account must not undo what the person chose here.
    let saved_enabled =
        Memo::new(move |_| live_connected_account.with(|src| src.as_ref().map(|src| src.enabled)));
    Effect::new(move || {
        if let Some(enabled) = saved_enabled.get() {
            set_enabled.set(enabled);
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

    let toggle_folder = move |folder: &ImapFolder| {
        if let Ok(current) = selected_folders.get_untracked() {
            set_folders_raw.set(toggled_folders(current, folder));
        }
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
            folders_raw: folders_raw.get(),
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
                    ConnectedAccountFormError::MissingHost
                        | ConnectedAccountFormError::InvalidPort
                        | ConnectedAccountFormError::MissingPasswordForConnectionChange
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
            DropdownOption::new(ImapTlsModeWire::Implicit.as_str(), "Implicit TLS (993)")
                .hint("Recommended")
                .checked(cur == ImapTlsModeWire::Implicit),
            DropdownOption::new(ImapTlsModeWire::StartTls.as_str(), "STARTTLS (143)")
                .checked(cur == ImapTlsModeWire::StartTls),
        ]
    });
    let sync_mode_options = Signal::derive(move || {
        let cur = sync_mode.get();
        vec![
            DropdownOption::new(
                SyncModeWire::Manual.as_str(),
                "Triage in Feed (recommended)",
            )
            .hint("Review in Feed before importing.")
            .checked(cur == SyncModeWire::Manual),
            DropdownOption::new(SyncModeWire::Auto.as_str(), "Auto-import to Documents")
                .hint("Save new emails directly to Documents.")
                .checked(cur == SyncModeWire::Auto),
        ]
    });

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
                        <span>"Connected accounts"</span>
                    </button>
                    <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                    <span class="topbar-crumb-title">
                        {move || live_connected_account.get().map(|s| s.name).unwrap_or_else(|| "Add email".to_string())}
                    </span>
                </div>
            </Show>

            <div class="editor-view">
                <Show when=move || is_edit || !is_desktop_rail()>
                    <div class="page-header editor-header">
                        <div>
                            <div class="editor-title-row">
                                <h1>
                                    {move || live_connected_account.get().map(|s| s.name).unwrap_or_else(|| "Connect email".to_string())}
                                </h1>
                                <span class="micro-label">"IMAP"</span>
                            </div>
                            {move || live_connected_account.get().map(|src| view! {
                                <p class="page-subtitle">
                                    <code>{src.username}</code>
                                    {format!(" \u{00B7} {}", if src.enabled { "Active" } else { "Paused" })}
                                </p>
                            })}
                        </div>

                        {move || live_connected_account.get().map(|src| {
                            let src_sync = src.clone();
                            let src_test = src.clone();
                            let src_toggle = src.clone();
                            let is_auto = src.sync_mode() == SyncModeWire::Auto;
                            let is_enabled = src.enabled;
                            view! {
                                <div class="editor-actions">
                                    {(is_auto && is_enabled).then(|| view! {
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
                </Show>

                {move || show_draft_banner.get().then(|| view! {
                    <div class="flash" role="status">
                        <span class="flash-content">
                            <span class="flash-icon"><Icon name=IconName::Key size=IconSize::Sm /></span>
                            <span>"Pre-filled by your assistant. Enter your password to save."</span>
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

                {move || live_connected_account.get().and_then(|s| s.last_error).map(|e| view! {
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
                                                let Ok(mode) = v.parse::<ImapTlsModeWire>() else {
                                                    return;
                                                };
                                                set_tls_mode.set(mode);
                                                match mode {
                                                    ImapTlsModeWire::StartTls => {
                                                        if port_raw.get_untracked().trim() == "993" {
                                                            set_port_raw.set("143".to_string());
                                                        }
                                                    }
                                                    ImapTlsModeWire::Implicit => {
                                                        if port_raw.get_untracked().trim() == "143" {
                                                            set_port_raw.set("993".to_string());
                                                        }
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
                                "Encrypted; hidden from assistants. Read-only sync into "
                                <code>{target_space.into_inner()}</code>"."
                            </span>
                        </p>
                    </section>

                    <section class="editor-section">
                        <div class="form-grid">
                            <div class="field">
                                <label for="src-folders">"Folders (one per line)"</label>
                                <textarea
                                    id="src-folders"
                                    rows="3"
                                    placeholder="INBOX"
                                    disabled=is_busy
                                    prop:value=move || folders_raw.get()
                                    on:input=move |ev| set_folders_raw.set(event_target_value(&ev))
                                ></textarea>
                                {move || {
                                    let selected = selected_folders.get().ok()?;
                                    let noisy = noisy_selected_folders(&selected);
                                    (sync_mode.get() == SyncModeWire::Auto && !noisy.is_empty()).then(|| view! {
                                        <span class="hint hint-warn">
                                            {format!("Auto-import saves every message from {}.", noisy.join(", "))}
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
                            let selected = match selected_folders.get() {
                                Ok(selected) => selected.into_iter().collect::<HashSet<_>>(),
                                Err(err) => return view! {
                                    <span class="hint hint-warn">{err.to_string()}</span>
                                }.into_any(),
                            };
                            view! {
                                <div class="discovered-box">
                                    <span class="hint">
                                        {format!("Folders ({}):", folders.len())}
                                    </span>
                                    {if folders.is_empty() {
                                        view! { <span class="hint">"No selectable IMAP folders returned."</span> }.into_any()
                                    } else {
                                        view! {
                                            <div class="pill-list">
                                                {folders.into_iter().map(|folder| {
                                                    let name = ImapFolder::try_new(folder.as_str());
                                                    let active = name.as_ref().is_ok_and(|name| selected.contains(name));
                                                    view! {
                                                        <button
                                                            type="button"
                                                            class="pill"
                                                            class:pill-selected=active
                                                            disabled=is_busy
                                                            on:click=move |_| {
                                                                match &name {
                                                                    Ok(name) => toggle_folder(name),
                                                                    Err(err) => set_validation_error.set(Some(err.to_string())),
                                                                }
                                                            }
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
                                    <span class="rules-title">"Tag & filter rules"</span>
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
                                        aria_label="Only import matching emails"
                                        disabled=Signal::derive(is_busy)
                                        on_toggle=Callback::new(move |()| {
                                            set_only_matching.update(|v| *v = !*v);
                                        })
                                    />
                                    <span>"Only import matching emails"</span>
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
                                            let Ok(mode) = v.parse::<SyncModeWire>() else {
                                                return;
                                            };
                                            set_sync_mode.set(mode);
                                            if mode == SyncModeWire::Auto {
                                                set_advanced_open.set(true);
                                            }
                                        })
                                    />
                                    {move || {
                                        if sync_mode.get() == SyncModeWire::Manual {
                                            ().into_any()
                                        } else if only_matching.get() {
                                            view! {
                                                <span class="hint">
                                                    {format!("Imports matching emails into your personal space every {}s.", poll_interval_raw.get())}
                                                </span>
                                            }.into_any()
                                        } else {
                                            view! {
                                                <span class="hint">
                                                    {format!("Imports all new emails into your personal space every {}s.", poll_interval_raw.get())}
                                                </span>
                                            }.into_any()
                                        }
                                    }}
                                </div>

                                <div class="checks">
                                    <label class="check-label">
                                        <QuietCheckbox
                                            checked=save_attachments
                                            aria_label="Save PDF & image attachments"
                                            disabled=Signal::derive(is_busy)
                                            on_toggle=Callback::new(move |()| {
                                                set_save_attachments.update(|v| *v = !*v);
                                            })
                                        />
                                        <span>"Save PDF & image attachments"</span>
                                    </label>
                                    <label class="check-label">
                                        <QuietCheckbox
                                            checked=enabled
                                            aria_label="Enabled"
                                            disabled=Signal::derive(is_busy)
                                            on_toggle=Callback::new(move |()| {
                                                set_enabled.update(|v| *v = !*v);
                                            })
                                        />
                                        <span>"Enabled"</span>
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
                                        <span class="hint">{format!("Max {default_max_initial}/folder")}</span>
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
                                    </div>
                                </div>
                            </div>
                        </details>
                    </section>

                    {children.map(|children| children())}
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

                {move || live_connected_account.get().map(|src| {
                    let src_delete = src;
                    view! {
                        <section class="surface-box danger-card">
                            <div class="danger-zone-copy">
                                <span class="danger-zone-title">"Delete connected account"</span>
                                <span class="hint">
                                    "Removes credentials; imported documents stay."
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
                                <span>"Delete connected account"</span>
                            </button>
                        </section>
                    }
                })}
            </div>
        </>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_edit_keeps_folder_order_and_case_except_for_inbox() -> anyhow::Result<()> {
        let selected = parse_folders("inbox\r\n Archive\narchive\n \n INBOX\n Archive")?;
        assert_eq!(folder_list(&selected), "INBOX\nArchive\narchive");
        assert_eq!(parse_folders(&folder_list(&selected))?, selected);
        Ok(())
    }

    #[test]
    fn saving_and_toggling_keep_commas_in_folder_names() -> anyhow::Result<()> {
        let saved = vec![
            ImapFolder::try_new("INBOX")?,
            ImapFolder::try_new("Tax, receipts")?,
        ];
        let edit = parse_folders(&folder_list(&saved))?;
        assert_eq!(edit, saved);

        let folder = ImapFolder::try_new("Home, family")?;
        let added = toggled_folders(edit, &folder);
        assert_eq!(added, "INBOX\nTax, receipts\nHome, family");
        let removed = toggled_folders(parse_folders(&added)?, &folder);
        assert_eq!(parse_folders(&removed)?, saved);
        Ok(())
    }

    #[test]
    fn toggling_a_folder_keeps_its_case_variant() -> anyhow::Result<()> {
        let selected = parse_folders("INBOX\nArchive")?;
        let added = toggled_folders(selected, &ImapFolder::try_new("archive")?);
        assert_eq!(added, "INBOX\nArchive\narchive");
        let removed = toggled_folders(parse_folders(&added)?, &ImapFolder::try_new("Archive")?);
        assert_eq!(removed, "INBOX\narchive");
        Ok(())
    }

    #[test]
    fn warn_about_noisy_folders_in_the_selection() -> anyhow::Result<()> {
        let selected = parse_folders("INBOX\nJunk Mail\nWork\nTrash")?;
        assert_eq!(noisy_selected_folders(&selected), ["Junk Mail", "Trash"]);
        Ok(())
    }
}
