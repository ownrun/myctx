mod actions;
mod bitwarden_form;
mod imap_form;
mod model;
mod paperless_form;
mod password_list;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::plugins::{
    PluginDefaultsView, PluginKindWire, PluginPayload, PluginView, SyncModeWire,
};
use myctx_types::{PluginSettings, PluginUuid, SpaceName};

use self::bitwarden_form::BitwardenPluginEditor;
use self::imap_form::ImapPluginEditor;
pub use self::model::*;
use self::paperless_form::PaperlessPluginEditor;
use crate::api::{ApiClientError, ConsoleApi};
use crate::app::ShellContext;
use crate::routes::{FlashMessage, PluginRouteTarget, SettingsRoute, is_auth_redirect_error};
use crate::ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, EmptyState, GenCounter, Icon, IconName, IconSize,
};

#[component]
pub fn PluginsSettingsView(
    api: ConsoleApi,
    plugins: ReadSignal<Vec<PluginView>>,
    set_plugins: WriteSignal<Vec<PluginView>>,
    defaults: PluginDefaultsView,
    target_space: SpaceName,
    pending_draft: ReadSignal<Option<BoundPluginDraft>>,
    set_pending_draft: WriteSignal<Option<BoundPluginDraft>>,
    route: Signal<SettingsRoute>,
    on_select_route: Callback<SettingsRoute>,
    on_replace_route: Callback<SettingsRoute>,
    on_open_feed_plugin: Callback<Option<PluginUuid>>,
    on_plugins_synced: Callback<()>,
    on_unsaved: Callback<bool>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let editor_gen = GenCounter::new();
    let api_store = StoredValue::new_local(api);

    let (add_kind, set_add_kind) = signal(Option::<PluginKindWire>::None);
    let (focus_secret_target, set_focus_secret_target) = signal(Option::<PluginUuid>::None);
    let (busy_by_plugin, set_busy_by_plugin) = signal(HashMap::<PluginUuid, BusyAction>::new());
    let (discovered_folders, set_discovered_folders) =
        signal(HashMap::<PluginUuid, Vec<String>>::new());
    let (discovered_tags, set_discovered_tags) = signal(HashMap::<PluginUuid, Vec<String>>::new());
    let (confirm_delete, set_confirm_delete) = signal(Option::<PluginView>::None);
    let (saving, set_saving) = signal(false);
    let (editor_error, set_editor_error) = signal(Option::<String>::None);
    let (clear_secret_nonce, set_clear_secret_nonce) = signal(0u64);

    let route_target = Memo::new(move |_| route.get().plugin);

    // Memoize the active editor view identity so unrelated mutations to other plugins (or
    // toggle/sync updates on the active plugin) do NOT unmount/recreate dirty form inputs.
    let active_editor = Memo::new(move |_| match route_target.get() {
        None => ActiveEditorView::List,
        Some(PluginRouteTarget::New) => {
            let draft_kind = pending_draft
                .get()
                .filter(|b| b.target == PluginRouteTarget::New)
                .map(|b| b.kind);
            match add_kind.get().or(draft_kind) {
                Some(kind) => ActiveEditorView::Add(kind),
                None => ActiveEditorView::Picker,
            }
        }
        Some(PluginRouteTarget::Edit(edit_id)) => {
            match plugins.get().iter().find(|s| s.id == edit_id) {
                Some(src) => ActiveEditorView::Edit(edit_id, src.kind()),
                None => ActiveEditorView::MissingEdit(edit_id),
            }
        }
    });

    // Bump editor generation and reset transient editor flags whenever the active editor changes.
    Effect::new(move || {
        let cur = active_editor.get();
        let _ = editor_gen.next_token();
        if !matches!(cur, ActiveEditorView::Picker | ActiveEditorView::Add(_)) {
            set_add_kind.set(None);
        }
        if !matches!(cur, ActiveEditorView::Edit(..)) {
            set_focus_secret_target.set(None);
        }
        if !matches!(cur, ActiveEditorView::Add(_) | ActiveEditorView::Edit(..)) {
            let _ = on_unsaved.try_run(false);
        }
        set_editor_error.set(None);
        set_saving.set(false);
    });

    on_cleanup(move || {
        let _ = on_unsaved.try_run(false);
    });

    let set_busy = move |id: PluginUuid, action: Option<BusyAction>| {
        let _ = set_busy_by_plugin.try_update(|map| match action {
            Some(act) => {
                map.insert(id, act);
            }
            None => {
                map.remove(&id);
            }
        });
    };

    let run_test = Callback::new(move |src: PluginView| {
        let id = src.id;
        if busy_by_plugin.get_untracked().contains_key(&id) {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let name = src.name.clone();
        let (is_paperless, has_items) = (src.is_paperless(), src.has_items());
        set_busy(id, Some(BusyAction::Test));
        spawn_local(async move {
            let res = client.test_plugin(id).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            set_busy(id, None);
            match res {
                Ok(test_res) => {
                    if !has_items {
                        let _ =
                            on_flash.try_run(FlashMessage::ok(format!("Connected to \"{name}\".")));
                    } else if is_paperless {
                        let (count, tags) = match test_res.paperless() {
                            Some(p) => (p.document_count, p.tags.clone()),
                            None => (0, Vec::new()),
                        };
                        let tag_len = tags.len();
                        let _ = set_discovered_tags.try_update(|m| {
                            m.insert(id, tags);
                        });
                        let doc_word = if count == 1 { "document" } else { "documents" };
                        let tag_word = if tag_len == 1 { "tag" } else { "tags" };
                        let _ = on_flash.try_run(FlashMessage::ok(format!(
                            "Connected to \"{name}\" - {count} {doc_word} accessible ({tag_len} {tag_word})."
                        )));
                    } else {
                        let folders = test_res
                            .folders()
                            .map(<[String]>::to_vec)
                            .unwrap_or_default();
                        let folder_len = folders.len();
                        let _ = set_discovered_folders.try_update(|m| {
                            m.insert(id, folders);
                        });
                        let folder_word = if folder_len == 1 { "folder" } else { "folders" };
                        let _ = on_flash.try_run(FlashMessage::ok(format!(
                            "Connected to \"{name}\" - found {folder_len} {folder_word}."
                        )));
                    }
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Connection test failed for \"{name}\": {}",
                            err.message
                        )));
                    }
                }
            }
        });
    });

    let run_sync = Callback::new(move |src: PluginView| {
        let id = src.id;
        if busy_by_plugin.get_untracked().contains_key(&id) {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let name = src.name;
        set_busy(id, Some(BusyAction::Sync));
        spawn_local(async move {
            let res = client.sync_plugin(id).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            set_busy(id, None);
            match res {
                Ok(sync_res) => {
                    let updated = sync_res.plugin;
                    let _ = set_plugins.try_update(|list| {
                        if let Some(slot) = list.iter_mut().find(|s| s.id == updated.id) {
                            *slot = updated;
                        }
                    });
                    let o = sync_res.outcome;
                    if o.imported_documents > 0 {
                        let _ = on_plugins_synced.try_run(());
                    }
                    let mut parts = vec![
                        format!("{} fetched", o.fetched_messages),
                        format!("{} imported", o.imported_documents),
                    ];
                    if o.attached_files > 0 {
                        let w = if o.attached_files == 1 {
                            "attachment"
                        } else {
                            "attachments"
                        };
                        parts.push(format!("{} {w}", o.attached_files));
                    }
                    if o.skipped_filtered > 0 {
                        parts.push(format!("{} filtered", o.skipped_filtered));
                    }
                    if o.skipped_oversized > 0 {
                        parts.push(format!("{} oversized", o.skipped_oversized));
                    }
                    let _ = on_flash.try_run(FlashMessage::ok(format!(
                        "Synced \"{}\": {}.",
                        o.plugin_name,
                        parts.join(", ")
                    )));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Sync failed for \"{name}\": {}",
                            err.message
                        )));
                    }
                }
            }
        });
    });

    let run_toggle = Callback::new(move |src: PluginView| {
        let id = src.id;
        if busy_by_plugin.get_untracked().contains_key(&id) {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let name = src.name;
        set_busy(id, Some(BusyAction::Toggle));
        spawn_local(async move {
            let res = client.toggle_plugin(id).await;
            if !alive_tok.load(Ordering::Acquire) {
                if let Err(err) = res {
                    let _ = on_flash.try_run(FlashMessage::err(format!(
                        "Could not update \"{name}\": {}",
                        err.message
                    )));
                }
                return;
            }
            set_busy(id, None);
            match res {
                Ok(toggle_res) => {
                    let _ = set_plugins.try_update(|list| {
                        if let Some(slot) = list.iter_mut().find(|s| s.id == id) {
                            slot.enabled = toggle_res.enabled;
                        }
                    });
                    let _ = on_flash.try_run(FlashMessage::ok(format!(
                        "\"{name}\" {}.",
                        if toggle_res.enabled {
                            "resumed"
                        } else {
                            "paused"
                        }
                    )));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Could not update \"{name}\": {}",
                            err.message
                        )));
                    }
                }
            }
        });
    });

    let execute_delete = move |src: PluginView| {
        let id = src.id;
        if busy_by_plugin.get_untracked().contains_key(&id) {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let name = src.name;
        set_busy(id, Some(BusyAction::Delete));
        spawn_local(async move {
            let res = client.delete_plugin(id).await;
            if !alive_tok.load(Ordering::Acquire) {
                if let Err(err) = res {
                    let _ = on_flash.try_run(FlashMessage::err(format!(
                        "Failed to delete \"{name}\": {}",
                        err.message
                    )));
                }
                return;
            }
            set_busy(id, None);
            let _ = set_confirm_delete.try_set(None);
            match res {
                Ok(_) => {
                    let _ = set_plugins.try_update(|list| list.retain(|s| s.id != id));
                    let _ = set_discovered_folders.try_update(|m| {
                        m.remove(&id);
                    });
                    let _ = set_discovered_tags.try_update(|m| {
                        m.remove(&id);
                    });
                    if pending_draft
                        .get_untracked()
                        .is_some_and(|b| b.target == PluginRouteTarget::Edit(id))
                    {
                        let _ = set_pending_draft.try_set(None);
                    }
                    if route_target.get_untracked() == Some(PluginRouteTarget::Edit(id)) {
                        let _ = on_unsaved.try_run(false);
                        let _ = on_select_route.try_run(SettingsRoute::plugins(None));
                    }
                    let _ = on_flash.try_run(FlashMessage::ok(format!("Deleted \"{name}\".")));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Failed to delete \"{name}\": {}",
                            err.message
                        )));
                    }
                }
            }
        });
    };

    let submit_payload = Callback::new(
        move |(edit_id, payload): (Option<PluginUuid>, PluginPayload)| {
            if saving.get_untracked() {
                return;
            }
            if let Some(id) = edit_id
                && busy_by_plugin.get_untracked().contains_key(&id)
            {
                return;
            }
            let Some(client) = api_store.try_get_value() else {
                return;
            };
            let Some(alive_tok) = alive.token() else {
                return;
            };
            let Some((save_seq, editor_arc)) = editor_gen.current_token() else {
                return;
            };
            set_editor_error.set(None);
            set_saving.set(true);
            if let Some(id) = edit_id {
                set_busy(id, Some(BusyAction::Save));
            }
            spawn_local(async move {
                let res = match edit_id {
                    Some(id) => client.update_plugin(id, &payload).await,
                    None => client.create_plugin(&payload).await,
                };
                if !alive_tok.load(Ordering::Acquire) {
                    if let Err(err) = res {
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Failed to save plugin: {}",
                            err.message
                        )));
                    }
                    return;
                }
                if let Some(id) = edit_id {
                    set_busy(id, None);
                }
                let same_editor = editor_arc.load(Ordering::Acquire) == save_seq;
                if same_editor {
                    let _ = set_saving.try_set(false);
                }
                match res {
                    Ok(env) => {
                        let saved = env.plugin;
                        if let Some(id) = edit_id {
                            let _ = set_plugins.try_update(|list| {
                                if let Some(slot) = list.iter_mut().find(|s| s.id == id) {
                                    *slot = saved.clone();
                                }
                            });
                            if same_editor {
                                let _ =
                                    set_clear_secret_nonce.try_update(|n| *n = n.saturating_add(1));
                                let _ = set_pending_draft.try_set(None);
                                let _ = on_unsaved.try_run(false);
                                let _ = on_select_route.try_run(SettingsRoute::plugins(None));
                            }
                            if saved.is_paperless() || !saved.has_items() {
                                let _ = on_flash.try_run(FlashMessage::ok(format!(
                                    "Saved changes to \"{}\".",
                                    saved.name
                                )));
                            } else if saved.sync_mode() == SyncModeWire::Auto {
                                let _ = on_flash.try_run(FlashMessage::ok(format!(
                                    "Saved \"{}\" (Auto-import to Documents).",
                                    saved.name
                                )));
                            } else {
                                let _ = on_flash.try_run(FlashMessage::ok(format!(
                                    "Saved \"{}\" (Triage in Feed).",
                                    saved.name
                                )));
                            }
                        } else {
                            let created_id = saved.id;
                            let created_for_test = saved.clone();
                            let _ = set_plugins.try_update(|list| list.push(saved));
                            if same_editor {
                                let _ =
                                    set_clear_secret_nonce.try_update(|n| *n = n.saturating_add(1));
                                let _ = set_pending_draft.try_set(None);
                                let _ = on_unsaved.try_run(false);
                                let _ = on_replace_route.try_run(SettingsRoute::plugins(Some(
                                    PluginRouteTarget::Edit(created_id),
                                )));
                            }
                            let _ = run_test.try_run(created_for_test);
                        }
                    }
                    Err(err) => {
                        if is_auth_redirect_error(&err) {
                            on_auth_err(err);
                        } else if same_editor {
                            let _ = set_editor_error.try_set(Some(err.message));
                        } else {
                            let _ = on_flash.try_run(FlashMessage::err(format!(
                                "Failed to save plugin: {}",
                                err.message
                            )));
                        }
                    }
                }
            });
        },
    );

    let back_to_list = Callback::new(move |()| {
        set_pending_draft.set(None);
        set_add_kind.set(None);
        set_editor_error.set(None);
        let _ = on_select_route.try_run(SettingsRoute::plugins(None));
    });

    let request_delete = Callback::new(move |src: PluginView| {
        set_confirm_delete.set(Some(src));
    });
    let _ = on_open_feed_plugin;
    let shell = use_context::<ShellContext>();
    let is_desktop_rail = move || shell.is_none_or(|s| s.is_desktop_rail.get());

    view! {
        <>
            {move || match active_editor.get() {
                ActiveEditorView::List => view! {
                    <section class="section-block" aria-label="Recurring plugins">
                        <div class="settings-d2-pane-head plugins-pane-head">
                            <div class="settings-d2-pane-copy">
                                <h1>"Plugins"</h1>
                            </div>
                            <div class="section-head-actions">
                                <button
                                    type="button"
                                    class="btn btn-primary btn-sm"
                                    on:click=move |_| {
                                        set_pending_draft.set(None);
                                        set_add_kind.set(None);
                                        let _ = on_select_route.try_run(SettingsRoute::plugins(Some(PluginRouteTarget::New)));
                                    }
                                >
                                    <Icon name=IconName::Plus size=IconSize::Sm />
                                    <span>"Add plugin"</span>
                                </button>
                            </div>
                        </div>

                        {move || {
                            let all_plugins = plugins.get();
                            if all_plugins.is_empty() {
                                return view! {
                                    <EmptyState title="No plugins yet" />
                                }.into_any();
                            }
                            view! {
                                <div class="flush-list plugins-flush-list" aria-label="Connected plugins">
                                    {all_plugins.into_iter().map(|src| {
                                        let src_id = src.id;
                                        let is_paperless = src.is_paperless();
                                        let is_auto = !is_paperless && src.sync_mode() == SyncModeWire::Auto;
                                        let subtitle = format_plugin_subtitle(&src);
                                        let has_items = src.has_items();
                                        let kind_badge = if !has_items {
                                            "Bitwarden"
                                        } else if is_paperless {
                                            "Paperless-ngx"
                                        } else if is_auto {
                                            "Auto-import"
                                        } else {
                                            "Triage in Feed"
                                        };
                                        let last_err = src.last_error.clone();
                                        let src_for_test = src.clone();
                                        let src_for_sync = src.clone();
                                        let src_for_toggle = src.clone();
                                        let enabled = src.enabled;
                                        let src_name_aria = format!("Configure {}", src.name);
                                        view! {
                                            <div class="flush-row plugin-row plugins-flush-row">
                                                <button
                                                    type="button"
                                                    class="plugin-row-trigger"
                                                    on:click=move |_| {
                                                        set_pending_draft.set(None);
                                                        set_focus_secret_target.set(None);
                                                        let _ = on_select_route.try_run(SettingsRoute::plugins(Some(PluginRouteTarget::Edit(src_id))));
                                                    }
                                                >
                                                    <span class="plugin-row-icon" aria-hidden="true">
                                                        <Icon
                                                            name=if !has_items {
                                                                IconName::Key
                                                            } else if is_paperless {
                                                                IconName::FileText
                                                            } else {
                                                                IconName::Mail
                                                            }
                                                            size=IconSize::Sm
                                                        />
                                                    </span>
                                                    {if !enabled {
                                                        view! { <span class="status-dot status-dot-paused" aria-label="Paused"></span> }.into_any()
                                                    } else if last_err.is_some() {
                                                        view! { <span class="status-dot status-dot-err" aria-label="Sync error"></span> }.into_any()
                                                    } else {
                                                        ().into_any()
                                                    }}
                                                    <span class="row-main">
                                                        <span class="row-title-line">
                                                            <span class="row-title">{src.name}</span>
                                                            <span class="micro-label">{kind_badge}</span>
                                                        </span>
                                                        {match last_err.clone() {
                                                            Some(err_msg) => view! {
                                                                <span class="row-sub row-sub-err">{err_msg}</span>
                                                            }.into_any(),
                                                            None => view! {
                                                                <span class="row-sub tabular">{subtitle}</span>
                                                            }.into_any(),
                                                        }}
                                                    </span>
                                                </button>

                                                <div class="plugin-row-end">
                                                    {if last_err.is_some() {
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm btn-danger"
                                                                disabled=move || busy_by_plugin.get().contains_key(&src_id)
                                                                on:click=move |_| {
                                                                    set_pending_draft.set(None);
                                                                    set_focus_secret_target.set(Some(src_id));
                                                                    let _ = on_select_route.try_run(SettingsRoute::plugins(Some(PluginRouteTarget::Edit(src_id))));
                                                                }
                                                            >
                                                                "Fix"
                                                            </button>
                                                        }.into_any()
                                                    } else if !enabled {
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                disabled=move || busy_by_plugin.get().contains_key(&src_id)
                                                                on:click=move |_| {
                                                                    let _ = run_toggle.try_run(src_for_toggle.clone());
                                                                }
                                                            >
                                                                {move || if busy_by_plugin.get().get(&src_id) == Some(&BusyAction::Toggle) {
                                                                    "Resuming..."
                                                                } else {
                                                                    "Resume"
                                                                }}
                                                            </button>
                                                        }.into_any()
                                                    } else if is_auto {
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                disabled=move || busy_by_plugin.get().contains_key(&src_id)
                                                                on:click=move |_| {
                                                                    let _ = run_sync.try_run(src_for_sync.clone());
                                                                }
                                                            >
                                                                <Icon name=IconName::Sync size=IconSize::Sm />
                                                                <span>{move || if busy_by_plugin.get().get(&src_id) == Some(&BusyAction::Sync) { "Syncing..." } else { "Sync" }}</span>
                                                            </button>
                                                        }.into_any()
                                                    } else {
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                disabled=move || busy_by_plugin.get().contains_key(&src_id)
                                                                on:click=move |_| {
                                                                    let _ = run_test.try_run(src_for_test.clone());
                                                                }
                                                            >
                                                                <span>{move || if busy_by_plugin.get().get(&src_id) == Some(&BusyAction::Test) { "Testing..." } else { "Test" }}</span>
                                                            </button>
                                                        }.into_any()
                                                    }}

                                                    <button
                                                        type="button"
                                                        class="icon-btn chevron-btn"
                                                        aria-label=src_name_aria
                                                        on:click=move |_| {
                                                            set_pending_draft.set(None);
                                                            set_focus_secret_target.set(None);
                                                            let _ = on_select_route.try_run(SettingsRoute::plugins(Some(PluginRouteTarget::Edit(src_id))));
                                                        }
                                                    >
                                                        <Icon name=IconName::Chevron size=IconSize::Sm />
                                                    </button>
                                                </div>
                                            </div>
                                        }
                                    }).collect_view()}
                                </div>
                            }.into_any()
                        }}
                    </section>
                }.into_any(),
                ActiveEditorView::Picker => view! {
                    <>
                        <Show when=is_desktop_rail>
                            <div class="settings-d2-editor-crumb">
                                <button
                                    type="button"
                                    class="settings-d2-back-btn"
                                    on:click=move |_| {
                                        let _ = back_to_list.try_run(());
                                    }
                                >
                                    <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                    <span>"Plugins"</span>
                                </button>
                                <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                <span class="topbar-crumb-title">"Add plugin"</span>
                            </div>
                        </Show>
                        <section class="section-block" aria-label="Choose plugin type">
                            <Show when=move || !is_desktop_rail()>
                                <div class="settings-d2-pane-head">
                                    <div class="settings-d2-pane-copy">
                                        <h1>"Add plugin"</h1>
                                    </div>
                                </div>
                            </Show>
                            <div class="flush-list">
                                <button
                                    type="button"
                                    class="flush-row plugin-catalog-row"
                                    on:click=move |_| set_add_kind.set(Some(PluginKindWire::Imap))
                                >
                                    <span class="plugin-catalog-left">
                                        <span class="plugin-row-icon" aria-hidden="true">
                                            <Icon name=IconName::Mail size=IconSize::Sm />
                                        </span>
                                        <span class="row-main">
                                            <span class="row-title">"Email (IMAP)"</span>
                                            <span class="row-sub">"Import messages and attachments"</span>
                                        </span>
                                    </span>
                                    <span class="row-cue" aria-hidden="true">
                                        <Icon name=IconName::Chevron size=IconSize::Sm />
                                    </span>
                                </button>

                                <button
                                    type="button"
                                    class="flush-row plugin-catalog-row"
                                    on:click=move |_| set_add_kind.set(Some(PluginKindWire::Paperless))
                                >
                                    <span class="plugin-catalog-left">
                                        <span class="plugin-row-icon" aria-hidden="true">
                                            <Icon name=IconName::FileText size=IconSize::Sm />
                                        </span>
                                        <span class="row-main">
                                            <span class="row-title">"Paperless-ngx"</span>
                                            <span class="row-sub">"Browse and import Paperless-ngx documents"</span>
                                        </span>
                                    </span>
                                    <span class="row-cue" aria-hidden="true">
                                        <Icon name=IconName::Chevron size=IconSize::Sm />
                                    </span>
                                </button>

                                <button
                                    type="button"
                                    class="flush-row plugin-catalog-row"
                                    on:click=move |_| set_add_kind.set(Some(PluginKindWire::Bitwarden))
                                >
                                    <span class="plugin-catalog-left">
                                        <span class="plugin-row-icon" aria-hidden="true">
                                            <Icon name=IconName::Key size=IconSize::Sm />
                                        </span>
                                        <span class="row-main">
                                            <span class="row-title">"Bitwarden or Vaultwarden"</span>
                                            <span class="row-sub">"List which logins you have, after a click on your phone"</span>
                                        </span>
                                    </span>
                                    <span class="row-cue" aria-hidden="true">
                                        <Icon name=IconName::Chevron size=IconSize::Sm />
                                    </span>
                                </button>
                            </div>
                        </section>
                    </>
                }.into_any(),
                ActiveEditorView::Add(kind) => {
                    let matching_draft = pending_draft
                        .get_untracked()
                        .filter(|b| b.target == PluginRouteTarget::New && b.kind == kind)
                        .map(|b| b.draft);
                    let show_draft_banner = Signal::derive(move || {
                        pending_draft
                            .get()
                            .is_some_and(|b| b.target == PluginRouteTarget::New && b.kind == kind)
                    });
                    match kind {
                        PluginKindWire::Paperless => view! {
                            <PaperlessPluginEditor
                                initial=None
                                live_plugin=Signal::derive(|| None)
                                draft=matching_draft
                                show_draft_banner=show_draft_banner
                                clear_secret_nonce=clear_secret_nonce
                                focus_secret=false
                                saving=saving
                                server_error=editor_error
                                busy=Signal::derive(|| None)
                                discovered_tags=Signal::derive(|| None)
                                on_back=back_to_list
                                on_submit=submit_payload
                                on_test=run_test
                                on_toggle=run_toggle
                                on_delete=request_delete
                                on_dismiss_draft=Callback::new(move |()| set_pending_draft.set(None))
                                on_unsaved=on_unsaved
                            />
                        }.into_any(),
                        PluginKindWire::Bitwarden => api_store.try_get_value().map(|client| view! {
                            <BitwardenPluginEditor
                                api=client
                                initial=None
                                live_plugin=Signal::derive(|| None)
                                clear_secret_nonce=clear_secret_nonce
                                focus_secret=false
                                saving=saving
                                server_error=editor_error
                                busy=Signal::derive(|| None)
                                on_back=back_to_list
                                on_submit=submit_payload
                                on_test=run_test
                                on_toggle=run_toggle
                                on_delete=request_delete
                                on_unsaved=on_unsaved
                                on_auth_err=Callback::new(on_auth_err)
                            />
                        }).into_any(),
                        PluginKindWire::Imap => view! {
                            <ImapPluginEditor
                                initial=None
                                live_plugin=Signal::derive(|| None)
                                draft=matching_draft
                                show_draft_banner=show_draft_banner
                                clear_secret_nonce=clear_secret_nonce
                                focus_secret=false
                                defaults=defaults.clone()
                                target_space=target_space.clone()
                                saving=saving
                                server_error=editor_error
                                busy=Signal::derive(|| None)
                                discovered_folders=Signal::derive(|| None)
                                on_back=back_to_list
                                on_submit=submit_payload
                                on_test=run_test
                                on_sync=run_sync
                                on_toggle=run_toggle
                                on_delete=request_delete
                                on_dismiss_draft=Callback::new(move |()| set_pending_draft.set(None))
                                on_unsaved=on_unsaved
                            />
                        }.into_any(),
                    }
                }
                ActiveEditorView::Edit(edit_id, kind) => {
                    let Some(src) = plugins
                        .get_untracked()
                        .into_iter()
                        .find(|s| s.id == edit_id)
                    else {
                        return ().into_any();
                    };
                    let live_plugin = Signal::derive(move || {
                        plugins.get().into_iter().find(|s| s.id == edit_id)
                    });
                    let matching_draft = pending_draft
                        .get_untracked()
                        .filter(|b| b.target == PluginRouteTarget::Edit(edit_id) && b.kind == kind)
                        .map(|b| b.draft);
                    let show_draft_banner = Signal::derive(move || {
                        pending_draft
                            .get()
                            .is_some_and(|b| b.target == PluginRouteTarget::Edit(edit_id) && b.kind == kind)
                    });
                    let busy_sig = Signal::derive(move || busy_by_plugin.get().get(&edit_id).copied());
                    let should_focus_secret = focus_secret_target.get_untracked() == Some(edit_id);
                    match src.settings.clone() {
                        PluginSettings::Paperless(settings) => {
                            let tags_sig = Signal::derive(move || {
                                discovered_tags.get().get(&edit_id).cloned()
                            });
                            view! {
                                <PaperlessPluginEditor
                                    initial=Some((src, settings))
                                    live_plugin=live_plugin
                                    draft=matching_draft
                                    show_draft_banner=show_draft_banner
                                    clear_secret_nonce=clear_secret_nonce
                                    focus_secret=should_focus_secret
                                    saving=saving
                                    server_error=editor_error
                                    busy=busy_sig
                                    discovered_tags=tags_sig
                                    on_back=back_to_list
                                    on_submit=submit_payload
                                    on_test=run_test
                                    on_toggle=run_toggle
                                    on_delete=request_delete
                                    on_dismiss_draft=Callback::new(move |()| set_pending_draft.set(None))
                                    on_unsaved=on_unsaved
                                />
                            }.into_any()
                        }
                        PluginSettings::Bitwarden(settings) => api_store.try_get_value().map(|client| view! {
                            <BitwardenPluginEditor
                                api=client
                                initial=Some((src, settings))
                                live_plugin=live_plugin
                                clear_secret_nonce=clear_secret_nonce
                                focus_secret=should_focus_secret
                                saving=saving
                                server_error=editor_error
                                busy=busy_sig
                                on_back=back_to_list
                                on_submit=submit_payload
                                on_test=run_test
                                on_toggle=run_toggle
                                on_delete=request_delete
                                on_unsaved=on_unsaved
                                on_auth_err=Callback::new(on_auth_err)
                            />
                        }).into_any(),
                        PluginSettings::Imap(settings) => {
                            let folders_sig = Signal::derive(move || {
                                discovered_folders.get().get(&edit_id).cloned()
                            });
                            view! {
                                <ImapPluginEditor
                                    initial=Some((src, settings))
                                    live_plugin=live_plugin
                                    draft=matching_draft
                                    show_draft_banner=show_draft_banner
                                    clear_secret_nonce=clear_secret_nonce
                                    focus_secret=should_focus_secret
                                    defaults=defaults.clone()
                                    target_space=target_space.clone()
                                    saving=saving
                                    server_error=editor_error
                                    busy=busy_sig
                                    discovered_folders=folders_sig
                                    on_back=back_to_list
                                    on_submit=submit_payload
                                    on_test=run_test
                                    on_sync=run_sync
                                    on_toggle=run_toggle
                                    on_delete=request_delete
                                    on_dismiss_draft=Callback::new(move |()| set_pending_draft.set(None))
                                    on_unsaved=on_unsaved
                                />
                            }.into_any()
                        }
                    }
                }
                ActiveEditorView::MissingEdit(_) => view! {
                    <div class="surface-box surface-pad">
                        <h2 class="u-mt-0">"Plugin not found"</h2>
                        <p class="muted">"Deleted or belongs to another account."</p>
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=move |_| {
                                let _ = back_to_list.try_run(());
                            }
                        >
                            "Back to Plugins"
                        </button>
                    </div>
                }.into_any(),
            }}

            {move || confirm_delete.get().map(|src| {
                let del_id = src.id;
                let spec = ConfirmDialogSpec {
                    title: format!("Delete \"{}\"?", src.name),
                    body: if src.has_items() {
                        "Removes credentials. Imported documents are kept."
                    } else {
                        bitwarden_form::DELETE_HINT
                    }
                    .to_string(),
                    confirm_label: "Delete plugin".to_string(),
                    danger: true,
                };
                let busy_sig = Signal::derive(move || busy_by_plugin.get().contains_key(&del_id));
                view! {
                    <ConfirmModal
                        spec=spec
                        busy=busy_sig
                        on_confirm=Callback::new(move |()| execute_delete(src.clone()))
                        on_cancel=Callback::new(move |()| set_confirm_delete.set(None))
                    />
                }
            })}
        </>
    }
}
