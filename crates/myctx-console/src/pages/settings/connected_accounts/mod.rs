mod access;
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
use myctx_console_api::connected_accounts::{
    ConnectedAccountDefaultsView, ConnectedAccountPayload, ConnectedAccountTestResponse,
    ConnectedAccountView, ConnectorKindWire,
};
use myctx_types::{AccountAccess, AgentId, ConnectedAccountUuid, ConnectorSettings, SpaceName};

use crate::api::{ApiClientError, ConsoleApi};
use crate::app::ShellContext;
use crate::pages::access::question::count_open;
use crate::pages::settings::connected_accounts::access::{
    AccountAccessSection, NewAccountAccess, NewForAssistants,
};
use crate::pages::settings::connected_accounts::bitwarden_form::BitwardenConnectedAccountEditor;
use crate::pages::settings::connected_accounts::imap_form::ImapConnectedAccountEditor;
pub use crate::pages::settings::connected_accounts::model::*;
use crate::pages::settings::connected_accounts::paperless_form::PaperlessConnectedAccountEditor;
use crate::routes::{
    ConnectedAccountRouteTarget, FlashMessage, SettingsRoute, is_auth_redirect_error,
};
use crate::systems::{feed_of, imports_by_itself, system};
use crate::ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, EmptyState, GenCounter, Icon, IconName, IconSize,
};

/// What a test found, in words and as a list to choose from.
fn test_result(found: ConnectedAccountTestResponse) -> (String, Vec<String>) {
    let count = |count: u64, one: &str| {
        let more = if count == 1 { "" } else { "s" };
        format!("{count} {one}{more}")
    };
    match found {
        ConnectedAccountTestResponse::Imap(mail) => {
            let folders = count(mail.folders.len() as u64, "folder");
            (format!(" - found {folders}"), mail.folders)
        }
        ConnectedAccountTestResponse::Paperless(server) => {
            let documents = count(server.document_count, "document");
            let tags = count(server.tags.len() as u64, "tag");
            (format!(" - {documents} accessible ({tags})"), server.tags)
        }
    }
}

#[component]
pub fn ConnectedAccountsSettingsView(
    api: ConsoleApi,
    connected_accounts: ReadSignal<Vec<ConnectedAccountView>>,
    set_connected_accounts: WriteSignal<Vec<ConnectedAccountView>>,
    account_work: AccountWork,
    on_pending_count: Callback<usize>,
    defaults: ConnectedAccountDefaultsView,
    target_space: SpaceName,
    pending_draft: ReadSignal<Option<BoundConnectedAccountDraft>>,
    set_pending_draft: WriteSignal<Option<BoundConnectedAccountDraft>>,
    route: Signal<SettingsRoute>,
    on_select_route: Callback<SettingsRoute>,
    on_replace_route: Callback<SettingsRoute>,
    on_open_feed_connected_account: Callback<Option<ConnectedAccountUuid>>,
    on_connected_accounts_synced: Callback<()>,
    on_unsaved: Callback<bool>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let editor_gen = GenCounter::new();
    let api_store = StoredValue::new_local(api);

    let (add_kind, set_add_kind) = signal(Option::<ConnectorKindWire>::None);
    let (focus_secret_target, set_focus_secret_target) =
        signal(Option::<ConnectedAccountUuid>::None);
    let AccountWork {
        busy: busy_by_connected_account,
        next_access,
    } = account_work;
    // The folders or tags that a test found.
    let (discovered, set_discovered) = signal(HashMap::<ConnectedAccountUuid, Vec<String>>::new());
    let (confirm_delete, set_confirm_delete) = signal(Option::<ConnectedAccountView>::None);
    let (saving, set_saving) = signal(false);
    let (editor_error, set_editor_error) = signal(Option::<String>::None);
    let (clear_secret_nonce, set_clear_secret_nonce) = signal(0u64);

    let route_target = Memo::new(move |_| route.get().connected_account);

    // Memoize the active editor view identity so unrelated mutations to other connected accounts (or
    // toggle/sync updates on the active connected account) do NOT unmount/recreate dirty form inputs.
    let active_editor = Memo::new(move |_| match route_target.get() {
        None => ActiveEditorView::List,
        Some(ConnectedAccountRouteTarget::New) => {
            let draft_kind = pending_draft
                .get()
                .filter(|b| b.target == ConnectedAccountRouteTarget::New)
                .map(|b| b.kind);
            match add_kind.get().or(draft_kind) {
                Some(kind) => ActiveEditorView::Add(kind),
                None => ActiveEditorView::Picker,
            }
        }
        Some(ConnectedAccountRouteTarget::Edit(edit_id)) => {
            match connected_accounts.get().iter().find(|s| s.id == edit_id) {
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

    let set_busy = move |id: ConnectedAccountUuid, action: Option<BusyAction>| {
        let _ = busy_by_connected_account.try_update(|map| match action {
            Some(act) => {
                map.insert(id, act);
            }
            None => {
                map.remove(&id);
            }
        });
    };

    let run_test = Callback::new(move |src: ConnectedAccountView| {
        let id = src.id;
        if busy_by_connected_account.get_untracked().contains_key(&id) {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let name = src.name.clone();
        let has_items = feed_of(src.kind()).is_some();
        set_busy(id, Some(BusyAction::Test));
        spawn_local(async move {
            let res = client.test_connected_account(id).await;
            set_busy(id, None);
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(test_res) => {
                    let found = if has_items {
                        let (text, found) = test_result(test_res);
                        let _ = set_discovered.try_update(|m| m.insert(id, found));
                        text
                    } else {
                        String::new()
                    };
                    let _ = on_flash
                        .try_run(FlashMessage::ok(format!("Connected to \"{name}\"{found}.")));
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

    let run_sync = Callback::new(move |src: ConnectedAccountView| {
        let id = src.id;
        if busy_by_connected_account.get_untracked().contains_key(&id) {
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
            let res = client.sync_connected_account(id).await;
            set_busy(id, None);
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(sync_res) => {
                    let updated = sync_res.connected_account;
                    let _ = set_connected_accounts.try_update(|list| {
                        if let Some(slot) = list.iter_mut().find(|s| s.id == updated.id) {
                            *slot = updated;
                        }
                    });
                    let o = sync_res.outcome;
                    if o.imported_documents > 0 {
                        let _ = on_connected_accounts_synced.try_run(());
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
                        o.connected_account_name,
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

    let run_toggle = Callback::new(move |src: ConnectedAccountView| {
        let id = src.id;
        if busy_by_connected_account.get_untracked().contains_key(&id) {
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
            let res = client.toggle_connected_account(id).await;
            set_busy(id, None);
            if !alive_tok.load(Ordering::Acquire) {
                if let Err(err) = res {
                    let _ = on_flash.try_run(FlashMessage::err(format!(
                        "Could not update \"{name}\": {}",
                        err.message
                    )));
                }
                return;
            }
            match res {
                Ok(toggle_res) => {
                    let _ = set_connected_accounts.try_update(|list| {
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

    let execute_delete = move |src: ConnectedAccountView| {
        let id = src.id;
        if busy_by_connected_account.get_untracked().contains_key(&id) {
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
            let res = client.delete_connected_account(id).await;
            set_busy(id, None);
            if !alive_tok.load(Ordering::Acquire) {
                match res {
                    Ok(_) => count_open(&client, on_pending_count).await,
                    Err(err) => {
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Failed to delete \"{name}\": {}",
                            err.message
                        )));
                    }
                }
                return;
            }
            let _ = set_confirm_delete.try_set(None);
            match res {
                Ok(_) => {
                    let _ = set_connected_accounts.try_update(|list| list.retain(|s| s.id != id));
                    let _ = set_discovered.try_update(|m| m.remove(&id));
                    if pending_draft
                        .get_untracked()
                        .is_some_and(|b| b.target == ConnectedAccountRouteTarget::Edit(id))
                    {
                        let _ = set_pending_draft.try_set(None);
                    }
                    if route_target.get_untracked() == Some(ConnectedAccountRouteTarget::Edit(id)) {
                        let _ = on_unsaved.try_run(false);
                        let _ = on_select_route.try_run(SettingsRoute::connected_accounts(None));
                    }
                    let _ = on_flash.try_run(FlashMessage::ok(format!("Deleted \"{name}\".")));
                    count_open(&client, on_pending_count).await;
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

    // What this page has can be old: an assistant got another name or limit since, an answer got lost, or it came while
    // the person looked at another page. So it loads the accounts when it opens and whenever nothing runs any more.
    let idle = Memo::new(move |_| busy_by_connected_account.with(HashMap::is_empty));
    Effect::new(move || {
        if !idle.get() {
            return;
        }
        let (Some(client), Some(alive_tok)) = (api_store.try_get_value(), alive.token()) else {
            return;
        };
        let before = connected_accounts.get_untracked();
        spawn_local(async move {
            let res = client.list_connected_accounts().await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(list) => {
                    let is_busy = |id| {
                        busy_by_connected_account.with_untracked(|busy| busy.contains_key(&id))
                    };
                    let _ = set_connected_accounts.try_update(|now| {
                        *now = reloaded(&before, now, list.connected_accounts, is_busy);
                    });
                }
                Err(err) if is_auth_redirect_error(&err) => on_auth_err(err),
                res => crate::ui::report_browser_error(res, "load the connected accounts"),
            }
        });
    });

    let pick_access = Callback::new(
        move |(src, assistant, access): (
            ConnectedAccountView,
            Option<AgentId>,
            Option<AccountAccess>,
        )| {
            let id = src.id;
            match busy_by_connected_account.with_untracked(|busy| busy.get(&id).copied()) {
                Some(BusyAction::Access) => {
                    let _ =
                        next_access.try_update_value(|next| next.insert(id, (assistant, access)));
                    return;
                }
                Some(_) => return,
                None => {}
            }
            let Some(client) = api_store.try_get_value() else {
                return;
            };
            set_busy(id, Some(BusyAction::Access));
            spawn_local(async move {
                let mut choice = Some((assistant, access));
                let mut failed = None;
                while let Some((assistant, access)) = choice {
                    let call = match (assistant, access) {
                        (Some(assistant), access) => {
                            client.set_assistant_account(id, assistant, access)
                        }
                        (None, Some(access)) => client.set_account_access(id, access),
                        (None, None) => break,
                    };
                    failed = match call.await {
                        Ok(env) => {
                            let _ = set_connected_accounts.try_update(|list| {
                                if let Some(slot) = list.iter_mut().find(|s| s.id == id) {
                                    *slot = env.connected_account;
                                }
                            });
                            None
                        }
                        Err(err) => Some(err),
                    };
                    choice = next_access
                        .try_update_value(|next| next.remove(&id))
                        .flatten();
                }
                set_busy(id, None);
                match failed {
                    None => count_open(&client, on_pending_count).await,
                    Some(err) if is_auth_redirect_error(&err) => on_auth_err(err),
                    Some(err) => {
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Could not change what assistants may do with \"{}\": {}",
                            src.name, err.message
                        )));
                    }
                }
            });
        },
    );

    let explained = Callback::new(move |id: ConnectedAccountUuid| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        spawn_local(async move {
            match client.explain_account_changes(id).await {
                Ok(env) => {
                    let _ = set_connected_accounts.try_update(|list| {
                        if let Some(slot) = list.iter_mut().find(|s| s.id == id) {
                            *slot = env.connected_account;
                        }
                    });
                }
                Err(err) if is_auth_redirect_error(&err) => on_auth_err(err),
                Err(err) => {
                    let _ = on_flash.try_run(FlashMessage::err(format!(
                        "The new actions are still off because the server could not save that you saw this page. {}",
                        err.message
                    )));
                }
            }
        });
    });

    let new_access = RwSignal::new(AccountAccess::Ask);
    let submit_payload = Callback::new(
        move |(edit_id, mut payload): (Option<ConnectedAccountUuid>, ConnectedAccountPayload)| {
            if edit_id.is_none() {
                payload.assistant_access = Some(new_access.get_untracked());
            }
            if saving.get_untracked() {
                return;
            }
            if let Some(id) = edit_id
                && busy_by_connected_account.get_untracked().contains_key(&id)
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
                    Some(id) => client.update_connected_account(id, &payload).await,
                    None => client.create_connected_account(&payload).await,
                };
                if let Some(id) = edit_id {
                    set_busy(id, None);
                }
                if !alive_tok.load(Ordering::Acquire) {
                    if let Err(err) = res {
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Failed to save connected account: {}",
                            err.message
                        )));
                    }
                    return;
                }
                let same_editor = editor_arc.load(Ordering::Acquire) == save_seq;
                if same_editor {
                    let _ = set_saving.try_set(false);
                }
                match res {
                    Ok(env) => {
                        let saved = env.connected_account;
                        if let Some(id) = edit_id {
                            let _ = set_connected_accounts.try_update(|list| {
                                if let Some(slot) = list.iter_mut().find(|s| s.id == id) {
                                    *slot = saved.clone();
                                }
                            });
                            if same_editor {
                                let _ =
                                    set_clear_secret_nonce.try_update(|n| *n = n.saturating_add(1));
                                let _ = set_pending_draft.try_set(None);
                                let _ = on_unsaved.try_run(false);
                                let _ = on_select_route
                                    .try_run(SettingsRoute::connected_accounts(None));
                            }
                            let text = match imports_by_itself(&saved) {
                                None => format!("Saved changes to \"{}\".", saved.name),
                                Some(true) => {
                                    format!("Saved \"{}\" (Auto-import to Documents).", saved.name)
                                }
                                Some(false) => {
                                    format!("Saved \"{}\" (Triage in Feed).", saved.name)
                                }
                            };
                            let _ = on_flash.try_run(FlashMessage::ok(text));
                        } else {
                            let created_id = saved.id;
                            let created_for_test = saved.clone();
                            let _ = set_connected_accounts.try_update(|list| list.push(saved));
                            if same_editor {
                                let _ =
                                    set_clear_secret_nonce.try_update(|n| *n = n.saturating_add(1));
                                let _ = set_pending_draft.try_set(None);
                                let _ = on_unsaved.try_run(false);
                                let _ =
                                    on_replace_route.try_run(SettingsRoute::connected_accounts(
                                        Some(ConnectedAccountRouteTarget::Edit(created_id)),
                                    ));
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
                                "Failed to save connected account: {}",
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
        let _ = on_select_route.try_run(SettingsRoute::connected_accounts(None));
    });

    let request_delete = Callback::new(move |src: ConnectedAccountView| {
        set_confirm_delete.set(Some(src));
    });
    let _ = on_open_feed_connected_account;
    let shell = use_context::<ShellContext>();
    let is_desktop_rail = move || shell.is_none_or(|s| s.is_desktop_rail.get());

    view! {
        <>
            {move || match active_editor.get() {
                ActiveEditorView::List => view! {
                    <section class="section-block" aria-label="Recurring connected accounts">
                        <div class="settings-d2-pane-head connected-accounts-pane-head">
                            <div class="settings-d2-pane-copy">
                                <h1>"Connected accounts"</h1>
                            </div>
                            <div class="section-head-actions">
                                <button
                                    type="button"
                                    class="btn btn-primary btn-sm"
                                    on:click=move |_| {
                                        set_pending_draft.set(None);
                                        set_add_kind.set(None);
                                        let _ = on_select_route.try_run(SettingsRoute::connected_accounts(Some(ConnectedAccountRouteTarget::New)));
                                    }
                                >
                                    <Icon name=IconName::Plus size=IconSize::Sm />
                                    <span>"Add connected account"</span>
                                </button>
                            </div>
                        </div>

                        {move || {
                            let all_connected_accounts = connected_accounts.get();
                            if all_connected_accounts.is_empty() {
                                return view! {
                                    <EmptyState title="No connected accounts yet" />
                                }.into_any();
                            }
                            view! {
                                <div class="flush-list connected-accounts-flush-list" aria-label="Connected accounts">
                                    {all_connected_accounts.into_iter().map(|src| {
                                        let src_id = src.id;
                                        let shown = system(src.kind());
                                        let subtitle = (shown.subtitle)(&src);
                                        let by_itself = imports_by_itself(&src);
                                        let kind_badge = match by_itself {
                                            None => shown.name,
                                            Some(true) => "Auto-import",
                                            Some(false) => "Triage in Feed",
                                        };
                                        let last_err = src.last_error.clone();
                                        let src_for_test = src.clone();
                                        let src_for_sync = src.clone();
                                        let src_for_toggle = src.clone();
                                        let enabled = src.enabled;
                                        let src_name_aria = format!("Configure {}", src.name);
                                        view! {
                                            <div class="flush-row connected-account-row connected-accounts-flush-row">
                                                <button
                                                    type="button"
                                                    class="connected-account-row-trigger"
                                                    on:click=move |_| {
                                                        set_pending_draft.set(None);
                                                        set_focus_secret_target.set(None);
                                                        let _ = on_select_route.try_run(SettingsRoute::connected_accounts(Some(ConnectedAccountRouteTarget::Edit(src_id))));
                                                    }
                                                >
                                                    <span class="connected-account-row-icon" aria-hidden="true">
                                                        <Icon
                                                            name=shown.icon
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

                                                <div class="connected-account-row-end">
                                                    {if last_err.is_some() {
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm btn-danger"
                                                                disabled=move || busy_by_connected_account.get().contains_key(&src_id)
                                                                on:click=move |_| {
                                                                    set_pending_draft.set(None);
                                                                    set_focus_secret_target.set(Some(src_id));
                                                                    let _ = on_select_route.try_run(SettingsRoute::connected_accounts(Some(ConnectedAccountRouteTarget::Edit(src_id))));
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
                                                                disabled=move || busy_by_connected_account.get().contains_key(&src_id)
                                                                on:click=move |_| {
                                                                    let _ = run_toggle.try_run(src_for_toggle.clone());
                                                                }
                                                            >
                                                                {move || if busy_by_connected_account.get().get(&src_id) == Some(&BusyAction::Toggle) {
                                                                    "Resuming..."
                                                                } else {
                                                                    "Resume"
                                                                }}
                                                            </button>
                                                        }.into_any()
                                                    } else if by_itself == Some(true) {
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                disabled=move || busy_by_connected_account.get().contains_key(&src_id)
                                                                on:click=move |_| {
                                                                    let _ = run_sync.try_run(src_for_sync.clone());
                                                                }
                                                            >
                                                                <Icon name=IconName::Sync size=IconSize::Sm />
                                                                <span>{move || if busy_by_connected_account.get().get(&src_id) == Some(&BusyAction::Sync) { "Syncing..." } else { "Sync" }}</span>
                                                            </button>
                                                        }.into_any()
                                                    } else {
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                disabled=move || busy_by_connected_account.get().contains_key(&src_id)
                                                                on:click=move |_| {
                                                                    let _ = run_test.try_run(src_for_test.clone());
                                                                }
                                                            >
                                                                <span>{move || if busy_by_connected_account.get().get(&src_id) == Some(&BusyAction::Test) { "Testing..." } else { "Test" }}</span>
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
                                                            let _ = on_select_route.try_run(SettingsRoute::connected_accounts(Some(ConnectedAccountRouteTarget::Edit(src_id))));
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
                                    <span>"Connected accounts"</span>
                                </button>
                                <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                <span class="topbar-crumb-title">"Add connected account"</span>
                            </div>
                        </Show>
                        <section class="section-block" aria-label="Choose connected account type">
                            <Show when=move || !is_desktop_rail()>
                                <div class="settings-d2-pane-head">
                                    <div class="settings-d2-pane-copy">
                                        <h1>"Add connected account"</h1>
                                    </div>
                                </div>
                            </Show>
                            <div class="flush-list">
                                {ConnectorKindWire::VARIANTS.iter().map(|&kind| {
                                    let shown = system(kind);
                                    view! {
                                        <button
                                            type="button"
                                            class="flush-row connected-account-catalog-row"
                                            on:click=move |_| set_add_kind.set(Some(kind))
                                        >
                                            <span class="connected-account-catalog-left">
                                                <span class="connected-account-row-icon" aria-hidden="true">
                                                    <Icon name=shown.icon size=IconSize::Sm />
                                                </span>
                                                <span class="row-main">
                                                    <span class="row-title">{shown.add_title}</span>
                                                    <span class="row-sub">{shown.add_text}</span>
                                                </span>
                                            </span>
                                            <span class="row-cue" aria-hidden="true">
                                                <Icon name=IconName::Chevron size=IconSize::Sm />
                                            </span>
                                        </button>
                                    }
                                }).collect_view()}
                            </div>
                        </section>
                    </>
                }.into_any(),
                ActiveEditorView::Add(kind) => {
                    let matching_draft = pending_draft
                        .get_untracked()
                        .filter(|b| b.target == ConnectedAccountRouteTarget::New && b.kind == kind)
                        .map(|b| b.draft);
                    let show_draft_banner = Signal::derive(move || {
                        pending_draft
                            .get()
                            .is_some_and(|b| b.target == ConnectedAccountRouteTarget::New && b.kind == kind)
                    });
                    new_access.set(AccountAccess::default_of(kind));
                    match kind {
                        ConnectorKindWire::Paperless => view! {
                            <PaperlessConnectedAccountEditor
                                initial=None
                                live_connected_account=Signal::derive(|| None)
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
                            >
                                <NewAccountAccess kind access=new_access saving on_unsaved />
                            </PaperlessConnectedAccountEditor>
                        }.into_any(),
                        ConnectorKindWire::Bitwarden => api_store.try_get_value().map(|client| view! {
                            <BitwardenConnectedAccountEditor
                                api=client
                                initial=None
                                live_connected_account=Signal::derive(|| None)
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
                            >
                                <NewAccountAccess kind access=new_access saving on_unsaved />
                            </BitwardenConnectedAccountEditor>
                        }).into_any(),
                        ConnectorKindWire::Imap => view! {
                            <ImapConnectedAccountEditor
                                initial=None
                                live_connected_account=Signal::derive(|| None)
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
                            >
                                <NewAccountAccess kind access=new_access saving on_unsaved />
                            </ImapConnectedAccountEditor>
                        }.into_any(),
                    }
                }
                ActiveEditorView::Edit(edit_id, kind) => {
                    let Some(src) = connected_accounts
                        .get_untracked()
                        .into_iter()
                        .find(|s| s.id == edit_id)
                    else {
                        return ().into_any();
                    };
                    let live_connected_account = Signal::derive(move || {
                        connected_accounts.get().into_iter().find(|s| s.id == edit_id)
                    });
                    // It stays until the person leaves the page, also after the server knows.
                    let news = !src.changes_explained;
                    let show_draft_banner = Signal::derive(move || {
                        pending_draft
                            .get()
                            .is_some_and(|b| b.target == ConnectedAccountRouteTarget::Edit(edit_id) && b.kind == kind)
                    });
                    let busy_sig = Signal::derive(move || busy_by_connected_account.get().get(&edit_id).copied());
                    let should_focus_secret = focus_secret_target.get_untracked() == Some(edit_id);
                    let editor = match src.settings.clone() {
                        ConnectorSettings::Paperless(settings) => {
                            let tags_sig = Signal::derive(move || {
                                discovered.with(|found| found.get(&edit_id).cloned())
                            });
                            view! {
                                <PaperlessConnectedAccountEditor
                                    initial=Some((src, settings))
                                    live_connected_account=live_connected_account
                                    draft=None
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
                        ConnectorSettings::Bitwarden(settings) => api_store.try_get_value().map(|client| view! {
                            <BitwardenConnectedAccountEditor
                                api=client
                                initial=Some((src, settings))
                                live_connected_account=live_connected_account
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
                        ConnectorSettings::Imap(settings) => {
                            let folders_sig = Signal::derive(move || {
                                discovered.with(|found| found.get(&edit_id).cloned())
                            });
                            view! {
                                <ImapConnectedAccountEditor
                                    initial=Some((src, settings))
                                    live_connected_account=live_connected_account
                                    draft=None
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
                    };
                    view! {
                        {news.then(|| view! { <NewForAssistants kind on_shown=Callback::new(move |()| explained.run(edit_id)) /> })}
                        {editor}
                        <AccountAccessSection
                            kind
                            account=live_connected_account
                            busy=busy_sig
                            saving
                            on_pick=Callback::new(move |(assistant, access)| {
                                if let Some(src) = live_connected_account.get_untracked() {
                                    let _ = pick_access.try_run((src, assistant, access));
                                }
                            })
                        />
                    }.into_any()
                }
                ActiveEditorView::MissingEdit(_) => view! {
                    <div class="surface-box surface-pad">
                        <h2 class="u-mt-0">"Connected account not found"</h2>
                        <p class="muted">"Deleted or belongs to another account."</p>
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=move |_| {
                                let _ = back_to_list.try_run(());
                            }
                        >
                            "Back to Connected accounts"
                        </button>
                    </div>
                }.into_any(),
            }}

            {move || confirm_delete.get().map(|src| {
                let del_id = src.id;
                let spec = ConfirmDialogSpec {
                    title: format!("Delete \"{}\"?", src.name),
                    body: system(src.kind()).delete_hint.to_string(),
                    confirm_label: "Delete connected account".to_string(),
                    danger: true,
                };
                let busy_sig = Signal::derive(move || busy_by_connected_account.get().contains_key(&del_id));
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
