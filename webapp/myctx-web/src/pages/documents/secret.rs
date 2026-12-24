use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, GenCounter, Icon, IconName, IconSize,
    format_relative_past,
};
use myctx_wire::agents::{ApprovalDecision, SecretApprovalView};
use myctx_wire::content::{
    ContentDocumentDetailResponse, PutSecretRequest, SecretRevealRequest, SecretRevealResponse,
    SecretVersionsResponse,
};
use wasm_bindgen_futures::JsFuture;

const MAX_SECRET_FIELDS: usize = 64;
const MAX_KEY_CHARS: usize = 128;
const SECRET_AUTOHIDE_SECS: u32 = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
struct SecretFieldRow {
    id: u64,
    key: String,
    value: String,
}

fn format_secret_val(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn secret_data_to_rows(data: &serde_json::Value, next_id: &mut u64) -> Vec<SecretFieldRow> {
    let mut rows = Vec::new();
    match data {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                *next_id += 1;
                rows.push(SecretFieldRow {
                    id: *next_id,
                    key: k.clone(),
                    value: format_secret_val(v),
                });
            }
        }
        other => {
            *next_id += 1;
            rows.push(SecretFieldRow {
                id: *next_id,
                key: "value".to_string(),
                value: format_secret_val(other),
            });
        }
    }
    if rows.is_empty() {
        *next_id += 1;
        rows.push(SecretFieldRow {
            id: *next_id,
            key: String::new(),
            value: String::new(),
        });
    }
    rows
}

#[derive(Debug, thiserror::Error)]
enum SecretFieldsError {
    #[error("Field key exceeds {MAX_KEY_CHARS} characters.")]
    KeyTooLong,
    #[error("Duplicate field key \"{0}\".")]
    DuplicateKey(String),
    #[error("Add at least one named field before saving.")]
    Empty,
    #[error("A vault secret can contain at most {MAX_SECRET_FIELDS} fields.")]
    TooManyFields,
}

fn validate_secret_rows(rows: &[SecretFieldRow]) -> Result<serde_json::Value, SecretFieldsError> {
    let mut map = serde_json::Map::new();
    for row in rows {
        let k = row.key.trim();
        if k.is_empty() {
            continue;
        }
        if k.chars().count() > MAX_KEY_CHARS {
            return Err(SecretFieldsError::KeyTooLong);
        }
        if map.contains_key(k) {
            return Err(SecretFieldsError::DuplicateKey(k.to_owned()));
        }
        map.insert(k.to_string(), serde_json::Value::String(row.value.clone()));
    }
    if map.is_empty() {
        return Err(SecretFieldsError::Empty);
    }
    if map.len() > MAX_SECRET_FIELDS {
        return Err(SecretFieldsError::TooManyFields);
    }
    Ok(serde_json::Value::Object(map))
}

fn granted_agents_by_field(approvals: &[SecretApprovalView]) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in approvals {
        if row.file_id.is_some() {
            continue;
        }
        if !matches!(
            row.decision,
            ApprovalDecision::Always | ApprovalDecision::Once
        ) {
            continue;
        }
        let field_key = row
            .key
            .strip_prefix("secret.")
            .unwrap_or(&row.key)
            .to_string();
        let name = row
            .custom_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| row.default_name.as_deref().filter(|s| !s.trim().is_empty()))
            .or_else(|| {
                row.reported_name
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or(&row.client_id)
            .to_string();
        let list = map.entry(field_key).or_default();
        if !list.contains(&name) {
            list.push(name);
        }
    }
    map
}

#[component]
pub fn SecretPanel(
    api: ConsoleApi,
    doc: Signal<ContentDocumentDetailResponse>,
    highlight_secret_key: Signal<Option<String>>,
    on_dirty_change: Callback<bool>,
    on_reload_doc: Callback<()>,
    on_flash: Callback<String>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let reveal_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let next_row_id = StoredValue::new(1u64);
    let tick_timer = StoredValue::new_local(Option::<IntervalHandle>::None);
    let copy_timer = StoredValue::new_local(Option::<TimeoutHandle>::None);

    let (revealed, set_revealed) = signal(Option::<SecretRevealResponse>::None);
    let (countdown_secs, set_countdown_secs) = signal(0u32);
    let (unmasked_keys, set_unmasked_keys) = signal(BTreeSet::<String>::new());
    let (copied_key, set_copied_key) = signal(Option::<String>::None);

    let (versions, set_versions) =
        signal(Option::<Result<SecretVersionsResponse, ApiClientError>>::None);
    let (approvals, set_approvals) = signal(Vec::<SecretApprovalView>::new());

    let (editing, set_editing) = signal(false);
    let (edit_rows, set_edit_rows) = signal(Vec::<SecretFieldRow>::new());
    let (reason, set_reason) = signal(String::new());
    let (save_error, set_save_error) = signal(Option::<String>::None);
    let (busy, set_busy) = signal(false);
    let (confirm_restore_ver, set_confirm_restore_ver) = signal(Option::<i32>::None);

    let clear_revealed = move || {
        tick_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
        });
        let _ = set_revealed.try_set(None);
        let _ = set_countdown_secs.try_set(0);
        let _ = set_unmasked_keys.try_set(BTreeSet::new());
    };

    let start_autohide_countdown = move || {
        let _ = set_countdown_secs.try_set(SECRET_AUTOHIDE_SECS);
        tick_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
            if let Ok(h) = set_interval_with_handle(
                move || {
                    let mut expired = false;
                    let _ = set_countdown_secs.try_update(|s| {
                        if *s <= 1 {
                            *s = 0;
                            expired = true;
                        } else {
                            *s -= 1;
                        }
                    });
                    if expired {
                        clear_revealed();
                    }
                },
                Duration::from_secs(1),
            ) {
                *slot = Some(h);
            }
        });
    };

    let is_dirty = Memo::new(move |_| {
        if !editing.get() {
            return false;
        }
        let has_content = edit_rows
            .get()
            .iter()
            .any(|r| !r.key.trim().is_empty() || !r.value.is_empty());
        has_content || !reason.get().trim().is_empty()
    });

    Effect::new(move || {
        let _ = on_dirty_change.try_run(is_dirty.get());
    });
    on_cleanup(move || {
        clear_revealed();
        copy_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
        });
        let _ = on_dirty_change.try_run(false);
    });

    let load_versions = move || {
        let d = doc.get_untracked();
        if !d.has_secret {
            set_versions.set(None);
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_versions.set(None);
        spawn_local(async move {
            let res = client.document_secret_versions(d.id).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = set_versions.try_set(Some(Ok(resp)));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = set_versions.try_set(Some(Err(err)));
                    }
                }
            }
        });
    };

    // Auto-load secret version history and agent secret approvals whenever document changes.
    Effect::new(move || {
        let d = doc.get();
        if d.has_secret {
            load_versions();
            if d.can_manage_secret
                && let Some(client) = api_store.try_get_value()
                && let Some(alive_tok) = alive.token()
            {
                spawn_local(async move {
                    match client.secret_approvals(Some(d.id)).await {
                        Ok(list) if alive_tok.load(Ordering::Acquire) => {
                            let _ = set_approvals.try_set(list);
                        }
                        res => myctx_ui::report_browser_error(res, "load secret approvals"),
                    }
                });
            }
        } else {
            set_versions.set(None);
            set_approvals.set(Vec::new());
        }
    });

    let do_reveal = move |version: Option<i32>, open_editor_after: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = reveal_gen.next_token() else {
            return;
        };
        let doc_id = doc.get_untracked().id;
        set_busy.set(true);
        spawn_local(async move {
            let res = client
                .reveal_document_secret(
                    doc_id,
                    &SecretRevealRequest {
                        version,
                        reason: Some("Console secret reveal".to_string()),
                    },
                )
                .await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            let _ = set_busy.try_set(false);
            match res {
                Ok(resp) => {
                    if open_editor_after {
                        let mut id_counter = next_row_id.get_value();
                        let rows = secret_data_to_rows(&resp.data, &mut id_counter);
                        next_row_id.set_value(id_counter);
                        let _ = set_edit_rows.try_set(rows);
                        let _ = set_reason.try_set(String::new());
                        let _ = set_save_error.try_set(None);
                        let _ = set_editing.try_set(true);
                    }
                    let _ = set_revealed.try_set(Some(resp));
                    let _ = set_unmasked_keys.try_set(BTreeSet::new());
                    start_autohide_countdown();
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
    };

    let open_new_or_edit = move |_| {
        let d = doc.get_untracked();
        if !d.can_manage_secret {
            return;
        }
        if !d.has_secret {
            let id = next_row_id.get_value() + 1;
            next_row_id.set_value(id);
            set_edit_rows.set(vec![SecretFieldRow {
                id,
                key: String::new(),
                value: String::new(),
            }]);
            set_reason.set(String::new());
            set_save_error.set(None);
            set_editing.set(true);
            return;
        }
        if let Some(sec) = revealed.get_untracked()
            && !sec.is_historical
        {
            let mut id_counter = next_row_id.get_value();
            let rows = secret_data_to_rows(&sec.data, &mut id_counter);
            next_row_id.set_value(id_counter);
            set_edit_rows.set(rows);
            set_reason.set(String::new());
            set_save_error.set(None);
            set_editing.set(true);
        } else {
            do_reveal(None, true);
        }
    };

    let discard_secret_draft = move |_| {
        set_editing.set(false);
        set_edit_rows.set(Vec::new());
        set_reason.set(String::new());
        set_save_error.set(None);
    };

    let save_secret = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        set_save_error.set(None);
        let data = match validate_secret_rows(&edit_rows.get_untracked()) {
            Ok(v) => v,
            Err(err) => {
                set_save_error.set(Some(err.to_string()));
                return;
            }
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let d = doc.get_untracked();
        let latest_ver = versions
            .get_untracked()
            .and_then(Result::ok)
            .and_then(|v| v.latest_version)
            .or(d.secret_version)
            .unwrap_or(0);
        let r = reason.get_untracked();
        let req = PutSecretRequest {
            data,
            expected_version: Some(latest_ver),
            reason: (!r.trim().is_empty()).then(|| r.trim().to_string()),
        };
        set_busy.set(true);
        spawn_local(async move {
            let res = client.put_document_secret(d.id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = set_busy.try_set(false);
            match res {
                Ok(resp) => {
                    reveal_gen.bump();
                    clear_revealed();
                    let _ = set_editing.try_set(false);
                    let _ = set_edit_rows.try_set(Vec::new());
                    let _ = set_reason.try_set(String::new());
                    let _ = set_save_error.try_set(None);
                    let _ = on_flash.try_run(format!("Saved vault secret (v{}).", resp.version));
                    let _ = on_reload_doc.try_run(());
                    load_versions();
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        if err.is_version_conflict() {
                            load_versions();
                        }
                        let _ = set_save_error.try_set(Some(err.message));
                    }
                }
            }
        });
    };

    let execute_restore_version = Callback::new(move |()| {
        let Some(ver) = confirm_restore_ver.get_untracked() else {
            return;
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let d = doc.get_untracked();
        let latest_ver = versions
            .get_untracked()
            .and_then(Result::ok)
            .and_then(|v| v.latest_version)
            .or(d.secret_version)
            .unwrap_or(0);
        set_busy.set(true);
        spawn_local(async move {
            let target_data = if let Some(sec) = revealed.get_untracked()
                && sec.version == ver
            {
                Ok(sec.data)
            } else {
                client
                    .reveal_document_secret(
                        d.id,
                        &SecretRevealRequest {
                            version: Some(ver),
                            reason: Some(format!("Console restore preview from v{ver}")),
                        },
                    )
                    .await
                    .map(|r| r.data)
            };
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let data = match target_data {
                Ok(val) => val,
                Err(err) => {
                    let _ = set_busy.try_set(false);
                    let _ = set_confirm_restore_ver.try_set(None);
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                    return;
                }
            };
            let req = PutSecretRequest {
                data,
                expected_version: Some(latest_ver),
                reason: Some(format!("Restored secret from v{ver}")),
            };
            let res = client.put_document_secret(d.id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                myctx_ui::report_browser_error(res, "restore document secret");
                return;
            }
            let _ = set_busy.try_set(false);
            let _ = set_confirm_restore_ver.try_set(None);
            match res {
                Ok(resp) => {
                    reveal_gen.bump();
                    clear_revealed();
                    let _ = on_flash.try_run(format!(
                        "Restored vault secret from v{ver} as v{}.",
                        resp.version
                    ));
                    let _ = on_reload_doc.try_run(());
                    load_versions();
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

    let restore_modal_spec = Signal::derive(move || {
        confirm_restore_ver.get().map(|ver| ConfirmDialogSpec {
            title: format!("Restore secret from v{ver}?"),
            body: format!(
                "This copies v{ver} into a new secret version and preserves history. Agents will need fresh approval for fields that change."
            ),
            confirm_label: format!("Restore v{ver}"),
            danger: false,
        })
    });

    let shared_agents_map = Memo::new(move |_| granted_agents_by_field(&approvals.get()));

    view! {
        <div class="panel-box">
            <div class="sheet-header u-mb-10">
                <h3 class="u-m-0">"Vault Secret"</h3>
                <div class="pill-group">
                    <Show when=move || doc.get().has_secret && doc.get().can_reveal_secret>
                        <button
                            type="button"
                            class="btn btn-sm"
                            disabled=move || busy.get()
                            on:click=move |_| do_reveal(None, false)
                        >
                            <Icon name=IconName::Eye size=IconSize::Sm />
                            <span>"Reveal secret"</span>
                        </button>
                    </Show>
                    <Show when=move || doc.get().can_manage_secret && !editing.get()>
                        <button
                            type="button"
                            class="btn btn-primary btn-sm"
                            disabled=move || busy.get()
                            on:click=open_new_or_edit
                        >
                            <Icon name=if doc.get().has_secret { IconName::Edit } else { IconName::Plus } size=IconSize::Sm />
                            <span>{move || if doc.get().has_secret { "Edit secret" } else { "Add secret" }}</span>
                        </button>
                    </Show>
                </div>
            </div>

            {move || highlight_secret_key.get().map(|key| view! {
                <div class="banner banner-warn u-mb-10" role="status">
                    <span>
                        "Matched secret field: "
                        <code class="mono">{key}</code>
                        " (use Reveal secret above to inspect encrypted values)."
                    </span>
                </div>
            })}

            <p class="muted u-mt-0">
                {move || {
                    let d = doc.get();
                    if d.has_secret {
                        format!(
                            "Encrypted vault secret stored (v{}). Revealing is explicitly audited and auto-hides after {SECRET_AUTOHIDE_SECS}s.",
                            d.secret_version.unwrap_or(1)
                        )
                    } else {
                        "No vault secret attached to this document yet.".to_string()
                    }
                }}
            </p>

            {move || revealed.get().map(|sec| {
                let mut id_counter = 0u64;
                let fields = secret_data_to_rows(&sec.data, &mut id_counter);
                let matched_hl = highlight_secret_key.get();
                let agents_map = shared_agents_map.get();
                let when_rel = format_relative_past(Some(&sec.updated_at), &sec.updated_at);
                view! {
                    <div class="subpanel u-mb-14">
                        <div class="sheet-header u-mb-10">
                            <div class="pill-group">
                                <span class="badge badge-warn">
                                    {format!("Secret v{} ({when_rel} by {})", sec.version, sec.updated_by)}
                                </span>
                                <span class="badge tabular">
                                    {move || format!("Hides in {}s", countdown_secs.get())}
                                </span>
                            </div>
                            <button
                                type="button"
                                class="btn btn-sm"
                                on:click=move |_| {
                                    reveal_gen.bump();
                                    clear_revealed();
                                }
                            >
                                <Icon name=IconName::EyeOff size=IconSize::Sm />
                                <span>"Hide"</span>
                            </button>
                        </div>

                        <div class="inline-secret-fields">
                            {fields.into_iter().map(|row| {
                                let k = row.key;
                                let v = row.value;
                                let is_hl = matched_hl.as_deref() == Some(k.as_str());
                                let granted_to = agents_map.get(&k).cloned().unwrap_or_default();
                                let k_toggle = k.clone();
                                let k_check = k.clone();
                                let k_btn = k.clone();
                                let k_copy = k.clone();
                                let k_copied_lbl = k.clone();
                                let v_copy = v.clone();
                                let v_show = v;
                                view! {
                                    <div class="inline-secret-row" class:row-highlight=is_hl>
                                        <div>
                                            <code class="inline-secret-key">{k}</code>
                                            {(!granted_to.is_empty()).then(|| view! {
                                                <div class="u-mt-2">
                                                    {granted_to.into_iter().map(|ag| view! {
                                                        <span class="badge u-mr-4" title="Approved agent access">{ag}</span>
                                                    }).collect_view()}
                                                </div>
                                            })}
                                        </div>
                                        <code class="inline-secret-val">
                                            {move || if unmasked_keys.get().contains(&k_check) {
                                                v_show.clone()
                                            } else {
                                                "********".to_string()
                                            }}
                                        </code>
                                        <div class="pill-group">
                                            <button
                                                type="button"
                                                class="btn btn-ghost btn-sm"
                                                on:click=move |_| {
                                                    set_unmasked_keys.update(|set| {
                                                        if !set.remove(&k_toggle) {
                                                            set.insert(k_toggle.clone());
                                                        }
                                                    });
                                                }
                                            >
                                                {move || if unmasked_keys.get().contains(&k_btn) { "Mask" } else { "Show" }}
                                            </button>
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                on:click=move |_| {
                                                    let Some(alive_tok) = alive.token() else {
                                                        return;
                                                    };
                                                    if let Some(w) = web_sys::window() {
                                                        let p = w.navigator().clipboard().write_text(&v_copy);
                                                        let key_mark = k_copy.clone();
                                                        spawn_local(async move {
                                                            let res = JsFuture::from(p).await;
                                                            if !alive_tok.load(Ordering::Acquire) {
                                                                return;
                                                            }
                                                            match res {
                                                                Ok(_) => {
                                                                    let _ = set_copied_key.try_set(Some(key_mark));
                                                                    copy_timer.update_value(|slot| {
                                                                        if let Some(h) = slot.take() {
                                                                            h.clear();
                                                                        }
                                                                        if let Ok(h) = set_timeout_with_handle(
                                                                            move || {
                                                                                let _ = set_copied_key.try_set(None);
                                                                            },
                                                                            Duration::from_millis(1600),
                                                                        ) {
                                                                            *slot = Some(h);
                                                                        }
                                                                    });
                                                                }
                                                                Err(_) => {
                                                                    let _ = on_flash.try_run("Clipboard permission denied.".to_string());
                                                                }
                                                            }
                                                        });
                                                    }
                                                }
                                            >
                                                {move || if copied_key.get().as_deref() == Some(k_copied_lbl.as_str()) {
                                                    "Copied"
                                                } else {
                                                    "Copy"
                                                }}
                                            </button>
                                        </div>
                                    </div>
                                }
                            }).collect_view()}
                        </div>
                    </div>
                }
            })}

            <Show when=move || editing.get() && doc.get().can_manage_secret>
                <form on:submit=save_secret class="subpanel u-mb-14">
                    <div class="sheet-header u-mb-10">
                        <strong>
                            {move || if doc.get().has_secret { "Edit secret fields" } else { "New secret fields" }}
                        </strong>
                        <button
                            type="button"
                            class="btn btn-sm"
                            disabled=move || {
                                let at_max = edit_rows.get().len() >= MAX_SECRET_FIELDS;
                                busy.get() || at_max
                            }
                            on:click=move |_| {
                                let id = next_row_id.get_value() + 1;
                                next_row_id.set_value(id);
                                set_edit_rows.update(|rows| {
                                    rows.push(SecretFieldRow {
                                        id,
                                        key: String::new(),
                                        value: String::new(),
                                    });
                                });
                            }
                        >
                            <Icon name=IconName::Plus size=IconSize::Sm />
                            <span>"Add field"</span>
                        </button>
                    </div>

                    {move || save_error.get().map(|err| view! {
                        <div class="banner banner-err u-mb-10" role="alert">
                            <span>{err}</span>
                        </div>
                    })}

                    <div class="secret-kv-editor">
                        <For
                            each=move || edit_rows.get()
                            key=|row| row.id
                            children=move |row| {
                                let rid = row.id;
                                view! {
                                    <div class="secret-kv-row">
                                        <input
                                            type="text"
                                            class="text-input mono"
                                            placeholder="Field name (e.g. password)"
                                            aria-label="Secret field name"
                                            maxlength=MAX_KEY_CHARS.to_string()
                                            autocomplete="off"
                                            spellcheck="false"
                                            prop:value=move || {
                                                edit_rows
                                                    .get()
                                                    .iter()
                                                    .find(|r| r.id == rid)
                                                    .map(|r| r.key.clone())
                                                    .unwrap_or_default()
                                            }
                                            on:input=move |ev| {
                                                let val = event_target_value(&ev);
                                                set_edit_rows.update(|rows| {
                                                    if let Some(r) = rows.iter_mut().find(|r| r.id == rid) {
                                                        r.key = val;
                                                    }
                                                });
                                            }
                                        />
                                        <input
                                            type="text"
                                            class="text-input mono"
                                            placeholder="Secret value"
                                            aria-label="Secret field value"
                                            autocomplete="off"
                                            spellcheck="false"
                                            prop:value=move || {
                                                edit_rows
                                                    .get()
                                                    .iter()
                                                    .find(|r| r.id == rid)
                                                    .map(|r| r.value.clone())
                                                    .unwrap_or_default()
                                            }
                                            on:input=move |ev| {
                                                let val = event_target_value(&ev);
                                                set_edit_rows.update(|rows| {
                                                    if let Some(r) = rows.iter_mut().find(|r| r.id == rid) {
                                                        r.value = val;
                                                    }
                                                });
                                            }
                                        />
                                        <button
                                            type="button"
                                            class="icon-btn"
                                            aria-label="Remove secret field"
                                            on:click=move |_| {
                                                set_edit_rows.update(|rows| {
                                                    rows.retain(|r| r.id != rid);
                                                    if rows.is_empty() {
                                                        let id = next_row_id.get_value() + 1;
                                                        next_row_id.set_value(id);
                                                        rows.push(SecretFieldRow {
                                                            id,
                                                            key: String::new(),
                                                            value: String::new(),
                                                        });
                                                    }
                                                });
                                            }
                                        >
                                            <Icon name=IconName::Close size=IconSize::Sm />
                                        </button>
                                    </div>
                                }
                            }
                        />
                    </div>

                    <div class="inline-form u-mt-10">
                        <input
                            type="text"
                            placeholder="Optional audit reason..."
                            aria-label="Secret change reason"
                            class="text-input"
                            prop:value=move || reason.get()
                            on:input=move |ev| set_reason.set(event_target_value(&ev))
                        />
                        <button type="submit" class="btn btn-primary btn-sm" disabled=move || busy.get()>
                            {move || if busy.get() { "Saving..." } else { "Save secret" }}
                        </button>
                        <button
                            type="button"
                            class="btn btn-sm"
                            disabled=move || busy.get()
                            on:click=discard_secret_draft
                        >
                            "Discard"
                        </button>
                    </div>
                </form>
            </Show>

            {move || match versions.get() {
                Some(Err(err)) => view! {
                    <div class="banner banner-err">
                        <span>{err.message}</span>
                        <button type="button" class="btn btn-sm" on:click=move |_| load_versions()>
                            "Retry"
                        </button>
                    </div>
                }.into_any(),
                Some(Ok(vresp)) if !vresp.versions.is_empty() => {
                    let current_v = vresp.latest_version;
                    let can_manage = doc.get().can_manage_secret;
                    let can_reveal = doc.get().can_reveal_secret;
                    view! {
                        <div class="subpanel">
                            <div class="nav-label u-mb-8">"Secret version history"</div>
                            <div class="table-card">
                                <table>
                                    <thead>
                                        <tr>
                                            <th>"Version"</th>
                                            <th>"Updated"</th>
                                            <th>"By"</th>
                                            <th>"Actions"</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {vresp.versions.into_iter().map(|v| {
                                            let ver = v.version;
                                            let is_current = Some(ver) == current_v;
                                            let when_rel = format_relative_past(Some(&v.changed_at), &v.changed_at);
                                            view! {
                                                <tr>
                                                    <td class="mono">
                                                        <span>{format!("v{ver}")}</span>
                                                        {is_current.then(|| view! {
                                                            <span class="badge badge-ok u-ml-6">"Current"</span>
                                                        })}
                                                    </td>
                                                    <td class="muted u-text-12" title=v.changed_at>{when_rel}</td>
                                                    <td class="muted u-text-12">{v.changed_by}</td>
                                                    <td>
                                                        <div class="pill-group">
                                                            {can_reveal.then(|| view! {
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    disabled=move || busy.get()
                                                                    on:click=move |_| do_reveal(Some(ver), false)
                                                                >
                                                                    "Reveal"
                                                                </button>
                                                            })}
                                                            {(can_manage && !is_current).then(|| view! {
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    disabled=move || busy.get()
                                                                    on:click=move |_| set_confirm_restore_ver.set(Some(ver))
                                                                >
                                                                    "Restore"
                                                                </button>
                                                            })}
                                                        </div>
                                                    </td>
                                                </tr>
                                            }
                                        }).collect_view()}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    }.into_any()
                }
                _ => view! { <span class="u-hidden"></span> }.into_any(),
            }}

            {move || restore_modal_spec.get().map(|spec| view! {
                <ConfirmModal
                    spec=spec
                    busy=Signal::derive(move || busy.get())
                    on_confirm=execute_restore_version
                    on_cancel=Callback::new(move |()| set_confirm_restore_ver.set(None))
                />
            })}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_secret_keys_report_the_trimmed_name_without_the_value() {
        let rows = [" label ", "label"].map(|key| SecretFieldRow {
            id: 0,
            key: key.to_owned(),
            value: "private contents".to_owned(),
        });
        let result = validate_secret_rows(&rows);
        assert!(matches!(&result, Err(SecretFieldsError::DuplicateKey(key)) if key == "label"));
        assert!(result.is_err_and(|err| !err.to_string().contains("private contents")));
    }
}
