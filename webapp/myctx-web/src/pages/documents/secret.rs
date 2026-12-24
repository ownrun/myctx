use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, CopyButton, FlashError, GenCounter, Icon,
    IconName, IconSize, KeyedCopyFeedback, LoadingBox, SectionHead, format_relative_past,
};
use myctx_wire::agents::{ApprovalDecision, SecretApprovalView};
use myctx_wire::content::{
    ContentDocumentDetailResponse, PutSecretRequest, SecretRevealRequest, SecretRevealResponse,
    SecretVersionsResponse,
};

use crate::routes::FlashMessage;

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
        serde_json::Value::Null => String::new(),
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn extract_secret_entries(data: &serde_json::Value) -> Vec<(String, String)> {
    match data {
        serde_json::Value::Object(map) => map
            .iter()
            .map(|(k, v)| (k.clone(), format_secret_val(v)))
            .collect(),
        serde_json::Value::Null => Vec::new(),
        other => vec![("value".to_string(), format_secret_val(other))],
    }
}

fn secret_data_to_rows(data: &serde_json::Value, next_id: &mut u64) -> Vec<SecretFieldRow> {
    let mut rows: Vec<SecretFieldRow> = extract_secret_entries(data)
        .into_iter()
        .map(|(key, value)| {
            *next_id += 1;
            SecretFieldRow {
                id: *next_id,
                key,
                value,
            }
        })
        .collect();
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
    rows.iter().try_for_each(|row| {
        let k = row.key.trim();
        if k.is_empty() {
            return Ok(());
        }
        if k.chars().count() > MAX_KEY_CHARS {
            return Err(SecretFieldsError::KeyTooLong);
        }
        if map.contains_key(k) {
            return Err(SecretFieldsError::DuplicateKey(k.to_owned()));
        }
        map.insert(k.to_string(), serde_json::Value::String(row.value.clone()));
        Ok(())
    })?;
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
    approvals.iter().for_each(|row| {
        if row.file_id.is_some() {
            return;
        }
        if !matches!(
            row.decision,
            ApprovalDecision::Always | ApprovalDecision::Once
        ) {
            return;
        }
        let field_key = row.key.clone();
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
    });
    map
}

#[component]
pub fn SecretPanel(
    api: ConsoleApi,
    doc: Signal<ContentDocumentDetailResponse>,
    highlight_secret_key: Signal<Option<String>>,
    #[prop(optional)] shared_revealed: Option<ReadSignal<Option<SecretRevealResponse>>>,
    #[prop(optional)] shared_countdown: Option<ReadSignal<u32>>,
    #[prop(optional)] on_set_shared_revealed: Option<Callback<SecretRevealResponse>>,
    #[prop(optional)] on_clear_shared_revealed: Option<Callback<()>>,
    on_dirty_change: Callback<bool>,
    on_reload_doc: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let reveal_gen = GenCounter::new();
    let versions_gen = GenCounter::new();
    let approvals_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let next_row_id = StoredValue::new(1u64);
    let tick_timer = StoredValue::new_local(Option::<IntervalHandle>::None);
    let secret_copy = KeyedCopyFeedback::new();

    let (own_revealed, set_own_revealed) = signal(Option::<SecretRevealResponse>::None);
    let (own_countdown_secs, set_own_countdown_secs) = signal(0u32);
    let revealed = shared_revealed.unwrap_or(own_revealed);
    let countdown_secs = shared_countdown.unwrap_or(own_countdown_secs);
    let (_unmasked_keys, set_unmasked_keys) = signal(BTreeSet::<String>::new());

    let (versions, set_versions) =
        signal(Option::<Result<SecretVersionsResponse, ApiClientError>>::None);
    let (approvals, set_approvals) = signal(Vec::<SecretApprovalView>::new());

    let (editing, set_editing) = signal(false);
    let (edit_rows, set_edit_rows) = signal(Vec::<SecretFieldRow>::new());
    let (reason, set_reason) = signal(String::new());
    let (save_error, set_save_error) = signal(Option::<String>::None);
    let (busy, set_busy) = signal(false);
    let (revealing_version, set_revealing_version) = signal(Option::<i32>::None);
    let (reveal_error, set_reveal_error) = signal(Option::<String>::None);
    let last_doc_key =
        StoredValue::new_local(Option::<(uuid::Uuid, bool, Option<i32>, bool)>::None);
    let (confirm_restore_ver, set_confirm_restore_ver) = signal(Option::<i32>::None);

    let clear_revealed = move || {
        if let Some(cb) = on_clear_shared_revealed {
            let _ = cb.try_run(());
        } else {
            tick_timer.update_value(|slot| {
                if let Some(h) = slot.take() {
                    h.clear();
                }
            });
            let _ = set_own_revealed.try_set(None);
            let _ = set_own_countdown_secs.try_set(0);
        }
        let _ = set_unmasked_keys.try_set(BTreeSet::new());
    };

    let start_autohide_countdown = move || {
        let _ = set_own_countdown_secs.try_set(SECRET_AUTOHIDE_SECS);
        tick_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
            if let Ok(h) = set_interval_with_handle(
                move || {
                    let mut expired = false;
                    let _ = set_own_countdown_secs.try_update(|s| {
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

    let apply_revealed_secret = move |resp: SecretRevealResponse| {
        let _ = set_unmasked_keys.try_set(BTreeSet::new());
        if let Some(cb) = on_set_shared_revealed {
            let _ = cb.try_run(resp);
        } else {
            let _ = set_own_revealed.try_set(Some(resp));
            start_autohide_countdown();
        }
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
        if on_clear_shared_revealed.is_none() {
            clear_revealed();
        }
        let _ = on_dirty_change.try_run(false);
    });

    let load_versions = move || {
        let d = doc.get_untracked();
        if d.secret_version.is_none() || !d.can_reveal_secret {
            versions_gen.bump();
            set_versions.set(None);
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = versions_gen.next_token() else {
            return;
        };
        set_versions.set(None);
        spawn_local(async move {
            let res = client.document_secret_versions(d.id).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = set_versions.try_set(Some(Ok(resp)));
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = set_versions.try_set(Some(Err(err)));
                    }
                }
            }
        });
    };

    // Auto-load secret version history and agent secret approvals whenever the document's secret key changes.
    Effect::new(move || {
        let d = doc.get();
        let next_key = (d.id, d.has_secret, d.secret_version, d.can_reveal_secret);
        let key_changed = last_doc_key
            .try_with_value(|prev| prev.as_ref() != Some(&next_key))
            .unwrap_or(true);
        if !key_changed {
            return;
        }
        last_doc_key.set_value(Some(next_key));
        set_editing.set(false);
        set_edit_rows.set(Vec::new());
        set_reason.set(String::new());
        set_save_error.set(None);
        set_reveal_error.set(None);
        if d.secret_version.is_some() {
            load_versions();
            if d.can_reveal_secret
                && let Some(client) = api_store.try_get_value()
                && let Some(alive_tok) = alive.token()
                && let Some((req_gen, gen_arc)) = approvals_gen.next_token()
            {
                spawn_local(async move {
                    let res = client.secret_approvals(Some(d.id)).await;
                    if !alive_tok.load(Ordering::Acquire)
                        || gen_arc.load(Ordering::Acquire) != req_gen
                    {
                        return;
                    }
                    match res {
                        Ok(list) => {
                            let _ = set_approvals.try_set(list);
                        }
                        Err(err) => {
                            if err.requires_auth_redirect() {
                                let _ = on_auth_err.try_run(err);
                            } else {
                                myctx_ui::report_browser_error(
                                    Err::<(), _>(err),
                                    "load secret approvals",
                                );
                            }
                        }
                    }
                });
            } else {
                approvals_gen.bump();
                set_approvals.set(Vec::new());
            }
        } else {
            versions_gen.bump();
            approvals_gen.bump();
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
        set_revealing_version.set(version);
        set_reveal_error.set(None);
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
            let _ = set_revealing_version.try_set(None);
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
                    apply_revealed_secret(resp);
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = set_reveal_error.try_set(Some(err.message));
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
        if d.secret_version.is_none() {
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
                    let _ = on_flash.try_run(FlashMessage::ok(format!(
                        "Saved vault secret (v{}).",
                        resp.version
                    )));
                    let _ = on_reload_doc.try_run(());
                    load_versions();
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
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
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(FlashMessage::err(err.message));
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
                    let _ = on_flash.try_run(FlashMessage::ok(format!(
                        "Restored vault secret from v{ver} as v{}.",
                        resp.version
                    )));
                    let _ = on_reload_doc.try_run(());
                    load_versions();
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
        <div class="secret-panel">
            {move || highlight_secret_key.get().map(|key| view! {
                <div class="banner banner-warn u-mb-10" role="status">
                    <span>
                        "Matched secret field: "
                        <code class="mono">{key}</code>
                        " (use Reveal secret below to inspect encrypted values)."
                    </span>
                </div>
            })}

            {move || reveal_error.get().map(|err| view! {
                <FlashError message=err />
            })}

            {move || if editing.get() && doc.get().can_manage_secret {
                let has_existing = doc.get().secret_version.is_some();
                view! {
                    <section class="flush-vault-section" aria-label="Edit vault secret">
                        <div class="vault-revealed-head">
                            <span class="vault-bar-title">
                                {move || if has_existing {
                                    let latest_v = versions
                                        .get()
                                        .and_then(Result::ok)
                                        .and_then(|v| v.latest_version)
                                        .or_else(|| doc.get().secret_version)
                                        .unwrap_or(0);
                                    format!("Edit vault secret (saving creates v{})", latest_v + 1)
                                } else {
                                    "Add vault secret".to_string()
                                }}
                            </span>
                        </div>

                        <form on:submit=save_secret class="vault-edit-body">
                            {move || save_error.get().map(|err| view! {
                                <FlashError message=err />
                            })}

                            <For
                                each=move || edit_rows.get()
                                key=|row| row.id
                                children=move |row| {
                                    let rid = row.id;
                                    view! {
                                        <div class="vault-edit-row">
                                            <input
                                                type="text"
                                                class="vault-edit-key"
                                                placeholder="field_name"
                                                aria-label="Field name"
                                                maxlength=MAX_KEY_CHARS.to_string()
                                                autocomplete="off"
                                                spellcheck="false"
                                                disabled=move || busy.get()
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
                                                class="vault-edit-val"
                                                placeholder="Secret value"
                                                aria-label="Field value"
                                                autocomplete="off"
                                                spellcheck="false"
                                                disabled=move || busy.get()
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
                                                class="btn btn-ghost btn-sm"
                                                disabled=move || busy.get()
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
                                                "Remove"
                                            </button>
                                        </div>
                                    }
                                }
                            />

                            <div class="vault-edit-add-row">
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    disabled=move || {
                                        busy.get() || edit_rows.get().len() >= MAX_SECRET_FIELDS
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

                            <input
                                type="text"
                                maxlength="500"
                                placeholder="Reason for audit log (optional)..."
                                aria-label="Audit reason (optional)"
                                class="vault-edit-reason"
                                disabled=move || busy.get()
                                prop:value=move || reason.get()
                                on:input=move |ev| set_reason.set(event_target_value(&ev))
                            />

                            <div class="vault-edit-footer">
                                <span class="hint">
                                    {if has_existing {
                                        "Changing or deleting a field clears its agent approvals."
                                    } else {
                                        "Audit history records field names only."
                                    }}
                                </span>
                                <div class="vault-bar-actions">
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        disabled=move || busy.get()
                                        on:click=discard_secret_draft
                                    >
                                        "Cancel"
                                    </button>
                                    <button type="submit" class="btn btn-primary btn-sm" disabled=move || busy.get()>
                                        {move || if busy.get() {
                                            "Saving...".to_string()
                                        } else if has_existing {
                                            let latest_v = versions
                                                .get()
                                                .and_then(Result::ok)
                                                .and_then(|v| v.latest_version)
                                                .or_else(|| doc.get().secret_version)
                                                .unwrap_or(0);
                                            format!("Save v{}", latest_v + 1)
                                        } else {
                                            "Save secret".to_string()
                                        }}
                                    </button>
                                </div>
                            </div>
                        </form>
                    </section>
                }.into_any()
            } else if doc.get().secret_version.is_none() {
                let can_manage = doc.get().can_manage_secret;
                view! {
                    <section class="flush-empty-action" aria-label="No vault secret attached">
                        <div class="flush-empty-copy">
                            <span class="row-title">"No vault secret attached"</span>
                            <p class="hint">
                                "Keep raw passport numbers, SSNs, policy IDs, or lockbox PINs out of Markdown prose and inside the audited vault."
                            </p>
                        </div>
                        {can_manage.then(|| view! {
                            <button
                                type="button"
                                class="btn btn-primary btn-sm"
                                disabled=move || busy.get()
                                on:click=open_new_or_edit
                            >
                                <Icon name=IconName::Plus size=IconSize::Sm />
                                <span>"Add secret"</span>
                            </button>
                        })}
                    </section>
                }.into_any()
            } else if let Some(sec) = revealed.get().filter(|s| s.document_id == doc.get().id) {
                let fields = extract_secret_entries(&sec.data);
                let matched_hl = highlight_secret_key.get();
                let agents_map = shared_agents_map.get();
                let can_manage = doc.get().can_manage_secret;
                view! {
                    <section class="flush-vault-section" aria-label="Revealed vault secret">
                        <div class="vault-revealed-head">
                            <div class="vault-head-row-primary">
                                <span class="vault-title-cluster">
                                    <Icon name=IconName::Lock size=IconSize::Sm />
                                    <span class="vault-bar-title">
                                        "Vault secret "
                                        <span class="micro-label tabular">
                                            {if sec.is_historical {
                                                format!("v{} (historical)", sec.version)
                                            } else {
                                                format!("v{}", sec.version)
                                            }}
                                        </span>
                                    </span>
                                </span>
                                <button
                                    type="button"
                                    class="btn btn-sm vault-hide-mobile"
                                    on:click=move |_| {
                                        reveal_gen.bump();
                                        clear_revealed();
                                    }
                                >
                                    "Hide"
                                </button>
                            </div>
                            <div class="vault-head-row-secondary">
                                <span class="vault-countdown tabular">
                                    {move || format!("Hides in {}s", countdown_secs.get())}
                                </span>
                                <div class="vault-bar-actions">
                                    {can_manage.then(|| view! {
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            disabled=move || busy.get()
                                            on:click=open_new_or_edit
                                        >
                                            "Edit"
                                        </button>
                                    })}
                                    <button
                                        type="button"
                                        class="btn btn-sm vault-hide-desktop"
                                        on:click=move |_| {
                                            reveal_gen.bump();
                                            clear_revealed();
                                        }
                                    >
                                        "Hide"
                                    </button>
                                </div>
                            </div>
                        </div>

                        {if fields.is_empty() {
                            view! { <div class="flush-empty">"Secret payload is empty."</div> }.into_any()
                        } else {
                            view! {
                                <div class="vault-kv-list">
                                    {fields.into_iter().map(|(k, v)| {
                                        let is_hl = matched_hl.as_deref() == Some(k.as_str());
                                        let granted_to = agents_map.get(&k).cloned().unwrap_or_default();
                                        let k_copy = k.clone();
                                        let k_copied_cls = k.clone();
                                        let v_copy = v.clone();
                                        view! {
                                            <div class="vault-kv-row" class:row-highlight=is_hl>
                                                <div class="vault-kv-key">
                                                    <code>{k}</code>
                                                    {(!sec.is_historical && !granted_to.is_empty()).then(|| {
                                                        let label = if granted_to.len() == 1 {
                                                            format!("Your agent: {}", granted_to[0])
                                                        } else {
                                                            format!("{} of your agents", granted_to.len())
                                                        };
                                                        view! {
                                                            <a class="shared" href="/?tab=secrets">{label}</a>
                                                        }
                                                    })}
                                                </div>
                                                <code class="vault-kv-val">{v}</code>
                                                <CopyButton
                                                    class="btn btn-sm secret-copy-btn"
                                                    copied=Signal::derive(move || secret_copy.is_copied(&k_copied_cls))
                                                    on_click=Callback::new(move |()| {
                                                        secret_copy.copy(k_copy.clone(), &v_copy, move || {
                                                            let _ = on_flash.try_run(FlashMessage::err("Unable to copy to clipboard."));
                                                        });
                                                    })
                                                />
                                            </div>
                                        }
                                    }).collect_view()}
                                </div>
                            }.into_any()
                        }}
                    </section>
                }.into_any()
            } else {
                let d = doc.get();
                let ver = d.secret_version.unwrap_or(1);
                let can_reveal = d.can_reveal_secret;
                let can_manage = d.can_manage_secret;
                view! {
                    <section class="flush-vault-section" aria-label="Locked vault secret">
                        <div class="vault-bar">
                            <div class="vault-bar-left">
                                <span class="vault-icon-wrap" aria-hidden="true">
                                    <Icon name=IconName::Lock size=IconSize::Sm />
                                </span>
                                <div class="vault-bar-copy">
                                    <span class="vault-bar-title">"Vault secret locked"</span>
                                    <span class="vault-bar-sub tabular">
                                        {if can_reveal {
                                            format!("v{ver} \u{00B7} Revealing logs an audited read")
                                        } else {
                                            format!("v{ver} \u{00B7} Vault reveal is unavailable for this account or server")
                                        }}
                                    </span>
                                </div>
                            </div>
                            <div class="vault-bar-actions">
                                {can_reveal.then(|| view! {
                                    <button
                                        type="button"
                                        class="btn btn-primary btn-sm"
                                        disabled=move || busy.get()
                                        on:click=move |_| do_reveal(None, false)
                                    >
                                        {move || if busy.get() { "Revealing..." } else { "Reveal secret" }}
                                    </button>
                                })}
                                {(can_manage && can_reveal).then(|| view! {
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        disabled=move || busy.get()
                                        on:click=open_new_or_edit
                                    >
                                        "Edit"
                                    </button>
                                })}
                            </div>
                        </div>
                    </section>
                }.into_any()
            }}

            {move || {
                let viewing_latest = revealed.get().is_some_and(|s| !s.is_historical);
                let map = shared_agents_map.get();
                ((!viewing_latest || editing.get()) && !map.is_empty()).then(|| view! {
                    <div class="shared-fields">
                        <span>"Your agents with access"</span>
                        {map.into_iter().map(|(field, agents)| {
                            let label = if agents.len() == 1 {
                                format!("{field} \u{00B7} {}", agents[0])
                            } else {
                                format!("{field} \u{00B7} {} agents", agents.len())
                            };
                            view! { <a class="shared" href="/?tab=secrets">{label}</a> }
                        }).collect_view()}
                    </div>
                })
            }}

            {move || {
                let d = doc.get();
                if d.secret_version.is_none() {
                    return view! { <span class="u-hidden"></span> }.into_any();
                }
                let can_manage = d.can_manage_secret;
                let can_reveal = d.can_reveal_secret;
                view! {
                    <section class="section-block" aria-label="Secret versions">
                        <SectionHead title="Secret versions" />
                        {match versions.get() {
                            None if can_reveal => view! {
                                <LoadingBox message="Loading secret history..." />
                            }.into_any(),
                            Some(Err(err)) => view! {
                                <FlashError
                                    message=err.message
                                    on_retry=Callback::new(move |()| load_versions())
                                />
                            }.into_any(),
                            Some(Ok(vresp)) if !vresp.versions.is_empty() => {
                                let current_v = vresp.latest_version;
                                view! {
                                    <div class="flush-list">
                                        {vresp.versions.into_iter().map(|v| {
                                            let ver = v.version;
                                            let is_current = Some(ver) == current_v;
                                            let when_rel = format_relative_past(Some(&v.changed_at), &v.changed_at);
                                            view! {
                                                <div class="flush-row">
                                                    <div class="row-main">
                                                        <div class="row-title-line">
                                                            <span class="row-title tabular">{format!("v{ver}")}</span>
                                                            {is_current.then(|| view! {
                                                                <span class="micro-label">"Current"</span>
                                                            })}
                                                        </div>
                                                        <div class="row-sub tabular" title=v.changed_at>
                                                            {format!("{when_rel} \u{00B7} {}", v.changed_by)}
                                                        </div>
                                                    </div>
                                                    <div class="vault-bar-actions">
                                                        {move || {
                                                            let is_viewing = revealed
                                                                .get()
                                                                .is_some_and(|s| s.document_id == doc.get().id && s.version == ver);
                                                            if is_viewing {
                                                                view! { <span class="role-static">"Viewing"</span> }.into_any()
                                                            } else if can_reveal {
                                                                view! {
                                                                    <button
                                                                        type="button"
                                                                        class="btn btn-sm"
                                                                        disabled=move || busy.get()
                                                                        on:click=move |_| do_reveal(Some(ver), false)
                                                                    >
                                                                        {move || if revealing_version.get() == Some(ver) {
                                                                            "Revealing..."
                                                                        } else {
                                                                            "Reveal"
                                                                        }}
                                                                    </button>
                                                                }.into_any()
                                                            } else {
                                                                ().into_any()
                                                            }
                                                        }}
                                                        {(can_manage && !is_current && can_reveal).then(|| view! {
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
                                                </div>
                                            }
                                        }).collect_view()}
                                    </div>
                                }.into_any()
                            }
                            _ => view! {
                                <div class="flush-empty">"No historical secret versions visible."</div>
                            }.into_any(),
                        }}
                    </section>
                }.into_any()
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
    use myctx_types::{AgentId, ConnectionId, SecretFieldId};
    use serde_json::json;
    use uuid::Uuid;

    use super::*;

    const AGENT_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const CONN_A: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const FIELD_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn sample_approval(
        id: u128,
        key: &str,
        decision: ApprovalDecision,
    ) -> Result<SecretApprovalView, Box<dyn std::error::Error>> {
        Ok(SecretApprovalView {
            id: Uuid::from_u128(id),
            document_id: Uuid::from_u128(10),
            title: Some("Home Vault".to_string()),
            space: Some("personal".to_string()),
            key: key.to_string(),
            file_id: None,
            issuer: "https://idp.example.com".to_string(),
            client_id: "client-fallback".to_string(),
            connection_id: ConnectionId::try_new(CONN_A)?,
            agent_id: AgentId::try_new(AGENT_A)?,
            access_agent_id: None,
            default_name: None,
            custom_name: None,
            reported_name: None,
            field_id: SecretFieldId::try_new(FIELD_A)?,
            can_remember: true,
            decision,
            requested_at: "2026-12-20T00:00:00Z".to_string(),
            granted_at: None,
            expires_at: None,
            available: true,
            nested: None,
        })
    }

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

    #[test]
    fn formats_secret_values_across_json_types() {
        assert_eq!(format_secret_val(&serde_json::Value::Null), "");
        assert_eq!(
            format_secret_val(&json!("  raw secret  ")),
            "  raw secret  "
        );
        assert_eq!(format_secret_val(&json!(true)), "true");
        assert_eq!(format_secret_val(&json!(42)), "42");
        assert_eq!(format_secret_val(&json!([1, 2])), "[1,2]");
        assert_eq!(format_secret_val(&json!({"a": 1})), r#"{"a":1}"#);
    }

    #[test]
    fn extracts_secret_entries_for_objects_null_and_scalars() {
        let obj = json!({
            "pin": 1234,
            "note": "  padded  ",
            "empty": null,
        });
        let entries = extract_secret_entries(&obj);
        assert_eq!(
            entries,
            vec![
                ("empty".to_string(), String::new()),
                ("note".to_string(), "  padded  ".to_string()),
                ("pin".to_string(), "1234".to_string()),
            ]
        );

        assert!(extract_secret_entries(&serde_json::Value::Null).is_empty());
        assert!(extract_secret_entries(&json!({})).is_empty());
        assert_eq!(
            extract_secret_entries(&json!("single-secret")),
            vec![("value".to_string(), "single-secret".to_string())]
        );
        assert_eq!(
            extract_secret_entries(&json!(9001)),
            vec![("value".to_string(), "9001".to_string())]
        );
    }

    #[test]
    fn secret_data_to_rows_assigns_monotonic_ids_and_seeds_blank_row_when_empty() {
        let mut next_id = 10;
        let rows = secret_data_to_rows(&json!({"b": "two", "a": "one"}), &mut next_id);
        assert_eq!(next_id, 12);
        assert_eq!(
            rows,
            vec![
                SecretFieldRow {
                    id: 11,
                    key: "a".to_string(),
                    value: "one".to_string(),
                },
                SecretFieldRow {
                    id: 12,
                    key: "b".to_string(),
                    value: "two".to_string(),
                },
            ]
        );

        let empty_rows = secret_data_to_rows(&serde_json::Value::Null, &mut next_id);
        assert_eq!(next_id, 13);
        assert_eq!(
            empty_rows,
            vec![SecretFieldRow {
                id: 13,
                key: String::new(),
                value: String::new(),
            }]
        );

        let empty_obj_rows = secret_data_to_rows(&json!({}), &mut next_id);
        assert_eq!(next_id, 14);
        assert_eq!(empty_obj_rows.len(), 1);
        assert_eq!(empty_obj_rows[0].id, 14);
        assert!(empty_obj_rows[0].key.is_empty());
    }

    #[test]
    fn validate_secret_rows_skips_blank_keys_and_preserves_value_whitespace() {
        let rows = [
            SecretFieldRow {
                id: 1,
                key: "   ".to_string(),
                value: "ignored value".to_string(),
            },
            SecretFieldRow {
                id: 2,
                key: "  wifi_pass  ".to_string(),
                value: "  leading and trailing \n ".to_string(),
            },
            SecretFieldRow {
                id: 3,
                key: String::new(),
                value: String::new(),
            },
        ];
        let parsed = validate_secret_rows(&rows);
        assert!(parsed.is_ok());
        assert_eq!(
            parsed.ok(),
            Some(json!({ "wifi_pass": "  leading and trailing \n " }))
        );
    }

    #[test]
    fn validate_secret_rows_enforces_empty_key_length_and_field_count_limits() {
        assert!(matches!(
            validate_secret_rows(&[]),
            Err(SecretFieldsError::Empty)
        ));
        let only_blank = [SecretFieldRow {
            id: 1,
            key: " \t ".to_string(),
            value: "orphan".to_string(),
        }];
        assert!(matches!(
            validate_secret_rows(&only_blank),
            Err(SecretFieldsError::Empty)
        ));

        let exact_max_key = [SecretFieldRow {
            id: 1,
            key: format!(" {} ", "k".repeat(MAX_KEY_CHARS)),
            value: "ok".to_string(),
        }];
        assert!(validate_secret_rows(&exact_max_key).is_ok());

        let too_long_key = [SecretFieldRow {
            id: 1,
            key: "k".repeat(MAX_KEY_CHARS + 1),
            value: "nope".to_string(),
        }];
        assert!(matches!(
            validate_secret_rows(&too_long_key),
            Err(SecretFieldsError::KeyTooLong)
        ));

        let exact_max_fields: Vec<SecretFieldRow> = (0..MAX_SECRET_FIELDS)
            .map(|i| SecretFieldRow {
                id: i as u64,
                key: format!("field_{i}"),
                value: "v".to_string(),
            })
            .collect();
        assert!(validate_secret_rows(&exact_max_fields).is_ok());

        let too_many_fields: Vec<SecretFieldRow> = (0..=MAX_SECRET_FIELDS)
            .map(|i| SecretFieldRow {
                id: i as u64,
                key: format!("field_{i}"),
                value: "v".to_string(),
            })
            .collect();
        assert!(matches!(
            validate_secret_rows(&too_many_fields),
            Err(SecretFieldsError::TooManyFields)
        ));
    }

    #[test]
    fn granted_agents_by_field_filters_fallbacks_and_deduplicates()
    -> Result<(), Box<dyn std::error::Error>> {
        // Ignored: file approval (file_id is Some).
        let mut file_approval = sample_approval(1, "pin", ApprovalDecision::Always)?;
        file_approval.file_id = Some(Uuid::from_u128(999));
        file_approval.custom_name = Some("File Agent".to_string());

        // Ignored: Pending decision.
        let mut pending = sample_approval(2, "pin", ApprovalDecision::Pending)?;
        pending.custom_name = Some("Pending Agent".to_string());

        // Fallback 1: custom_name wins over default_name and reported_name.
        let mut custom = sample_approval(3, "pin", ApprovalDecision::Always)?;
        custom.custom_name = Some("Lee Assistant".to_string());
        custom.default_name = Some("Default Name".to_string());
        custom.reported_name = Some("Reported Name".to_string());

        // Duplicate name on same field with Once decision should be deduplicated.
        let mut duplicate = sample_approval(4, "pin", ApprovalDecision::Once)?;
        duplicate.custom_name = Some("Lee Assistant".to_string());

        // Fallback 2: whitespace custom_name falls back to default_name.
        let mut default_only = sample_approval(5, "pin", ApprovalDecision::Once)?;
        default_only.custom_name = Some("   ".to_string());
        default_only.default_name = Some("Family Helper".to_string());
        default_only.reported_name = Some("Reported Name".to_string());

        // Fallback 3: blank custom & default fall back to reported_name.
        let mut reported_only = sample_approval(6, "ssn", ApprovalDecision::Always)?;
        reported_only.custom_name = Some(String::new());
        reported_only.default_name = Some(" ".to_string());
        reported_only.reported_name = Some("Desktop MCP".to_string());

        // Fallback 4: all optional names missing/blank fall back to client_id.
        let mut client_only = sample_approval(7, "ssn", ApprovalDecision::Once)?;
        client_only.reported_name = Some("   ".to_string());
        client_only.client_id = "dyn$client-42".to_string();

        let grouped = granted_agents_by_field(&[
            file_approval,
            pending,
            custom,
            duplicate,
            default_only,
            reported_only,
            client_only,
        ]);

        assert_eq!(grouped.len(), 2);
        assert_eq!(
            grouped.get("pin"),
            Some(&vec![
                "Lee Assistant".to_string(),
                "Family Helper".to_string(),
            ])
        );
        assert_eq!(
            grouped.get("ssn"),
            Some(&vec![
                "Desktop MCP".to_string(),
                "dyn$client-42".to_string(),
            ])
        );
        Ok(())
    }
}
