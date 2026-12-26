mod model;
mod reads;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_types::{DocumentUuid, FieldVersionUuid, SecretFieldKey};
use myctx_wire::agents::SecretApprovalView;
use myctx_wire::content::{
    ContentDocumentDetailResponse, PutSecretRequest, SecretFieldInput, SecretRevealRequest,
    SecretRevealResponse, SecretVersionState, SecretVersionView,
};

pub(in crate::pages::documents) use self::model::extract_secret_entries;
use self::model::{
    MAX_KEY_CHARS, SecretFieldRow, granted_agents_by_field, restored_message, saved_message,
    secret_changes, secret_fields_to_rows,
};
use self::reads::SecretReads;
use crate::api::{ApiClientError, ConsoleApi};
use crate::pages::documents::SECRET_AUTOHIDE;
use crate::routes::FlashMessage;
use crate::ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, CopyButton, FlashError, GenCounter, Icon,
    IconName, IconSize, KeyedCopyFeedback, LoadingBox, SectionHead, format_person,
    format_relative_past_ts, format_ts_iso,
};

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
        signal(Option::<Result<Vec<SecretVersionView>, ApiClientError>>::None);
    let (approvals, set_approvals) = signal(Vec::<SecretApprovalView>::new());

    let (editing, set_editing) = signal(false);
    let (edit_rows, set_edit_rows) = signal(Vec::<SecretFieldRow>::new());
    // The fields that the form showed when it was opened.
    let edited_ids = StoredValue::new(Vec::<FieldVersionUuid>::new());
    let (reason, set_reason) = signal(String::new());
    let (save_error, set_save_error) = signal(Option::<String>::None);
    let (busy, set_busy) = signal(false);
    let (revealing_version, set_revealing_version) = signal(Option::<FieldVersionUuid>::None);
    let (reveal_error, set_reveal_error) = signal(Option::<String>::None);
    let last_doc_key =
        StoredValue::new_local(Option::<(DocumentUuid, bool, Vec<FieldVersionUuid>, bool)>::None);
    let (confirm_restore, set_confirm_restore) = signal(Option::<SecretVersionView>::None);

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
        let _ = set_own_countdown_secs.try_set(SECRET_AUTOHIDE.as_secs() as u32);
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
        if !d.can_reveal_secret {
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
        let next_key = (d.id, d.has_secret, d.secret_fields, d.can_reveal_secret);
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
        if d.can_reveal_secret {
            load_versions();
            if let Some(client) = api_store.try_get_value()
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
                                crate::ui::report_browser_error(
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

    // Load the reads again after each read made here.
    let (reads_made, set_reads_made) = signal(0_u32);
    Effect::new(move |before: Option<()>| {
        if revealed.get().is_some() && before.is_some() {
            set_reads_made.update(|n| *n += 1);
        }
    });
    let owned_secret = Memo::new(move |_| {
        let read_here = reads_made.get();
        doc.with(|d| {
            // can_reveal_secret is only about fields. A document can have just a secret file.
            ((d.can_reveal_secret || d.has_secret) && d.my_access.is_owner())
                .then_some((d.id, read_here))
        })
    });

    let open_editor = move |sec: &SecretRevealResponse| {
        let mut id_counter = next_row_id.get_value();
        let rows = secret_fields_to_rows(&sec.fields, &mut id_counter);
        next_row_id.set_value(id_counter);
        edited_ids.set_value(sec.fields.iter().map(|field| field.id).collect());
        let _ = set_edit_rows.try_set(rows);
        let _ = set_reason.try_set(String::new());
        let _ = set_save_error.try_set(None);
        let _ = set_editing.try_set(true);
    };

    let do_reveal = move |version_id: Option<FieldVersionUuid>, open_editor_after: bool| {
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
        set_revealing_version.set(version_id);
        set_reveal_error.set(None);
        spawn_local(async move {
            let res = client
                .reveal_document_secret(
                    doc_id,
                    &SecretRevealRequest {
                        version_id,
                        reason: myctx_types::AuditReason::try_new("Console secret reveal").ok(),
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
                        open_editor(&resp);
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
        if d.secret_fields.is_empty() {
            let id = next_row_id.get_value() + 1;
            next_row_id.set_value(id);
            edited_ids.set_value(Vec::new());
            set_edit_rows.set(vec![SecretFieldRow::blank(id)]);
            set_reason.set(String::new());
            set_save_error.set(None);
            set_editing.set(true);
            return;
        }
        if let Some(sec) = revealed.get_untracked()
            && sec.version_id.is_none()
        {
            open_editor(&sec);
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
        let changes = match secret_changes(&edit_rows.get_untracked(), &edited_ids.get_value()) {
            Ok(changes) => changes,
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
        let r = reason.get_untracked();
        let audit_reason = match myctx_types::AuditReason::try_optional(Some(&r)) {
            Ok(reason) => reason,
            Err(err) => {
                set_save_error.set(Some(err.to_string()));
                return;
            }
        };
        let req = PutSecretRequest {
            fields: changes.fields,
            remove: changes.remove,
            reason: audit_reason,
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
                    let _ = on_flash.try_run(FlashMessage::ok(saved_message(resp.outcome)));
                    let _ = on_reload_doc.try_run(());
                    load_versions();
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        if err.is_version_conflict() {
                            // Edit must start from the new values.
                            clear_revealed();
                            load_versions();
                        }
                        let _ = set_save_error.try_set(Some(err.message));
                    }
                }
            }
        });
    };

    let execute_restore = Callback::new(move |()| {
        let Some(version) = confirm_restore.get_untracked() else {
            return;
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let document_id = doc.get_untracked().id;
        let replaces = versions
            .get_untracked()
            .and_then(Result::ok)
            .and_then(|all| {
                all.into_iter()
                    .find(|other| {
                        other.state == SecretVersionState::Current && other.name == version.name
                    })
                    .map(|current| current.id)
            });
        set_busy.set(true);
        spawn_local(async move {
            let shown = revealed
                .get_untracked()
                .filter(|sec| sec.version_id == Some(version.id));
            let opened = match shown {
                Some(sec) => Ok(sec),
                None => {
                    let request = SecretRevealRequest {
                        version_id: Some(version.id),
                        reason: myctx_types::AuditReason::try_new("Console restore").ok(),
                    };
                    client
                        .reveal_document_secret(document_id, &request)
                        .await
                        .inspect(|_| {
                            let _ = set_reads_made.try_update(|n| *n += 1);
                        })
                }
            };
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let fail = move |err: ApiClientError| {
                let _ = set_busy.try_set(false);
                let _ = set_confirm_restore.try_set(None);
                if err.requires_auth_redirect() {
                    let _ = on_auth_err.try_run(err);
                } else {
                    let _ = on_flash.try_run(FlashMessage::err(err.message));
                }
            };
            let fields = match opened {
                Ok(sec) => sec
                    .fields
                    .into_iter()
                    .map(|field| {
                        Ok(SecretFieldInput {
                            name: SecretFieldKey::try_new(field.name)?,
                            value: field.value,
                            replaces,
                        })
                    })
                    .collect::<Result<Vec<_>, myctx_types::SecretFieldKeyError>>(),
                Err(err) => return fail(err),
            };
            let fields = match fields {
                Ok(fields) => fields,
                Err(err) => {
                    let _ = set_busy.try_set(false);
                    let _ = set_confirm_restore.try_set(None);
                    let _ = on_flash.try_run(FlashMessage::err(err.to_string()));
                    return;
                }
            };
            let req = PutSecretRequest {
                fields,
                remove: Vec::new(),
                reason: myctx_types::AuditReason::try_new("Restored an earlier value").ok(),
            };
            let res = client.put_document_secret(document_id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                crate::ui::report_browser_error(res, "restore document secret");
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = set_busy.try_set(false);
                    let _ = set_confirm_restore.try_set(None);
                    reveal_gen.bump();
                    clear_revealed();
                    let _ = on_flash.try_run(FlashMessage::ok(restored_message(
                        resp.outcome,
                        &version.name,
                    )));
                    let _ = on_reload_doc.try_run(());
                    load_versions();
                }
                Err(err) => {
                    if err.is_version_conflict() {
                        load_versions();
                    }
                    fail(err);
                }
            }
        });
    });

    let restore_modal_spec = Signal::derive(move || {
        confirm_restore.get().map(|version| ConfirmDialogSpec {
            title: format!("Restore this value of \"{}\"?", version.name),
            body: "It becomes the current value. Agents need a new approval for this field."
                .to_string(),
            confirm_label: "Restore value".to_string(),
            danger: false,
        })
    });

    let shared_agents_map = Memo::new(move |_| granted_agents_by_field(&approvals.get()));

    view! {
        <div class="secret-panel">
            {move || highlight_secret_key.get().map(|key| view! {
                <div class="banner banner-warn u-mb-10" role="status">
                    <span>
                        "Matched field: "
                        <code class="mono">{key}</code>
                    </span>
                </div>
            })}

            {move || reveal_error.get().map(|err| view! {
                <FlashError message=err />
            })}

            {move || if editing.get() && doc.get().can_manage_secret {
                let has_existing = !doc.get().secret_fields.is_empty();
                view! {
                    <section class="flush-vault-section" aria-label="Edit vault secret">
                        <div class="vault-revealed-head">
                            <span class="vault-bar-title">
                                {if has_existing {
                                    "Edit vault secret"
                                } else {
                                    "Add vault secret"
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
                                                            rows.push(SecretFieldRow::blank(id));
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
                                    disabled=move || busy.get()
                                    on:click=move |_| {
                                        let id = next_row_id.get_value() + 1;
                                        next_row_id.set_value(id);
                                        set_edit_rows.update(|rows| {
                                            rows.push(SecretFieldRow::blank(id));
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
                                placeholder="Reason (optional)"
                                aria-label="Audit reason (optional)"
                                class="vault-edit-reason"
                                disabled=move || busy.get()
                                prop:value=move || reason.get()
                                on:input=move |ev| set_reason.set(event_target_value(&ev))
                            />

                            <div class="vault-edit-footer">
                                <span class="hint">
                                    {if has_existing {
                                        "Edited or removed fields clear agent approvals."
                                    } else {
                                        "Audit logs field names only."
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
                                            "Save changes".to_string()
                                        } else {
                                            "Save secret".to_string()
                                        }}
                                    </button>
                                </div>
                            </div>
                        </form>
                    </section>
                }.into_any()
            } else if let Some(sec) = revealed.get().filter(|s| s.document_id == doc.get().id) {
                let fields = extract_secret_entries(&sec.fields);
                let matched_hl = highlight_secret_key.get();
                let agents_map = shared_agents_map.get();
                let can_manage = doc.get().can_manage_secret;
                let past = sec.version_id.is_some();
                view! {
                    <section class="flush-vault-section" aria-label="Revealed vault secret">
                        <div class="vault-revealed-head">
                            <div class="vault-head-row-primary">
                                <span class="vault-title-cluster">
                                    <Icon name=IconName::Lock size=IconSize::Sm />
                                    <span class="vault-bar-title">
                                        "Vault secret "
                                        {past.then(|| view! {
                                            <span class="micro-label">"Earlier value"</span>
                                        })}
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
                            view! { <div class="flush-empty">"No fields."</div> }.into_any()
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
                                                    {(!past && !granted_to.is_empty()).then(|| {
                                                        let label = if granted_to.len() == 1 {
                                                            format!("Agent: {}", granted_to[0])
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
            } else if doc.get().secret_fields.is_empty() {
                let can_manage = doc.get().can_manage_secret;
                view! {
                    <section class="flush-empty-action" aria-label="No vault secret">
                        <div class="flush-empty-copy">
                            <span class="row-title">"No vault secret"</span>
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
            } else {
                let d = doc.get();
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
                                    <span class="vault-bar-sub">
                                        {if can_reveal { "Audited read" } else { "Reveal unavailable" }}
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
                                        {move || if busy.get() { "Revealing..." } else { "Reveal" }}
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
                let viewing_latest = revealed.get().is_some_and(|s| s.version_id.is_none());
                let map = shared_agents_map.get();
                ((!viewing_latest || editing.get()) && !map.is_empty()).then(|| view! {
                    <div class="shared-fields">
                        <span>"Agent access"</span>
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
                if !d.can_reveal_secret {
                    return view! { <span class="u-hidden"></span> }.into_any();
                }
                let can_manage = d.can_manage_secret;
                view! {
                    <section class="section-block" aria-label="Secret versions">
                        <SectionHead title="Secret versions" />
                        {match versions.get() {
                            None => view! {
                                <LoadingBox message="Loading secret history..." />
                            }.into_any(),
                            Some(Err(err)) => view! {
                                <FlashError
                                    message=err.message
                                    on_retry=Callback::new(move |()| load_versions())
                                />
                            }.into_any(),
                            Some(Ok(versions)) if !versions.is_empty() => view! {
                                <div class="flush-list">
                                    {versions.into_iter().map(|version| {
                                        let id = version.id;
                                        let past = version.state != SecretVersionState::Current;
                                        let when_rel = format_relative_past_ts(version.created_at);
                                        let when_iso = format_ts_iso(version.created_at);
                                        let to_restore = version.clone();
                                        view! {
                                            <div class="flush-row">
                                                <div class="row-main">
                                                    <div class="row-title-line">
                                                        <code class="row-title">{version.name.clone()}</code>
                                                        <span class="micro-label">
                                                            {match version.state {
                                                                SecretVersionState::Current => "Current",
                                                                SecretVersionState::Replaced => "Replaced",
                                                                SecretVersionState::Removed => "Removed",
                                                            }}
                                                        </span>
                                                    </div>
                                                    <div class="row-sub tabular" title=when_iso>
                                                        {format!("{when_rel} \u{00B7} {}", format_person(&version.created_by))}
                                                    </div>
                                                </div>
                                                {past.then(|| view! {
                                                    <div class="vault-bar-actions">
                                                        {move || if revealed.get().is_some_and(|s| s.version_id == Some(id)) {
                                                            view! { <span class="role-static">"Viewing"</span> }.into_any()
                                                        } else {
                                                            view! {
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    disabled=move || busy.get()
                                                                    on:click=move |_| do_reveal(Some(id), false)
                                                                >
                                                                    {move || if revealing_version.get() == Some(id) {
                                                                        "Revealing..."
                                                                    } else {
                                                                        "Reveal"
                                                                    }}
                                                                </button>
                                                            }.into_any()
                                                        }}
                                                        {can_manage.then(|| view! {
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                disabled=move || busy.get()
                                                                on:click=move |_| set_confirm_restore.set(Some(to_restore.clone()))
                                                            >
                                                                "Restore"
                                                            </button>
                                                        })}
                                                    </div>
                                                })}
                                            </div>
                                        }
                                    }).collect_view()}
                                </div>
                            }.into_any(),
                            _ => view! {
                                <div class="flush-empty">"No previous versions."</div>
                            }.into_any(),
                        }}
                    </section>
                }.into_any()
            }}

            {move || owned_secret.get().and_then(|(document_id, _)| {
                api_store.try_get_value().map(|api| view! { <SecretReads api document_id on_auth_err /> })
            })}

            {move || restore_modal_spec.get().map(|spec| view! {
                <ConfirmModal
                    spec=spec
                    busy=Signal::derive(move || busy.get())
                    on_confirm=execute_restore
                    on_cancel=Callback::new(move |()| set_confirm_restore.set(None))
                />
            })}
        </div>
    }
}
