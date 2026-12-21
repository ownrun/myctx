use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_ui::{AliveGuard, GenCounter};
use myctx_wire::content::{
    ContentDocumentDetailResponse, PutSecretRequest, SecretRevealRequest, SecretRevealResponse,
    SecretVersionsResponse,
};
use wasm_bindgen_futures::JsFuture;

const EMPTY_SECRET_TEMPLATE: &str = "{\n  \n}";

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
    let (revealed, set_revealed) = signal(Option::<SecretRevealResponse>::None);
    let (versions, set_versions) = signal(Option::<SecretVersionsResponse>::None);
    let (draft_json, set_draft_json) = signal(EMPTY_SECRET_TEMPLATE.to_string());
    let (draft_from_reveal, set_draft_from_reveal) = signal(false);
    let (reason, set_reason) = signal(String::new());
    let (busy, set_busy) = signal(false);

    Effect::new(move || {
        let trimmed = draft_json.get().trim().to_string();
        let draft_dirty = !trimmed.is_empty()
            && trimmed != EMPTY_SECRET_TEMPLATE.trim()
            && (trimmed != "{}" || draft_from_reveal.get());
        let dirty = draft_dirty || !reason.get().trim().is_empty();
        let _ = on_dirty_change.try_run(dirty);
    });
    on_cleanup(move || {
        let _ = on_dirty_change.try_run(false);
    });

    let is_dirty = Memo::new(move |_| {
        let trimmed = draft_json.get().trim().to_string();
        let draft_dirty = !trimmed.is_empty()
            && trimmed != EMPTY_SECRET_TEMPLATE.trim()
            && (trimmed != "{}" || draft_from_reveal.get());
        draft_dirty || !reason.get().trim().is_empty()
    });

    let discard_secret_draft = move |_| {
        set_draft_json.set(EMPTY_SECRET_TEMPLATE.to_string());
        set_draft_from_reveal.set(false);
        set_reason.set(String::new());
    };

    let do_reveal = move |version: Option<i32>| {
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
            match res {
                Ok(resp) => {
                    let _ = set_revealed.try_set(Some(resp));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
            let _ = set_busy.try_set(false);
        });
    };

    let load_versions = move |_| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let doc_id = doc.get_untracked().id;
        spawn_local(async move {
            let res = client.document_secret_versions(doc_id).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = set_versions.try_set(Some(resp));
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

    let save_secret = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let raw = draft_json.get();
        let data: serde_json::Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(err) => {
                let _ = on_flash.try_run(format!("Secret must be valid JSON: {err}"));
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
        let r = reason.get();
        let req = PutSecretRequest {
            data,
            expected_version: Some(d.secret_version.unwrap_or(0)),
            reason: (!r.trim().is_empty()).then(|| r.trim().to_string()),
        };
        set_busy.set(true);
        spawn_local(async move {
            let res = client.put_document_secret(d.id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(resp) => {
                    reveal_gen.bump();
                    let _ = set_reason.try_set(String::new());
                    let _ = set_revealed.try_set(None);
                    let _ = set_draft_json.try_set(EMPTY_SECRET_TEMPLATE.to_string());
                    let _ = set_draft_from_reveal.try_set(false);
                    let _ = on_flash.try_run(format!("Saved secret v{}.", resp.version));
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
            let _ = set_busy.try_set(false);
        });
    };

    view! {
        <div class="panel-box">
            <div class="sheet-header" style="margin-bottom:10px;">
                <h3 style="margin:0;">"Vault Secret"</h3>
                <div class="pill-group">
                    <Show when=move || doc.get().has_secret && doc.get().can_reveal_secret>
                        <button
                            type="button"
                            class="btn btn-primary btn-sm"
                            disabled=move || busy.get()
                            on:click=move |_| do_reveal(None)
                        >
                            "Reveal secret"
                        </button>
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=load_versions
                        >
                            "Secret versions"
                        </button>
                    </Show>
                </div>
            </div>

            {move || highlight_secret_key.get().map(|key| view! {
                <div class="banner banner-warn" role="status">
                    <span>
                        "Matched secret field: "
                        <code class="mono">{key}</code>
                        " (use Reveal secret above to inspect encrypted values)."
                    </span>
                </div>
            })}

            <p class="muted" style="margin-top:0;">
                {move || {
                    let d = doc.get();
                    if d.has_secret {
                        format!(
                            "Encrypted secret stored (v{}). Revealing is explicitly audited.",
                            d.secret_version.unwrap_or(1)
                        )
                    } else {
                        "No secret attached to this document yet.".to_string()
                    }
                }}
            </p>

            {move || revealed.get().map(|sec| {
                let pretty = serde_json::to_string_pretty(&sec.data).unwrap_or_default();
                let copy_val = pretty.clone();
                let load_val = pretty.clone();
                let can_load = !sec.is_historical && doc.get().can_manage_secret;
                view! {
                    <div class="subpanel" style="margin-bottom:14px;">
                        <div class="sheet-header" style="margin-bottom:8px;">
                            <span class="badge badge-warn">
                                {format!("Secret v{} (updated {} by {})", sec.version, sec.updated_at, sec.updated_by)}
                            </span>
                            <div class="pill-group">
                                {can_load.then(|| view! {
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        on:click=move |_| {
                                            set_draft_json.set(load_val.clone());
                                            set_draft_from_reveal.set(true);
                                        }
                                    >
                                        "Load into editor"
                                    </button>
                                })}
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| {
                                        let Some(alive_tok) = alive.token() else {
                                            return;
                                        };
                                        if let Some(w) = web_sys::window() {
                                            let p = w.navigator().clipboard().write_text(&copy_val);
                                            spawn_local(async move {
                                                let res = JsFuture::from(p).await;
                                                if !alive_tok.load(Ordering::Acquire) {
                                                    return;
                                                }
                                                match res {
                                                    Ok(_) => {
                                                        let _ = on_flash.try_run("Secret copied to clipboard.".to_string());
                                                    }
                                                    Err(_) => {
                                                        let _ = on_flash.try_run("Clipboard permission denied.".to_string());
                                                    }
                                                }
                                            });
                                        }
                                    }
                                >
                                    "Copy"
                                </button>
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| {
                                        reveal_gen.bump();
                                        set_busy.set(false);
                                        set_revealed.set(None);
                                        if draft_from_reveal.get_untracked() {
                                            set_draft_json.set(EMPTY_SECRET_TEMPLATE.to_string());
                                            set_draft_from_reveal.set(false);
                                        }
                                    }
                                >
                                    "Hide"
                                </button>
                            </div>
                        </div>
                        <pre class="preview-pre">{pretty}</pre>
                    </div>
                }
            })}

            {move || versions.get().map(|vresp| view! {
                <div class="subpanel" style="margin-bottom:14px;">
                    <div class="sheet-header" style="margin-bottom:6px;">
                        <strong>"Secret version history"</strong>
                        <button type="button" class="btn btn-sm" on:click=move |_| set_versions.set(None)>
                            "Close"
                        </button>
                    </div>
                    <div class="pill-group">
                        {vresp.versions.into_iter().map(|v| {
                            let ver = v.version;
                            view! {
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| do_reveal(Some(ver))
                                >
                                    {format!("v{ver} ({})", v.changed_at)}
                                </button>
                            }
                        }).collect_view()}
                    </div>
                </div>
            })}

            <Show when=move || doc.get().can_manage_secret>
                <form on:submit=save_secret style="margin-top:12px;">
                    <div class="nav-label" style="padding:0 0 6px;">
                        {move || if doc.get().has_secret { "Rotate secret (JSON)" } else { "Store secret (JSON)" }}
                    </div>
                    <textarea
                        class="body-textarea"
                        style="min-height:140px;"
                        prop:value=move || draft_json.get()
                        on:input=move |ev| {
                            set_draft_json.set(event_target_value(&ev));
                        }
                    />
                    <div class="inline-form" style="margin-top:8px;">
                        <input
                            type="text"
                            placeholder="Optional audit reason..."
                            class="text-input"
                            prop:value=move || reason.get()
                            on:input=move |ev| set_reason.set(event_target_value(&ev))
                        />
                        <button type="submit" class="btn btn-primary btn-sm" disabled=move || busy.get()>
                            "Save secret"
                        </button>
                        <Show when=move || is_dirty.get()>
                            <button
                                type="button"
                                class="btn btn-sm"
                                disabled=move || busy.get()
                                on:click=discard_secret_draft
                            >
                                "Discard"
                            </button>
                        </Show>
                    </div>
                </form>
            </Show>
        </div>
    }
}
