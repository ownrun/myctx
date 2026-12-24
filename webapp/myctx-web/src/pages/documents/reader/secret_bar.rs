use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::SecretFieldId;
use myctx_ui::{
    AliveGuard, CopyButton, FlashError, Icon, IconName, IconSize, KeyedCopyFeedback,
    consume_spa_click,
};
use myctx_wire::content::{
    ContentDocumentDetailResponse, SecretRevealRequest, SecretRevealResponse,
};
use uuid::Uuid;

use super::model::{DocPanel, SECRET_AUTOHIDE_SECS, SECRET_VISIBLE_CAP, extract_secret_fields};
use crate::routes::{ConsoleRoute, SettingsRoute};

#[derive(Clone, Copy)]
pub(super) struct InlineSecretController {
    pub id: Uuid,
    pub api_store: StoredValue<ConsoleApi>,
    pub alive: AliveGuard,
    pub inline_secret: ReadSignal<Option<SecretRevealResponse>>,
    pub set_inline_secret: WriteSignal<Option<SecretRevealResponse>>,
    pub inline_secret_busy: ReadSignal<bool>,
    pub set_inline_secret_busy: WriteSignal<bool>,
    pub inline_secret_error: ReadSignal<Option<String>>,
    pub set_inline_secret_error: WriteSignal<Option<String>>,
    pub inline_secret_secs: ReadSignal<u32>,
    pub set_inline_secret_secs: WriteSignal<u32>,
    pub unmasked_keys: ReadSignal<BTreeSet<String>>,
    pub set_unmasked_keys: WriteSignal<BTreeSet<String>>,
    pub show_all_secret_fields: ReadSignal<bool>,
    pub set_show_all_secret_fields: WriteSignal<bool>,
    pub secret_copy: KeyedCopyFeedback,
    secret_tick_timer: StoredValue<Option<IntervalHandle>, LocalStorage>,
    pub on_auth_err: Callback<ApiClientError>,
}

impl InlineSecretController {
    pub(super) fn new(
        id: Uuid,
        api_store: StoredValue<ConsoleApi>,
        alive: AliveGuard,
        on_auth_err: Callback<ApiClientError>,
    ) -> Self {
        let (inline_secret, set_inline_secret) = signal(Option::<SecretRevealResponse>::None);
        let (inline_secret_busy, set_inline_secret_busy) = signal(false);
        let (inline_secret_error, set_inline_secret_error) = signal(Option::<String>::None);
        let (inline_secret_secs, set_inline_secret_secs) = signal(0u32);
        let (unmasked_keys, set_unmasked_keys) = signal(BTreeSet::<String>::new());
        let (show_all_secret_fields, set_show_all_secret_fields) = signal(false);
        let secret_copy = KeyedCopyFeedback::new();
        let secret_tick_timer = StoredValue::new_local(Option::<IntervalHandle>::None);

        let ctrl = Self {
            id,
            api_store,
            alive,
            inline_secret,
            set_inline_secret,
            inline_secret_busy,
            set_inline_secret_busy,
            inline_secret_error,
            set_inline_secret_error,
            inline_secret_secs,
            set_inline_secret_secs,
            unmasked_keys,
            set_unmasked_keys,
            show_all_secret_fields,
            set_show_all_secret_fields,
            secret_copy,
            secret_tick_timer,
            on_auth_err,
        };

        on_cleanup(move || {
            ctrl.clear();
        });

        ctrl
    }

    pub(super) fn clear(self) {
        self.secret_tick_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
        });
        let _ = self.set_inline_secret.try_set(None);
        let _ = self.set_inline_secret_secs.try_set(0);
        let _ = self.set_show_all_secret_fields.try_set(false);
        let _ = self.set_unmasked_keys.try_set(BTreeSet::new());
        self.secret_copy.reset();
    }

    pub(super) fn apply_shared_secret(self, resp: SecretRevealResponse) {
        let _ = self.set_inline_secret.try_set(Some(resp));
        let _ = self.set_inline_secret_secs.try_set(SECRET_AUTOHIDE_SECS);
        let _ = self.set_unmasked_keys.try_set(BTreeSet::new());
        let _ = self.set_show_all_secret_fields.try_set(false);
        self.secret_tick_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
            if let Ok(h) = set_interval_with_handle(
                move || {
                    let mut done = false;
                    let _ = self.set_inline_secret_secs.try_update(|s| {
                        if *s <= 1 {
                            *s = 0;
                            done = true;
                        } else {
                            *s -= 1;
                        }
                    });
                    if done {
                        self.clear();
                    }
                },
                Duration::from_secs(1),
            ) {
                *slot = Some(h);
            }
        });
    }

    pub(super) fn reveal(self) {
        if self.inline_secret_busy.get_untracked() {
            return;
        }
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        self.set_inline_secret_busy.set(true);
        self.set_inline_secret_error.set(None);
        spawn_local(async move {
            let res = client
                .reveal_document_secret(
                    self.id,
                    &SecretRevealRequest {
                        version: None,
                        reason: Some("Console inline secret reveal".to_string()),
                    },
                )
                .await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = self.set_inline_secret_busy.try_set(false);
            match res {
                Ok(resp) => {
                    self.apply_shared_secret(resp);
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = self.on_auth_err.try_run(err);
                    } else {
                        let _ = self.set_inline_secret_error.try_set(Some(err.message));
                    }
                }
            }
        });
    }
}

#[component]
pub(super) fn InlineSecretSection(
    secret: InlineSecretController,
    doc_state: ReadSignal<Option<Result<ContentDocumentDetailResponse, ApiClientError>>>,
    inspector_shared_agents: ReadSignal<Vec<(SecretFieldId, String, String)>>,
    secrets_enabled: bool,
    on_open_panel: Callback<DocPanel>,
    on_navigate: Callback<ConsoleRoute>,
    on_flash: Callback<String>,
) -> impl IntoView {
    view! {
        {move || secret.inline_secret_error.get().map(|err| view! {
            <FlashError
                message=err
                extra_class="secret-reveal-error"
                dismiss_label="Dismiss secret error"
                on_dismiss=Callback::new(move |()| secret.set_inline_secret_error.set(None))
            />
        })}

        <Show when=move || {
            secrets_enabled
                && doc_state.get().and_then(Result::ok).is_some_and(|d| d.secret_version.is_some())
        }>
            {move || match secret
                .inline_secret
                .get()
                .filter(|s| s.document_id == secret.id && !s.is_historical)
            {
                Some(sec) => {
                    let fields = extract_secret_fields(&sec);
                    let fields_store = StoredValue::new(fields);
                    view! {
                        <section class="vault-card-v2" aria-label="Vault secret">
                            <div class="vault-card-v2-head">
                                <span class="vault-v2-title">
                                    <Icon name=IconName::Lock size=IconSize::Sm />
                                    <strong>"Vault secret"</strong>
                                    <span class="vault-v2-ver tabular">
                                        {if sec.is_historical {
                                            format!("v{} (historical)", sec.version)
                                        } else {
                                            format!("v{}", sec.version)
                                        }}
                                    </span>
                                </span>
                                <div class="vault-v2-actions">
                                    <span class="vault-v2-timer tabular">
                                        {move || format!("Hides in {}s", secret.inline_secret_secs.get())}
                                    </span>
                                    <button
                                        type="button"
                                        class="btn btn-ghost btn-sm"
                                        on:click=move |_| {
                                            let _ = on_open_panel.try_run(DocPanel::Secret);
                                        }
                                    >
                                        {move || {
                                            if doc_state.get().and_then(Result::ok).is_some_and(|d| d.can_manage_secret) {
                                                "Manage"
                                            } else {
                                                "Versions"
                                            }
                                        }}
                                    </button>
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        on:click=move |_| secret.clear()
                                    >
                                        "Hide"
                                    </button>
                                </div>
                            </div>
                            {move || {
                                let all_fields = fields_store.get_value();
                                if all_fields.is_empty() {
                                    return view! {
                                        <div class="vault-v2-empty">"Secret payload is empty."</div>
                                    }
                                    .into_any();
                                }
                                let total_fields = all_fields.len();
                                let show_all = secret.show_all_secret_fields.get();
                                let visible_fields: Vec<(String, String)> = if show_all {
                                    all_fields
                                } else {
                                    all_fields.into_iter().take(SECRET_VISIBLE_CAP).collect()
                                };
                                view! {
                                    <div class="vault-v2-rows">
                                        {visible_fields
                                            .into_iter()
                                            .map(|(k, v)| {
                                                let k_toggle = k.clone();
                                                let k_check = k.clone();
                                                let k_aria = k.clone();
                                                let k_aria_lbl = k.clone();
                                                let k_title = k.clone();
                                                let k_icon = k.clone();
                                                let k_code_title = k.clone();
                                                let k_copy = k.clone();
                                                let k_copied = k.clone();
                                                let v_copy = v.clone();
                                                let is_multiline = v.contains('\n');
                                                let v_show = v;
                                                let k_shared = k.clone();
                                                view! {
                                                    <div class="vault-v2-row">
                                                        <div class="vault-v2-key">
                                                            <code title=k_code_title>{k}</code>
                                                            {move || {
                                                                let matched: Vec<(SecretFieldId, String)> = inspector_shared_agents
                                                                    .get()
                                                                    .into_iter()
                                                                    .filter(|(_, fk, _)| fk == &k_shared)
                                                                    .map(|(fid, _, ag)| (fid, ag))
                                                                    .collect();
                                                                matched.first().cloned().map(|(first_fid, first_ag)| {
                                                                    let text = if matched.len() == 1 {
                                                                        format!("Your agent: {first_ag}")
                                                                    } else {
                                                                        format!("{} of your agents", matched.len())
                                                                    };
                                                                    let href = format!("/?tab=secrets&field={}", first_fid.as_str());
                                                                    view! {
                                                                        <a
                                                                            class="shared"
                                                                            href=href
                                                                            on:click=move |ev: ev::MouseEvent| {
                                                                                if !consume_spa_click(&ev) {
                                                                                    return;
                                                                                }
                                                                                let _ = on_navigate.try_run(
                                                                                    ConsoleRoute::Settings(
                                                                                        SettingsRoute::secrets(Some(first_fid.clone()), None),
                                                                                    ),
                                                                                );
                                                                            }
                                                                        >
                                                                            {text}
                                                                        </a>
                                                                    }
                                                                })
                                                            }}
                                                        </div>
                                                        <div class="vault-v2-val-cell">
                                                            {move || if secret.unmasked_keys.get().contains(&k_check) {
                                                                let cls = if is_multiline {
                                                                    "vault-v2-val vault-v2-val-multi"
                                                                } else {
                                                                    "vault-v2-val"
                                                                };
                                                                view! { <code class=cls>{v_show.clone()}</code> }.into_any()
                                                            } else {
                                                                view! { <span class="vault-v2-masked" aria-label="Hidden value">"\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}"</span> }.into_any()
                                                            }}
                                                        </div>
                                                        <div class="vault-v2-row-actions">
                                                            <button
                                                                type="button"
                                                                class="icon-btn"
                                                                aria-label=move || {
                                                                    if secret.unmasked_keys.get().contains(&k_aria) {
                                                                        format!("Hide {k_aria_lbl}")
                                                                    } else {
                                                                        format!("Show {k_aria_lbl}")
                                                                    }
                                                                }
                                                                title=move || {
                                                                    if secret.unmasked_keys.get().contains(&k_title) {
                                                                        "Mask value"
                                                                    } else {
                                                                        "Show value"
                                                                    }
                                                                }
                                                                on:click=move |_| {
                                                                    secret.set_unmasked_keys.update(|set| {
                                                                        if !set.remove(&k_toggle) {
                                                                            set.insert(k_toggle.clone());
                                                                        }
                                                                    });
                                                                }
                                                            >
                                                                {move || if secret.unmasked_keys.get().contains(&k_icon) {
                                                                    view! { <Icon name=IconName::EyeOff size=IconSize::Sm /> }.into_any()
                                                                } else {
                                                                    view! { <Icon name=IconName::Eye size=IconSize::Sm /> }.into_any()
                                                                }}
                                                            </button>
                                                            <CopyButton
                                                                copied=Signal::derive(move || secret.secret_copy.is_copied(&k_copied))
                                                                class="btn btn-sm secret-copy-btn"
                                                                on_click=Callback::new(move |()| {
                                                                    secret.secret_copy.copy(k_copy.clone(), &v_copy, move || {
                                                                        let _ = on_flash.try_run(
                                                                            "Could not copy the secret to the clipboard.".to_string(),
                                                                        );
                                                                    });
                                                                })
                                                            />
                                                        </div>
                                                    </div>
                                                }
                                            })
                                            .collect_view()}
                                    </div>
                                    {(total_fields > SECRET_VISIBLE_CAP).then(|| view! {
                                        <div class="vault-v2-foot">
                                            <button
                                                type="button"
                                                class="inline-link"
                                                on:click=move |_| {
                                                    secret.set_show_all_secret_fields.update(|v| *v = !*v);
                                                }
                                            >
                                                {if show_all {
                                                    "Show fewer fields".to_string()
                                                } else {
                                                    format!("Show all {total_fields} fields")
                                                }}
                                            </button>
                                        </div>
                                    })}
                                }
                                .into_any()
                            }}
                        </section>
                    }
                    .into_any()
                }
                None => {
                    let sec_ver = doc_state
                        .get()
                        .and_then(Result::ok)
                        .and_then(|d| d.secret_version);
                    let can_reveal = doc_state
                        .get()
                        .and_then(Result::ok)
                        .is_some_and(|d| d.can_reveal_secret);
                    let can_manage = doc_state
                        .get()
                        .and_then(Result::ok)
                        .is_some_and(|d| d.can_manage_secret);
                    view! {
                        <section class="vault-bar-v2" aria-label="Vault secret">
                            <div class="vault-bar-v2-left">
                                <span class="vault-bar-v2-icon" aria-hidden="true">
                                    <Icon name=IconName::Lock size=IconSize::Sm />
                                </span>
                                <span class="vault-bar-v2-text">
                                    <strong>"Vault secret"</strong>
                                    {sec_ver.map(|v| view! {
                                        <span class="vault-v2-ver tabular">{format!("v{v}")}</span>
                                    })}
                                    <span class="vault-bar-v2-sub">
                                        {if can_reveal {
                                            " \u{00B7} Read audited"
                                        } else {
                                            " \u{00B7} Reveal unavailable"
                                        }}
                                    </span>
                                </span>
                            </div>
                            <div class="vault-v2-actions">
                                <button
                                    type="button"
                                    class="btn btn-ghost btn-sm"
                                    on:click=move |_| {
                                        let _ = on_open_panel.try_run(DocPanel::Secret);
                                    }
                                >
                                    {if can_manage { "Manage" } else { "Versions" }}
                                </button>
                                {can_reveal.then(|| view! {
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        disabled=move || secret.inline_secret_busy.get()
                                        on:click=move |_| secret.reveal()
                                    >
                                        {move || if secret.inline_secret_busy.get() { "Revealing..." } else { "Reveal" }}
                                    </button>
                                })}
                            </div>
                        </section>
                    }
                    .into_any()
                }
            }}
        </Show>
    }
}
