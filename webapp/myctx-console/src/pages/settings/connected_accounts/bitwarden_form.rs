use leptos::ev;
use leptos::prelude::*;
use myctx_console_api::connected_accounts::{
    ConnectedAccountForm, ConnectedAccountPayload, ConnectedAccountView, ConnectorKindWire,
};
use myctx_types::{
    BitwardenClientId, BitwardenClientSecret, BitwardenLogin, BitwardenSettings,
    ConnectedAccountName, ConnectedAccountUuid,
};

use super::actions::ConnectedAccountActions;
use super::model::BusyAction;
use super::password_list::PasswordListSection;
use crate::api::{ApiClientError, ConsoleApi};
use crate::app::ShellContext;
use crate::systems::system;
use crate::ui::{FlashError, Icon, IconName, IconSize};

#[component]
pub(super) fn BitwardenConnectedAccountEditor(
    api: ConsoleApi,
    initial: Option<(ConnectedAccountView, BitwardenSettings)>,
    live_connected_account: Signal<Option<ConnectedAccountView>>,
    clear_secret_nonce: ReadSignal<u64>,
    focus_secret: bool,
    saving: ReadSignal<bool>,
    server_error: ReadSignal<Option<String>>,
    busy: Signal<Option<BusyAction>>,
    on_back: Callback<()>,
    on_submit: Callback<(Option<ConnectedAccountUuid>, ConnectedAccountPayload)>,
    on_test: Callback<ConnectedAccountView>,
    on_toggle: Callback<ConnectedAccountView>,
    on_delete: Callback<ConnectedAccountView>,
    on_unsaved: Callback<bool>,
    on_auth_err: Callback<ApiClientError>,
    /// What a new account needs besides the login, above the buttons.
    #[prop(optional)]
    children: Option<Children>,
) -> impl IntoView {
    let edit_id = initial.as_ref().map(|(src, _)| src.id);
    let is_edit = edit_id.is_some();
    let (first_name, first_url, first_email) = match initial {
        Some((src, server)) => (src.name, server.base_url, src.username),
        None => ("Bitwarden".to_string(), String::new(), String::new()),
    };
    let name = RwSignal::new(first_name.clone());
    let base_url = RwSignal::new(first_url.clone());
    let email = RwSignal::new(first_email.clone());
    let client_id = RwSignal::new(String::new());
    let client_secret = RwSignal::new(String::new());
    let name_error = RwSignal::new(Option::<String>::None);
    let client_id_ref = NodeRef::<leptos::html::Input>::new();

    on_cleanup(move || {
        let _ = on_unsaved.try_run(false);
    });

    Effect::new(move || {
        let dirty = name.get() != first_name
            || base_url.get() != first_url
            || email.get() != first_email
            || !client_id.get().is_empty()
            || !client_secret.get().is_empty();
        let _ = on_unsaved.try_run(dirty);
    });

    Effect::new(move || {
        if focus_secret && let Some(el) = client_id_ref.get() {
            crate::ui::try_focus(&el);
        }
    });

    // Clear the key after a successful save.
    let mut last_clear_nonce = clear_secret_nonce.get_untracked();
    Effect::new(move || {
        let next = clear_secret_nonce.get();
        if next != last_clear_nonce {
            last_clear_nonce = next;
            client_id.set(String::new());
            client_secret.set(String::new());
        }
    });

    let is_busy = move || saving.get() || busy.get().is_some();

    // The server checks the address, the email and the key.
    let handle_submit = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        name_error.set(None);
        match ConnectedAccountName::try_new(name.get().trim()) {
            Ok(connected_account_name) => {
                let payload = ConnectedAccountPayload {
                    name: connected_account_name,
                    enabled: live_connected_account.get().is_none_or(|src| src.enabled),
                    assistant_access: None,
                    system: ConnectedAccountForm::Bitwarden {
                        settings: BitwardenSettings {
                            base_url: base_url.get().trim().to_string(),
                        },
                        login: BitwardenLogin {
                            email: email.get().trim().to_string(),
                            client_id: BitwardenClientId::new(client_id.get().into()),
                            client_secret: BitwardenClientSecret::new(client_secret.get().into()),
                        },
                    },
                };
                let _ = on_submit.try_run((edit_id, payload));
            }
            Err(err) => name_error.set(Some(err.to_string())),
        }
    };

    let title = move || {
        live_connected_account
            .get()
            .map_or_else(|| "Add Bitwarden".to_string(), |src| src.name)
    };
    let key_placeholder = if is_edit {
        "Leave blank to keep the key"
    } else {
        ""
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
                        <span>"Connected accounts"</span>
                    </button>
                    <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                    <span class="topbar-crumb-title">{title}</span>
                </div>
            </Show>

            <div class="paperless-editor">
                <Show when=move || !is_desktop_rail()>
                    <div class="settings-d2-pane-head">
                        <div class="settings-d2-pane-copy">
                            <h1>{title}</h1>
                        </div>
                    </div>
                </Show>

                {move || name_error.get().or_else(|| server_error.get()).map(|err| view! {
                    <FlashError message=err extra_class="paperless-editor-flash" />
                })}

                {edit_id.map(|connected_account_id| view! {
                    <PasswordListSection
                        api=api
                        connected_account_id=connected_account_id
                        enabled=Signal::derive(move || live_connected_account.get().is_some_and(|src| src.enabled))
                        busy=Signal::derive(is_busy)
                        on_auth_err=on_auth_err
                    />
                })}

                <form class="paperless-form" on:submit=handle_submit>
                    <div class="paperless-field-grid">
                        <div class="field">
                            <label for="bw-name">"Name"</label>
                            <input
                                id="bw-name"
                                type="text"
                                maxlength="80"
                                autocomplete="off"
                                disabled=is_busy
                                prop:value=move || name.get()
                                on:input=move |ev| name.set(event_target_value(&ev))
                            />
                        </div>
                        <div class="field">
                            <label for="bw-url">"Server URL"</label>
                            <input
                                id="bw-url"
                                autocapitalize="none"
                                prop:autocorrect=false
                                spellcheck="false"
                                type="text"
                                maxlength="300"
                                placeholder="https://vault.example.com"
                                autocomplete="off"
                                disabled=is_busy
                                prop:value=move || base_url.get()
                                on:input=move |ev| base_url.set(event_target_value(&ev))
                            />
                        </div>
                    </div>
                    <div class="field">
                        <label for="bw-email">"Email of the account"</label>
                        <input
                            id="bw-email"
                            autocapitalize="none"
                            prop:autocorrect=false
                            spellcheck="false"
                            type="text"
                            maxlength="256"
                            placeholder="alice@example.com"
                            autocomplete="off"
                            disabled=is_busy
                            prop:value=move || email.get()
                            on:input=move |ev| email.set(event_target_value(&ev))
                        />
                    </div>
                    <div class="paperless-field-grid">
                        <div class="field">
                            <label for="bw-client-id">"Client ID"</label>
                            <input
                                id="bw-client-id"
                                autocapitalize="none"
                                prop:autocorrect=false
                                spellcheck="false"
                                aria-describedby="bw-key-hint"
                                node_ref=client_id_ref
                                type="text"
                                maxlength="256"
                                placeholder=key_placeholder
                                autocomplete="off"
                                disabled=is_busy
                                prop:value=move || client_id.get()
                                on:input=move |ev| client_id.set(event_target_value(&ev))
                            />
                        </div>
                        <div class="field">
                            <label for="bw-client-secret">"Client secret"</label>
                            <input
                                id="bw-client-secret"
                                aria-describedby="bw-key-hint"
                                type="password"
                                maxlength="256"
                                placeholder=key_placeholder
                                autocomplete="off"
                                disabled=is_busy
                                prop:value=move || client_secret.get()
                                on:input=move |ev| client_secret.set(event_target_value(&ev))
                            />
                        </div>
                    </div>
                    <p class="hint" id="bw-key-hint">
                        "Your personal API key, from the security settings of the web vault. It cannot open the vault. Encrypted; hidden from assistants. Never enter your master password here."
                    </p>

                    {children.map(|children| children())}
                    <div class="paperless-form-footer">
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
                                "Connect Bitwarden"
                            }}
                        </button>
                    </div>
                </form>

                <ConnectedAccountActions
                    live_connected_account=live_connected_account
                    busy=busy
                    saving=saving
                    pause_hint="Your phone is not asked, and an open request ends."
                    delete_hint=system(ConnectorKindWire::Bitwarden).delete_hint
                    on_test=on_test
                    on_toggle=on_toggle
                    on_delete=on_delete
                />
            </div>
        </>
    }
}
