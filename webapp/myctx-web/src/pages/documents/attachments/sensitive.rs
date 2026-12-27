use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_types::RecordUuid;
use myctx_wire::content::{ContentFileView, SetSensitiveRequest};

use crate::api::{ApiClientError, ConsoleApi};
use crate::routes::FlashMessage;
use crate::ui::{AliveGuard, ConfirmDialogSpec, ConfirmModal};

/// Marks one attached file as sensitive, or takes the mark away, after a question.
#[derive(Clone, Copy)]
pub(super) struct SensitiveToggle {
    pub busy_file: ReadSignal<Option<RecordUuid>>,
    set_busy_file: WriteSignal<Option<RecordUuid>>,
    confirm: ReadSignal<Option<ContentFileView>>,
    pub set_confirm: WriteSignal<Option<ContentFileView>>,
}

impl SensitiveToggle {
    pub(super) fn new() -> Self {
        let (busy_file, set_busy_file) = signal(None);
        let (confirm, set_confirm) = signal(None);
        Self {
            busy_file,
            set_busy_file,
            confirm,
            set_confirm,
        }
    }
}

#[component]
pub(super) fn ConfirmSensitive(
    toggle: SensitiveToggle,
    api_store: StoredValue<ConsoleApi>,
    alive: AliveGuard,
    on_reload_doc: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let execute = Callback::new(move |()| {
        let Some(file) = toggle.confirm.get_untracked() else {
            return;
        };
        let (Some(client), Some(alive_tok)) = (api_store.try_get_value(), alive.token()) else {
            return;
        };
        toggle.set_busy_file.set(Some(file.id));
        spawn_local(async move {
            let req = SetSensitiveRequest {
                expected_revision: file.revision,
                sensitive: !file.sensitive,
                also: Vec::new(),
                reason: None,
            };
            let res = client.set_sensitive(file.id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                crate::ui::report_browser_error(res, "change whether a file is sensitive");
                return;
            }
            toggle.set_confirm.set(None);
            toggle.set_busy_file.set(None);
            match res {
                Ok(_) => {
                    let _ = on_flash.try_run(FlashMessage::ok(if file.sensitive {
                        "The file is no longer sensitive."
                    } else {
                        "The file is now sensitive."
                    }));
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) if err.requires_auth_redirect() => {
                    let _ = on_auth_err.try_run(err);
                }
                Err(err) => {
                    let _ = on_flash.try_run(FlashMessage::err(err.message));
                }
            }
        });
    });

    view! {
        {move || toggle.confirm.get().map(|file| {
            let spec = if file.sensitive {
                ConfirmDialogSpec {
                    title: format!("Is {} not sensitive?", file.filename),
                    body: "Assistants with access to files can then read it without asking.".to_string(),
                    confirm_label: "Not sensitive".to_string(),
                    danger: true,
                }
            } else {
                ConfirmDialogSpec {
                    title: format!("Mark {} as sensitive?", file.filename),
                    body: "Assistants then have to ask you before they read it.".to_string(),
                    confirm_label: "Mark as sensitive".to_string(),
                    danger: false,
                }
            };
            view! {
                <ConfirmModal
                    spec=spec
                    busy=Signal::derive(move || toggle.busy_file.get().is_some())
                    on_confirm=execute
                    on_cancel=Callback::new(move |()| toggle.set_confirm.set(None))
                />
            }
        })}
    }
}
