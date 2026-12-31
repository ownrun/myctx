use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::AskedPasswordView;
use myctx_types::QuestionUuid;

use crate::api::{ApiClientError, ConsoleApi};
use crate::ui::{AliveGuard, FlashError, PhoneWords, TimerSlot, format_secret};

/// No request to the phone lasts longer. The clock of this device can be wrong, so it does not count until `ends_at`.
const PHONE_WAITS: Duration = Duration::from_secs(15 * 60);
const TOO_LATE: &str = "The request on your phone is over. Ask the phone again if your assistant did not get the secret.";

/// Which secret an assistant asks for.
#[component]
pub(super) fn AskedPassword(password: AskedPasswordView) -> impl IntoView {
    let secret = format_secret(&password.key, password.label.as_deref());
    view! {
        <dl class="question-password">
            <dt>"Secret"</dt>
            <dd><strong><bdi>{secret}</bdi></strong></dd>
            <dt>"Item"</dt>
            <dd><bdi>{password.item}</bdi></dd>
            {password.username.map(|username| view! {
                <dt>"Username"</dt>
                <dd><bdi>{username}</bdi></dd>
            })}
            <dt>"Password manager"</dt>
            <dd><bdi>{password.connected_account}</bdi></dd>
        </dl>
    }
}

#[derive(Clone)]
enum Step {
    Idle,
    Asking,
    /// The phone shows the same words.
    Asked(String),
    Failed(String),
}

/// After the person allowed it here, they allow it on their phone.
#[component]
pub(super) fn AskPhone(
    api: StoredValue<ConsoleApi>,
    id: QuestionUuid,
    /// The person allowed it just now, so nobody has to press the button.
    at_once: bool,
    /// Nobody can ask the phone for this any more.
    on_closed: Callback<()>,
    on_auth_err: Callback<ApiClientError>,
    /// The button to deny it.
    children: Children,
) -> impl IntoView {
    let step = RwSignal::new(Step::Idle);
    let alive = AliveGuard::new();
    let timer = TimerSlot::new();
    let ask = move || {
        let (Some(alive), Some(client)) = (alive.token(), api.try_get_value()) else {
            return;
        };
        // The button stays enabled, because a disabled one loses the focus.
        if matches!(step.get_untracked(), Step::Asking) {
            return;
        }
        step.set(Step::Asking);
        timer.clear();
        spawn_local(async move {
            let res = client.ask_phone_for_password(id).await;
            if !alive.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(asked) => {
                    step.set(Step::Asked(asked.words));
                    timer.schedule(PHONE_WAITS, move || {
                        step.set(Step::Failed(TOO_LATE.to_string()));
                    });
                }
                Err(err) if err.requires_auth_redirect() => {
                    let _ = on_auth_err.try_run(err);
                }
                Err(err) if err.status == 404 => on_closed.run(()),
                Err(err) => step.set(Step::Failed(err.message)),
            }
        });
    };
    if at_once {
        ask();
    }
    view! {
        // It is there from the start, so that a screen reader says what changes in it.
        <div role="status">{move || match step.get() {
            Step::Asked(words) => Some(view! { <PhoneWords words /> }),
            _ => None,
        }}</div>
        {move || match step.get() {
            Step::Failed(message) => Some(view! { <FlashError message /> }),
            _ => None,
        }}
        <div class="question-actions">
            <button
                type="button"
                class="btn"
                aria-disabled=move || matches!(step.get(), Step::Asking).to_string()
                on:click=move |_| ask()
            >
                {move || match step.get() {
                    Step::Idle => "Ask the phone",
                    Step::Asking => "Asking...",
                    Step::Asked(_) | Step::Failed(_) => "Ask the phone again",
                }}
            </button>
            {children()}
        </div>
    }
}
