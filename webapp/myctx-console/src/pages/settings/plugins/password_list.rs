use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::plugins::{
    PasswordAnswerView, PasswordListResponse, PasswordListView, PasswordRequestView,
};
use myctx_types::PluginUuid;

use crate::api::{ApiCall, ApiClientError, ConsoleApi};
use crate::routes::is_auth_redirect_error;
use crate::ui::{
    AliveGuard, FlashError, GenCounter, Icon, IconName, IconSize, SectionHead, TimerSlot,
    format_relative_past_ts,
};

/// The server asks Bitwarden at most every four seconds.
const CHECK_EVERY: Duration = Duration::from_secs(5);
/// 15 minutes without a connection. No request lasts longer.
const MAX_LOST: u32 = 180;
const DENIED: &str = "You refused the request on your phone. The list did not change.";
const GONE: &str = "The request ended without an answer. Ask your phone again.";

#[derive(Clone)]
enum Step {
    Loading,
    Idle,
    Starting,
    /// The phone shows the same words.
    Asked(PasswordRequestView),
    /// The request is over, and the page looks if there is a new list.
    Ending,
    Updated,
    /// Why there is no new list.
    Failed(String),
}

#[derive(Clone, Copy)]
struct ListRequest {
    api: StoredValue<ConsoleApi, LocalStorage>,
    plugin_id: PluginUuid,
    /// `None` until it loaded.
    known: RwSignal<Option<PasswordListResponse>>,
    step: RwSignal<Step>,
    alive: AliveGuard,
    calls: GenCounter,
    timer: TimerSlot,
    on_auth_err: Callback<ApiClientError>,
}

impl ListRequest {
    /// Send one call. Its answer does not count any more once something newer began.
    fn send<T: 'static>(
        self,
        call: impl FnOnce(&ConsoleApi) -> ApiCall<T>,
        then: impl FnOnce(Result<T, ApiClientError>) + 'static,
    ) where
        ApiCall<T>: IntoFuture<Output = Result<T, ApiClientError>>,
    {
        self.timer.clear();
        let (Some(call), Some(alive), Some((seq, latest))) = (
            self.api.try_with_value(call),
            self.alive.token(),
            self.calls.next_token(),
        ) else {
            return;
        };
        spawn_local(async move {
            let res = call.await;
            if !alive.load(Ordering::Acquire) || latest.load(Ordering::Acquire) != seq {
                return;
            }
            match res {
                Err(err) if is_auth_redirect_error(&err) => {
                    let _ = self.on_auth_err.try_run(err);
                }
                res => then(res),
            }
        });
    }

    fn load(self) {
        self.step.set(Step::Loading);
        self.send(
            |api| api.password_list(self.plugin_id),
            move |res| match res {
                Ok(known) => {
                    self.known.set(Some(known));
                    self.step.set(Step::Idle);
                }
                Err(err) => self.step.set(Step::Failed(err.message)),
            },
        );
    }

    fn ask(self) {
        // A double click can be faster than the disabled button.
        if matches!(self.step.get_untracked(), Step::Starting) {
            return;
        }
        self.step.set(Step::Starting);
        self.send(
            |api| api.request_password_list(self.plugin_id),
            move |res| match res {
                Ok(asked) => {
                    self.step.set(Step::Asked(asked));
                    self.check_later(0);
                }
                Err(err) => self.step.set(Step::Failed(err.message)),
            },
        );
    }

    /// `lost` is how many looks in a row had no connection.
    fn check_later(self, lost: u32) {
        self.timer.schedule(CHECK_EVERY, move || self.check(lost));
    }

    fn check(self, lost: u32) {
        self.send(
            |api| api.check_password_request(self.plugin_id),
            move |res| match res {
                Ok(PasswordAnswerView::Updated { list }) => {
                    self.known
                        .set(Some(PasswordListResponse { list: Some(list) }));
                    self.step.set(Step::Updated);
                }
                Ok(PasswordAnswerView::Denied) => self.step.set(Step::Failed(DENIED.to_string())),
                Ok(PasswordAnswerView::Waiting) => self.check_later(0),
                Ok(PasswordAnswerView::Gone) => self.end(),
                // A phone cuts the connections of this page while Bitwarden is in front of it.
                Err(err) if err.status == 0 && lost < MAX_LOST => self.check_later(lost + 1),
                Err(err) if err.status == 0 => self.end(),
                Err(err) => self.step.set(Step::Failed(err.message)),
            },
        );
    }

    /// Nobody can answer any more. But the answer that brought the new list may have been lost on its way.
    fn end(self) {
        self.step.set(Step::Ending);
        self.send(
            |api| api.password_list(self.plugin_id),
            move |res| match res {
                Ok(now) => {
                    let read_at =
                        |known: &PasswordListResponse| known.list.as_ref().map(|list| list.read_at);
                    let before = self.known.get_untracked();
                    let is_new = before.is_some_and(|before| read_at(&now) > read_at(&before));
                    self.known.set(Some(now));
                    self.step.set(if is_new {
                        Step::Updated
                    } else {
                        Step::Failed(GONE.to_string())
                    });
                }
                Err(err) => self.step.set(Step::Failed(err.message)),
            },
        );
    }
}

fn describe(list: &PasswordListView) -> String {
    let items = if list.items == 1 { "item" } else { "items" };
    let read = format_relative_past_ts(list.read_at);
    let known = format!("{} {items}, read {read}", list.items);
    match list.unreadable {
        0 => known,
        left_out => format!("{known}. {left_out} could not be read"),
    }
}

/// What the server knows of a vault, and the button that asks the phone for it.
#[component]
pub(super) fn PasswordListSection(
    api: ConsoleApi,
    plugin_id: PluginUuid,
    enabled: Signal<bool>,
    /// While the plugin is saved, paused, tested or deleted.
    busy: Signal<bool>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let state = ListRequest {
        api: StoredValue::new_local(api),
        plugin_id,
        known: RwSignal::new(None),
        step: RwSignal::new(Step::Loading),
        alive: AliveGuard::new(),
        calls: GenCounter::new(),
        timer: TimerSlot::new(),
        on_auth_err,
    };
    let step = state.step;
    let title = move || match (state.known.get(), step.get()) {
        (Some(PasswordListResponse { list: Some(list) }), _) => describe(&list),
        (Some(_), _) => "Nothing read yet".to_string(),
        (None, Step::Loading) => "Loading...".to_string(),
        (None, _) => "The list did not load".to_string(),
    };

    // A pause ends the request on the server too.
    let enabled = Memo::new(move |_| enabled.get());
    Effect::new(move || {
        enabled.track();
        state.load();
    });

    view! {
        <section class="section-block" aria-label="Password list">
            <SectionHead title="Password list" />
            <div class="flush-list">
                <div class="flush-row">
                    <div class="row-main">
                        <span class="row-title">
                            {title}
                        </span>
                        <span class="row-sub row-sub-full">
                            "Encrypted: for each item its kind, name, web addresses and apps, username, folder and collections, the names of your own fields, and which secrets it has. The secrets stay in Bitwarden. Your phone is asked each time that you update the list. An assistant can search it only with \"Use passwords\", and your phone is not asked then."
                        </span>
                    </div>
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || {
                            !enabled.get() || busy.get()
                                || matches!(step.get(), Step::Loading | Step::Starting | Step::Ending)
                        }
                        on:click=move |_| state.ask()
                    >
                        {move || match step.get() {
                            Step::Starting => "Asking...",
                            Step::Asked(_) => "Ask again",
                            Step::Loading | Step::Idle | Step::Ending | Step::Updated | Step::Failed(_) => "Update the list",
                        }}
                    </button>
                </div>
            </div>
            // It is there from the start, so that a screen reader says what changes in it.
            <div role="status">{move || match step.get() {
                Step::Asked(asked) => view! {
                    <div class="flash">
                        <span class="flash-content">
                            <span class="flash-icon"><Icon name=IconName::Key size=IconSize::Sm /></span>
                            <span>
                                "Open Bitwarden on your phone. Approve only if it shows these words: "
                                <strong>{asked.words}</strong>
                            </span>
                        </span>
                    </div>
                }.into_any(),
                Step::Updated => view! { <div class="flash"><span class="flash-content">"The list was updated."</span></div> }.into_any(),
                _ => ().into_any(),
            }}</div>
            {move || match step.get() {
                Step::Failed(why) => Some(view! { <FlashError message=why /> }),
                _ => None,
            }}
        </section>
    }
}
