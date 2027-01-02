//! Review one resolved message. A click can confirm only the exact message shown here.

use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::{
    AnswerQuestionRequest, ApproveMailSendRequest, MailSendView, QuestionView,
};
use myctx_types::{MailAddress, MailChangeState};

use crate::api::{ApiClientError, ConsoleApi};
use crate::components::RouteLink;
use crate::pages::access::question::{AboutApp, AppNames, count_open, focus_when_shown};
use crate::routes::ConsoleRoute;
use crate::ui::{AliveGuard, FlashError, format_day_time_ts};

const UNKNOWN: &str = "The mail may have been sent. Check before sending again.";

fn addresses(list: &[MailAddress]) -> String {
    list.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

#[component]
pub(super) fn SendForm(
    api: ConsoleApi,
    question: QuestionView,
    mail: MailSendView,
    on_navigate: Callback<ConsoleRoute>,
    on_pending_count: Callback<usize>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let api = StoredValue::new(api);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(None::<String>);
    let done = RwSignal::new(None::<&'static str>);
    let id = question.id;
    let seen = StoredValue::new(mail.seen);
    let answer = move |send: bool| {
        if busy.get_untracked() || done.get_untracked().is_some() {
            return;
        }
        let Some(alive) = alive.token() else {
            return;
        };
        let client = api.get_value();
        busy.set(true);
        error.set(None);
        let seen = seen.get_value();
        spawn_local(async move {
            let result = if send {
                client
                    .approve_mail_send(id, &ApproveMailSendRequest { seen })
                    .await
                    .map(|answer| match answer.state {
                        MailChangeState::Done => "The mail server accepted the message.",
                        MailChangeState::Failed => "The mail was not sent.",
                        MailChangeState::Unknown => UNKNOWN,
                    })
            } else {
                client
                    .answer_question(
                        id,
                        &AnswerQuestionRequest {
                            allow: Vec::new(),
                            seen: None,
                        },
                    )
                    .await
                    .map(|_| "Denied")
            };
            let title = match result {
                Ok(title) => title,
                Err(err) if err.requires_auth_redirect() => {
                    let _ = on_auth_err.try_run(err);
                    return;
                }
                // A lost HTTP response can follow a successful submission. Never offer a second click.
                Err(_) if send => UNKNOWN,
                Err(err) => {
                    if alive.load(Ordering::Acquire) {
                        error.set(Some(err.message));
                        busy.set(false);
                    }
                    return;
                }
            };
            let _ = done.try_set(Some(title));
            count_open(&client, on_pending_count).await;
        });
    };

    let app = StoredValue::new(AppNames::of(&question));
    let until = format_day_time_ts(question.answer_until);
    let actions = ConsoleRoute::Actions {
        assistant: Some(question.agent_id),
        access_only: false,
    };
    let why = question.why.filter(|text| !text.trim().is_empty());
    let preview = mail.preview;
    let to = addresses(&preview.to);
    let cc = addresses(&preview.cc);
    let subject = preview
        .subject
        .map_or_else(|| "No subject".to_owned(), |s| s.to_string());
    move || {
        if let Some(title) = done.get() {
            return view! {
                <section class="question">
                    <h2 tabindex="-1" node_ref=focus_when_shown()>{title}</h2>
                    <p>"Check the result in "<RouteLink route=actions.clone() on_navigate>"What assistants did"</RouteLink>"."</p>
                </section>
            }.into_any();
        }
        view! {
            <section class="question">
                <div class="question-state">
                    <strong>"Waiting for you"</strong>
                    <span>{format!("Open until {until}")}</span>
                </div>
                <h2><bdi>{question.agent_name.clone()}</bdi>" asks to send one mail"</h2>
                {why.clone().map(|why| view! {
                    <div class="question-why">
                        <small>"The assistant says"</small>
                        <p><bdi>{why}</bdi></p>
                    </div>
                })}
                <dl class="question-password">
                    <dt>"Account"</dt><dd><bdi>{mail.connected_account.to_string()}</bdi></dd>
                    <dt>"From"</dt><dd><bdi>{preview.from.to_string()}</bdi></dd>
                    <dt>"To"</dt><dd><bdi>{to.clone()}</bdi></dd>
                    <dt>"Cc"</dt><dd><bdi>{if cc.is_empty() { "None".to_owned() } else { cc.clone() }}</bdi></dd>
                    <dt>"Subject"</dt><dd><bdi class="question-mail">{subject.clone()}</bdi></dd>
                </dl>
                <div class="question-records">
                    <div class="question-record question-mail" dir="auto">{preview.text.as_ref().expose().to_owned()}</div>
                </div>
                <p class="question-lasting">"Check every address and the whole message. Once sent, this mail cannot be recalled in myctx."</p>
                <p class="question-note">"If you deny this, the assistant cannot ask to send mail from this account for one day."</p>
                {move || error.get().map(|message| view! { <FlashError message /> })}
                <div class="question-actions">
                    <button type="button" class="btn btn-primary" disabled=move || busy.get()
                        on:click=move |_| answer(true)>"Send mail"</button>
                    <button type="button" class="btn" disabled=move || busy.get()
                        on:click=move |_| answer(false)>"Deny"</button>
                </div>
                <AboutApp app=app.get_value() />
            </section>
        }.into_any()
    }
}
