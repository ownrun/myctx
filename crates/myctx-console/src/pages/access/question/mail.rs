use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::{
    AnswerQuestionRequest, ApproveMailDeleteRequest, MailDeleteView, MailToDeleteView, QuestionView,
};

use crate::api::{ApiClientError, ConsoleApi};
use crate::components::RouteLink;
use crate::pages::access::question::{AboutApp, AppNames, CLOSED, count_open, focus_when_shown};
use crate::routes::ConsoleRoute;
use crate::ui::{AliveGuard, FlashError, format_day_time_ts};

/// Keep the order from the question and send only the positions the person selected.
#[component]
pub(super) fn MailDeleteForm(
    api: ConsoleApi,
    question: QuestionView,
    mail: MailDeleteView,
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
    let checks: Vec<_> = mail.mails.iter().map(|_| RwSignal::new(true)).collect();
    let rows = StoredValue::new(
        mail.mails
            .into_iter()
            .zip(checks.iter().copied())
            .collect::<Vec<_>>(),
    );
    let selected = Memo::new(move |_| {
        checks
            .iter()
            .enumerate()
            .filter_map(|(index, on)| on.get().then_some(index))
            .collect::<Vec<_>>()
    });
    let answer = move |move_to_trash: bool| {
        if busy.get_untracked() || done.get_untracked().is_some() {
            return;
        }
        let Some(alive) = alive.token() else {
            return;
        };
        let client = api.get_value();
        let approval = if move_to_trash {
            let selected = selected.get_untracked();
            if selected.is_empty() {
                return;
            }
            Some(ApproveMailDeleteRequest {
                seen: seen.get_value(),
                selected,
            })
        } else {
            None
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = match approval {
                Some(req) => client
                    .approve_mail_delete(id, &req)
                    .await
                    .map(|_| "Move approved"),
                None => client
                    .answer_question(
                        id,
                        &AnswerQuestionRequest {
                            allow: Vec::new(),
                            seen: None,
                        },
                    )
                    .await
                    .map(|_| "Denied"),
            };
            let title = match result {
                Ok(title) => title,
                Err(err) if err.status == 404 => CLOSED,
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else if alive.load(Ordering::Acquire) {
                        error.set(Some(err.message));
                    }
                    let _ = busy.try_set(false);
                    return;
                }
            };
            let _ = done.try_set(Some(title));
            count_open(&client, on_pending_count).await;
        });
    };

    let app = StoredValue::new(AppNames::of(&question));
    let until = format_day_time_ts(question.answer_until);
    let account = mail.connected_account.into_inner();
    let actions = ConsoleRoute::Actions {
        assistant: Some(question.agent_id),
        access_only: false,
    };
    let why = question.why.filter(|text| !text.trim().is_empty());
    move || {
        if let Some(title) = done.get() {
            return view! {
                <section class="question">
                    <h2 tabindex="-1" node_ref=focus_when_shown()>{title}</h2>
                    <p>"Check the results in "<RouteLink route=actions.clone() on_navigate>"What assistants did"</RouteLink>"."</p>
                </section>
            }.into_any();
        }
        view! {
            <section class="question">
                <div class="question-state">
                    <strong>"Waiting for you"</strong>
                    <span>{format!("Open until {until}")}</span>
                </div>
                <h2><bdi>{question.agent_name.clone()}</bdi>" asks to move mail to the trash"</h2>
                <p>"This changes the mailbox "<bdi>{account.clone()}</bdi>". Copies saved in myctx stay as they are."</p>
                <p class="question-lasting">"Uncheck any mail you want to keep. In Gmail the move affects all labels. Gmail drafts cannot be moved here. Your mailbox may empty its trash automatically."</p>
                <div class="question-records">
                    {rows.get_value().into_iter().enumerate().map(|(index, (mail, on))| mail_row(index + 1, mail, on, busy)).collect_view()}
                </div>
                <p aria-live="polite">{move || format!("{} selected", selected.get().len())}</p>
                <p class="question-note">"If you deny this, this assistant cannot ask to move any mail from this mailbox to the trash for one day."</p>
                {move || error.get().map(|message| view! { <FlashError message /> })}
                <div class="question-actions">
                    <button type="button" class="btn btn-danger"
                        disabled=move || busy.get() || selected.get().is_empty()
                        on:click=move |_| answer(true)>"Move to trash"</button>
                    <button type="button" class="btn" disabled=move || busy.get()
                        on:click=move |_| answer(false)>"Deny"</button>
                </div>
                {why.clone().map(|why| view! {
                    <div class="question-why">
                        <small>"The assistant says"</small>
                        <p><bdi>{why}</bdi></p>
                    </div>
                })}
                <AboutApp app=app.get_value() />
            </section>
        }.into_any()
    }
}

fn mail_row(
    number: usize,
    mail: MailToDeleteView,
    on: RwSignal<bool>,
    busy: RwSignal<bool>,
) -> impl IntoView {
    let date = mail
        .date
        .map(format_day_time_ts)
        .unwrap_or_else(|| "Date unknown".into());
    let subject = if mail.subject.trim().is_empty() {
        "No subject".into()
    } else {
        mail.subject
    };
    let sender = if mail.sender.trim().is_empty() {
        "Sender unknown".into()
    } else {
        mail.sender
    };
    view! {
        <div class="question-record">
            <div class="question-record-head">
                <label>
                    <input type="checkbox"
                        prop:checked=move || on.get()
                        disabled=move || busy.get()
                        on:change=move |ev| on.set(event_target_checked(&ev))
                    />
                    <span class="question-name">
                        <strong>{format!("Mail {number}. ")}<bdi>{subject}</bdi></strong>
                        <small>"From "<bdi>{sender}</bdi></small><br/>
                        <small>"In "<bdi>{mail.folder.into_inner()}</bdi>" - "{date}</small>
                    </span>
                </label>
            </div>
        </div>
    }
}
