use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::{
    AnswerQuestionRequest, ApproveTrashRequest, FileDeleteView, FileToDeleteView, MailDeleteView,
    MailToDeleteView, QuestionView,
};
use url::Url;

use crate::api::{ApiClientError, ConsoleApi};
use crate::components::RouteLink;
use crate::pages::access::question::{AboutApp, AppNames, CLOSED, count_open, focus_when_shown};
use crate::routes::ConsoleRoute;
use crate::ui::{AliveGuard, FlashError, format_day_time_ts};

pub(super) enum ToTrash {
    Mail(MailDeleteView),
    Files(FileDeleteView),
}

impl ToTrash {
    pub(super) fn take(question: &mut QuestionView) -> Option<Self> {
        question
            .mail_delete
            .take()
            .map(Self::Mail)
            .or_else(|| question.file_delete.take().map(Self::Files))
    }
}

/// Keep the order from the question and send only the positions the person selected.
#[component]
pub(super) fn TrashForm(
    api: ConsoleApi,
    question: QuestionView,
    items: ToTrash,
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
    let (count, account, heading, warning, denial) = match &items {
        ToTrash::Mail(mail) => (
            mail.mails.len(),
            mail.connected_account.to_string(),
            " asks to move mail to the trash",
            "Uncheck any mail you want to keep. In Gmail the move affects all labels. Gmail drafts cannot be moved here. Your mailbox may empty its trash automatically.",
            "If you deny this, this assistant cannot ask to move any mail from this mailbox to the trash for one day.",
        ),
        ToTrash::Files(files) => (
            files.files.len(),
            files.connected_account.to_string(),
            " asks to move documents to the trash",
            "Uncheck any document you want to keep. Each selected document and all its versions go to the trash of this account. The account may empty its trash automatically.",
            "If you deny this, this assistant cannot ask to move any document from this account to the trash for one day.",
        ),
    };
    let items = StoredValue::new(items);
    let checks = (0..count).map(|_| RwSignal::new(true)).collect::<Vec<_>>();
    let row_checks = StoredValue::new(checks.clone());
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
            Some(items.with_value(|items| match items {
                ToTrash::Mail(mail) => client.approve_mail_delete(
                    id,
                    &ApproveTrashRequest {
                        seen: mail.seen.clone(),
                        selected,
                    },
                ),
                ToTrash::Files(files) => client.approve_file_delete(
                    id,
                    &ApproveTrashRequest {
                        seen: files.seen.clone(),
                        selected,
                    },
                ),
            }))
        } else {
            None
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = match approval {
                Some(call) => call.await.map(|_| "Move approved"),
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
                <h2><bdi>{question.agent_name.clone()}</bdi>{heading}</h2>
                <p>"This changes the connected account "<bdi>{account.clone()}</bdi>". Copies saved in myctx stay as they are."</p>
                <p class="question-lasting">{warning}</p>
                <div class="question-records">
                    {items.with_value(|items| match items {
                        ToTrash::Mail(mail) => mail.mails.iter().cloned().zip(row_checks.get_value())
                            .enumerate().map(|(index, (mail, on))| mail_row(index + 1, mail, on, busy)).collect_view().into_any(),
                        ToTrash::Files(files) => files.files.iter().cloned().zip(row_checks.get_value())
                            .map(|(file, on)| file_row(file, on, busy)).collect_view().into_any(),
                    })}
                </div>
                <p aria-live="polite">{move || format!("{} selected", selected.get().len())}</p>
                <p class="question-note">{denial}</p>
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

fn checkbox(on: RwSignal<bool>, busy: RwSignal<bool>) -> impl IntoView {
    view! {
        <input type="checkbox"
            prop:checked=move || on.get()
            disabled=move || busy.get()
            on:change=move |ev| on.set(event_target_checked(&ev))
        />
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
                    {checkbox(on, busy)}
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

fn file_row(file: FileToDeleteView, on: RwSignal<bool>, busy: RwSignal<bool>) -> impl IntoView {
    let date = file
        .date
        .map(format_day_time_ts)
        .unwrap_or_else(|| "Date unknown".into());
    let link = Url::parse(&file.link).ok().filter(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
    });
    let title = if file.title.trim().is_empty() {
        "Untitled document".into()
    } else {
        file.title
    };
    view! {
        <div class="question-record">
            <div class="question-record-head">
                <label>
                    {checkbox(on, busy)}
                    <span class="question-name">
                        <strong><bdi>{title}</bdi></strong>
                        {file.filename.map(|name| view! { <small><bdi>{name}</bdi></small><br/> })}
                        <small>{date}</small>
                    </span>
                </label>
                {link.map(|url| view! {
                    <a href=url.to_string() target="_blank" rel="noopener noreferrer">"Open document"</a>
                })}
            </div>
        </div>
    }
}
