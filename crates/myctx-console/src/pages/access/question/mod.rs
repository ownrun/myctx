mod model;
mod password;
mod send;
mod trash;

use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::{
    AllowedRecord, AnswerQuestionRequest, ApprovalTime, ChangeView, QuestionRecordView,
};
use myctx_types::{QuestionUuid, RecordLevel, RecordUuid, Username};

use crate::api::{ApiClientError, ConsoleApi};
use crate::components::{Loaded, PageFrame, RouteLink};
use crate::pages::access::change_details::change_details;
use crate::pages::access::question::model::{
    TIMES, allow_label, count_of_records, describe_record, level_choices,
};
use crate::pages::access::question::password::{AskPhone, AskedPassword};
use crate::pages::access::question::send::SendForm;
use crate::pages::access::question::trash::{ToTrash, TrashForm};
use crate::routes::{ConsoleRoute, SettingsRoute};
use crate::ui::{
    AliveGuard, EmptyState, FlashError, RadioLine, format_day_time, format_day_time_ts, try_focus,
};

const CLOSED: &str = "This question is no longer open.";
const THEN_THE_PHONE: &str =
    "Your phone has to allow it too. After that, go back to your assistant to continue.";

/// What an assistant asks for, and the answer of the person.
#[component]
pub fn QuestionView(
    api: ConsoleApi,
    id: QuestionUuid,
    username: Username,
    on_navigate: Callback<ConsoleRoute>,
    on_pending_count: Callback<usize>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let load_api = api.clone();
    view! {
        <PageFrame title=Signal::stored("Question".to_string())>
            <Loaded
                load=move || load_api.question(id)
                missing=CLOSED
                on_auth_err=on_auth_err
                show=move |mut question| match (question.mail_send.take(), ToTrash::take(&mut question), question.change.take()) {
                    (Some(mail), _, _) => view! {
                        <SendForm api=api.clone() question mail on_navigate on_pending_count on_auth_err />
                    }.into_any(),
                    (None, Some(items), _) => view! {
                        <TrashForm api=api.clone() question items on_navigate on_pending_count on_auth_err />
                    }.into_any(),
                    (None, None, Some(change)) => view! {
                        <ChangeForm api=api.clone() question change on_navigate on_pending_count on_auth_err />
                    }.into_any(),
                    (None, None, None) => view! {
                        <QuestionForm
                            api=api.clone()
                            question
                            username=username.clone()
                            on_navigate
                            on_pending_count
                            on_auth_err
                        />
                    }.into_any(),
                }
            />
        </PageFrame>
    }
}

/// What the person has chosen for one record so far.
#[derive(Clone)]
struct Choice {
    record: QuestionRecordView,
    on: RwSignal<bool>,
    level: RwSignal<RecordLevel>,
    time: RwSignal<ApprovalTime>,
}

#[derive(Clone)]
enum Outcome {
    /// Somebody answered before, or the time of the question is over.
    Closed,
    Answered {
        title: &'static str,
        lines: Vec<String>,
    },
}

#[component]
fn QuestionForm(
    api: ConsoleApi,
    question: myctx_console_api::access::QuestionView,
    username: Username,
    on_navigate: Callback<ConsoleRoute>,
    on_pending_count: Callback<usize>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let busy = RwSignal::new(false);
    let error = RwSignal::new(Option::<String>::None);
    let outcome = RwSignal::new(Option::<Outcome>::None);
    let unidentified = question.unidentified;
    let choices: Vec<Choice> = question
        .records
        .iter()
        .map(|record| Choice {
            on: RwSignal::new(true),
            level: RwSignal::new(record.asked.min(record.most)),
            time: RwSignal::new(if unidentified {
                ApprovalTime::TenMinutes
            } else {
                ApprovalTime::OneDay
            }),
            record: record.clone(),
        })
        .collect();
    let all = choices.len();
    let several = all > 1;
    let agent_name = StoredValue::new(question.agent_name.clone());
    let api = StoredValue::new(api);
    let chosen = {
        let ticks: Vec<_> = choices.iter().map(|choice| choice.on).collect();
        Memo::new(move |_| ticks.iter().filter(|on| on.get()).count())
    };

    let answer = {
        let choices = StoredValue::new(choices.clone());
        move |allow_any: bool| {
            let (Some(alive), Some(client)) = (alive.token(), api.try_get_value()) else {
                return;
            };
            if busy.get_untracked() {
                return;
            }
            let choices = choices.get_value();
            let allow: Vec<AllowedRecord> = choices
                .iter()
                .filter(|choice| allow_any && choice.on.get_untracked())
                .map(|choice| AllowedRecord {
                    id: choice.record.id,
                    level: choice.level.get_untracked(),
                    time: choice.time.get_untracked(),
                })
                .collect();
            busy.set(true);
            error.set(None);
            spawn_local(async move {
                let answered = client
                    .answer_question(
                        question.id,
                        &AnswerQuestionRequest {
                            allow: allow.clone(),
                            seen: None,
                        },
                    )
                    .await;
                let next = match answered {
                    Ok(done) => Outcome::Answered {
                        title: match (allow.is_empty(), done.allowed.is_empty()) {
                            (true, _) => "Denied",
                            (false, true) => "Nothing was allowed",
                            (false, false) => "Allowed",
                        },
                        lines: outcome_lines(
                            &choices,
                            &allow,
                            &done.allowed,
                            &agent_name.try_get_value().unwrap_or_default(),
                        ),
                    },
                    Err(err) if err.status == 404 => Outcome::Closed,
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
                let _ = outcome.try_set(Some(next));
                count_open(&client, on_pending_count).await;
            });
        }
    };

    let until = format_day_time_ts(question.answer_until);
    let app = AppNames::of(&question);
    let agent = ConsoleRoute::Settings(SettingsRoute::agents(Some(question.agent_id)));
    let form = StoredValue::new((choices, username));
    let why = StoredValue::new(question.why.filter(|why| !why.trim().is_empty()));
    let app = StoredValue::new(app);
    move || {
        match outcome.get() {
        Some(Outcome::Closed) => view! { <EmptyState title=CLOSED /> }.into_any(),
        Some(Outcome::Answered { title, lines }) => view! {
            <section class="question">
                <h2 tabindex="-1" node_ref=focus_when_shown()>{title}</h2>
                {lines.into_iter().map(|line| view! { <p><bdi>{line}</bdi></p> }).collect_view()}
                <p>
                    <RouteLink route=agent.clone() on_navigate>
                        "What "<bdi>{agent_name.get_value()}</bdi>" may do"
                    </RouteLink>
                </p>
            </section>
        }
        .into_any(),
        None => view! {
            <section class="question">
                <div class="question-state">
                    <strong>"Waiting for you"</strong>
                    <span>{format!("Open until {until}")}</span>
                </div>
                <h2>
                    <bdi>{agent_name.get_value()}</bdi>
                    {format!(" asks for {}", count_of_records(all))}
                </h2>
                {why.get_value().map(|why| view! {
                    <div class="question-why">
                        <small>"The assistant says"</small>
                        <p><bdi>{why}</bdi></p>
                    </div>
                })}
                {unidentified.then(|| view! {
                    <p class="question-note">
                        "This app cannot be told apart from others, so it gets 10 minutes at most."
                    </p>
                })}
                <div class="question-records">
                    {form.with_value(|(choices, me)| choices
                        .iter()
                        .map(|choice| view! {
                            <QuestionRecord choice=choice.clone() me=me.clone() several unidentified busy />
                        })
                        .collect_view())}
                </div>
                <p class="question-note">
                    "This is for the whole record, also after it changes. If it may change the record, it can also bring back an earlier version, which everybody with access can then read. The assistant asks you again before it shares or deletes it."
                </p>
                {move || error.get().map(|message| view! { <FlashError message /> })}
                <div class="question-actions">
                    <button
                        type="button"
                        class="btn btn-primary"
                        disabled=move || busy.get() || chosen.get() == 0
                        on:click=move |_| answer(true)
                    >
                        {move || allow_label(chosen.get(), all)}
                    </button>
                    <button type="button" class="btn" disabled=move || busy.get() on:click=move |_| answer(false)>
                        {if several { "Deny all" } else { "Deny" }}
                    </button>
                </div>
                <AboutApp app=app.get_value() />
            </section>
        }
        .into_any(),
    }
    }
}

/// What an app says about itself, and what the sign-in says.
#[derive(Clone)]
struct AppNames {
    reported: Option<String>,
    /// Missing if the app cannot be told apart from others.
    client: Option<String>,
    issuer: String,
}

impl AppNames {
    fn of(question: &myctx_console_api::access::QuestionView) -> Self {
        Self {
            reported: question.reported_name.clone(),
            client: (!question.unidentified).then(|| question.client.clone()),
            issuer: question.issuer.to_string(),
        }
    }
}

#[component]
fn AboutApp(app: AppNames) -> impl IntoView {
    view! {
        <details class="question-app">
            <summary>"About this app"</summary>
            {app.reported.map(|name| view! { <p>"It calls itself "<bdi>{name}</bdi></p> })}
            {app.client.map(|id| view! { <p>"ID: "<bdi>{id}</bdi></p> })}
            <p>"Signed in with "<bdi>{app.issuer}</bdi></p>
        </details>
    }
}

pub async fn count_open(client: &ConsoleApi, on_pending_count: Callback<usize>) {
    match client.open_questions().await {
        Ok(open) => {
            let _ = on_pending_count.try_run(open.len());
        }
        failed => crate::ui::report_browser_error(failed, "count open questions"),
    }
}

/// A change that the server makes once if the person allows it. What the server says comes first, and the words of the
/// assistant last.
#[component]
fn ChangeForm(
    api: ConsoleApi,
    question: myctx_console_api::access::QuestionView,
    change: ChangeView,
    on_navigate: Callback<ConsoleRoute>,
    on_pending_count: Callback<usize>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let busy = RwSignal::new(false);
    let error = RwSignal::new(Option::<String>::None);
    let api = StoredValue::new(api);
    let password = StoredValue::new(question.password.clone());
    let is_password = question.password.is_some();
    let allowed_before = question.allowed;
    // The last one says if the person allowed a secret, so that the phone comes next.
    let done = RwSignal::new(allowed_before.then(|| {
        let next = if is_password {
            THEN_THE_PHONE.to_string()
        } else {
            change.effects.join(" ")
        };
        ("You allowed this", next, true)
    }));
    let id = question.id;
    let agent_name = question.agent_name.clone();
    let seen = StoredValue::new(change.seen.clone());
    let title = StoredValue::new(change.title.clone());
    let answer = {
        let agent_name = StoredValue::new(agent_name.clone());
        move |allow: bool| {
            let (Some(alive), Some(client)) = (alive.token(), api.try_get_value()) else {
                return;
            };
            if busy.get_untracked() {
                return;
            }
            let request = AnswerQuestionRequest {
                allow: Vec::new(),
                seen: seen.get_value().filter(|_| allow),
            };
            busy.set(true);
            error.set(None);
            spawn_local(async move {
                let next = match client.answer_question(id, &request).await {
                    Ok(_) if allow && is_password => ("Allowed", THEN_THE_PHONE.to_string(), true),
                    Ok(_) if allow => (
                        "Done",
                        "Go back to your assistant to continue.".to_string(),
                        false,
                    ),
                    Ok(_) => (
                        "Denied",
                        format!(
                            "{} cannot ask about this again until {}.",
                            agent_name.try_get_value().unwrap_or_default(),
                            format_day_time(js_sys::Date::now() + 86_400_000.0)
                        ),
                        false,
                    ),
                    Err(err) if err.status == 404 => (CLOSED, String::new(), false),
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
                let _ = done.try_set(Some(next));
                let _ = busy.try_set(false);
                count_open(&client, on_pending_count).await;
            });
        }
    };
    let deny = move || {
        view! {
            <button type="button" class="btn" disabled=move || busy.get() on:click=move |_| answer(false)>
                "Deny"
            </button>
        }
    };
    let on_closed = Callback::new(move |()| done.set(Some((CLOSED, String::new(), false))));
    let until = format_day_time_ts(question.answer_until);
    let app = StoredValue::new(AppNames::of(&question));
    let agent = ConsoleRoute::Settings(SettingsRoute::agents(Some(question.agent_id)));
    let parts = StoredValue::new((agent_name, change, question.why));
    move || {
        match done.get() {
        Some((heading, line, allowed)) => view! {
            <section class="question">
                <h2 tabindex="-1" node_ref=focus_when_shown()>{heading}</h2>
                <p><bdi>{title.get_value()}</bdi></p>
                {allowed.then(|| view! {
                    <p><bdi>{parts.with_value(|(agent_name, ..)| agent_name.clone())}</bdi>" asked for this."</p>
                })}
                {password.get_value().map(|password| view! { <AskedPassword password /> })}
                <p><bdi>{line}</bdi></p>
                {allowed.then(|| if is_password {
                    view! {
                        <AskPhone api id at_once=!allowed_before on_closed on_auth_err>{deny()}</AskPhone>
                    }.into_any()
                } else {
                    view! { <div class="question-actions">{deny()}</div> }.into_any()
                })}
                {move || error.get().map(|message| view! { <FlashError message /> })}
                <p>
                    <RouteLink route=agent.clone() on_navigate>"What this assistant may do"</RouteLink>
                </p>
            </section>
        }
        .into_any(),
        None => {
            let (agent_name, change, why) = parts.get_value();
            let can_allow = change.seen.is_some();
            view! {
                <section class="question">
                    <div class="question-state">
                        <strong>"Waiting for you"</strong>
                        <span>{format!("Open until {until}")}</span>
                    </div>
                    <h2><bdi>{change.title.clone()}</bdi></h2>
                    <p>
                        <bdi>{agent_name}</bdi>
                        {if is_password {
                            " asks for this. After you allow it, your phone asks you too."
                        } else {
                            " asks for this. It happens as soon as you allow it."
                        }}
                    </p>
                    {password.get_value().map(|password| view! { <AskedPassword password /> })}
                    {change.reason.clone().map(|reason| view! { <p>{reason}</p> })}
                    {change_details(change)}
                    {move || error.get().map(|message| view! { <FlashError message /> })}
                    <div class="question-actions">
                        {can_allow.then(|| view! {
                            <button type="button" class="btn btn-primary" disabled=move || busy.get() on:click=move |_| answer(true)>
                                "Allow"
                            </button>
                        })}
                        {deny()}
                    </div>
                    {why.filter(|why| !why.trim().is_empty()).map(|why| view! {
                        <div class="question-why">
                            <small>"The assistant says"</small>
                            <p><bdi>{why}</bdi></p>
                        </div>
                    })}
                    <AboutApp app=app.get_value() />
                </section>
            }
            .into_any()
        }
    }
    }
}

/// Moves the focus to an element that replaces the button the person pressed.
fn focus_when_shown() -> NodeRef<leptos::html::H2> {
    let node = NodeRef::<leptos::html::H2>::new();
    Effect::new(move || {
        if let Some(element) = node.get() {
            try_focus(&element);
        }
    });
    node
}

#[component]
fn QuestionRecord(
    choice: Choice,
    me: Username,
    several: bool,
    unidentified: bool,
    #[prop(into)] busy: Signal<bool>,
) -> impl IntoView {
    let Choice {
        record,
        on,
        level,
        time,
    } = choice;
    let id = record.id;
    let title_id = format!("record-{id}");
    let place = describe_record(&record, &me);
    let name = view! {
        <span class="question-name">
            <strong id=title_id.clone()><bdi>{record.title.clone()}</bdi></strong>
            <small>{place}</small>
        </span>
    };
    let levels = level_choices(record.kind);
    let read_only = record.most < RecordLevel::Edit;
    view! {
        <section class="question-record" role="group" aria-labelledby=title_id>
            <div class="question-record-head">
                {if several {
                    view! {
                        <label>
                            <input
                                type="checkbox"
                                prop:checked=move || on.get()
                                disabled=move || busy.get()
                                on:change=move |ev| on.set(event_target_checked(&ev))
                            />
                            {name}
                        </label>
                    }.into_any()
                } else {
                    name.into_any()
                }}
                <a
                    href=ConsoleRoute::record(id, record.kind).to_href()
                    target="_blank"
                    rel="noopener noreferrer"
                    aria-label=format!("Open {} in a new tab", record.title)
                >
                    "Open"
                </a>
            </div>
            <Show
                when=move || on.get()
                fallback=|| view! { <p class="question-choice question-note">"Not allowed"</p> }
            >
                <div class="question-choice">
                    <RadioLine
                        legend="It may"
                        name=format!("level-{id}")
                        options=levels.clone()
                        off=if read_only { vec![RecordLevel::Edit] } else { Vec::new() }
                        value=level
                        disabled=busy
                        on_pick=Callback::new(move |next| level.set(next))
                    />
                    {read_only.then(|| view! {
                        <p class="question-note">
                            "Only reading is possible, because you or the sign-in of this assistant cannot change it."
                        </p>
                    })}
                    <RadioLine
                        legend="For"
                        name=format!("time-{id}")
                        options=TIMES.to_vec()
                        off=if unidentified {
                            vec![ApprovalTime::OneDay, ApprovalTime::UntilEnded]
                        } else {
                            Vec::new()
                        }
                        value=time
                        disabled=busy
                        on_pick=Callback::new(move |next| time.set(next))
                    />
                </div>
            </Show>
        </section>
    }
}

/// What the answer means for each record.
fn outcome_lines(
    choices: &[Choice],
    asked: &[AllowedRecord],
    allowed: &[RecordUuid],
    agent: &str,
) -> Vec<String> {
    let tomorrow = format_day_time(js_sys::Date::now() + 86_400_000.0);
    if asked.is_empty() {
        return vec![format!(
            "{agent} cannot ask for this again until {tomorrow}."
        )];
    }
    choices
        .iter()
        .map(|Choice { record, .. }| {
            let said = match asked.iter().find(|allow| allow.id == record.id) {
                None => format!("not allowed. It can ask again {tomorrow}"),
                // The record or the right to it went away meanwhile. The server does not say which.
                Some(_) if !allowed.contains(&record.id) => "no longer available".to_string(),
                Some(allow) => {
                    let level = level_choices(record.kind)
                        .into_iter()
                        .find(|(level, _)| *level == allow.level && *level != RecordLevel::Read)
                        .map_or_else(|| "read".to_string(), |(_, label)| label.to_lowercase());
                    match allow.time {
                        ApprovalTime::TenMinutes => format!("{level} for 10 minutes"),
                        ApprovalTime::OneDay => format!("{level} until {tomorrow}"),
                        ApprovalTime::UntilEnded => format!("{level} until you end it"),
                    }
                }
            };
            format!("{}: {said}", record.title)
        })
        .chain((!allowed.is_empty()).then(|| "Go back to your assistant to continue.".to_string()))
        .collect()
}
