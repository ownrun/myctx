//! What a person decides about an assistant: a question, the two levels, approvals and denials.
use std::sync::Arc;

use anyhow::{Context, Result};
use myctx_console_api::OkResponse;
use myctx_console_api::access::{
    AgentApprovalsResponse, AgentLimitsRequest, AgentRecordsView, AgentView, AllowedRecord,
    AnswerQuestionRequest, AnswerQuestionResponse, ApproveTrashRequest, AskedPasswordView,
    ChangeView, ChangedRecordView, DeniedRequestView, DocumentMemberView, EndedApprovalsResponse,
    FileDeleteView, FileToDeleteView, InactiveAgentView, MailDeleteView, MailToDeleteView,
    NewAgentDefaults, OpenQuestionView, QuestionView,
};
use myctx_console_api::connected_accounts::PasswordRequestView;
use myctx_console_tests::fixtures::{
    AGENT_1, agent_view, api_error, approval_view, approvals_response, empty_overview,
    empty_records_response, future_expiry, open_question, question_view, signed_in_me,
    signed_in_me_builder,
};
use myctx_console_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use myctx_types::{
    AclRole, ApprovalTime, ConnectedAccountName, QuestionUuid, RecordKind, RecordLevel, RecordUuid,
    Sha256Hex, SyncPart, Username,
};
use tokio::sync::{Mutex, Notify, watch};

type Answers = Arc<Mutex<Vec<AnswerQuestionRequest>>>;

/// Serves the question and keeps the answers. Afterwards, or if it was `closed` meanwhile, it is not there any more.
/// `lost` is a record that the person no longer has when they answer.
async fn serve_question(
    page: &Page,
    question: &QuestionView,
    closed: bool,
    lost: Option<RecordUuid>,
) -> Result<Answers> {
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/content/records?*", empty_records_response())
        .await?;
    let answers = Answers::default();
    let open = vec![open_question(question)];
    let seen = Arc::clone(&answers);
    page.route("**/api/questions", move |_| {
        let (seen, open) = (Arc::clone(&seen), open.clone());
        async move {
            let answered = !seen.lock().await.is_empty();
            RouteAction::json(if answered {
                Vec::<OpenQuestionView>::new()
            } else {
                open
            })
        }
    })
    .await?;
    let (seen, asked) = (Arc::clone(&answers), question.clone());
    page.route(format!("**/api/questions/{}", question.id), move |req| {
        let (seen, asked) = (Arc::clone(&seen), asked.clone());
        async move {
            if req.method == "GET" {
                return RouteAction::json(asked);
            }
            if !req.has_csrf("fixture") {
                return RouteAction::json_status(403, api_error("Missing CSRF token"));
            }
            let Ok(answer) = req.post_data_as::<AnswerQuestionRequest>() else {
                return RouteAction::json_status(400, api_error("Not an answer"));
            };
            let allowed = answer
                .allow
                .iter()
                .map(|allow| allow.id)
                .filter(|id| Some(*id) != lost)
                .collect();
            seen.lock().await.push(answer);
            if closed {
                return RouteAction::json_status(404, api_error("Not found"));
            }
            RouteAction::json(AnswerQuestionResponse { allowed })
        }
    })
    .await?;
    Ok(answers)
}

fn button(page: &Page, name: &str) -> myctx_console_tests::Locator {
    page.get_by_role("button", Some(NameMatch::exact(name)))
}

#[tokio::test]
async fn a_question_for_three_records_is_answered_for_each_of_them() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let [document, file, sensitive] = [(); 3].map(|()| RecordUuid::now_v7());
    let mut question = question_view(QuestionUuid::now_v7(), [document, file, sensitive])?;
    question.records[1].asked = RecordLevel::Edit;
    question.records[2].access.members = [("alice", AclRole::Owner), ("bob", AclRole::Read)]
        .into_iter()
        .map(|(name, role)| {
            Ok(DocumentMemberView {
                member: Username::try_new(name)?,
                role,
                added_at: question.asked_at,
            })
        })
        .collect::<Result<_>>()?;
    let answers = serve_question(&page, &question, false, None).await?;

    page.goto(&env.url(&format!("/?question={}", question.id)))
        .await?;
    page.get_by_role(
        "heading",
        Some(NameMatch::contains("Research Bot asks for 3 records")),
    )
    .wait_for()
    .await?;
    page.locator("[aria-label='1 open questions']")
        .wait_for()
        .await?;
    let row = |title: &str| page.locator(".question-record").filter_has_text(title);
    // What it asked for, and one day, are chosen already. Both levels are there for every record.
    assert!(
        row("policy.pdf")
            .get_by_label("Read and replace")
            .is_checked()
            .await?
    );
    assert!(
        row("policy.pdf")
            .get_by_label("One day")
            .is_checked()
            .await?
    );
    assert!(
        row("Alarm code")
            .get_by_label("Only read")
            .is_checked()
            .await?
    );
    assert!(
        !row("Alarm code")
            .get_by_label("Read and edit")
            .is_disabled()
            .await?
    );
    row("Alarm code")
        .get_by_text("Sensitive document in alice. Shared with bob")
        .wait_for()
        .await?;
    button(&page, "Allow all 3").wait_for().await?;

    // One click takes a record out, and the keyboard changes a time.
    row("Home insurance")
        .locator("input[type=checkbox]")
        .click()
        .await?;
    row("Home insurance")
        .get_by_text("Not allowed")
        .wait_for()
        .await?;
    row("policy.pdf").get_by_label("Only read").check().await?;
    row("Alarm code")
        .get_by_label("One day")
        .press("ArrowRight")
        .await?;
    assert!(
        row("Alarm code")
            .get_by_label("Until I end it")
            .is_checked()
            .await?
    );
    button(&page, "Allow 2 of 3").click().await?;

    page.get_by_text("Alarm code: read until you end it")
        .wait_for()
        .await?;
    page.get_by_text(NameMatch::contains("policy.pdf: read until tomorrow,"))
        .wait_for()
        .await?;
    page.get_by_text(NameMatch::contains("Home insurance: not allowed."))
        .wait_for()
        .await?;
    assert_eq!(
        *answers.lock().await,
        vec![AnswerQuestionRequest {
            allow: vec![
                AllowedRecord {
                    id: file,
                    level: RecordLevel::Read,
                    time: ApprovalTime::OneDay,
                },
                AllowedRecord {
                    id: sensitive,
                    level: RecordLevel::Read,
                    time: ApprovalTime::UntilEnded,
                },
            ],
            seen: None,
        }]
    );
    page.locator("[aria-label='1 open questions']")
        .wait_for_detached()
        .await?;
    assert_eq!(
        page.eval_json("document.activeElement.textContent").await?,
        "Allowed"
    );
    page.close().await
}

#[tokio::test]
async fn a_question_for_one_record_offers_only_what_has_an_effect() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut question = question_view(
        QuestionUuid::now_v7(),
        [(); 3].map(|()| RecordUuid::now_v7()),
    )?;
    question.records.truncate(1);
    question.records[0].asked = RecordLevel::Edit;
    question.records[0].most = RecordLevel::Read;
    question.unidentified = true;
    let answers = serve_question(&page, &question, false, None).await?;

    page.goto(&env.url(&format!("/?question={}", question.id)))
        .await?;
    page.get_by_role("heading", Some(NameMatch::contains("asks for 1 record")))
        .wait_for()
        .await?;
    assert_eq!(
        page.locator(".question input[type=checkbox]")
            .count()
            .await?,
        0
    );
    assert!(page.get_by_label("Only read").is_checked().await?);
    assert!(page.get_by_label("Read and edit").is_disabled().await?);
    assert!(page.get_by_label("10 minutes").is_checked().await?);
    assert!(page.get_by_label("One day").is_disabled().await?);
    assert!(page.get_by_label("Until I end it").is_disabled().await?);

    button(&page, "Deny").click().await?;
    page.get_by_text(NameMatch::contains(
        "cannot ask for this again until tomorrow,",
    ))
    .wait_for()
    .await?;
    assert_eq!(
        *answers.lock().await,
        vec![AnswerQuestionRequest {
            allow: Vec::new(),
            seen: None
        }]
    );
    page.close().await
}

#[tokio::test]
async fn a_change_is_allowed_with_what_the_person_saw() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut question = question_view(
        QuestionUuid::now_v7(),
        [(); 3].map(|()| RecordUuid::now_v7()),
    )?;
    question.records.clear();
    question.why = Some("Dad waters the plants".to_string());
    let seen = Sha256Hex::try_new("ab".repeat(32))?;
    question.change = Some(ChangeView {
        title: "Share \"Alarm\" with Dad (dad)".to_string(),
        reason: Some("It needs you, because it is about something sensitive.".to_string()),
        records: vec![
            ChangedRecordView {
                id: RecordUuid::now_v7(),
                kind: RecordKind::Document,
                title: "Alarm".to_string(),
                sensitive: true,
                by_assistant: Some(future_expiry(0)),
                title_before: Some("Safe code".to_string()),
                version: Some(2),
            },
            ChangedRecordView {
                id: RecordUuid::now_v7(),
                kind: RecordKind::File,
                title: "Lease.pdf".to_string(),
                sensitive: false,
                by_assistant: None,
                title_before: None,
                version: Some(3),
            },
        ],
        effects: vec!["Dad (dad) can only read it.".to_string()],
        lasting: vec!["You cannot take it away from Dad (dad) again.".to_string()],
        seen: Some(seen.clone()),
    });
    let answers = serve_question(&page, &question, false, None).await?;
    page.goto(&env.url(&format!("/?question={}", question.id)))
        .await?;
    page.get_by_text(NameMatch::contains("Dad (dad) can only read it."))
        .wait_for()
        .await?;
    // First what needs the click and why, then what changes and what stays. The words of the assistant come last.
    let text = page
        .eval_json("document.querySelector('.question').textContent")
        .await?;
    let text = text.as_str().context("text of the question")?;
    let places = [
        "because it is about something sensitive",
        "Sensitive",
        "Earlier title: Safe code",
        "Last changed by an assistant",
        "can only read it.",
        "You cannot take this back",
        "away from Dad (dad) again.",
        "waters the plants",
    ]
    .map(|part| text.find(part));
    assert!(places.iter().all(Option::is_some), "{places:?} in {text}");
    assert!(places.is_sorted(), "{places:?} in {text}");
    let link = page
        .eval_json("document.querySelector('.question-records a').getAttribute('href')")
        .await?;
    assert!(
        link.as_str()
            .is_some_and(|link| link.contains("view=history") && link.contains("v=2")),
        "{link}"
    );
    let link = page
        .eval_json("document.querySelectorAll('.question-records a')[1].getAttribute('href')")
        .await?;
    assert!(
        link.as_str()
            .is_some_and(|link| ["file=", "view=history", "v="]
                .iter()
                .all(|part| link.contains(part))),
        "{link}"
    );
    button(&page, "Allow").click().await?;
    page.get_by_text(NameMatch::contains("Go back to your assistant"))
        .wait_for()
        .await?;
    assert_eq!(
        *answers.lock().await,
        vec![AnswerQuestionRequest {
            allow: Vec::new(),
            seen: Some(seen),
        }]
    );

    // A no sends nothing of what the person saw, so it allows nothing.
    question.id = QuestionUuid::now_v7();
    let answers = serve_question(&page, &question, false, None).await?;
    page.goto(&env.url(&format!("/?question={}", question.id)))
        .await?;
    button(&page, "Deny").click().await?;
    page.get_by_text("Denied").wait_for().await?;
    assert_eq!(
        *answers.lock().await,
        vec![AnswerQuestionRequest {
            allow: Vec::new(),
            seen: None,
        }]
    );

    // What cannot be done any more can only be denied.
    question.id = QuestionUuid::now_v7();
    question.change = Some(ChangeView {
        title: "This cannot be done any more".to_string(),
        reason: None,
        records: Vec::new(),
        effects: Vec::new(),
        lasting: Vec::new(),
        seen: None,
    });
    let answers = serve_question(&page, &question, false, None).await?;
    page.goto(&env.url(&format!("/?question={}", question.id)))
        .await?;
    button(&page, "Deny").wait_for().await?;
    assert_eq!(button(&page, "Allow").count().await?, 0);
    button(&page, "Deny").click().await?;
    page.get_by_text("Denied").wait_for().await?;
    assert_eq!(answers.lock().await.len(), 1);
    page.close().await
}

type Moves = Arc<Mutex<Vec<ApproveTrashRequest>>>;

async fn mail_question(page: &Page) -> Result<(QuestionView, Answers, Moves)> {
    let mut question = question_view(
        QuestionUuid::now_v7(),
        [(); 3].map(|()| RecordUuid::now_v7()),
    )?;
    question.records.clear();
    question.why = Some("The sale ended last week.".into());
    let folder = SyncPart::try_new("Offers, old")?;
    question.mail_delete = Some(MailDeleteView {
        connected_account: ConnectedAccountName::try_new("Home mail")?,
        seen: Sha256Hex::try_new("ac".repeat(32))?,
        mails: ["Winter sale", "Receipt", "Last chance"]
            .into_iter()
            .map(|subject| MailToDeleteView {
                folder: folder.clone(),
                sender: "shop@example.com".into(),
                subject: subject.into(),
                date: Some(question.asked_at),
            })
            .collect(),
    });
    serve_trash(page, question, "trash").await
}

const RECEIPT: &str = "https://docs.example.com/documents/4/details";

async fn file_question(page: &Page) -> Result<(QuestionView, Answers, Moves)> {
    let mut question = question_view(
        QuestionUuid::now_v7(),
        [(); 3].map(|()| RecordUuid::now_v7()),
    )?;
    question.records.clear();
    question.why = Some("The invoices were replaced.".into());
    question.file_delete = Some(FileDeleteView {
        connected_account: ConnectedAccountName::try_new("Receipts")?,
        seen: Sha256Hex::try_new("db".repeat(32))?,
        files: vec![
            FileToDeleteView {
                title: "April invoice".into(),
                filename: Some("april.pdf".into()),
                date: Some(question.asked_at),
                link: RECEIPT.into(),
            },
            FileToDeleteView {
                title: String::new(),
                filename: None,
                date: None,
                link: "ftp://docs.example.com/old".into(),
            },
        ],
    });
    serve_trash(page, question, "file-trash").await
}

/// The browser gets only the list for the person. The move itself is a separate request.
async fn serve_trash(
    page: &Page,
    question: QuestionView,
    path: &str,
) -> Result<(QuestionView, Answers, Moves)> {
    let answers = serve_question(page, &question, false, None).await?;
    let moves = Moves::default();
    let seen = Arc::clone(&moves);
    page.route(
        format!("**/api/questions/{}/{path}", question.id),
        move |req| {
            let seen = Arc::clone(&seen);
            async move {
                if req.method != "POST" {
                    return RouteAction::method_not_allowed(&req.method);
                }
                if !req.has_csrf("fixture") {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                let Ok(approval) = req.post_data_as::<ApproveTrashRequest>() else {
                    return RouteAction::json_status(400, api_error("Missing selection"));
                };
                seen.lock().await.push(approval);
                RouteAction::json(myctx_console_api::endpoint::EmptyJson {})
            }
        },
    )
    .await?;
    Ok((question, answers, moves))
}

#[tokio::test]
async fn only_the_ticked_mails_go_to_the_trash_after_a_click() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let (question, answers, moves) = mail_question(&page).await?;
    page.goto(&env.url(&format!("/?question={}", question.id)))
        .await?;
    let send = button(&page, "Move to trash");
    send.wait_for().await?;
    page.get_by_text("Home mail").wait_for().await?;
    page.get_by_text("Gmail drafts cannot be moved here")
        .wait_for()
        .await?;
    page.get_by_text("The sale ended last week.")
        .wait_for()
        .await?;
    let row = page.locator(".question-record").filter_has_text("Receipt");
    row.get_by_text("Mail 2. Receipt").wait_for().await?;
    row.get_by_text("Offers, old").wait_for().await?;
    row.get_by_text("shop@example.com").wait_for().await?;
    let checks = page.locator(".question-record input");
    assert_eq!(checks.count().await?, 3);
    assert!(checks.nth(1).is_checked().await?);
    checks.nth(1).click().await?;
    page.get_by_text("2 selected").wait_for().await?;
    assert!(moves.lock().await.is_empty());
    assert!(answers.lock().await.is_empty());
    send.click().await?;
    page.get_by_text("Move approved").wait_for().await?;
    page.get_by_text("Check the results in").wait_for().await?;
    assert_eq!(
        *moves.lock().await,
        vec![ApproveTrashRequest {
            seen: question.mail_delete.context("the list of mails")?.seen,
            selected: vec![0, 2],
        }]
    );
    assert!(answers.lock().await.is_empty());
    page.close().await
}

#[tokio::test]
async fn a_document_can_be_opened_for_review_and_only_the_chosen_ones_move() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let (question, answers, moves) = file_question(&page).await?;
    page.goto(&env.url(&format!("/?question={}", question.id)))
        .await?;
    let send = button(&page, "Move to trash");
    send.wait_for().await?;
    page.get_by_text("Receipts").wait_for().await?;
    page.get_by_text("Each selected document and all its versions")
        .wait_for()
        .await?;
    let rows = page.locator(".question-record");
    rows.nth(0).get_by_text("April invoice").wait_for().await?;
    rows.nth(0).get_by_text("april.pdf").wait_for().await?;
    rows.nth(1)
        .get_by_text("Untitled document")
        .wait_for()
        .await?;
    rows.nth(1).get_by_text("Date unknown").wait_for().await?;
    let links = page.locator(".question-record a");
    assert_eq!(links.count().await?, 1);
    assert_eq!(links.get_attribute("href").await?.as_deref(), Some(RECEIPT));
    assert_eq!(
        links.get_attribute("target").await?.as_deref(),
        Some("_blank")
    );
    assert_eq!(
        links.get_attribute("rel").await?.as_deref(),
        Some("noopener noreferrer")
    );
    page.locator(".question-record input")
        .nth(1)
        .click()
        .await?;
    page.get_by_text("1 selected").wait_for().await?;
    assert!(moves.lock().await.is_empty());
    assert!(answers.lock().await.is_empty());
    send.click().await?;
    page.get_by_text("Move approved").wait_for().await?;
    assert_eq!(
        *moves.lock().await,
        vec![ApproveTrashRequest {
            seen: question.file_delete.context("the list of documents")?.seen,
            selected: vec![0],
        }]
    );
    assert!(answers.lock().await.is_empty());
    page.close().await
}

#[tokio::test]
async fn denying_a_document_request_moves_nothing_even_with_rows_ticked() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let (question, answers, moves) = file_question(&page).await?;
    page.goto(&env.url(&format!("/?question={}", question.id)))
        .await?;
    page.get_by_text("2 selected").wait_for().await?;
    button(&page, "Deny").click().await?;
    page.get_by_text("Denied").wait_for().await?;
    assert_eq!(
        *answers.lock().await,
        vec![AnswerQuestionRequest {
            allow: Vec::new(),
            seen: None
        }]
    );
    assert!(moves.lock().await.is_empty());
    page.close().await
}

#[tokio::test]
async fn the_person_can_deny_without_moving_any_mail() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let (question, answers, moves) = mail_question(&page).await?;
    page.goto(&env.url(&format!("/?question={}", question.id)))
        .await?;
    let checks = page.locator(".question-record input");
    checks.nth(0).click().await?;
    checks.nth(1).click().await?;
    checks.nth(2).click().await?;
    page.get_by_text("0 selected").wait_for().await?;
    assert!(button(&page, "Move to trash").is_disabled().await?);
    button(&page, "Deny").click().await?;
    page.get_by_text("Denied").wait_for().await?;
    assert_eq!(
        *answers.lock().await,
        vec![AnswerQuestionRequest {
            allow: Vec::new(),
            seen: None
        }]
    );
    assert!(moves.lock().await.is_empty());
    page.close().await
}

#[tokio::test]
async fn a_secret_of_a_password_manager_needs_the_phone_too() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut question = question_view(
        QuestionUuid::now_v7(),
        [(); 3].map(|()| RecordUuid::now_v7()),
    )?;
    question.records.clear();
    question.change = Some(ChangeView {
        title: "Show an assistant a secret of your password manager".to_string(),
        reason: None,
        records: Vec::new(),
        effects: vec!["The assistant gets this secret once.".to_string()],
        lasting: Vec::new(),
        seen: Some(Sha256Hex::try_new("a".repeat(64))?),
    });
    question.password = Some(AskedPasswordView {
        connected_account: "Passwords".to_string(),
        item: "Example shop".to_string(),
        username: Some("alice@example.com".to_string()),
        key: "totp".to_string(),
        label: None,
    });
    // The second request to the phone fails, and after the fourth one the assistant has the secret.
    let asked = Arc::new(Mutex::new(0));
    let phone = async |question: &QuestionView| {
        let asked = Arc::clone(&asked);
        page.route(
            format!("**/api/questions/{}/phone", question.id),
            move |req| {
                let asked = Arc::clone(&asked);
                async move {
                    if !req.has_csrf("fixture") {
                        return RouteAction::json_status(403, api_error("Missing CSRF token"));
                    }
                    let mut asked = asked.lock().await;
                    *asked += 1;
                    if *asked == 2 {
                        return RouteAction::json_status(
                            502,
                            api_error("The server did not answer."),
                        );
                    }
                    if *asked == 5 {
                        return RouteAction::json_status(404, api_error("Request not found."));
                    }
                    RouteAction::json(PasswordRequestView {
                        words: "alpha-bravo-charlie-delta-echo".to_string(),
                        ends_at: future_expiry(900),
                    })
                }
            },
        )
        .await
    };
    serve_question(&page, &question, false, None).await?;
    phone(&question).await?;
    page.clock().install(None).await?;
    page.goto(&env.url(&format!("/?question={}", question.id)))
        .await?;
    let details = page.locator(".question-password");
    details.wait_for().await?;
    let text = details.inner_text().await?;
    [
        "one-time code",
        "Example shop",
        "alice@example.com",
        "Passwords",
    ]
    .into_iter()
    .for_each(|part| assert!(text.contains(part), "{part}: {text}"));
    page.screenshots("password-question").await?;
    assert_eq!(*asked.lock().await, 0);

    // The click asks the phone at once.
    button(&page, "Allow").click().await?;
    let words = page.get_by_text("alpha-bravo-charlie-delta-echo");
    words.wait_for().await?;
    let text = page.locator(".question").inner_text().await?;
    assert!(text.contains("Research Bot"), "{text}");
    page.screenshots("password-phone").await?;
    let again = button(&page, "Ask the phone again");
    again.click().await?;
    page.get_by_text("The server did not answer.")
        .wait_for()
        .await?;
    assert_eq!(words.count().await?, 0);
    again.click().await?;
    words.wait_for().await?;
    assert_eq!(*asked.lock().await, 3);
    let focused = page.eval_json("document.activeElement.textContent").await?;
    assert_eq!(focused, "Ask the phone again");
    // The words go away with the request to the phone.
    page.clock().run_for(15 * 60 * 1000).await?;
    page.get_by_text("The request on your phone is over.")
        .wait_for()
        .await?;
    assert_eq!(words.count().await?, 0);

    // Whoever opens the page again later asks the phone only with the button.
    question.id = QuestionUuid::now_v7();
    question.allowed = true;
    let answers = serve_question(&page, &question, false, None).await?;
    phone(&question).await?;
    page.goto(&env.url(&format!("/?question={}", question.id)))
        .await?;
    let ask = button(&page, "Ask the phone");
    ask.wait_for().await?;
    assert_eq!(button(&page, "Allow").count().await?, 0);
    let text = page.locator(".question").inner_text().await?;
    assert!(text.contains("Research Bot"), "{text}");
    assert_eq!(*asked.lock().await, 3);
    ask.click().await?;
    words.wait_for().await?;
    // Once the assistant has the secret, there is nothing to ask for or to deny.
    again.click().await?;
    page.get_by_text("This question is no longer open.")
        .wait_for()
        .await?;
    assert_eq!(again.count().await?, 0);
    assert_eq!(button(&page, "Deny").count().await?, 0);
    assert!(answers.lock().await.is_empty());

    // If the item changed after the click, the person can only take it back.
    question.id = QuestionUuid::now_v7();
    question.password = None;
    question.change = question.change.map(|change| ChangeView {
        effects: vec!["The item changed.".to_string()],
        seen: None,
        ..change
    });
    let answers = serve_question(&page, &question, false, None).await?;
    page.goto(&env.url(&format!("/?question={}", question.id)))
        .await?;
    page.get_by_text("You allowed this").wait_for().await?;
    page.get_by_text("The item changed.").wait_for().await?;
    assert_eq!(ask.count().await?, 0);
    button(&page, "Deny").click().await?;
    page.get_by_text("cannot ask about this again")
        .wait_for()
        .await?;
    assert_eq!(answers.lock().await.len(), 1);
    page.close().await
}

#[tokio::test]
async fn a_question_shows_no_links_of_the_assistant_and_nothing_after_another_tab_answered()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut question = question_view(
        QuestionUuid::now_v7(),
        [(); 3].map(|()| RecordUuid::now_v7()),
    )?;
    let words = "<b>Allow</b> [this](https://bad.example) https://bad.example";
    question.why = Some(words.to_string());
    serve_question(&page, &question, true, None).await?;

    page.goto(&env.url(&format!("/?question={}", question.id)))
        .await?;
    let why = page.locator(".question-why");
    why.wait_for().await?;
    assert!(why.inner_text().await?.contains(words));
    assert_eq!(
        page.locator(".question-why b, .question-why a")
            .count()
            .await?,
        0
    );

    button(&page, "Allow all 3").click().await?;
    page.get_by_text("This question is no longer open.")
        .wait_for()
        .await?;
    let text = page.locator("body").inner_text().await?;
    assert!(
        !text.contains("Alarm code") && !text.contains("Research Bot"),
        "{text}"
    );
    page.close().await
}

#[tokio::test]
async fn a_record_that_went_away_is_not_called_allowed() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let ids = [(); 3].map(|()| RecordUuid::now_v7());
    let question = question_view(QuestionUuid::now_v7(), ids)?;
    serve_question(&page, &question, false, Some(ids[2])).await?;

    page.goto(&env.url(&format!("/?question={}", question.id)))
        .await?;
    button(&page, "Allow all 3").click().await?;
    page.get_by_text("Alarm code: no longer available")
        .wait_for()
        .await?;
    page.get_by_text(NameMatch::contains("Home insurance: read until tomorrow,"))
        .wait_for()
        .await?;
    page.close().await
}

/// Serves one agent. Returns its state and the requests that change something.
async fn serve_agent(
    page: &Page,
    decided: AgentApprovalsResponse,
) -> Result<(Arc<Mutex<AgentView>>, Arc<Mutex<Vec<String>>>)> {
    let me = signed_in_me_builder()
        .with_connectors_enabled(true)
        .build()?;
    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/questions", Vec::<OpenQuestionView>::new())
        .await?;
    page.route_json("**/api/agent-defaults", NewAgentDefaults { limited: false })
        .await?;
    let agent = Arc::new(Mutex::new(agent_view(AGENT_1, "Research Bot")?));
    let changes = Arc::new(Mutex::new(Vec::new()));

    let list = Arc::clone(&agent);
    page.route("**/api/agents", move |_| {
        let list = Arc::clone(&list);
        async move { RouteAction::json(vec![list.lock().await.clone()]) }
    })
    .await?;
    page.route_json("**/api/agents/inactive", Vec::<InactiveAgentView>::new())
        .await?;
    let (saved, log) = (Arc::clone(&agent), Arc::clone(&changes));
    page.route(format!("**/api/agents/{AGENT_1}*"), move |req| {
        let (saved, log) = (Arc::clone(&saved), Arc::clone(&log));
        async move {
            let mut agent = saved.lock().await;
            if req.method == "PUT"
                && let Ok(limits) = req.post_data_as::<AgentLimitsRequest>()
            {
                log.lock().await.push(limits.level.to_string());
                if limits.revision != agent.revision {
                    let message = "Access changed. Refresh and review the selection.";
                    return RouteAction::json_status(409, api_error(message));
                }
                // A file that joined the selection since would be lost with it.
                if limits.records.is_some() || limits.circles.is_some() {
                    return RouteAction::json_status(
                        400,
                        api_error("The selection did not change."),
                    );
                }
                agent.level = limits.level;
                agent.revision += 1;
                return RouteAction::json(OkResponse::OK);
            }
            RouteAction::json(AgentRecordsView {
                revision: agent.revision,
                circles: Vec::new(),
                records: Vec::new(),
            })
        }
    })
    .await?;

    // Every change of approvals and denials, with the lists that it leaves.
    let decided = Arc::new(Mutex::new(decided));
    let log = Arc::clone(&changes);
    page.route(
        format!("**/api/agents/{AGENT_1}/{{approvals,denials}}*"),
        move |req| {
            let (decided, log) = (Arc::clone(&decided), Arc::clone(&log));
            async move {
                let mut decided = decided.lock().await;
                if req.method == "GET" {
                    let mut shown = decided.clone();
                    if req.query_param("limit").is_some() {
                        shown.approvals.truncate(3);
                    }
                    return RouteAction::json(shown);
                }
                let path = req.url.split('/').skip(6).collect::<Vec<_>>().join("/");
                if path == "denials" {
                    decided.denied.clear();
                    decided.denied_requests.clear();
                    decided.paused_until = None;
                }
                decided.approvals.retain(|row| {
                    path != "approvals" && !path.ends_with(&row.record_id.to_string())
                });
                decided.total = i64::try_from(decided.approvals.len()).unwrap_or(0);
                log.lock().await.push(path);
                RouteAction::json(EndedApprovalsResponse { ended: 1 })
            }
        },
    )
    .await?;
    Ok((agent, changes))
}

#[tokio::test]
async fn the_level_of_an_assistant_is_saved_at_once_and_with_the_keyboard() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let (agent, _) = serve_agent(&page, approvals_response(Vec::new())).await?;

    page.goto(&env.url(&format!("/?tab=agents&agent={AGENT_1}")))
        .await?;
    page.get_by_text("Nothing. It asks when it needs a record.")
        .wait_for()
        .await?;
    let level = page
        .locator(".agent-levels fieldset")
        .filter_has_text("Ordinary documents and files");
    assert!(level.get_by_label("Edit").is_checked().await?);
    level.get_by_label("Edit").press("ArrowLeft").await?;
    page.get_by_text("Access updated.").wait_for().await?;
    assert_eq!(agent.lock().await.level, RecordLevel::Read);
    // The focus stays, so the next keys work too, and the last one counts.
    for key in ["ArrowRight", "ArrowLeft", "ArrowLeft"] {
        page.keyboard().press(key).await?;
    }
    let _ = page
        .wait_for_function(
            "() => document.querySelector('.agents .btn:disabled') === null",
            std::time::Duration::from_millis(25),
            None,
        )
        .await?;
    assert!(level.get_by_label("Find").is_checked().await?);
    assert_eq!(agent.lock().await.level, RecordLevel::Find);

    // Somebody else changed it meanwhile, so the page shows what is true.
    {
        let mut agent = agent.lock().await;
        agent.revision += 1;
        agent.level = RecordLevel::Read;
    }
    level.get_by_label("Edit").click().await?;
    page.get_by_text("Access changed.").wait_for().await?;
    assert_eq!(agent.lock().await.level, RecordLevel::Read);
    // The message comes before the page has loaded the levels again.
    level
        .locator("label:has(input:checked)")
        .filter_has_text("Read")
        .wait_for()
        .await?;
    page.close().await
}

#[tokio::test]
async fn before_a_limit_ends_the_page_says_that_the_accounts_count_again() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let (agent, _) = serve_agent(&page, approvals_response(Vec::new())).await?;
    agent.lock().await.selected = true;
    page.goto(&env.url(&format!("/?tab=agents&agent={AGENT_1}")))
        .await?;
    button(&page, "Edit access").click().await?;
    page.get_by_text(NameMatch::contains(
        "Files of a selected document are not included.",
    ))
    .wait_for()
    .await?;
    let accounts = page.get_by_text(NameMatch::contains(
        "The settings of your connected accounts count again",
    ));
    assert_eq!(accounts.count().await?, 0);
    page.get_by_label("All documents and files that you can access")
        .check()
        .await?;
    accounts.wait_for().await?;
    page.close().await
}

/// Two levels follow each other, and somebody changes the assistant between the two saves.
#[tokio::test]
async fn a_second_level_does_not_replace_what_somebody_else_changed() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let (agent, changes) = serve_agent(&page, approvals_response(Vec::new())).await?;
    page.goto(&env.url(&format!("/?tab=agents&agent={AGENT_1}")))
        .await?;
    // The settings of the accounts are on the pages of the accounts.
    page.get_by_text("Which of your connected accounts it may use is on the page of each account.")
        .wait_for()
        .await?;

    let saved = Arc::new(Notify::new());
    let (go_on, held) = watch::channel(false);
    let (list, asked) = (Arc::clone(&agent), Arc::clone(&saved));
    page.unroute("**/api/agents").await?;
    page.route("**/api/agents", move |_| {
        let (list, asked, mut held) = (Arc::clone(&list), Arc::clone(&asked), held.clone());
        async move {
            asked.notify_one();
            if held.wait_for(|on| *on).await.is_err() {
                return RouteAction::Abort;
            }
            RouteAction::json(vec![list.lock().await.clone()])
        }
    })
    .await?;
    let level = page.locator(".agent-levels fieldset");
    level.get_by_label("Read").click().await?;
    saved.notified().await;
    level.get_by_label("Find").click().await?;
    {
        let mut agent = agent.lock().await;
        assert_eq!(agent.level, RecordLevel::Read);
        agent.revision += 1;
    }
    go_on.send_replace(true);

    page.get_by_text("Access changed. Refresh and review the selection.")
        .wait_for()
        .await?;
    level
        .locator("label:has(input:checked)")
        .filter_has_text("Read")
        .wait_for()
        .await?;
    assert_eq!(agent.lock().await.level, RecordLevel::Read);
    assert_eq!(*changes.lock().await, ["read", "find"]);
    page.close().await
}

#[tokio::test]
async fn a_level_waits_for_a_new_name_and_stays_when_the_list_does_not_load() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let (agent, _) = serve_agent(&page, approvals_response(Vec::new())).await?;
    let (save_name, held) = watch::channel(false);
    page.route(format!("**/api/agents/{AGENT_1}/name"), move |_| {
        let mut held = held.clone();
        async move {
            if held.wait_for(|saved| *saved).await.is_err() {
                return RouteAction::Abort;
            }
            RouteAction::json(OkResponse::OK)
        }
    })
    .await?;

    page.goto(&env.url(&format!("/?tab=agents&agent={AGENT_1}")))
        .await?;
    let level = page.locator(".agent-levels fieldset");
    level.get_by_label("Read").wait_for().await?;
    page.get_by_role("button", Some(NameMatch::exact("Rename")))
        .click()
        .await?;
    page.get_by_label("Assistant name").fill("Helper").await?;
    page.get_by_role("button", Some(NameMatch::exact("Save name")))
        .click()
        .await?;
    page.locator(".agent-levels fieldset:disabled")
        .wait_for()
        .await?;
    save_name.send_replace(true);
    page.get_by_text(NameMatch::contains("Renamed assistant"))
        .wait_for()
        .await?;
    page.locator(".agent-levels fieldset:enabled")
        .wait_for()
        .await?;

    page.unroute("**/api/agents").await?;
    page.route("**/api/agents", |_| async {
        RouteAction::json_status(503, api_error("Not now."))
    })
    .await?;
    level.get_by_label("Read").click().await?;
    page.get_by_text("Access updated.").wait_for().await?;
    assert_eq!(agent.lock().await.level, RecordLevel::Read);
    assert!(level.get_by_label("Read").is_checked().await?);
    page.close().await
}

#[tokio::test]
async fn approvals_end_and_one_button_ends_all_denials() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let rows = [
        ("Alarm code", RecordKind::Document, RecordLevel::Edit),
        ("scan.pdf", RecordKind::File, RecordLevel::Edit),
        ("Travel insurance", RecordKind::Document, RecordLevel::Read),
        ("Tax number", RecordKind::Document, RecordLevel::Read),
    ]
    .into_iter()
    .map(|(title, kind, level)| approval_view(title, kind, level))
    .collect::<Result<Vec<_>>>()?;
    let first = rows[0].record_id;
    let mut decided = approvals_response(rows);
    decided.approvals[3].ends_at = None;
    decided.denied = vec![approval_view(
        "School login",
        RecordKind::Document,
        RecordLevel::Read,
    )?];
    decided.denied[0].ends_at = Some(future_expiry(1800));
    decided.denied_requests = vec![DeniedRequestView {
        about: "The circle household".into(),
        ends_at: future_expiry(3600),
    }];
    // The pause ends later than both, so that is when it can ask again.
    decided.paused_until = Some(future_expiry(7200));
    let (_, changes) = serve_agent(&page, decided).await?;

    page.goto(&env.url(&format!("/?tab=agents&agent={AGENT_1}")))
        .await?;
    let every = page.get_by_role(
        "link",
        Some(NameMatch::exact(
            "Everything Research Bot is allowed to open (4)",
        )),
    );
    every.wait_for().await?;
    let recent = page.locator(".approvals").inner_text().await?;
    assert!(
        recent.contains("Read and edit") && recent.contains("Read and replace"),
        "{recent}"
    );
    assert!(
        recent.contains("Never read") && !recent.contains("Tax number"),
        "{recent}"
    );

    page.get_by_text("You denied 5 of its requests in one day")
        .wait_for()
        .await?;
    page.get_by_text("The circle household").wait_for().await?;
    page.get_by_text("Asked you to allow it").wait_for().await?;
    let times = page
        .eval_json("new Set([...document.querySelectorAll('.approvals h2 ~ ul .approval-ends')].map(e => e.textContent).filter(t => t.startsWith('Can ask again'))).size")
        .await?;
    assert_eq!(times, 1, "both rows have the time of the pause");
    button(&page, "Let it ask again").click().await?;
    page.get_by_text("School login").wait_for_detached().await?;
    page.get_by_text("Not allowed").wait_for_detached().await?;
    button(&page, "End access to Alarm code").click().await?;
    page.get_by_text("Alarm code").wait_for_detached().await?;

    page.get_by_role("link", Some(NameMatch::contains("is allowed to open (3)")))
        .click()
        .await?;
    page.get_by_text("Tax number").wait_for().await?;
    page.get_by_text("Until you end it").wait_for().await?;
    button(&page, "End all").click().await?;
    page.get_by_text("Nothing. It asks when it needs a record.")
        .wait_for()
        .await?;
    assert_eq!(
        *changes.lock().await,
        vec![
            "denials".to_string(),
            format!("approvals/{first}"),
            "approvals".to_string(),
        ]
    );
    page.get_by_role("link", Some(NameMatch::contains("Back to Research Bot")))
        .click()
        .await?;
    page.get_by_text("What it may do without asking")
        .wait_for()
        .await?;
    page.close().await
}

#[tokio::test]
async fn a_send_click_posts_only_the_digest_and_a_lost_answer_never_offers_a_retry() -> Result<()> {
    use myctx_console_api::access::{ApproveMailSendRequest, MailSendView};
    use myctx_types::{MailAddress, MailPreview, MailSubject, RecordText};

    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut question = question_view(
        QuestionUuid::now_v7(),
        [(); 3].map(|()| RecordUuid::now_v7()),
    )?;
    question.records.clear();
    let seen = Sha256Hex::try_new("b3".repeat(32))?;
    let body = format!(
        "Café  tomorrow?\n.\n\n{}\n<b>Plain text</b>",
        "Line.\n".repeat(300)
    );
    question.mail_send = Some(MailSendView {
        connected_account: ConnectedAccountName::try_new("Letters")?,
        seen: seen.clone(),
        preview: MailPreview {
            from: MailAddress::try_new("alice@example.com")?,
            to: vec![MailAddress::try_new("bob@example.com")?],
            cc: vec![MailAddress::try_new("copy@example.com")?],
            subject: Some(MailSubject::try_new("Re: Lunch")?),
            text: RecordText::try_entered(body.as_str())?,
        },
    });
    let answers = serve_question(&page, &question, false, None).await?;
    let clicks = Arc::new(Mutex::new(Vec::new()));
    let received = Arc::clone(&clicks);
    page.route(
        format!("**/api/questions/{}/send", question.id),
        move |req| {
            let received = Arc::clone(&received);
            async move {
                if req.method != "POST" || !req.has_csrf("fixture") {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                let Ok(click) = req.post_data_as::<ApproveMailSendRequest>() else {
                    return RouteAction::json_status(400, api_error("Missing preview"));
                };
                received.lock().await.push(click);
                RouteAction::json_status(504, api_error("No answer"))
            }
        },
    )
    .await?;
    page.goto(&env.url(&format!("/?question={}", question.id)))
        .await?;
    let send = button(&page, "Send mail");
    send.wait_for().await?;
    page.get_by_text("Letters").wait_for().await?;
    page.get_by_text("alice@example.com").wait_for().await?;
    page.get_by_text("bob@example.com").wait_for().await?;
    page.get_by_text("copy@example.com").wait_for().await?;
    page.get_by_text("Re: Lunch").wait_for().await?;
    assert_eq!(
        page.locator(".question-record.question-mail")
            .text_content()
            .await?,
        body
    );
    assert_eq!(button(&page, "Allow").count().await?, 0);
    assert!(clicks.lock().await.is_empty());
    send.click().await?;
    page.get_by_text("The mail may have been sent. Check before sending again.")
        .wait_for()
        .await?;
    assert_eq!(send.count().await?, 0);
    assert_eq!(*clicks.lock().await, vec![ApproveMailSendRequest { seen }]);
    assert!(answers.lock().await.is_empty());
    page.close().await
}
