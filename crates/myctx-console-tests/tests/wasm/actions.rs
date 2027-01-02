//! What assistants did: the list, its filters, its links and the way back.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Result;
use myctx_console_api::access::{
    ActionAssistantView, ActionEffectView, ActionMailView, ActionRecordView, ActionView,
    ActionsResponse, MovedBackResponse,
};
use myctx_console_api::records::{ChangedRecordsResponse, RecordChangeView};
use myctx_console_tests::fixtures::{
    AGENT_1, AGENT_2, DEFAULT_TIMESTAMP, api_error_with_code, empty_overview,
    empty_records_response, signed_in_me,
};
use myctx_console_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use myctx_types::{
    AgentId, CallAction, CallUuid, ConnectedAccountUuid, FileChangeState, LinkRelation,
    MailAddress, MailChangeState, RecordKind, RecordUuid, Username,
};
use serde_json::json;
use tokio::sync::watch;

fn record(title: Option<&str>) -> ActionRecordView {
    ActionRecordView {
        id: RecordUuid::now_v7(),
        kind: RecordKind::Document,
        title: title.map(str::to_string),
        version: None,
        in_trash: false,
        restore_revision: None,
    }
}

fn action(action: CallAction, records: Vec<ActionRecordView>) -> Result<ActionView> {
    Ok(ActionView {
        id: CallUuid::now_v7(),
        at: DEFAULT_TIMESTAMP,
        assistant: ActionAssistantView {
            id: AgentId::try_new(AGENT_1)?,
            name: Some("Research Bot".to_string()),
        },
        action,
        records,
        circle: None,
        member: None,
        other: None,
        relation: None,
        from: None,
        to: None,
        changed: Vec::new(),
        effects: Vec::new(),
        reason: None,
        allowed: false,
        mails: Vec::new(),
        file_changes: Vec::new(),
        item_count: None,
        feed_account: None,
    })
}

async fn sign_in(page: &Page) -> Result<()> {
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/content/records?*", empty_records_response())
        .await
}

#[tokio::test]
async fn skipped_items_lead_to_the_filtered_feed() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    sign_in(&page).await?;
    let account = ConnectedAccountUuid::now_v7();
    let mut skipped = action(CallAction::Dismiss, Vec::new())?;
    skipped.item_count = Some(2);
    skipped.feed_account = Some(account);
    skipped.to = Some("Scans".into());
    let mut shown = action(CallAction::Undismiss, Vec::new())?;
    shown.item_count = Some(1);
    shown.feed_account = Some(account);
    shown.to = skipped.to.clone();
    page.route_json(
        "**/api/actions*",
        ActionsResponse {
            actions: vec![shown, skipped],
            next_cursor: None,
        },
    )
    .await?;
    page.goto(&env.url("/?tab=actions")).await?;
    for (text, label, suffix) in [
        ("Skipped 2 items in Scans", "Skipped", "&status=dismissed"),
        ("Showed 1 item again in Scans", "New", ""),
    ] {
        let row = page.locator(".action-row").filter_has_text(text);
        row.wait_for().await?;
        let link = row.get_by_role("link", Some(NameMatch::exact(label)));
        assert_eq!(
            link.get_attribute("href").await?,
            Some(format!("/?tab=feed&connected_account={account}{suffix}"))
        );
    }
    page.close().await
}

#[tokio::test]
async fn file_changes_show_unknown_results_separately_from_failures() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    sign_in(&page).await?;
    let mut upload = action(CallAction::SaveConnectedFile, Vec::new())?;
    upload.to = Some("Receipts".into());
    upload.file_changes = vec![FileChangeState::Unknown];
    let mut moves = action(CallAction::DeleteConnectedFile, Vec::new())?;
    moves.to = Some("Invoices".into());
    moves.file_changes = vec![
        FileChangeState::Done,
        FileChangeState::Failed,
        FileChangeState::Unknown,
        FileChangeState::Done,
    ];
    page.route_json(
        "**/api/actions*",
        ActionsResponse {
            actions: vec![upload, moves],
            next_cursor: None,
        },
    )
    .await?;
    page.goto(&env.url("/?tab=actions")).await?;
    let row = |account: &str| page.locator(".action-row").filter_has_text(account);
    row("Receipts")
        .get_by_text(NameMatch::exact("1 with unknown result"))
        .wait_for()
        .await?;
    row("Invoices")
        .get_by_text("2 completed, 1 failed, 1 with unknown result")
        .wait_for()
        .await?;
    page.close().await
}

#[tokio::test]
async fn the_list_says_what_happened_and_filters_stay_in_the_address() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    sign_in(&page).await?;

    let trip = record(Some("Trip"));
    let trip_link = format!("/?document={}", trip.id);
    let mut shared = action(CallAction::Share, vec![trip])?;
    shared.member = Some(Username::try_new("bob")?);
    shared.to = Some("read".to_string());
    shared.reason = Some("He asked".to_string());
    let mut old = record(Some("Bill"));
    old.version = Some(1);
    old.in_trash = true;
    let mut deleted = action(CallAction::Delete, vec![old])?;
    deleted.allowed = true;
    let mut ticket = record(Some("ticket.pdf"));
    ticket.kind = RecordKind::File;
    let mut added = action(CallAction::Create, vec![ticket.clone()])?;
    added.to = Some("alice".to_string());
    added.effects = vec![ActionEffectView {
        action: CallAction::Link,
        records: vec![record(Some("Packing list"))],
        circle: None,
        member: None,
        other: Some(ticket),
        relation: Some(LinkRelation::try_new("attachment")?),
        to: None,
    }];
    let mut lost = action(CallAction::Update, vec![record(None)])?;
    lost.changed = vec!["body".to_string()];
    lost.assistant = ActionAssistantView {
        id: AgentId::try_new(AGENT_2)?,
        name: None,
    };
    let many = (1..=7)
        .map(|n| record(Some(&format!("Note {n}"))))
        .collect();
    let many = action(CallAction::MarkSensitive, many)?;

    let next = added.id;
    let first = ActionsResponse {
        actions: vec![shared.clone(), deleted, many.clone(), added],
        next_cursor: Some(next),
    };
    let last = ActionsResponse {
        actions: vec![lost],
        next_cursor: None,
    };
    let access = ActionsResponse {
        actions: vec![shared.clone(), many],
        next_cursor: None,
    };
    let one = ActionsResponse {
        actions: vec![shared],
        next_cursor: None,
    };
    page.route("**/api/actions*", move |req| {
        let answer = match (
            req.query_param("cursor"),
            req.query_param("assistant"),
            req.query_param("access_only"),
        ) {
            (Some(cursor), None, None) if cursor == next.to_string() => last.clone(),
            (None, None, None) => first.clone(),
            (None, None, Some(only)) if only == "1" => access.clone(),
            (None, Some(assistant), Some(only)) if assistant == AGENT_1 && only == "1" => {
                one.clone()
            }
            _ => {
                return std::future::ready(RouteAction::json_status(
                    400,
                    api_error_with_code("Not a query of this test", "invalid"),
                ));
            }
        };
        std::future::ready(RouteAction::json(answer))
    })
    .await?;

    page.goto(&env.url("/?tab=actions")).await?;
    let row = |text: &str| page.locator(".action-row").filter_has_text(text);
    let share = row("Shared Trip with bob as read");
    share.wait_for().await?;
    share.get_by_text("He asked").wait_for().await?;
    let link = share.get_by_role("link", Some(NameMatch::exact("Trip")));
    assert_eq!(link.get_attribute("href").await?, Some(trip_link));
    let bill = row("Deleted Bill (version 1) (in the trash)");
    bill.get_by_text("You allowed it").wait_for().await?;
    let link = bill.get_by_role("link", Some(NameMatch::exact("Bill")));
    assert_eq!(
        link.get_attribute("href").await?.as_deref(),
        Some("/?tab=trash")
    );
    row("Linked Packing list (attachment) to ticket.pdf")
        .wait_for()
        .await?;
    let marked = row("Note 5 and 2 more");
    marked.get_by_text("Show the others").click().await?;
    marked
        .get_by_role("link", Some(NameMatch::exact("Note 7")))
        .wait_for()
        .await?;
    page.screenshots("actions").await?;

    let more = page.get_by_role("button", Some(NameMatch::exact("Load more")));
    more.click().await?;
    let unknown = row("Changed something that you cannot see any more: text");
    unknown
        .get_by_text("An assistant that you forgot")
        .wait_for()
        .await?;
    more.wait_for_detached().await?;
    assert_eq!(page.locator(".action-row").count().await?, 5);

    page.get_by_role("checkbox", Some(NameMatch::exact("Only who can open what")))
        .click()
        .await?;
    // The old list is gone at once, so only the rows of the new one tell what the filter did.
    unknown.wait_for_detached().await?;
    share.wait_for().await?;
    assert_eq!(page.locator(".action-row").count().await?, 2);
    page.wait_for_url(|url| url.query() == Some("tab=actions&show=access"))
        .await?;
    share
        .get_by_role("link", Some(NameMatch::exact("Research Bot")))
        .click()
        .await?;
    page.get_by_role("link", Some(NameMatch::exact("Show all assistants")))
        .wait_for()
        .await?;
    page.wait_for_url(|url| {
        url.query() == Some(format!("tab=actions&agent={AGENT_1}&show=access").as_str())
    })
    .await?;
    marked.wait_for_detached().await?;
    share.wait_for().await?;
    assert_eq!(page.locator(".action-row").count().await?, 1);
    page.close().await
}

/// An archived Bus, Trip and Hotel, of which the first two can come back. While `true` is sent, the list gets no answer.
async fn serve_archived(page: &Page, back_already: bool) -> Result<watch::Sender<bool>> {
    sign_in(page).await?;
    let notes = [("Bus", Some(4)), ("Trip", Some(7)), ("Hotel", None)].map(|(title, back)| {
        let mut note = record(Some(title));
        note.restore_revision = back;
        note
    });
    let [bus, trip, _] = &notes;
    let revisions = json!({ bus.id.to_string(): 4, trip.id.to_string(): 7 });
    let mut ids = [bus.id, trip.id];
    ids.sort();
    let mut archived = action(CallAction::Archive, notes.to_vec())?;
    archived.reason = Some("Done".to_string());
    let restored = Arc::new(AtomicBool::new(false));
    let is_restored = Arc::clone(&restored);
    let (hold, held) = watch::channel(false);
    page.route("**/api/actions*", move |_| {
        let mut action = archived.clone();
        let is_restored = Arc::clone(&is_restored);
        let mut held = held.clone();
        async move {
            drop(held.wait_for(|held| !held).await);
            if is_restored.load(Ordering::Acquire) {
                let records = action.records.iter_mut();
                records.for_each(|note| note.restore_revision = None);
            }
            RouteAction::json(ActionsResponse {
                actions: vec![action],
                next_cursor: None,
            })
        }
    })
    .await?;
    page.route("**/api/content/records/restore", move |req| {
        let body = req.post_data_json().unwrap_or_default();
        if !req.has_csrf("fixture")
            || body["ids"] != json!(ids)
            || body["expected_revisions"] != revisions
        {
            let error = api_error_with_code(format!("Wrong: {body}"), "invalid");
            return std::future::ready(RouteAction::json_status(400, error));
        }
        restored.store(true, Ordering::Release);
        let records = ids
            .map(|id| RecordChangeView {
                id,
                revision: 9,
                changed: !back_already,
            })
            .to_vec();
        std::future::ready(RouteAction::json(ChangedRecordsResponse { records }))
    })
    .await?;
    Ok(hold)
}

#[tokio::test]
async fn restore_all_sends_the_revisions_of_the_list() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let hold = serve_archived(&page, false).await?;
    page.goto(&env.url("/?tab=actions")).await?;
    let name = "Restore 2 of 3: Bus, Trip";
    let restore = page.get_by_role("button", Some(NameMatch::exact(name)));
    restore.wait_for().await?;
    assert_eq!(restore.get_attribute("title").await?.as_deref(), Some(name));
    page.screenshots("actions-restore").await?;

    // Without an answer yet, the list of the old filter is gone.
    let filter = page.get_by_role("checkbox", Some(NameMatch::exact("Only who can open what")));
    hold.send_replace(true);
    filter.click().await?;
    restore.wait_for_detached().await?;
    hold.send_replace(false);
    restore.wait_for().await?;

    // So is the list with what came back.
    hold.send_replace(true);
    restore.click().await?;
    page.get_by_text("Restored 2 from the archive.")
        .wait_for()
        .await?;
    let row = page.locator(".action-row");
    row.wait_for_detached().await?;
    hold.send_replace(false);
    row.wait_for().await?;
    assert_eq!(restore.count().await?, 0);
    page.wait_for_function(
        "() => document.activeElement.getAttribute('aria-label') === 'What assistants did'",
        std::time::Duration::from_millis(20),
        None,
    )
    .await?;

    // The list takes the focus only once.
    hold.send_replace(true);
    filter.click().await?;
    row.wait_for_detached().await?;
    hold.send_replace(false);
    row.wait_for().await?;
    let focused = page
        .eval_json("document.activeElement.getAttribute('role')")
        .await?;
    assert_eq!(focused, "checkbox");
    page.close().await
}

#[tokio::test]
async fn restore_all_says_if_everything_was_back_already() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let hold = serve_archived(&page, true).await?;
    page.goto(&env.url("/?tab=actions")).await?;
    let restore = page.get_by_role("button", Some(NameMatch::contains("Restore 2 of 3")));
    restore.wait_for().await?;
    hold.send_replace(true);
    restore.click().await?;
    page.get_by_text("Nothing to restore. All of them were back already.")
        .wait_for()
        .await?;

    // A new filter replaces the load after the restore, and the focus stays on it.
    page.get_by_role("checkbox", Some(NameMatch::exact("Only who can open what")))
        .click()
        .await?;
    hold.send_replace(false);
    page.locator(".action-row").wait_for().await?;
    let focused = page
        .eval_json("document.activeElement.getAttribute('role')")
        .await?;
    assert_eq!(focused, "checkbox");
    page.close().await
}

#[tokio::test]
async fn archived_mails_move_back() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    sign_in(&page).await?;
    let mail = |subject: &str, state, can_move_back| ActionMailView {
        subject: Some(subject.to_string()),
        // A mail without a subject has no sender here either.
        sender: Some(
            if subject.is_empty() {
                ""
            } else {
                "news@example.com"
            }
            .to_string(),
        ),
        to: Vec::new(),
        cc: Vec::new(),
        state,
        can_move_back,
    };
    let mut archived = action(CallAction::ArchiveMail, Vec::new())?;
    archived.to = Some("Mail".to_string());
    archived.mails = vec![
        mail("Offer", MailChangeState::Done, true),
        mail("", MailChangeState::Failed, false),
        mail("Invoice", MailChangeState::Unknown, true),
    ];
    // This archive succeeded but the mail has since gone to the mailbox trash.
    let mut no_longer_archived = action(CallAction::ArchiveMail, Vec::new())?;
    no_longer_archived.to = Some("Mail".to_string());
    no_longer_archived.mails = vec![mail("Old offer", MailChangeState::Done, false)];
    let mut draft = action(CallAction::DraftMail, Vec::new())?;
    draft.to = Some("Mail".to_string());
    draft.mails = vec![ActionMailView {
        sender: None,
        to: vec![
            MailAddress::try_new("bob@example.com")?,
            MailAddress::try_new("eve@example.com")?,
        ],
        cc: vec![MailAddress::try_new("dad@example.com")?],
        ..mail("Dinner", MailChangeState::Unknown, false)
    }];
    let path = format!("**/api/actions/{}/move-back", archived.id);
    let moved = Arc::new(AtomicBool::new(false));
    let is_moved = Arc::clone(&moved);
    page.route("**/api/actions*", move |_| {
        let mut action = archived.clone();
        if is_moved.load(Ordering::Acquire) {
            let mails = action.mails.iter_mut();
            mails.for_each(|mail| mail.can_move_back = false);
        }
        std::future::ready(RouteAction::json(ActionsResponse {
            actions: vec![action, no_longer_archived.clone(), draft.clone()],
            next_cursor: None,
        }))
    })
    .await?;
    page.route(path, move |req| {
        if req.method != "POST" || !req.has_csrf("fixture") {
            let error = api_error_with_code("Not a click", "invalid");
            return std::future::ready(RouteAction::json_status(400, error));
        }
        moved.store(true, Ordering::Release);
        std::future::ready(RouteAction::json(MovedBackResponse {
            moved: 1,
            errors: vec!["It is not in the archive.".to_string()],
        }))
    })
    .await?;

    page.goto(&env.url("/?tab=actions")).await?;
    let row = page
        .locator(".action-row")
        .filter_has_text("Archived 1 of 3 mails in Mail");
    row.wait_for().await?;
    for text in [
        "Offer",
        "No subject",
        "(did not move)",
        "(nobody knows if it moved)",
    ] {
        row.get_by_text(text).wait_for().await?;
    }
    let old = page.locator(".action-row").filter_has_text("Old offer");
    old.wait_for().await?;
    assert_eq!(
        old.get_by_role("button", Some(NameMatch::exact("Move back")))
            .count()
            .await?,
        0
    );
    let draft = page
        .locator(".action-row")
        .filter_has_text("Tried to save a draft in Mail");
    let text = draft.inner_text().await?;
    let expected = "Dinner \u{00B7} to bob@example.com, eve@example.com \u{00B7} copy to dad@example.com (nobody knows if it was saved)";
    assert!(text.contains(expected), "{text}");
    let text = row.inner_text().await?;
    assert!(!text.contains("No subject \u{00B7}"), "{text}");
    page.screenshots("actions-mails").await?;
    let back = page.get_by_role("button", Some(NameMatch::exact("Move 2 of 3 back")));
    back.click().await?;
    page.get_by_text("Moved back: 1. It is not in the archive.")
        .wait_for()
        .await?;
    back.wait_for_detached().await?;
    row.wait_for().await?;
    page.close().await
}
