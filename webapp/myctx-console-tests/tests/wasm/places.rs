//! Prefixes, the trash and what is shared: what a person does there, and what must not be seen.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Result;
use myctx_console_api::OkResponse;
use myctx_console_api::records::{OverdueTrashView, WhoCanOpenResponse};
use myctx_console_api::search::{ContentDocumentSummary, PrefixSummary, RecordsResponse};
use myctx_console_tests::fixtures::{
    DEFAULT_TIMESTAMP, api_error_with_code, circle_member_view, circle_summary, circle_view,
    content_file_view, document_summary, empty_circles_response, empty_overview,
    empty_records_response, file_list_entry, future_expiry, signed_in_me, space_summary,
    trash_entry, trash_response,
};
use myctx_console_tests::{NameMatch, Page, PageGuard, RouteAction, WasmTestEnv};
use myctx_types::{AclRole, RecordKind, RecordPrefix, RecordUuid, SpaceName, VersionUuid};
use serde_json::json;
use tokio::sync::{Mutex, Notify};

const FILTER: &str = "Filter documents and files";

fn prefix(space: &str, prefix: &str, documents: i64, files: i64) -> Result<PrefixSummary> {
    Ok(PrefixSummary {
        space: SpaceName::try_new(space)?,
        prefix: RecordPrefix::try_new(prefix)?,
        document_count: documents,
        file_count: files,
    })
}

fn summary(space: &str, at: &str, title: &str, kind: RecordKind) -> Result<ContentDocumentSummary> {
    let mut record = document_summary(RecordUuid::now_v7(), space, title)?;
    record.kind = kind;
    record.prefix = RecordPrefix::try_new(at)?;
    if space != "alice" {
        record.my_access = AclRole::Read;
    }
    Ok(record)
}

/// Alice is in the circle "family". Mom shared single records with her.
async fn sign_in(page: &Page) -> Result<()> {
    page.route_json("**/api/me", signed_in_me()?).await?;
    let mut overview = empty_overview()?;
    overview.spaces = vec![
        space_summary("alice", 6)?,
        space_summary("family", 2)?,
        space_summary("mom", 1)?,
    ];
    overview.circles = vec![circle_summary(
        "family",
        AclRole::Owner,
        false,
        "Home docs",
        2,
        2,
    )?];
    overview.total_documents = 9;
    overview.prefixes = vec![
        prefix("alice", "Home", 2, 0)?,
        prefix("alice", "Receipts", 0, 4)?,
        prefix("alice", "Travel/2026/Rome", 2, 1)?,
        prefix("alice", "Travel/2025", 1, 0)?,
        prefix("family", "Home/Insurance", 2, 0)?,
        prefix("mom", "Recipes", 1, 0)?,
    ];
    page.route_json("**/api/content/overview*", overview)
        .await?;
    let mut documents = empty_records_response();
    documents.records = vec![
        summary(
            "alice",
            "Travel/2026/Rome",
            "Hotel in Rome",
            RecordKind::Document,
        )?,
        summary("alice", "Travel/2025", "Packing list", RecordKind::Document)?,
        summary("mom", "Recipes", "Soup", RecordKind::Document)?,
    ];
    page.route_json("**/api/content/records?*", documents)
        .await?;
    let mut files = empty_records_response();
    let mut ticket = file_list_entry(
        content_file_view(RecordUuid::now_v7(), "ticket.pdf", "application/pdf"),
        "alice",
        Vec::new(),
    )?;
    ticket.prefix = RecordPrefix::try_new("Travel/2026/Rome")?;
    files.records = vec![ticket];
    page.route_json("**/api/content/records?*kind=file*", files)
        .await
}

async fn open(path: &str) -> Result<(Arc<WasmTestEnv>, PageGuard)> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    sign_in(&page).await?;
    page.goto(&env.url(path)).await?;
    Ok((env, page))
}

async fn address(page: &Page, expected: &'static str) -> Result<()> {
    page.wait_for_url(move |url| url.as_str().ends_with(expected))
        .await?;
    Ok(())
}

#[tokio::test]
async fn the_tree_of_prefixes_leads_through_a_space() -> Result<()> {
    let (_env, page) = open("/").await?;
    let rail = |name: &str| page.locator(".rail-prefix-item").filter_has_text(name);
    page.get_by_role("button", Some(NameMatch::contains("Expand alice")))
        .click()
        .await?;
    let travel = rail("Travel");
    travel.wait_for().await?;
    assert_eq!(
        travel.get_attribute("aria-expanded").await?.as_deref(),
        Some("false")
    );
    assert_eq!(rail("2026").count().await?, 0);

    // The server gets the prefix, and what is below it opens.
    let request = page.watch_request(|url, _| {
        url.path().ends_with("/api/content/records")
            && url.query().is_some_and(|q| q.contains("prefix=Travel"))
    });
    travel.click().await?;
    request.await?;
    address(&page, "/?space=alice&prefix=Travel").await?;
    assert_eq!(
        travel.get_attribute("aria-expanded").await?.as_deref(),
        Some("true")
    );
    rail("2026").click().await?;
    rail("Rome").click().await?;
    page.get_by_text("Prefix: Travel/2026/Rome")
        .wait_for()
        .await?;
    page.screenshots("documents-prefix").await?;

    // The same place with only its files.
    page.get_by_role("button", Some(NameMatch::contains(FILTER)))
        .click()
        .await?;
    page.get_by_role("menuitem", Some(NameMatch::exact("Files")))
        .click()
        .await?;
    page.get_by_text("ticket.pdf").wait_for().await?;
    address(&page, "/?kind=file&space=alice&prefix=Travel%2F2026%2FRome").await?;
    page.screenshots("files-prefix").await?;
    // The tree shows both kinds again.
    rail("Receipts").click().await?;
    address(&page, "/?space=alice&prefix=Receipts").await?;
    page.close().await
}

#[tokio::test]
async fn on_a_phone_the_tree_is_in_the_drawer() -> Result<()> {
    let (_env, page) = open("/?space=alice&prefix=Travel/2026").await?;
    page.set_viewport_size(390, 844).await?;
    page.get_by_role("button", Some(NameMatch::contains("Open navigation")))
        .click()
        .await?;
    let rome = page
        .get_by_role("dialog", None)
        .locator(".rail-prefix-item")
        .filter_has_text("Rome");
    rome.wait_for().await?;
    rome.click().await?;
    page.get_by_text("Prefix: Travel/2026/Rome")
        .wait_for()
        .await?;
    rome.wait_for_detached().await?;

    // The columns are gone on a phone. A screen reader still finds the place of a row.
    page.get_by_role(
        "cell",
        Some(NameMatch::contains("alice / Travel/2026/Rome")),
    )
    .first()
    .wait_for()
    .await?;
    // The drawer has no space of somebody who shared single records.
    page.get_by_role("button", Some(NameMatch::contains("Switch space scope")))
        .click()
        .await?;
    page.get_by_role("menuitem", Some(NameMatch::regex("^mom")))
        .click()
        .await?;
    address(&page, "/?space=mom").await?;
    page.close().await
}

#[tokio::test]
async fn the_filter_menu_and_an_address_choose_a_prefix() -> Result<()> {
    let (env, page) = open("/?space=alice&prefix=Travel/2026").await?;
    // A link opens the tree down to its prefix.
    page.locator(".rail-prefix-item[aria-current='page']")
        .filter_has_text("2026")
        .wait_for()
        .await?;
    let chip = page.get_by_text("Prefix: Travel/2026");
    chip.wait_for().await?;

    let filter = page.get_by_role("button", Some(NameMatch::contains(FILTER)));
    filter.click().await?;
    let choice = |name: &str| page.get_by_role("menuitem", Some(NameMatch::exact(name)));
    choice("Home").click().await?;
    address(&page, "/?space=alice&prefix=Home").await?;
    // Another space has other prefixes.
    page.get_by_role("button", Some(NameMatch::contains("Switch space scope")))
        .click()
        .await?;
    page.screenshots("space-menu").await?;
    if page
        .get_by_role("menuitem", Some(NameMatch::regex("^family")))
        .count()
        .await?
        == 0
    {
        // The pictures of a phone replace the menu.
        page.get_by_role("button", Some(NameMatch::contains("Switch space scope")))
            .click()
            .await?;
    }
    page.get_by_role("menuitem", Some(NameMatch::regex("^family")))
        .click()
        .await?;
    address(&page, "/?space=family").await?;
    filter.click().await?;
    choice("Home/Insurance").wait_for().await?;
    assert_eq!(choice("Receipts").count().await?, 0);
    page.keyboard().press("Escape").await?;

    // A menu keeps the other filters.
    page.goto(&env.url("/?kind=file&prefix=Travel")).await?;
    filter.click().await?;
    choice("Receipts").click().await?;
    address(&page, "/?kind=file&prefix=Receipts").await?;
    page.close().await
}

#[tokio::test]
async fn a_filter_changes_only_its_part_of_the_address() -> Result<()> {
    let all = "/?space=alice&prefix=Travel&q=trip&tags=home%0Ainsurance&origin=note&src=0123abcd&sort=title";
    let (env, page) = open(all).await?;
    let choose = async |menu: &str, name: &str| {
        page.get_by_role("button", Some(NameMatch::contains(menu)))
            .click()
            .await?;
        page.get_by_role("menuitem", Some(NameMatch::regex(format!("^{name}"))))
            .click()
            .await
    };
    let filter = FILTER;
    let remove = async |chip: &str| {
        page.locator(".active-filter-pill")
            .filter_has_text(chip)
            .click()
            .await
    };
    let sort_by_title = async || {
        page.locator(".col-sort-btn")
            .filter_has_text("Title")
            .click()
            .await
    };

    choose(filter, "Archived").await?;
    let archived = "/?space=alice&prefix=Travel&q=trip&tags=home%0Ainsurance&origin=note&src=0123abcd&sort=title&archived=only";
    address(&page, archived).await?;
    remove("Archived").await?;
    address(&page, all).await?;
    choose(filter, "Archived").await?;
    address(&page, archived).await?;
    choose(filter, "Active").await?;
    address(&page, all).await?;
    page.locator(".topbar-crumb-btn")
        .filter_has_text("#home")
        .click()
        .await?;
    address(
        &page,
        "/?space=alice&prefix=Travel&q=trip&tag=home&origin=note&src=0123abcd&sort=title",
    )
    .await?;

    // Another search, and what expires soon, have their own order.
    page.locator(".topbar-search-input").fill("boat").await?;
    address(
        &page,
        "/?space=alice&prefix=Travel&q=boat&tag=home&origin=note&src=0123abcd",
    )
    .await?;
    sort_by_title().await?;
    address(
        &page,
        "/?space=alice&prefix=Travel&q=boat&tag=home&origin=note&src=0123abcd&sort=title",
    )
    .await?;
    choose(filter, "Expiring soon").await?;
    address(
        &page,
        "/?space=alice&prefix=Travel&tag=home&origin=note&src=0123abcd&expiring=1",
    )
    .await?;
    sort_by_title().await?;
    address(
        &page,
        "/?space=alice&prefix=Travel&tag=home&origin=note&src=0123abcd&sort=title&expiring=1",
    )
    .await?;
    remove("Expiring soon").await?;
    address(
        &page,
        "/?space=alice&prefix=Travel&tag=home&origin=note&src=0123abcd",
    )
    .await?;
    choose(filter, "From connected accounts").await?;
    address(
        &page,
        "/?space=alice&prefix=Travel&tag=home&origin=email&src=0123abcd",
    )
    .await?;
    remove("From connected accounts").await?;
    address(&page, "/?space=alice&prefix=Travel&tag=home&src=0123abcd").await?;
    remove("Connected account: 0123abcd").await?;
    address(&page, "/?space=alice&prefix=Travel&tag=home").await?;

    page.goto(&env.url(all)).await?;
    page.get_by_role("button", Some(NameMatch::contains("Clear keyword filter")))
        .click()
        .await?;
    address(
        &page,
        "/?space=alice&prefix=Travel&tags=home%0Ainsurance&origin=note&src=0123abcd",
    )
    .await?;

    // Another space has other prefixes. The rest stays.
    page.goto(&env.url(all)).await?;
    choose("Switch space scope", "family").await?;
    address(
        &page,
        "/?space=family&q=trip&tags=home%0Ainsurance&origin=note&src=0123abcd&sort=title",
    )
    .await?;
    page.close().await
}

fn who_can_open(line: &str) -> WhoCanOpenResponse {
    WhoCanOpenResponse {
        who_can_open: line.to_string(),
    }
}

#[tokio::test]
async fn the_trash_restores_and_deletes_for_good() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    sign_in(&page).await?;
    let (list, scan) = (RecordUuid::now_v7(), RecordUuid::now_v7());
    let version = VersionUuid::now_v7();
    let mut old = trash_entry(list, "Shopping list")?;
    old.version_id = Some(version);
    old.version = Some(3);
    old.other_owners = true;
    let mut file = trash_entry(scan, "old-passport-scan.pdf")?;
    file.kind = RecordKind::File;
    file.prefix = RecordPrefix::try_new("Travel/2025")?;
    file.purge_at = future_expiry(3 * 24 * 60 * 60 + 60);
    let shown = file.purge_at;
    page.route_json("**/api/trash", trash_response(vec![file, old.clone()]))
        .await?;
    let restored = page
        .record_json(
            format!("**/api/trash/{list}/restore"),
            "POST",
            OkResponse { ok: true },
        )
        .await?;
    page.route_json(
        format!("**/api/trash/{list}/who-can-open?version_id={version}"),
        who_can_open("You and Lee (lee) can open it."),
    )
    .await?;
    let deleted = page
        .record_json(
            format!("**/api/trash/{scan}/delete-now"),
            "POST",
            OkResponse { ok: true },
        )
        .await?;

    page.goto(&env.url("/?tab=trash")).await?;
    let row = page
        .locator(".record-row")
        .filter_has_text("old-passport-scan.pdf");
    row.get_by_text("Gone for good in 3d").wait_for().await?;
    row.get_by_text("alice / Travel/2025").wait_for().await?;
    page.screenshots("trash").await?;

    // Another owner of the list can restore it until its last day.
    page.get_by_text("Until then its other owners can restore it too.")
        .wait_for()
        .await?;
    let now = page.get_by_role("button", Some(NameMatch::regex("^Delete .* now$")));
    assert_eq!(now.count().await?, 1);

    // Nothing is deleted before the person confirms it.
    let delete = page.get_by_role(
        "button",
        Some(NameMatch::exact("Delete old-passport-scan.pdf now")),
    );
    delete.click().await?;
    let dialog = page.get_by_role("dialog", None);
    dialog
        .get_by_text("Nobody can open or restore it afterwards.")
        .wait_for()
        .await?;
    page.screenshots("trash-confirm").await?;
    dialog
        .get_by_role("button", Some(NameMatch::exact("Cancel")))
        .click()
        .await?;
    dialog.wait_for_detached().await?;
    assert!(deleted.lock().await.is_empty());
    page.route_json("**/api/trash", trash_response(vec![old]))
        .await?;
    delete.click().await?;
    dialog
        .get_by_role("button", Some(NameMatch::exact("Delete now")))
        .click()
        .await?;
    page.get_by_text("Deleted for good.").wait_for().await?;
    row.wait_for_detached().await?;
    // The server compares the last day, in case somebody restored it and deleted it again.
    assert_eq!(
        *deleted.lock().await,
        [json!({ "version_id": null, "purge_at": shown })]
    );

    page.route_json("**/api/trash", trash_response(Vec::new()))
        .await?;
    page.get_by_role(
        "button",
        Some(NameMatch::exact("Restore Shopping list (version 3)")),
    )
    .click()
    .await?;
    dialog
        .get_by_text("It is in the history again afterwards. You and Lee (lee) can open it.")
        .wait_for()
        .await?;
    page.screenshots("trash-restore").await?;
    assert!(restored.lock().await.is_empty());
    dialog
        .get_by_role("button", Some(NameMatch::exact("Restore")))
        .click()
        .await?;
    page.get_by_text("Restored. It is in the history again.")
        .wait_for()
        .await?;
    page.get_by_text("The trash is empty").wait_for().await?;
    // Somebody with only a keyboard goes on from the list, not from the top of the page.
    page.wait_for_function(
        "() => document.activeElement.getAttribute('aria-label') === 'Trash'",
        std::time::Duration::from_millis(20),
        None,
    )
    .await?;
    assert_eq!(*restored.lock().await, [json!({ "version_id": version })]);
    page.close().await
}

/// The server is slow to say who can open the first one. Meanwhile no other dialog opens, and none after the person left.
#[tokio::test]
async fn the_trash_asks_one_question_at_a_time() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    sign_in(&page).await?;
    let (first, second) = (RecordUuid::now_v7(), RecordUuid::now_v7());
    let entries = vec![
        trash_entry(first, "First list")?,
        trash_entry(second, "Second list")?,
    ];
    page.route_json("**/api/trash", trash_response(entries))
        .await?;
    let release = Arc::new(Notify::new());
    let asked = Arc::new(Mutex::new(Vec::<String>::new()));
    let (gate, keep) = (Arc::clone(&release), Arc::clone(&asked));
    page.route("**/api/trash/*/who-can-open", move |req| {
        let (gate, keep) = (Arc::clone(&gate), Arc::clone(&keep));
        async move {
            let count = {
                let mut asked = keep.lock().await;
                asked.push(req.url.clone());
                asked.len()
            };
            gate.notified().await;
            if count == 1 {
                RouteAction::json(who_can_open("Only you can open it."))
            } else {
                RouteAction::json_status(500, api_error_with_code("Too late.", "internal_error"))
            }
        }
    })
    .await?;
    page.goto(&env.url("/?tab=trash")).await?;
    let button = |name: &str| page.get_by_role("button", Some(NameMatch::exact(name)));
    button("Restore First list").click().await?;
    button("Restore Second list").click().await?;
    button("Delete Second list now").click().await?;
    let dialog = page.get_by_role("dialog", None);
    assert_eq!(dialog.count().await?, 0);
    release.notify_one();
    dialog
        .get_by_text("It comes back as it was. Only you can open it.")
        .wait_for()
        .await?;
    page.get_by_role("dialog", Some(NameMatch::exact("Restore \"First list\"?")))
        .wait_for()
        .await?;
    {
        let asked = asked.lock().await;
        assert_eq!(asked.len(), 1, "{asked:?}");
        assert!(asked[0].contains(&first.to_string()), "{asked:?}");
    }
    dialog
        .get_by_role("button", Some(NameMatch::exact("Cancel")))
        .click()
        .await?;
    dialog.wait_for_detached().await?;

    // The next answer is an error, and it comes when the person is on another page.
    button("Restore Second list").click().await?;
    page.get_by_role("button", Some(NameMatch::exact("Shared with me")))
        .click()
        .await?;
    page.get_by_role("heading", Some(NameMatch::exact("Shared with me")))
        .wait_for()
        .await?;
    release.notify_one();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(asked.lock().await.len(), 2);
    assert_eq!(page.get_by_text("Too late.").count().await?, 0);
    page.close().await
}

#[tokio::test]
async fn a_refused_restore_says_why_and_loads_the_trash_again() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    sign_in(&page).await?;
    let id = RecordUuid::now_v7();
    let gone = Arc::new(AtomicBool::new(false));
    let is_gone = Arc::clone(&gone);
    page.route("**/api/trash", move |_| {
        let entries = if is_gone.load(Ordering::Acquire) {
            Ok(Vec::new())
        } else {
            trash_entry(id, "Old list").map(|entry| vec![entry])
        };
        async move {
            RouteAction::from_result(entries.map(|e| RouteAction::json(trash_response(e))))
        }
    })
    .await?;
    page.route(format!("**/api/trash/{id}/restore"), move |_| {
        gone.store(true, Ordering::Release);
        async {
            let answer = api_error_with_code("It is not in your trash.", "not_found");
            RouteAction::json_status(404, answer)
        }
    })
    .await?;
    page.goto(&env.url("/?tab=trash")).await?;
    page.route_json(
        format!("**/api/trash/{id}/who-can-open"),
        who_can_open("Only you can open it."),
    )
    .await?;
    page.get_by_role("button", Some(NameMatch::exact("Restore Old list")))
        .click()
        .await?;
    let dialog = page.get_by_role("dialog", None);
    dialog
        .get_by_text("It comes back as it was. Only you can open it.")
        .wait_for()
        .await?;
    dialog
        .get_by_role("button", Some(NameMatch::exact("Restore")))
        .click()
        .await?;
    page.get_by_text("It is not in your trash.")
        .wait_for()
        .await?;
    page.get_by_text("The trash is empty").wait_for().await?;
    page.close().await
}

#[tokio::test]
async fn shared_with_me_loads_more_and_a_circle_leads_to_what_a_person_can_see() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    sign_in(&page).await?;
    let first = RecordsResponse {
        records: vec![
            summary("mom", "Recipes", "Soup", RecordKind::Document)?,
            summary("mom", "", "recipe.pdf", RecordKind::File)?,
        ],
        next_cursor: Some("2".to_string()),
        ..RecordsResponse::default()
    };
    let second = RecordsResponse {
        records: vec![summary("dad", "", "Garden plan", RecordKind::Document)?],
        ..RecordsResponse::default()
    };
    let mut mine = summary(
        "alice",
        "Travel/2026/Rome",
        "Hotel in Rome",
        RecordKind::Document,
    )?;
    mine.sensitive = true;
    let with_bob = RecordsResponse {
        records: vec![mine, summary("family", "", "Pets", RecordKind::Document)?],
        ..RecordsResponse::default()
    };
    page.route("**/api/content/records?*shared_with=*", move |req| {
        let cursor = req.query_param("cursor");
        let answer = match (req.query_param("shared_with").as_deref(), cursor.as_deref()) {
            (Some("alice"), None) => RouteAction::json(&first),
            (Some("alice"), Some("2")) => RouteAction::json(&second),
            (Some("bob"), None) => RouteAction::json(&with_bob),
            _ => RouteAction::Abort,
        };
        async move { answer }
    })
    .await?;
    let mut circles = empty_circles_response()?;
    circles.circles = vec![circle_view(
        "family",
        "Home docs",
        vec![
            circle_member_view("alice", AclRole::Owner)?,
            circle_member_view("bob", AclRole::Read)?,
        ],
    )?];
    page.route_json("**/api/circles*", circles).await?;

    page.goto(&env.url("/?tab=shared")).await?;
    page.get_by_role("link", Some(NameMatch::exact("recipe.pdf")))
        .wait_for()
        .await?;
    page.screenshots("shared").await?;
    let more = page.get_by_role("button", Some(NameMatch::exact("Load more")));
    more.click().await?;
    page.get_by_role("link", Some(NameMatch::exact("Garden plan")))
        .wait_for()
        .await?;
    more.wait_for_detached().await?;
    assert_eq!(page.locator(".record-row").count().await?, 3);
    // Mom's records are hers, so nothing here leads to who can see them.
    assert_eq!(
        page.get_by_role("link", Some(NameMatch::exact("Access")))
            .count()
            .await?,
        0
    );

    // The own name is no other person.
    page.goto(&env.url("/?tab=shared&with=alice")).await?;
    page.get_by_role("heading", Some(NameMatch::exact("Shared with me")))
        .wait_for()
        .await?;

    page.goto(&env.url("/?tab=circles&circle=family")).await?;
    let bob = page.get_by_role("link", Some(NameMatch::exact("What bob can see")));
    bob.wait_for().await?;
    page.screenshots("circle").await?;
    bob.click().await?;
    address(&page, "/?tab=shared&with=bob").await?;
    page.get_by_role("heading", Some(NameMatch::exact("What bob can see")))
        .wait_for()
        .await?;
    // Only for the record that Alice owns.
    let access = page.get_by_role("link", Some(NameMatch::exact("Access")));
    access.wait_for().await?;
    page.screenshots("person").await?;
    assert_eq!(access.count().await?, 1);
    assert!(
        access
            .get_attribute("href")
            .await?
            .is_some_and(|href| href.ends_with("&view=access"))
    );
    page.close().await
}

#[tokio::test]
async fn places_of_others_stay_out_of_the_rail_and_overdue_records_have_no_names() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    sign_in(&page).await?;
    let mut trash = trash_response(Vec::new());
    trash.overdue = OverdueTrashView {
        records: 2,
        versions: 1,
        since: Some(DEFAULT_TIMESTAMP),
    };
    page.route_json("**/api/trash", trash).await?;

    page.goto(&env.url("/?tab=trash")).await?;
    page.get_by_text("2 records and 1 earlier version waiting to be removed")
        .wait_for()
        .await?;
    page.screenshots("trash-overdue").await?;
    assert_eq!(page.locator(".record-row").count().await?, 0);
    assert_eq!(
        page.get_by_role("button", Some(NameMatch::contains("Restore")))
            .count()
            .await?,
        0
    );

    // Mom shared one record. Her space is no place of Alice, and "Shared with me" leads to it.
    page.get_by_role("button", Some(NameMatch::contains("Expand family")))
        .wait_for()
        .await?;
    assert_eq!(
        page.get_by_role("button", Some(NameMatch::contains("Expand mom")))
            .count()
            .await?,
        0
    );
    page.keyboard().press("Control+k").await?;
    let input = page.get_by_role("combobox", None);
    input.fill("spaces").await?;
    page.get_by_text("Spaces / family").wait_for().await?;
    page.screenshots("palette").await?;
    assert_eq!(page.get_by_text("Spaces / mom").count().await?, 0);
    page.close().await
}
