//! Run against the disposable Compose demo, including its real Dex and PostgreSQL services.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use myctx_browser_tests::{Browser, FilePayload, Locator, NameMatch, Page, PageGuard};
use serde_json::Value;
use tokio::sync::OnceCell;

const TITLE: &str = "Kitchen filter test";
const EDIT: &str = "Order a replacement cartridge before the camping trip.";
const FILENAME: &str = "camping-list.txt";
const CONTENTS: &str = "Water filter and tent";

static DEMO_BROWSER: OnceCell<Arc<Browser>> = OnceCell::const_new();

fn demo_url() -> String {
    std::env::var("MYCTX_DEMO_URL").unwrap_or_else(|_| "http://127.0.0.1:8091/".to_string())
}

fn exact_button(page: &Page, name: &str) -> Locator {
    page.get_by_role("button", Some(NameMatch::exact(name)))
}

async fn shared_browser() -> Result<Arc<Browser>> {
    let b = DEMO_BROWSER
        .get_or_try_init(|| async { Ok::<_, anyhow::Error>(Arc::new(Browser::launch().await?)) })
        .await?;
    Ok(Arc::clone(b))
}

async fn sign_in(name_prefix: &str) -> Result<PageGuard> {
    let browser = shared_browser().await?;
    let page = PageGuard::new(browser.new_page(1440, 960).await?);
    page.set_default_timeout(Duration::from_secs(12));
    page.goto(&demo_url()).await?;
    page.get_by_role("link", Some(NameMatch::regex("Continue to Dex")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::regex(name_prefix)))
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("Home insurance"))
        .first()
        .wait_for()
        .await?;
    Ok(page)
}

async fn search_docs(page: &Page) -> Result<Vec<Value>> {
    page.keyboard().press("Control+k").await?;
    let wait_resp = page.watch_response(|url, _| {
        url.path() == "/api/content/documents"
            && url.query_pairs().any(|(k, v)| k == "q" && v == TITLE)
    });
    page.get_by_role(
        "textbox",
        Some(NameMatch::contains("Search all spaces or jump to view")),
    )
    .fill(TITLE)
    .await?;
    let response = wait_resp.await?;
    assert_eq!(response.status, 200);
    let body = response.json()?;
    Ok(body
        .get("documents")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default())
}

async fn open_document(page: &Page) -> Result<()> {
    let _ = search_docs(page).await?;
    page.get_by_role("option", None)
        .filter_has_text(TITLE)
        .first()
        .click()
        .await?;
    page.get_by_role("heading", Some(NameMatch::exact(TITLE)))
        .wait_for()
        .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live Docker Compose browser demo on http://127.0.0.1:8091/"]
async fn mom_edits_and_attaches_a_file_then_grants_dad_read_access() -> Result<()> {
    let mom = sign_in("^Mom").await?;
    let dad = sign_in("^Dad").await?;
    let private_results = search_docs(&dad).await?;
    assert!(
        !private_results
            .iter()
            .any(|doc| doc.get("title").and_then(Value::as_str) == Some(TITLE))
    );
    dad.keyboard().press("Escape").await?;

    open_document(&mom).await?;
    exact_button(&mom, "Edit").click().await?;
    mom.get_by_label("Document Markdown body")
        .fill(EDIT)
        .await?;
    exact_button(&mom, "Done").click().await?;
    mom.get_by_text(NameMatch::exact(EDIT))
        .first()
        .wait_for()
        .await?;

    exact_button(&mom, "Attached files").click().await?;
    mom.get_by_label("Choose file to attach")
        .set_input_files(&[FilePayload::new(
            FILENAME,
            "text/plain",
            CONTENTS.as_bytes().to_vec(),
        )])
        .await?;
    exact_button(&mom, "Confirm upload").click().await?;
    mom.get_by_role(
        "link",
        Some(NameMatch::contains(format!("Download {FILENAME}"))),
    )
    .wait_for()
    .await?;

    exact_button(&mom, "Access and sharing").click().await?;
    let people = mom.get_by_role("region", Some(NameMatch::contains("People with access")));
    let picker = people.get_by_label("Select person to share with");
    let input = people.get_by_placeholder("Username...");
    picker.or(&input).wait_for().await?;
    if input.is_visible().await? {
        input.fill("demo_dad").await?;
    } else {
        picker.click().await?;
        mom.get_by_role("option", Some(NameMatch::contains("demo_dad")))
            .click()
            .await?;
    }
    people
        .get_by_role("button", Some(NameMatch::exact("Add")))
        .click()
        .await?;
    people
        .get_by_label("Access role for demo_dad")
        .wait_for()
        .await?;

    open_document(&dad).await?;
    dad.get_by_text(NameMatch::exact(EDIT))
        .first()
        .wait_for()
        .await?;
    assert_eq!(exact_button(&dad, "Edit").count().await?, 0);
    exact_button(&dad, "Attached files").click().await?;

    let download_fut = dad.watch_download();
    let dl_link = dad.get_by_role(
        "link",
        Some(NameMatch::contains(format!("Download {FILENAME}"))),
    );
    let click_fut = dl_link.click();
    let (download, click_res) = tokio::join!(download_fut, click_fut);
    click_res?;
    let download = download?;
    assert_eq!(download.read_to_string().await?, CONTENTS);

    mom.close().await?;
    dad.close().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live Docker Compose browser demo on http://127.0.0.1:8091/"]
async fn dad_finds_the_household_policy_through_semantic_fallback() -> Result<()> {
    let dad = sign_in("^Dad").await?;
    // Indexing can finish after sign-in.
    let _ = dad
        .wait_for_function(
            r#"async () => {
                const params = new URLSearchParams({ q: 'when does our coverage expire' });
                const response = await fetch(`/api/content/documents?${params}`);
                if (!response.ok) throw new Error(`Search failed with HTTP ${response.status}`);
                const { documents } = await response.json();
                return documents.some((doc) => doc.title === 'Home insurance' && doc.match_type === 'semantic');
            }"#,
            Duration::from_secs(1),
            Some(Duration::from_secs(30)),
        )
        .await?;
    dad.close().await
}
