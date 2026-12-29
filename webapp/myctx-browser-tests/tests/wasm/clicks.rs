//! The click helper itself, on a page made for it.

use anyhow::Result;
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};

#[tokio::test]
async fn a_click_is_repeated_if_the_page_moved_before_it_arrived() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.route("**/moving", |_| async {
        RouteAction::text(
            200,
            "text/html",
            r#"<button onclick="clicked.append('Delete')" hidden>Delete</button>
            <button onclick="clicked.append('Save')">Save</button>
            <output id="clicked">Clicked: </output>
            <script>
              // The mouse gets here first, and then the other button takes this place.
              const [other, wanted] = document.querySelectorAll('button');
              addEventListener('mousemove', () => {
                other.hidden = false;
                other.style.display = 'block';
              }, { once: true });
            </script>"#,
        )
    })
    .await?;
    page.goto(&env.url("/moving")).await?;
    page.get_by_role("button", Some(NameMatch::exact("Save")))
        .click()
        .await?;
    assert_eq!(
        page.locator("#clicked").text_content().await?,
        "Clicked: Save"
    );
    page.close().await
}
