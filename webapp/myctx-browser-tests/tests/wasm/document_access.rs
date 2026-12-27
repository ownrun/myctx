use anyhow::Result;
use myctx_browser_tests::fixtures::{
    circle_member_view, circle_view, empty_overview, shared_household_doc, signed_in_me,
};
use myctx_browser_tests::{NameMatch, WasmTestEnv};
use myctx_types::RecordUuid;
use myctx_wire::circles::CirclesListResponse;

#[tokio::test]
async fn access_panel_merges_circle_inherited_people_and_confirms_circle_unlink() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("01950000-0000-7000-8000-000000000931")?;
    let file1 = RecordUuid::parse("01950000-0000-7000-8000-000000000932")?;
    let file2 = RecordUuid::parse("01950000-0000-7000-8000-000000000933")?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json(
        "**/api/circles*",
        CirclesListResponse {
            circles: vec![circle_view(
                "family",
                "Household",
                vec![
                    circle_member_view("alice", myctx_types::AclRole::Owner)?,
                    circle_member_view("lee", myctx_types::AclRole::Write)?,
                ],
            )?],
            known_users: vec![
                myctx_types::Username::try_new("alice")?,
                myctx_types::Username::try_new("bob")?,
                myctx_types::Username::try_new("lee")?,
            ],
        },
    )
    .await?;
    page.route_json(
        format!("**/api/content/records/{doc_id}*"),
        shared_household_doc(doc_id, file1, file2)?,
    )
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;
    page.get_by_role(
        "heading",
        Some(NameMatch::contains("Shared household")),
    )
    .wait_for()
    .await?;

    // Access panel merges circle-inherited member `lee` and shows Home circle badge + ConfirmModal on unlink.
    page.get_by_role("button", Some(NameMatch::exact("Access and sharing")))
        .click()
        .await?;
    page.locator(".access-panel .row-title")
        .filter_has_text("lee")
        .wait_for()
        .await?;
    page.get_by_text("Via family").first().wait_for().await?;
    page.get_by_text(NameMatch::exact("Home circle"))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Unlink")))
        .click()
        .await?;
    page.get_by_role(
        "dialog",
        Some(NameMatch::contains(r#"Unlink circle "family"?"#)),
    )
    .wait_for()
    .await?;
    page.get_by_role("button", Some(NameMatch::exact("Cancel")))
        .click()
        .await?;

    page.close().await
}
