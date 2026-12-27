use anyhow::{Context, Result};
use http::{StatusCode, header};
use myctx_test_support::fixtures::{TestServer, WebClient, json_arr, json_str};
use reqwest::Method;
use serde_json::{Value, json};
use uuid::Uuid;

const CIRCLE_NAME: &str = "flow15-circle";

/// Circles & Document Access Web Console API + Secrets + Document Links API
pub async fn circles_and_access_ui(
    env: &TestServer,
    alice_jwt: &str,
    bob_jwt: &str,
    kid_jwt: &str,
) -> Result<()> {
    let alice = env.alice_web().await?;
    let bob = env.bob_web().await?;
    let kid = env.kid_web().await?;

    run_flow_15a_circles_api(env, alice_jwt, bob_jwt, kid_jwt, &alice, &bob, &kid).await?;

    let sec_document_id = run_flow_15b_document_access(env, alice_jwt, &alice, &bob, &kid).await?;

    run_flow_15c_secret_reveal(env, &alice, &kid, &sec_document_id).await?;

    run_flow_15d_secret_manage_and_space_move(env, alice_jwt, &alice, &bob, &kid, &sec_document_id)
        .await?;

    run_flow_15e_document_links_api(env, alice_jwt, bob_jwt, &alice, &bob).await?;

    circle_with_secret_asks_before_opening(env, alice_jwt, bob_jwt, &alice, &bob).await
}

async fn circle_with_secret_asks_before_opening(
    env: &TestServer,
    alice_jwt: &str,
    bob_jwt: &str,
    alice: &WebClient<'_>,
    bob: &WebClient<'_>,
) -> Result<()> {
    const ASK: &str = "SECRET_SHARE_CONFIRMATION_REQUIRED";
    const ASK_WEB: &str = "secret_share_confirmation_required";
    let circle = "flow15-secrets";
    let members = format!("/api/circles/{circle}/members");
    let restore = format!("/api/circles/{circle}/restore");
    let invite_kid = json!({ "member": env.kid_role, "role": "read" });
    let confirmed = |mut body: Value| {
        body["confirm_share_secret"] = json!(true);
        body
    };

    alice
        .post_json(
            "/api/circles",
            json!({ "name": circle }),
            StatusCode::CREATED,
        )
        .await?;
    alice
        .post_status(
            &members,
            json!({ "member": env.bob_role, "role": "write" }),
            StatusCode::CREATED,
        )
        .await?;
    let document = env
        .tool_ok(
            bob_jwt,
            "save_document",
            json!({ "title": "Bob's locker", "body": "Locker code.", "reason": "test" }),
        )
        .await?;
    let id = json_str(&document, "id")?;
    bob.put_secret(id, json!({ "code": "FLOW15-LOCKER" }))
        .await?;
    bob.post_status(
        &format!("/api/content/documents/{id}/circles"),
        json!({ "circle": circle, "access": "read", "confirm_share_secret": true }),
        StatusCode::CREATED,
    )
    .await?;

    alice
        .expect_err(
            Method::POST,
            &members,
            Some(invite_kid.clone()),
            StatusCode::CONFLICT,
            ASK_WEB,
        )
        .await?;
    let invite = json!({
        "action": "invite", "circle": circle, "member": env.kid_role, "role": "read", "reason": "test"
    });
    env.tool_err(alice_jwt, "manage_circle", invite, ASK)
        .await?;

    // Archiving takes access away, so it does not ask, and the owner can no longer open the document.
    alice
        .post_json(
            &format!("/api/circles/{circle}/archive"),
            json!({}),
            StatusCode::OK,
        )
        .await?;
    alice
        .get_status(
            &format!("/api/content/documents/{id}"),
            StatusCode::NOT_FOUND,
        )
        .await?;
    alice
        .expect_err(Method::POST, &restore, None, StatusCode::CONFLICT, ASK_WEB)
        .await?;
    let restore_tool = json!({ "action": "restore", "circle": circle, "reason": "test" });
    env.tool_err(alice_jwt, "manage_circle", restore_tool.clone(), ASK)
        .await?;
    env.tool_ok(alice_jwt, "manage_circle", confirmed(restore_tool.clone()))
        .await?;
    // Nothing changes for an active circle, so there is nothing to ask.
    env.tool_ok(alice_jwt, "manage_circle", restore_tool)
        .await?;
    alice
        .post_status(&members, confirmed(invite_kid), StatusCode::CREATED)
        .await?;

    let archive = json!({ "action": "archive", "circle": circle, "reason": "test" });
    env.tool_err(
        alice_jwt,
        "manage_circle",
        confirmed(archive.clone()),
        "INVALID_INPUT",
    )
    .await?;
    env.tool_ok(alice_jwt, "manage_circle", archive).await?;
    alice
        .post_json(&restore, confirmed(json!({})), StatusCode::OK)
        .await?;
    Ok(())
}

async fn run_flow_15a_circles_api(
    env: &TestServer,
    alice_jwt: &str,
    bob_jwt: &str,
    kid_jwt: &str,
    alice: &WebClient<'_>,
    bob: &WebClient<'_>,
    kid: &WebClient<'_>,
) -> Result<()> {
    let mut expected_known_users = vec![
        env.alice_role.clone(),
        env.bob_role.clone(),
        env.kid_role.clone(),
    ];
    expected_known_users.sort();

    // 15.1 Unauthenticated + CSRF / Origin guards on Circles API
    assert_eq!(
        env.get("/api/circles").await?.status(),
        StatusCode::UNAUTHORIZED
    );
    for csrf in [None, Some("forged-csrf-token")] {
        assert_eq!(
            env.sources_api(
                Method::POST,
                "/api/circles",
                Some(&alice.cookie),
                csrf,
                Some(json!({ "name": "flow15-blocked" })),
            )
            .await?
            .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        alice
            .post_bad_origin("/api/circles", json!({ "name": "flow15-blocked" }))
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // 15.2 Web Console Circles API (`/api/circles/*`)
    let list_initial = alice.get_json("/api/circles?include_archived=true").await?;
    let web_known_users: Vec<String> = json_arr(&list_initial, "known_users")?
        .iter()
        .filter_map(|v| v.as_str().map(ToString::to_string))
        .collect();
    assert_eq!(web_known_users, expected_known_users);
    assert!(
        json_arr(&list_initial, "circles")?
            .iter()
            .any(|c| c["name"] == "family"),
        "expected default family circle in GET /api/circles: {list_initial}"
    );

    let created_body = alice
        .post_json(
            "/api/circles",
            json!({
                "name": CIRCLE_NAME,
                "description": "Initial Flow 15 circle",
                "auto_co_own": false,
                "reason": "e2e create flow15 circle"
            }),
            StatusCode::CREATED,
        )
        .await?;
    assert_eq!(created_body["circle"]["name"], CIRCLE_NAME);
    assert_eq!(
        created_body["circle"]["description"],
        "Initial Flow 15 circle"
    );
    assert_eq!(created_body["circle"]["auto_co_own"], false);
    assert_eq!(created_body["circle"]["my_role"], "owner");
    assert_eq!(created_body["circle"]["document_count"], 0);
    assert!(created_body["circle"]["archived_at"].is_null());

    let updated_body = alice
        .put_json(
            &format!("/api/circles/{CIRCLE_NAME}"),
            json!({
                "description": "Updated Flow 15 circle",
                "auto_co_own": true,
                "reason": "e2e update flow15 circle"
            }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(
        updated_body["circle"]["description"],
        "Updated Flow 15 circle"
    );
    assert_eq!(updated_body["circle"]["auto_co_own"], true);

    alice
        .post_status(
            &format!("/api/circles/{CIRCLE_NAME}/members"),
            json!({ "member": env.bob_role, "role": "read", "reason": "invite bob as read" }),
            StatusCode::CREATED,
        )
        .await?;
    alice
        .post_status(
            &format!("/api/circles/{CIRCLE_NAME}/members"),
            json!({ "member": env.kid_role, "role": "write", "reason": "invite kid as write" }),
            StatusCode::CREATED,
        )
        .await?;

    // Non-owner Bob gets 403 `owner_access_required`
    bob.expect_err(
        Method::PUT,
        &format!("/api/circles/{CIRCLE_NAME}"),
        Some(json!({ "description": "Bob unauthorized edit" })),
        StatusCode::FORBIDDEN,
        "owner_access_required",
    )
    .await?;
    bob.expect_err(
        Method::POST,
        &format!("/api/circles/{CIRCLE_NAME}/archive"),
        Some(json!({ "reason": "bob tries to archive" })),
        StatusCode::FORBIDDEN,
        "owner_access_required",
    )
    .await?;

    // Promote Bob to `owner`
    let promote_bob_json = alice
        .put_json(
            &format!("/api/circles/{CIRCLE_NAME}/members/{}", env.bob_role),
            json!({ "role": "owner", "reason": "promote bob to co-owner" }),
            StatusCode::OK,
        )
        .await?;
    assert!(
        json_arr(&promote_bob_json["circle"], "members")?
            .iter()
            .any(|m| m["member"] == env.bob_role && m["role"] == "owner")
    );

    // Co-owner protection
    alice
        .expect_err(
            Method::PUT,
            &format!("/api/circles/{CIRCLE_NAME}/members/{}", env.bob_role),
            Some(json!({ "role": "write", "reason": "try demote co-owner" })),
            StatusCode::FORBIDDEN,
            "cannot_modify_co_owner",
        )
        .await?;
    alice
        .expect_err(
            Method::DELETE,
            &format!("/api/circles/{CIRCLE_NAME}/members/{}", env.bob_role),
            Some(json!({ "reason": "try remove co-owner" })),
            StatusCode::FORBIDDEN,
            "cannot_modify_co_owner",
        )
        .await?;

    // Seed Kid document linked to circle so removing Kid detaches 1 document
    let kid_document = env
        .tool_ok(
            kid_jwt,
            "save_document",
            json!({
                "title": "Flow 15 Kid Linked Note",
                "body": "Owned solely by kid and linked to flow15-circle.",
                "tags": ["flow15"],
                "reason": "seed kid document for detach count"
            }),
        )
        .await?;
    let kid_document_id = json_str(&kid_document, "id")?.to_string();

    kid.post_status(
        &format!("/api/content/documents/{kid_document_id}/circles"),
        json!({
            "circle": CIRCLE_NAME,
            "access": "read",
            "reason": "kid links own document to flow15-circle"
        }),
        StatusCode::CREATED,
    )
    .await?;

    let remove_kid_json = alice
        .delete_json(
            &format!("/api/circles/{CIRCLE_NAME}/members/{}", env.kid_role),
            Some(json!({ "reason": "remove non-owner kid" })),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(remove_kid_json["removed"], true);
    assert_eq!(remove_kid_json["detached_document_count"], 1);
    assert!(remove_kid_json["circle"].is_object());

    // Self-leave by co-owner Bob
    let bob_leave_json = bob
        .delete_json(
            &format!("/api/circles/{CIRCLE_NAME}/members/{}", env.bob_role),
            Some(json!({ "reason": "bob self-leaves circle" })),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(bob_leave_json["removed"], true);
    assert!(bob_leave_json["circle"].is_null());

    // Last-owner protection on circle
    alice
        .expect_err(
            Method::PUT,
            &format!("/api/circles/{CIRCLE_NAME}/members/{}", env.alice_role),
            Some(json!({ "role": "write", "reason": "last owner self-demote must fail" })),
            StatusCode::CONFLICT,
            "last_owner_protected",
        )
        .await?;
    alice
        .expect_err(
            Method::DELETE,
            &format!("/api/circles/{CIRCLE_NAME}/members/{}", env.alice_role),
            Some(json!({ "reason": "last owner self-leave must fail" })),
            StatusCode::CONFLICT,
            "last_owner_protected",
        )
        .await?;

    // Archive circle & verify include_archived filtering
    let archive_circle_json = alice
        .post_json(
            &format!("/api/circles/{CIRCLE_NAME}/archive"),
            json!({ "reason": "archive flow15 circle" }),
            StatusCode::OK,
        )
        .await?;
    assert!(archive_circle_json["circle"]["archived_at"].is_string());

    let web_active_only = alice
        .get_json("/api/circles?include_archived=false")
        .await?;
    assert!(
        !json_arr(&web_active_only, "circles")?
            .iter()
            .any(|c| c["name"] == CIRCLE_NAME),
        "include_archived=false must hide archived circle"
    );

    let web_with_archived = alice.get_json("/api/circles?include_archived=true").await?;
    assert!(
        json_arr(&web_with_archived, "circles")?
            .iter()
            .any(|c| c["name"] == CIRCLE_NAME && c["archived_at"].is_string()),
        "include_archived=true must include owner's archived circle"
    );

    // 15.3 MCP `manage_circle(action: "list")`
    let mcp_list_default = env
        .tool_ok(alice_jwt, "manage_circle", json!({ "action": "list" }))
        .await?;
    assert_eq!(mcp_list_default["action"], "list");
    let mcp_known_users: Vec<String> = json_arr(&mcp_list_default, "known_users")?
        .iter()
        .filter_map(|v| v.as_str().map(ToString::to_string))
        .collect();
    assert_eq!(mcp_known_users, expected_known_users);
    let mcp_circles_default = json_arr(&mcp_list_default, "circles")?;
    assert!(
        mcp_circles_default
            .iter()
            .any(|c| c["name"] == "family" && c["archived_at"].is_null())
    );
    assert!(
        mcp_circles_default
            .iter()
            .any(|c| c["name"] == CIRCLE_NAME && c["archived_at"].is_string()),
        "default manage_circle(list) must include archived owned circle: {mcp_circles_default:?}"
    );

    let mcp_list_active = env
        .tool_ok(
            alice_jwt,
            "manage_circle",
            json!({ "action": "list", "include_archived": false }),
        )
        .await?;
    assert!(
        !json_arr(&mcp_list_active, "circles")?
            .iter()
            .any(|c| c["name"] == CIRCLE_NAME),
        "include_archived: false must exclude archived circle"
    );

    let bob_mcp_list = env
        .tool_ok(
            bob_jwt,
            "manage_circle",
            json!({ "action": "list", "include_archived": true }),
        )
        .await?;
    assert!(
        !json_arr(&bob_mcp_list, "circles")?
            .iter()
            .any(|c| c["name"] == CIRCLE_NAME),
        "non-owner/non-member bob must not see archived circle"
    );

    for bad_args in [
        json!({ "action": "list", "circle": CIRCLE_NAME }),
        json!({ "action": "list", "description": "nope" }),
        json!({ "action": "list", "auto_co_own": true }),
        json!({ "action": "list", "member": env.bob_role }),
        json!({ "action": "list", "role": "read" }),
        json!({
            "action": "restore",
            "circle": CIRCLE_NAME,
            "include_archived": true,
            "reason": "invalid param"
        }),
    ] {
        env.tool_err(alice_jwt, "manage_circle", bad_args, "INVALID_INPUT")
            .await?;
    }

    // Restore circle and re-invite Bob (owner) & Kid (read) for 15b..15d
    let restore_circle_json = alice
        .post_json(
            &format!("/api/circles/{CIRCLE_NAME}/restore"),
            json!({ "reason": "restore flow15 circle" }),
            StatusCode::OK,
        )
        .await?;
    assert!(restore_circle_json["circle"]["archived_at"].is_null());

    alice
        .post_status(
            &format!("/api/circles/{CIRCLE_NAME}/members"),
            json!({ "member": env.bob_role, "role": "owner", "reason": "re-invite bob as circle owner" }),
            StatusCode::CREATED,
        )
        .await?;
    alice
        .post_status(
            &format!("/api/circles/{CIRCLE_NAME}/members"),
            json!({ "member": env.kid_role, "role": "read", "reason": "re-invite kid as circle read" }),
            StatusCode::CREATED,
        )
        .await?;

    Ok(())
}

async fn run_flow_15b_document_access(
    env: &TestServer,
    alice_jwt: &str,
    alice: &WebClient<'_>,
    bob: &WebClient<'_>,
    kid: &WebClient<'_>,
) -> Result<String> {
    let sec_document = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "title": "Flow 15 Secret Sharing Target",
                "body": "Contains a vault secret for testing share confirmation.",
                "tags": ["flow15", "secret-share"],
                "reason": "create flow15 secret document"
            }),
        )
        .await?;
    let sec_document_id = json_str(&sec_document, "id")?.to_string();

    alice
        .put_secret(
            &sec_document_id,
            json!({"passport_number":"FLOW15-SECRET-9999"}),
        )
        .await?;
    let detail = alice
        .get_json(&format!("/api/content/documents/{sec_document_id}"))
        .await?;
    assert_eq!(detail["my_access"], "owner");
    assert_eq!(detail["has_secret"], true);
    let detail_members = json_arr(&detail, "members")?;
    assert_eq!(detail_members.len(), 1);
    assert_eq!(detail_members[0]["member"], env.alice_role);
    assert_eq!(detail_members[0]["role"], "owner");
    assert_eq!(detail_members[0]["from_version"], 1);
    assert_eq!(json_arr(&detail, "circles")?.len(), 0);

    // CSRF + bad Origin guard on `/api/content/documents/{id}/members`
    let members_path = format!("/api/content/documents/{sec_document_id}/members");
    let circles_path = format!("/api/content/documents/{sec_document_id}/circles");
    assert_eq!(
        env.sources_api(
            Method::POST,
            &members_path,
            Some(&alice.cookie),
            None,
            Some(json!({ "member": env.bob_role, "role": "read" })),
        )
        .await?
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        alice
            .post_bad_origin(
                &members_path,
                json!({ "member": env.bob_role, "role": "read" })
            )
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // Secret share confirmation gate
    let share_no_confirm_json = alice
        .expect_err(
            Method::POST,
            &members_path,
            Some(json!({
                "member": env.bob_role,
                "role": "read",
                "reason": "attempt unconfirmed secret share"
            })),
            StatusCode::CONFLICT,
            "secret_share_confirmation_required",
        )
        .await?;
    assert_eq!(
        share_no_confirm_json["error"]["code"],
        "secret_share_confirmation_required"
    );

    let share_confirmed_json = alice
        .post_json(
            &members_path,
            json!({
                "member": env.bob_role,
                "role": "read",
                "confirm_share_secret": true,
                "reason": "confirmed secret share with bob"
            }),
            StatusCode::CREATED,
        )
        .await?;
    assert_eq!(share_confirmed_json["has_secret"], true);
    assert!(
        json_arr(&share_confirmed_json, "members")?
            .iter()
            .any(|m| m["member"] == env.bob_role && m["role"] == "read")
    );

    // Non-owner Bob cannot mutate document ACL
    bob.expect_err(
        Method::POST,
        &members_path,
        Some(json!({ "member": env.kid_role, "role": "read", "confirm_share_secret": true })),
        StatusCode::FORBIDDEN,
        "owner_access_required",
    )
    .await?;
    bob.expect_err(
        Method::PUT,
        &format!("{members_path}/{}", env.alice_role),
        Some(json!({ "role": "read" })),
        StatusCode::FORBIDDEN,
        "owner_access_required",
    )
    .await?;

    // Promote Bob -> co-owner protection -> Bob self-leaves -> last-owner protection
    alice
        .put_status(
            &format!("{members_path}/{}", env.bob_role),
            json!({ "role": "owner", "reason": "make bob co-owner" }),
            StatusCode::OK,
        )
        .await?;

    alice
        .expect_err(
            Method::PUT,
            &format!("{members_path}/{}", env.bob_role),
            Some(json!({ "role": "write" })),
            StatusCode::FORBIDDEN,
            "cannot_modify_co_owner",
        )
        .await?;
    alice
        .expect_err(
            Method::DELETE,
            &format!("{members_path}/{}", env.bob_role),
            Some(json!({ "reason": "cannot remove co-owner" })),
            StatusCode::FORBIDDEN,
            "cannot_modify_co_owner",
        )
        .await?;

    let bob_leave_document_json = bob
        .delete_json(
            &format!("{members_path}/{}", env.bob_role),
            Some(json!({ "reason": "bob leaves document" })),
            StatusCode::OK,
        )
        .await?;
    assert!(bob_leave_document_json["my_access"].is_null());

    alice
        .expect_err(
            Method::PUT,
            &format!("{members_path}/{}", env.alice_role),
            Some(json!({ "role": "write" })),
            StatusCode::CONFLICT,
            "last_owner_protected",
        )
        .await?;
    alice
        .expect_err(
            Method::DELETE,
            &format!("{members_path}/{}", env.alice_role),
            Some(json!({ "reason": "last owner cannot leave" })),
            StatusCode::CONFLICT,
            "last_owner_protected",
        )
        .await?;

    // Circle link secret gate + cap toggle + owner/circle-owner unlink rules
    alice
        .expect_err(
            Method::POST,
            &circles_path,
            Some(json!({
                "circle": CIRCLE_NAME,
                "access": "read",
                "reason": "attempt unconfirmed secret circle link"
            })),
            StatusCode::CONFLICT,
            "secret_share_confirmation_required",
        )
        .await?;

    let link_confirmed_json = alice
        .post_json(
            &circles_path,
            json!({
                "circle": CIRCLE_NAME,
                "access": "read",
                "confirm_share_secret": true,
                "reason": "confirmed link to flow15-circle"
            }),
            StatusCode::CREATED,
        )
        .await?;
    assert!(
        json_arr(&link_confirmed_json, "circles")?
            .iter()
            .any(|c| c["circle"] == CIRCLE_NAME && c["access"] == "read")
    );

    let circle_document_path = format!("{circles_path}/{CIRCLE_NAME}");
    let cap_write_json = alice
        .put_json(
            &circle_document_path,
            json!({ "access": "write", "reason": "raise circle cap to write" }),
            StatusCode::OK,
        )
        .await?;
    assert!(
        json_arr(&cap_write_json, "circles")?
            .iter()
            .any(|c| c["circle"] == CIRCLE_NAME && c["access"] == "write")
    );

    kid.expect_err(
        Method::PUT,
        &circle_document_path,
        Some(json!({ "access": "read" })),
        StatusCode::FORBIDDEN,
        "owner_access_required",
    )
    .await?;
    kid.expect_err(
        Method::DELETE,
        &circle_document_path,
        Some(json!({ "reason": "non-owner unlink must fail" })),
        StatusCode::FORBIDDEN,
        "owner_access_required",
    )
    .await?;

    // Circle owner (Bob) CAN unlink
    let bob_unlink_json = bob
        .delete_json(
            &circle_document_path,
            Some(json!({ "reason": "circle owner unlinks document" })),
            StatusCode::OK,
        )
        .await?;
    assert!(bob_unlink_json["my_access"].is_null());

    // Re-link and verify document owner (Alice) can also unlink
    alice
        .post_status(
            &circles_path,
            json!({
                "circle": CIRCLE_NAME,
                "access": "write",
                "confirm_share_secret": true,
                "reason": "re-link for document owner unlink test"
            }),
            StatusCode::CREATED,
        )
        .await?;
    let alice_unlink_json = alice
        .delete_json(
            &circle_document_path,
            Some(json!({ "reason": "document owner unlinks circle" })),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(json_arr(&alice_unlink_json, "circles")?.len(), 0);

    // Archived document share rejected (`409 document_archived`)
    let arch_document = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "title": "Flow 15 Archived Share Guard",
                "body": "Archived documents must reject sharing.",
                "tags": ["flow15"],
                "reason": "create archived document share test"
            }),
        )
        .await?;
    let arch_document_id = json_str(&arch_document, "id")?.to_string();
    env.tool_ok(
        alice_jwt,
        "manage_document",
        json!({ "action": "archive", "id": arch_document_id, "expected_version": 1, "reason": "archive before share" }),
    )
    .await?;

    alice
        .expect_err(
            Method::POST,
            &format!("/api/content/documents/{arch_document_id}/members"),
            Some(json!({ "member": env.bob_role, "role": "read" })),
            StatusCode::CONFLICT,
            "document_archived",
        )
        .await?;
    alice
        .expect_err(
            Method::POST,
            &format!("/api/content/documents/{arch_document_id}/circles"),
            Some(json!({ "circle": CIRCLE_NAME, "access": "read" })),
            StatusCode::CONFLICT,
            "document_archived",
        )
        .await?;

    Ok(sec_document_id)
}

async fn run_flow_15c_secret_reveal(
    env: &TestServer,
    alice: &WebClient<'_>,
    kid: &WebClient<'_>,
    sec_document_id: &str,
) -> Result<()> {
    // 1. `GET /api/content/documents/{id}` remains existence-only
    let document_detail_txt = alice
        .get_status(
            &format!("/api/content/documents/{sec_document_id}"),
            StatusCode::OK,
        )
        .await?
        .text()
        .await?;
    assert!(
        !document_detail_txt.contains("FLOW15-SECRET-9999"),
        "GET /api/content/documents/{{id}} MUST NEVER leak secret values"
    );
    assert!(
        !document_detail_txt.contains("passport_number"),
        "GET /api/content/documents/{{id}} MUST NEVER leak secret key names"
    );
    let document_detail_json: Value = serde_json::from_str(&document_detail_txt)?;
    assert_eq!(document_detail_json["has_secret"], true);

    // 2. Unauthenticated, missing CSRF, bad Origin -> 401 / 403
    let reveal_path = format!("/api/content/documents/{sec_document_id}/secret/reveal");
    assert_eq!(
        env.http.post(env.url(&reveal_path)).send().await?.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        env.sources_api(
            Method::POST,
            &reveal_path,
            Some(&alice.cookie),
            None,
            Some(json!({})),
        )
        .await?
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        alice
            .post_bad_origin(&reveal_path, json!({}))
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // 3. Flat-peer Kid granted `read` with `confirm_share_secret: true` can reveal current secret in Console
    alice
        .post_status(
            &format!("/api/content/documents/{sec_document_id}/members"),
            json!({
                "member": env.kid_role,
                "role": "read",
                "confirm_share_secret": true,
                "reason": "grant kid read access for reveal test"
            }),
            StatusCode::CREATED,
        )
        .await?;

    let kid_reveal = kid
        .post_json(
            &reveal_path,
            json!({ "reason": "flat-peer reader reveal" }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(kid_reveal["fields"][0]["value"], "FLOW15-SECRET-9999");

    // 4. Vault-enabled owner (Alice) reveals current secret -> 200 OK + security headers + audited READ row
    let reveal_resp = alice
        .post_status(
            &reveal_path,
            json!({ "reason": "e2e web console secret reveal" }),
            StatusCode::OK,
        )
        .await?;
    let cc = reveal_resp
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        cc.contains("no-store"),
        "secret reveal must return Cache-Control: no-store, got: {cc}"
    );
    assert_eq!(
        reveal_resp
            .headers()
            .get(header::PRAGMA)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(
        reveal_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let reveal_json: Value = reveal_resp.json().await?;
    assert_eq!(reveal_json["document_id"], sec_document_id);
    let revealed = &reveal_json["fields"][0];
    assert_eq!(revealed["name"], "passport_number");
    assert_eq!(revealed["value"], "FLOW15-SECRET-9999");
    assert_eq!(revealed["created_by"], env.alice_role);

    let sec_uuid = Uuid::parse_str(sec_document_id)?;
    let audit_row = sqlx::query(
        "SELECT context.person_name(changed_by) AS changed_by, actor_app, change_reason, changed_fields,
                COALESCE(old_data::text, '') AS old_txt,
                COALESCE(new_data::text, '') AS new_txt
         FROM context.audit_log
         WHERE document_id = $1::uuid
           AND table_name = 'vault.entries'
           AND action = 'READ'
           AND actor_app = $2
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(sec_uuid)
    .bind(myctx_types::AUDIT_ACTOR_UI)
    .fetch_optional(&env.ephemeral_admin_pool)
    .await?
    .context("expected READ audit_log row with web console actor_app after secret reveal")?;
    let changed_by: String = sqlx::Row::get(&audit_row, "changed_by");
    let actor_app: String = sqlx::Row::get(&audit_row, "actor_app");
    let change_reason: Option<String> = sqlx::Row::get(&audit_row, "change_reason");
    let changed_fields: Option<Vec<String>> = sqlx::Row::get(&audit_row, "changed_fields");
    let old_txt: String = sqlx::Row::get(&audit_row, "old_txt");
    let new_txt: String = sqlx::Row::get(&audit_row, "new_txt");
    assert_eq!(changed_by, env.alice_role);
    assert_eq!(actor_app, myctx_types::AUDIT_ACTOR_UI);
    assert_eq!(
        change_reason.as_deref(),
        Some("e2e web console secret reveal")
    );
    assert_eq!(changed_fields, Some(vec!["passport_number".to_string()]));
    assert!(
        !old_txt.contains("FLOW15-SECRET-9999") && !new_txt.contains("FLOW15-SECRET-9999"),
        "audit_log MUST NEVER store raw secret values"
    );

    // 5. Historical secret version reveal
    alice
        .put_secret(
            sec_document_id,
            json!({"passport_number":"FLOW15-SECRET-V2"}),
        )
        .await?;
    let hist_json = alice
        .post_json(
            &reveal_path,
            json!({ "version_id": revealed["id"], "reason": "inspect the earlier value" }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(hist_json["fields"], json!([revealed]));

    Ok(())
}

async fn run_flow_15d_secret_manage_and_space_move(
    env: &TestServer,
    alice_jwt: &str,
    alice: &WebClient<'_>,
    bob: &WebClient<'_>,
    kid: &WebClient<'_>,
    sec_document_id: &str,
) -> Result<()> {
    // 1. Enriched GET /api/content/documents/{id} metadata
    let alice_detail_txt = alice
        .get_status(
            &format!("/api/content/documents/{sec_document_id}"),
            StatusCode::OK,
        )
        .await?
        .text()
        .await?;
    assert!(!alice_detail_txt.contains("FLOW15-SECRET-V2"));
    assert!(!alice_detail_txt.contains("passport_number"));
    let alice_detail: Value = serde_json::from_str(&alice_detail_txt)?;
    assert_eq!(alice_detail["has_secret"], true);
    let current = &alice_detail["secret_fields"];
    assert_eq!(json_arr(&alice_detail, "secret_fields")?.len(), 1);
    assert_eq!(alice_detail["can_reveal_secret"], true);
    assert_eq!(alice_detail["can_manage_secret"], true);

    let kid_detail = kid
        .get_json(&format!("/api/content/documents/{sec_document_id}"))
        .await?;
    assert_eq!(kid_detail["has_secret"], true);
    assert_eq!(&kid_detail["secret_fields"], current);
    assert_eq!(kid_detail["can_reveal_secret"], true);
    assert_eq!(kid_detail["can_manage_secret"], false);

    // 2. GET /api/content/documents/{id}/secret/versions
    let ver_resp = alice
        .get_status(
            &format!("/api/content/documents/{sec_document_id}/secret/versions"),
            StatusCode::OK,
        )
        .await?;
    assert!(
        ver_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .contains("no-store")
    );
    let ver_txt = ver_resp.text().await?;
    assert!(!ver_txt.contains("FLOW15-SECRET"));
    let versions: Value = serde_json::from_str(&ver_txt)?;
    assert_eq!(versions.as_array().context("versions")?.len(), 2);
    assert_eq!(versions[0]["name"], "passport_number");
    assert_eq!(versions[0]["state"], "current");
    assert_eq!(versions[0]["id"], current[0]);
    assert_eq!(versions[1]["state"], "replaced");
    assert!(versions[0].get("value").is_none());

    let kid_ver = kid
        .get_json(&format!(
            "/api/content/documents/{sec_document_id}/secret/versions"
        ))
        .await?;
    assert_eq!(kid_ver, versions);

    alice
        .get_status(
            &format!("/api/content/documents/{}/secret/versions", Uuid::now_v7()),
            StatusCode::NOT_FOUND,
        )
        .await?;

    // 3. Create fresh document for PUT /secret and PUT /space lifecycle
    let new_document = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "title": "Flow 15d Secret & Space Move Target",
                "body": "Testing web console secret CRUD and space move.",
                "tags": ["flow15d"],
                "reason": "create flow15d document"
            }),
        )
        .await?;
    let document_id = json_str(&new_document, "id")?.to_string();
    let secret_path = format!("/api/content/documents/{document_id}/secret");
    let space_path = format!("/api/content/documents/{document_id}/space");

    let empty_detail = alice
        .get_json(&format!("/api/content/documents/{document_id}"))
        .await?;
    assert_eq!(empty_detail["has_secret"], false);
    assert_eq!(empty_detail["secret_fields"], json!([]));
    assert_eq!(empty_detail["can_reveal_secret"], false);
    assert_eq!(empty_detail["can_manage_secret"], true);

    let empty_vers = alice.get_json(&format!("{secret_path}/versions")).await?;
    assert_eq!(empty_vers, json!([]));

    // CSRF guard on PUT /secret
    assert_eq!(
        env.sources_api(
            Method::PUT,
            &secret_path,
            Some(&alice.cookie),
            None,
            Some(json!({ "fields": [{ "name": "api_key", "value": "TOP-SECRET-123" }] })),
        )
        .await?
        .status(),
        StatusCode::FORBIDDEN
    );

    // Encryption adds to every field, so many small ones reach the limit of the database first.
    let many_fields: Vec<_> = (0..2000)
        .map(|i| json!({ "name": format!("k{i}"), "value": "v" }))
        .collect();
    let too_large = alice
        .put_status(
            &secret_path,
            json!({ "fields": many_fields }),
            StatusCode::BAD_REQUEST,
        )
        .await?
        .text()
        .await?;
    assert!(too_large.contains("secret is too large"), "{too_large}");

    // Only the size after the save counts, also when one field grows before another gets shorter.
    let long = "v".repeat(40_000);
    let sizes = env
        .tool_ok(
            &env.alice_jwt()?,
            "save_document",
            json!({"title": "Long values", "reason": "test the size limit"}),
        )
        .await?;
    let sizes = format!("/api/content/documents/{}/secret", json_str(&sizes, "id")?);
    alice
        .put_status(
            &sizes,
            json!({ "fields": [{ "name": "a", "value": "v" }, { "name": "z", "value": long }] }),
            StatusCode::OK,
        )
        .await?;
    let saved = alice.get_json(&format!("{sizes}/versions")).await?;
    let version = |name: &str| {
        saved
            .as_array()
            .and_then(|versions| versions.iter().find(|version| version["name"] == name))
            .map(|version| version["id"].clone())
    };
    alice
        .put_status(
            &sizes,
            json!({ "fields": [
                { "name": "a", "value": long, "replaces": version("a") },
                { "name": "z", "value": "v", "replaces": version("z") },
            ] }),
            StatusCode::OK,
        )
        .await?;

    // Create two new fields
    let put_v1 = alice
        .put_status(
            &secret_path,
            json!({
                "fields": [
                    { "name": "api_key", "value": "TOP-SECRET-123" },
                    { "name": "retries", "value": 3 },
                ],
                "reason": "initial web console secret"
            }),
            StatusCode::OK,
        )
        .await?;
    assert!(
        put_v1
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .contains("no-store")
    );
    assert_eq!(
        put_v1
            .headers()
            .get(header::PRAGMA)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    let put_v1_txt = put_v1.text().await?;
    assert!(!put_v1_txt.contains("TOP-SECRET-123"));
    assert!(!put_v1_txt.contains("api_key"));

    // A new value names the version it replaces. The old value stays in the history.
    let created = alice.get_json(&format!("{secret_path}/versions")).await?;
    assert_eq!(
        (&created[0]["name"], &created[1]["name"]),
        (&json!("api_key"), &json!("retries"))
    );
    let (api_key, retries) = (&created[0]["id"], &created[1]["id"]);
    let rotate = json!({
        "fields": [{ "name": "api_key", "value": "ROTATED-SECRET-456", "replaces": api_key }],
        "reason": "rotate web console secret"
    });
    alice
        .put_status(&secret_path, rotate.clone(), StatusCode::OK)
        .await?;

    // Another person changed or added the field first, or removed it. Nothing is saved, not even
    // the valid part.
    let conflicts = [
        rotate,
        json!({ "fields": [{ "name": "api_key", "value": "STALE-WRITE" }] }),
        json!({ "fields": [{ "name": "other", "value": "new" }], "remove": [api_key] }),
        json!({ "fields": [{ "name": "renamed", "value": 3, "replaces": retries }] }),
    ];
    for body in conflicts {
        alice
            .expect_err(
                Method::PUT,
                &secret_path,
                Some(body),
                StatusCode::CONFLICT,
                "version_conflict",
            )
            .await?;
    }
    let after = alice.get_json(&format!("{secret_path}/versions")).await?;
    let states: Vec<_> = after
        .as_array()
        .context("versions")?
        .iter()
        .map(|version| (&version["name"], &version["state"]))
        .collect();
    assert_eq!(
        states,
        [
            (&json!("api_key"), &json!("current")),
            (&json!("retries"), &json!("current")),
            (&json!("api_key"), &json!("replaced")),
        ]
    );

    // Share with Bob as read -> can reveal, cannot manage
    alice
        .post_status(
            &format!("/api/content/documents/{document_id}/members"),
            json!({ "member": env.bob_role, "role": "read", "confirm_share_secret": true }),
            StatusCode::CREATED,
        )
        .await?;

    let bob_detail = bob
        .get_json(&format!("/api/content/documents/{document_id}"))
        .await?;
    assert_eq!(bob_detail["has_secret"], true);
    assert_eq!(json_arr(&bob_detail, "secret_fields")?.len(), 2);
    assert_eq!(bob_detail["can_reveal_secret"], true);
    assert_eq!(bob_detail["can_manage_secret"], false);

    bob.expect_err(
        Method::PUT,
        &secret_path,
        Some(json!({ "fields": [{ "name": "api_key", "value": "BOB-HACK" }] })),
        StatusCode::FORBIDDEN,
        "write_access_denied",
    )
    .await?;
    kid.expect_err(
        Method::PUT,
        &secret_path,
        Some(json!({ "fields": [{ "name": "api_key", "value": "KID-HACK" }] })),
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await?;

    // 4. PUT /api/content/documents/{id}/space
    bob.expect_err(
        Method::PUT,
        &space_path,
        Some(json!({ "space": CIRCLE_NAME, "confirm_share_secret": true })),
        StatusCode::FORBIDDEN,
        "owner_access_required",
    )
    .await?;

    let move_no_confirm_json = alice
        .expect_err(
            Method::PUT,
            &space_path,
            Some(json!({ "space": CIRCLE_NAME })),
            StatusCode::CONFLICT,
            "secret_share_confirmation_required",
        )
        .await?;
    assert_eq!(move_no_confirm_json["error"]["details"]["has_secret"], true);

    let moved_json = alice
        .put_json(
            &space_path,
            json!({
                "space": CIRCLE_NAME,
                "confirm_share_secret": true,
                "reason": "move to flow15 circle"
            }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(moved_json["document_id"], document_id);
    assert_eq!(moved_json["space"], CIRCLE_NAME);
    assert_eq!(moved_json["has_secret"], true);
    assert_eq!(moved_json["my_access"], "owner");
    assert!(
        json_arr(&moved_json, "circles")?
            .iter()
            .any(|c| c["circle"] == CIRCLE_NAME)
    );
    let moved_ver = moved_json["version"]
        .as_i64()
        .context("missing version on space move response")?;

    alice
        .expect_err(
            Method::PUT,
            &space_path,
            Some(json!({ "space": "nonexistent-circle-xyz", "confirm_share_secret": true })),
            StatusCode::FORBIDDEN,
            "space_access_denied",
        )
        .await?;

    let back_json = alice
        .put_json(
            &space_path,
            json!({ "space": env.alice_role }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(back_json["space"], env.alice_role);
    let back_ver = back_json["version"]
        .as_i64()
        .context("missing version after move back")?;
    assert!(back_ver > moved_ver);
    assert!(
        !json_arr(&back_json, "circles")?
            .iter()
            .any(|c| c["circle"] == CIRCLE_NAME)
    );

    // Archive document -> can_manage_secret=false, PUT /secret & PUT /space return 409 document_archived
    alice
        .post_status(
            &format!("/api/content/documents/{document_id}/archive"),
            json!({ "expected_version": back_ver }),
            StatusCode::OK,
        )
        .await?;

    let arch_detail = alice
        .get_json(&format!(
            "/api/content/documents/{document_id}?include_archived=true"
        ))
        .await?;
    assert_eq!(arch_detail["can_reveal_secret"], true);
    assert_eq!(arch_detail["can_manage_secret"], false);

    alice
        .expect_err(
            Method::PUT,
            &secret_path,
            Some(json!({ "fields": [{ "name": "api_key", "value": "ARCHIVED-EDIT" }] })),
            StatusCode::CONFLICT,
            "document_archived",
        )
        .await?;
    alice
        .expect_err(
            Method::PUT,
            &space_path,
            Some(json!({ "space": CIRCLE_NAME, "confirm_share_secret": true })),
            StatusCode::CONFLICT,
            "document_archived",
        )
        .await?;

    Ok(())
}

async fn run_flow_15e_document_links_api(
    env: &TestServer,
    alice_jwt: &str,
    bob_jwt: &str,
    alice: &WebClient<'_>,
    bob: &WebClient<'_>,
) -> Result<()> {
    // 1. Seed documents
    let save_document = |jwt: &str, title: &str, space: &str| {
        let jwt = jwt.to_string();
        let title = title.to_string();
        let space = space.to_string();
        async move {
            let res = env
                .tool_ok(
                    &jwt,
                    "save_document",
                    json!({
                        "space": space,
                        "title": title,
                        "body": format!("Summary for {title}."),
                        "tags": ["flow15e"],
                        "reason": "seed document for console document_links E2E"
                    }),
                )
                .await?;
            Ok::<String, anyhow::Error>(json_str(&res, "id")?.to_string())
        }
    };

    let src_id = save_document(alice_jwt, "Flow15e Source Doc", &env.alice_space).await?;
    let dst_id = save_document(alice_jwt, "Flow15e Target Doc", &env.alice_space).await?;
    let arch_id = save_document(alice_jwt, "Flow15e Archived Doc", &env.alice_space).await?;
    let priv_id = save_document(alice_jwt, "Flow15e Alice Private Doc", &env.alice_space).await?;
    let bob_id = save_document(bob_jwt, "Flow15e Bob Personal Doc", &env.bob_role).await?;

    for shared_id in [&src_id, &dst_id] {
        alice
            .post_status(
                &format!("/api/content/documents/{shared_id}/members"),
                json!({ "member": env.bob_role, "role": "read" }),
                StatusCode::CREATED,
            )
            .await?;
    }
    alice
        .post_status(
            &format!("/api/content/documents/{arch_id}/archive"),
            json!({ "expected_version": 1 }),
            StatusCode::OK,
        )
        .await?;

    let src_links_path = format!("/api/content/documents/{src_id}/links");

    // 2. Unauthenticated 401 & missing-CSRF 403 guards
    for method in [Method::POST, Method::DELETE] {
        assert_eq!(
            env.sources_api(
                method.clone(),
                &src_links_path,
                None,
                None,
                Some(json!({ "to_id": dst_id, "relation": "evidence_for" })),
            )
            .await?
            .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            env.sources_api(
                method,
                &src_links_path,
                Some(&alice.cookie),
                None,
                Some(json!({ "to_id": dst_id, "relation": "evidence_for" })),
            )
            .await?
            .status(),
            StatusCode::FORBIDDEN
        );
    }

    // 3. Validation 400 checks
    for bad_body in [
        json!({ "to_id": src_id, "relation": "related_to" }),
        json!({ "to_id": dst_id, "relation": "bad-slug" }),
        json!({ "to_id": dst_id, "relation": "part_of", "note": "bad\nline" }),
        json!({ "to_id": dst_id, "relation": "part_of", "extra": true }),
    ] {
        alice
            .post_status(&src_links_path, bad_body, StatusCode::BAD_REQUEST)
            .await?;
    }

    // 4. Create link -> 200 OK
    let created_json = alice
        .post_json(
            &src_links_path,
            json!({
                "to_id": dst_id,
                "relation": "Evidence_For",
                "note": "  Initial exhibit note  "
            }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(created_json["from_id"], src_id);
    assert_eq!(created_json["to_id"], dst_id);
    assert_eq!(created_json["relation"], "evidence_for");
    assert_eq!(created_json["note"], "Initial exhibit note");
    assert_eq!(created_json["created_by"], env.alice_role);
    assert!(
        created_json["created_at"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    // 5. Upsert note -> 200 OK & visible in /relations
    let upsert_json = alice
        .post_json(
            &src_links_path,
            json!({
                "to_id": dst_id,
                "relation": "evidence_for",
                "note": "Updated exhibit note"
            }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(upsert_json["note"], "Updated exhibit note");

    let rel_after_upsert = alice
        .get_json(&format!("/api/content/documents/{src_id}/relations"))
        .await?;
    assert!(json_arr(&rel_after_upsert, "links")?.iter().any(|l| {
        l["direction"] == "outgoing"
            && l["relation"] == "evidence_for"
            && l["note"] == "Updated exhibit note"
            && l["document"]["id"] == dst_id
    }));

    // 6. Read-only denial (403 write_access_denied) on POST and DELETE
    bob.expect_err(
        Method::POST,
        &src_links_path,
        Some(json!({ "to_id": dst_id, "relation": "related_to" })),
        StatusCode::FORBIDDEN,
        "write_access_denied",
    )
    .await?;
    bob.expect_err(
        Method::DELETE,
        &src_links_path,
        Some(json!({ "to_id": dst_id, "relation": "evidence_for" })),
        StatusCode::FORBIDDEN,
        "write_access_denied",
    )
    .await?;

    // 7. Archived source document -> 409 document_archived; hidden target -> 404 not_found
    alice
        .expect_err(
            Method::POST,
            &format!("/api/content/documents/{arch_id}/links"),
            Some(json!({ "to_id": dst_id, "relation": "related_to" })),
            StatusCode::CONFLICT,
            "document_archived",
        )
        .await?;
    bob.expect_err(
        Method::POST,
        &format!("/api/content/documents/{bob_id}/links"),
        Some(json!({ "to_id": priv_id, "relation": "related_to" })),
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await?;

    // 8. Delete outgoing link -> 200 { deleted: true }, repeat -> 404
    assert_eq!(
        alice
            .delete_json(
                &src_links_path,
                Some(json!({ "to_id": dst_id, "relation": "evidence_for" })),
                StatusCode::OK,
            )
            .await?["deleted"],
        true
    );
    alice
        .expect_err(
            Method::DELETE,
            &src_links_path,
            Some(json!({ "to_id": dst_id, "relation": "evidence_for" })),
            StatusCode::NOT_FOUND,
            "not_found",
        )
        .await?;

    // 9. Create + delete via explicit `direction: "incoming"`
    alice
        .post_status(
            &src_links_path,
            json!({ "to_id": dst_id, "relation": "part_of" }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(
        alice
            .delete_json(
                &format!("/api/content/documents/{dst_id}/links"),
                Some(json!({
                    "to_id": src_id,
                    "relation": "part_of",
                    "direction": "incoming"
                })),
                StatusCode::OK,
            )
            .await?["deleted"],
        true
    );

    let rel_after_del = alice
        .get_json(&format!("/api/content/documents/{src_id}/relations"))
        .await?;
    assert_eq!(json_arr(&rel_after_del, "links")?.len(), 0);

    Ok(())
}
