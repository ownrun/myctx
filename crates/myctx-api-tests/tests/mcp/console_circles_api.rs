use anyhow::{Context, Result};
use http::StatusCode;
use myctx_test_server::fixtures::{
    RECORD_ACCESS, TestServer, WebClient, json_arr, json_str, named, shown,
};
use reqwest::Method;
use serde_json::{Value, json};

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

    run_flow_15b_document_access(env, alice_jwt, &alice, &bob, &kid).await?;

    run_flow_15d_space_move(env, alice_jwt, &alice, &bob).await?;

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
    // An assistant cannot open the circle to more people. The person allows it in the console.
    const REFUSED: &str = "PERSON_REQUIRED";
    const ASK_WEB: &str = "person_required";
    let circle = "flow15-secrets";
    let members = format!("/api/circles/{circle}/members");
    let restore = format!("/api/circles/{circle}/restore");
    let invite_kid = json!({ "member": env.kid_role, "role": "read" });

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
            "save_record",
            json!({ "title": "Bob's locker", "text": "Locker code.", "reason": "test" }),
        )
        .await?;
    let id = json_str(&document, "id")?;
    bob.set_sensitive(id, true).await?;
    bob.share([&id], json!({ "circle": circle, "role": "read" }))
        .await?;

    let asked = alice
        .expect_err(
            Method::POST,
            &members,
            Some(invite_kid),
            StatusCode::CONFLICT,
            ASK_WEB,
        )
        .await?;
    // Alice can open it too, so it names what the kid will read.
    let look = &asked["error"]["details"];
    assert_eq!(look["records"][0]["id"], json!(id), "{look}");
    let invite = json!({
        "action": "add_member", "circle": circle, "member": env.kid_role, "role": "read", "reason": "test"
    });
    env.tool_err(alice_jwt, "manage_circle", invite.clone(), REFUSED)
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
        .get_status(&format!("/api/content/records/{id}"), StatusCode::NOT_FOUND)
        .await?;
    alice
        .expect_err(Method::POST, &restore, None, StatusCode::CONFLICT, ASK_WEB)
        .await?;
    let restore_tool = json!({ "action": "restore", "circle": circle, "reason": "test" });
    env.tool_err(alice_jwt, "manage_circle", restore_tool.clone(), REFUSED)
        .await?;
    let restored = alice.change(Method::POST, &restore, json!({})).await?;
    assert_eq!(restored["circle"]["document_count"], 1, "{restored}");
    assert_eq!(restored["circle"]["file_count"], 0, "{restored}");
    // An owner archives the circle while another one restores it. The question still comes.
    let mut archiving = env.ephemeral_admin_pool.begin().await?;
    sqlx::query("UPDATE context.circles SET archived_at = now() WHERE name = $1")
        .bind(circle)
        .execute(&mut *archiving)
        .await?;
    let archive_once_blocked = async {
        let blocked = "SELECT EXISTS (SELECT FROM pg_stat_activity
             WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0)";
        while !sqlx::query_scalar::<_, bool>(blocked)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        archiving.commit().await?;
        anyhow::Ok(())
    };
    let (archived, asked) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(
            archive_once_blocked,
            alice.expect_err(Method::POST, &restore, None, StatusCode::CONFLICT, ASK_WEB)
        )
    })
    .await
    .context("restoring did not wait")?;
    archived?;
    asked?;
    alice.change(Method::POST, &restore, json!({})).await?;
    // Nothing changes for an active circle, so there is nothing to ask.
    env.tool_ok(alice_jwt, "manage_circle", restore_tool)
        .await?;
    alice.invite(circle, &env.kid_role, "read").await?;

    // Without the sensitive record, the assistant may do both.
    alice.unshare([id], json!({ "circle": circle })).await?;
    let call = |action: &str| json!({ "action": action, "circle": circle, "reason": "test" });
    env.tool_ok(alice_jwt, "manage_circle", call("archive"))
        .await?;
    env.tool_ok(alice_jwt, "manage_circle", call("restore"))
        .await?;
    alice
        .change(
            Method::DELETE,
            &format!("{members}/{}", env.kid_role),
            json!({}),
        )
        .await?;
    env.tool_ok(alice_jwt, "manage_circle", invite).await?;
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
            env.connected_accounts_api(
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
                "joint_ownership": false,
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
    assert_eq!(created_body["circle"]["joint_ownership"], false);
    assert_eq!(created_body["circle"]["my_role"], "owner");
    assert_eq!(created_body["circle"]["document_count"], 0);
    assert!(created_body["circle"]["archived_at"].is_null());

    let updated_body = alice
        .change(
            Method::PUT,
            &format!("/api/circles/{CIRCLE_NAME}"),
            json!({
                "description": "Updated Flow 15 circle",
                "joint_ownership": true,
                "reason": "e2e update flow15 circle"
            }),
        )
        .await?;
    assert_eq!(
        updated_body["circle"]["description"],
        "Updated Flow 15 circle"
    );
    assert_eq!(updated_body["circle"]["joint_ownership"], true);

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
        .change(
            Method::PUT,
            &format!("/api/circles/{CIRCLE_NAME}/members/{}", env.bob_role),
            json!({ "role": "owner", "reason": "promote bob to co-owner" }),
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

    // Seed Kid document linked to circle so removing Kid detaches it
    let kid_document = env
        .tool_ok(
            kid_jwt,
            "save_record",
            json!({
                "title": "Flow 15 Kid Linked Note",
                "text": "Owned solely by kid and linked to flow15-circle.",
                "tags": ["flow15"],
                "reason": "seed kid document"
            }),
        )
        .await?;
    let kid_document_id = json_str(&kid_document, "id")?.to_string();

    kid.share(
        [&kid_document_id],
        json!({
            "circle": CIRCLE_NAME,
            "role": "read",
            "reason": "kid links own document to flow15-circle"
        }),
    )
    .await?;

    let remove_kid_json = alice
        .change(
            Method::DELETE,
            &format!("/api/circles/{CIRCLE_NAME}/members/{}", env.kid_role),
            json!({ "reason": "remove non-owner kid" }),
        )
        .await?;
    assert_eq!(remove_kid_json["removed"], true);
    let kid_document = kid
        .get_json(&format!("/api/content/records/{kid_document_id}"))
        .await?;
    assert_eq!(kid_document["circles"], json!([]), "{kid_document}");
    let circle = &remove_kid_json["circle"];
    assert_eq!(circle["document_count"], 0, "{circle}");
    assert!(
        json_arr(circle, "members")?
            .iter()
            .all(|m| m["member"] != env.kid_role)
    );

    // Self-leave by co-owner Bob
    let bob_leave_json = bob
        .change(
            Method::DELETE,
            &format!("/api/circles/{CIRCLE_NAME}/members/{}", env.bob_role),
            json!({ "reason": "bob self-leaves circle" }),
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
    // Its other members see it too, but not somebody else.
    let attic = json!({ "name": "flow15-attic" });
    alice
        .post_json("/api/circles", attic, StatusCode::CREATED)
        .await?;
    let member = json!({ "member": env.bob_role, "role": "read" });
    alice
        .post_status(
            "/api/circles/flow15-attic/members",
            member,
            StatusCode::CREATED,
        )
        .await?;
    alice
        .post_json(
            "/api/circles/flow15-attic/archive",
            json!({}),
            StatusCode::OK,
        )
        .await?;
    let archived = async |web: &WebClient<'_>| {
        let list = web.get_json("/api/circles?include_archived=true").await?;
        let circles = json_arr(&list, "circles")?;
        let attic = circles.iter().find(|c| c["name"] == "flow15-attic");
        anyhow::Ok(attic.map(|c| (c["archived_at"].is_string(), c["my_role"].clone())))
    };
    assert_eq!(archived(bob).await?, Some((true, json!("read"))));
    assert_eq!(archived(kid).await?, None);
    // They can leave it. The last owner cannot.
    let member = |name: &str| format!("/api/circles/flow15-attic/members/{name}");
    bob.change(Method::DELETE, &member(&env.bob_role), json!({}))
        .await?;
    assert_eq!(archived(bob).await?, None);
    alice
        .expect_err(
            Method::DELETE,
            &member(&env.alice_role),
            Some(json!({})),
            StatusCode::CONFLICT,
            "last_owner_protected",
        )
        .await?;
    assert_eq!(archived(alice).await?, Some((true, json!("owner"))));

    // 15.3 `orient` names the archived circles of an owner, and everybody that a record can be shared with.
    let start = env.tool_ok(alice_jwt, "orient", json!({})).await?;
    assert_eq!(start["people_truncated"], false);
    let mut mcp_known_users: Vec<String> = json_arr(&start, "known_users")?
        .iter()
        .filter_map(|user| user["member"].as_str().map(ToString::to_string))
        .collect();
    mcp_known_users.sort();
    assert_eq!(mcp_known_users, expected_known_users);
    let active = |start: &Value| start["circles"].to_string().contains(CIRCLE_NAME);
    assert!(!active(&start), "{start}");
    assert!(json_arr(&start, "archived_circles")?.contains(&json!(CIRCLE_NAME)));
    let start = env.tool_ok(bob_jwt, "orient", json!({})).await?;
    assert!(!start.to_string().contains(CIRCLE_NAME), "{start}");

    // Restore circle and re-invite Bob (owner) & Kid (read) for 15b..15d
    let restore_circle_json = alice
        .post_json(
            &format!("/api/circles/{CIRCLE_NAME}/restore"),
            json!({ "reason": "restore flow15 circle" }),
            StatusCode::OK,
        )
        .await?;
    assert!(restore_circle_json["circle"]["archived_at"].is_null());

    alice.invite(CIRCLE_NAME, &env.bob_role, "owner").await?;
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
) -> Result<()> {
    let sec_document = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "title": "Flow 15 Secret Sharing Target",
                "text": "Contains a vault secret for testing share confirmation.",
                "tags": ["flow15", "secret-share"],
                "reason": "create flow15 secret document"
            }),
        )
        .await?;
    let sec_document_id = json_str(&sec_document, "id")?.to_string();

    alice.set_sensitive(&sec_document_id, true).await?;
    let detail = alice
        .get_json(&format!("/api/content/records/{sec_document_id}"))
        .await?;
    assert_eq!(detail["my_access"], "owner");
    assert_eq!(detail["sensitive"], true);
    let detail_members = json_arr(&detail, "members")?;
    assert_eq!(detail_members.len(), 1);
    assert_eq!(detail_members[0]["member"], env.alice_role);
    assert_eq!(detail_members[0]["role"], "owner");
    assert!(detail_members[0]["added_at"].is_string());
    assert_eq!(json_arr(&detail, "circles")?.len(), 0);

    // CSRF + bad Origin guard
    let body = |with: Value| named([&sec_document_id], with);
    let bob_reads = body(json!({ "member": env.bob_role, "role": "read" }))?;
    assert_eq!(
        env.connected_accounts_api(
            Method::POST,
            RECORD_ACCESS,
            Some(&alice.cookie),
            None,
            Some(bob_reads.clone()),
        )
        .await?
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        alice
            .post_bad_origin(RECORD_ACCESS, bob_reads.clone())
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // The console shows what a share of something sensitive does, and the next call confirms exactly that.
    let asked = alice
        .expect_err(
            Method::POST,
            RECORD_ACCESS,
            Some(bob_reads.clone()),
            StatusCode::CONFLICT,
            "person_required",
        )
        .await?;
    let look = &asked["error"]["details"];
    assert_eq!(look["records"][0]["id"], sec_document_id, "{asked}");
    let can_read = json!([format!("Bob ({}) can only read it.", env.bob_role)]);
    assert_eq!(look["effects"], can_read, "{asked}");
    assert_eq!(look["files_left_out"], json!([]), "{asked}");
    let member_of = async |web: &WebClient, member: &str| -> Result<Value> {
        let page = format!("/api/content/records/{sec_document_id}");
        let page = web.get_json(&page).await?;
        let found = json_arr(&page, "members")?
            .iter()
            .find(|row| row["member"] == member);
        Ok(found.map_or(Value::Null, |row| row["role"].clone()))
    };
    assert!(member_of(alice, &env.bob_role).await?.is_null());
    let mut confirmed = bob_reads;
    confirmed["seen"] = look["seen"].clone();
    // The same `seen` does not allow another role.
    let mut more = confirmed.clone();
    more["role"] = json!("write");
    alice
        .expect_err(
            Method::POST,
            RECORD_ACCESS,
            Some(more),
            StatusCode::CONFLICT,
            "person_required",
        )
        .await?;
    let shared = alice
        .post_json(RECORD_ACCESS, confirmed, StatusCode::OK)
        .await?;
    assert_eq!(shared["effects"], can_read, "{shared}");
    assert_eq!(member_of(alice, &env.bob_role).await?, "read");

    // Non-owner Bob cannot mutate document ACL
    let refused = async |web: &WebClient, method: Method, with: Value, status, code: &str| {
        web.expect_err(method, RECORD_ACCESS, Some(body(with)?), status, code)
            .await
    };
    for (method, with) in [
        (
            Method::POST,
            json!({ "member": env.kid_role, "role": "read" }),
        ),
        (
            Method::PUT,
            json!({ "member": env.alice_role, "role": "read" }),
        ),
    ] {
        let status = StatusCode::FORBIDDEN;
        refused(bob, method, with, status, "owner_access_required").await?;
    }

    // Promote Bob -> co-owner protection -> Bob self-leaves -> last-owner protection
    let bob_owns = json!({ "member": env.bob_role, "role": "owner" });
    alice.set_role([&sec_document_id], bob_owns).await?;
    for (method, with) in [
        (
            Method::PUT,
            json!({ "member": env.bob_role, "role": "write" }),
        ),
        (Method::DELETE, json!({ "member": env.bob_role })),
    ] {
        let status = StatusCode::FORBIDDEN;
        refused(alice, method, with, status, "cannot_modify_co_owner").await?;
    }

    let left = bob.leave([&sec_document_id]).await?;
    assert!(left["records"][0]["revision"].is_null(), "{left}");

    let alice_reads = json!({ "member": env.alice_role, "role": "write" });
    let status = StatusCode::CONFLICT;
    refused(
        alice,
        Method::PUT,
        alice_reads,
        status,
        "last_owner_protected",
    )
    .await?;
    alice
        .expect_err(
            Method::POST,
            "/api/content/records/leave",
            Some(body(json!({ "reason": "last owner cannot leave" }))?),
            StatusCode::CONFLICT,
            "last_owner_protected",
        )
        .await?;

    // Circle link secret gate + cap toggle + owner/circle-owner unlink rules
    let circle = |role: &str| json!({ "circle": CIRCLE_NAME, "role": role });
    let circle_role = async || -> Result<Value> {
        let page = format!("/api/content/records/{sec_document_id}");
        let page = alice.get_json(&page).await?;
        Ok(page["circles"][0]["access"].clone())
    };
    refused(
        alice,
        Method::POST,
        circle("read"),
        status,
        "person_required",
    )
    .await?;
    assert!(circle_role().await?.is_null());
    alice.share([&sec_document_id], circle("read")).await?;
    assert_eq!(circle_role().await?, "read");
    // They can open it already, so nothing asks.
    alice
        .put_json(RECORD_ACCESS, body(circle("write"))?, StatusCode::OK)
        .await?;
    assert_eq!(circle_role().await?, "write");

    for (method, with) in [
        (Method::PUT, circle("read")),
        (Method::DELETE, json!({ "circle": CIRCLE_NAME })),
    ] {
        let status = StatusCode::FORBIDDEN;
        refused(kid, method, with, status, "owner_access_required").await?;
    }

    // Circle owner (Bob) CAN unlink. He cannot put it back, so he confirms it.
    let out = json!({ "circle": CIRCLE_NAME });
    refused(bob, Method::DELETE, out.clone(), status, "person_required").await?;
    let unlinked = bob.unshare([&sec_document_id], out.clone()).await?;
    assert!(unlinked["records"][0]["revision"].is_null(), "{unlinked}");

    // Re-link and verify document owner (Alice) can also unlink
    alice.share([&sec_document_id], circle("write")).await?;
    alice
        .delete_json(RECORD_ACCESS, Some(body(out)?), StatusCode::OK)
        .await?;
    assert!(circle_role().await?.is_null());

    // Archived document share rejected (`409 record_archived`)
    let arch_document = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "title": "Flow 15 Archived Share Guard",
                "text": "Archived documents must reject sharing.",
                "tags": ["flow15"],
                "reason": "create archived document share test"
            }),
        )
        .await?;
    let arch_document_id = json_str(&arch_document, "id")?.to_string();
    env.tool_ok(
        alice_jwt,
        "manage_record",
        json!({ "action": "archive", "ids": [arch_document_id], "reason": "archive before share" }),
    )
    .await?;

    for with in [
        json!({ "member": env.bob_role, "role": "read" }),
        circle("read"),
    ] {
        alice
            .expect_err(
                Method::POST,
                RECORD_ACCESS,
                Some(named([&arch_document_id], with)?),
                StatusCode::CONFLICT,
                "record_archived",
            )
            .await?;
    }

    Ok(())
}

async fn run_flow_15d_space_move(
    env: &TestServer,
    alice_jwt: &str,
    alice: &WebClient<'_>,
    bob: &WebClient<'_>,
) -> Result<()> {
    let new_document = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "title": "Flow 15d Secret & Space Move Target",
                "text": "Testing web console secret CRUD and space move.",
                "tags": ["flow15d"],
                "reason": "create flow15d document"
            }),
        )
        .await?;
    let document_id = json_str(&new_document, "id")?.to_string();
    let space_path = "/api/content/records/space";

    alice.set_sensitive(&document_id, true).await?;

    // Bob can read it, but not move it.
    alice
        .share(
            [&document_id],
            json!({ "member": env.bob_role, "role": "read" }),
        )
        .await?;

    let bob_detail = bob
        .get_json(&format!("/api/content/records/{document_id}"))
        .await?;
    assert_eq!(bob_detail["sensitive"], true);
    bob.expect_err(
        Method::PUT,
        space_path,
        Some(shown([(&document_id, 2)], json!({ "space": CIRCLE_NAME }))),
        StatusCode::FORBIDDEN,
        "owner_access_required",
    )
    .await?;

    let move_no_confirm_json = alice
        .expect_err(
            Method::PUT,
            space_path,
            Some(shown([(&document_id, 2)], json!({ "space": CIRCLE_NAME }))),
            StatusCode::CONFLICT,
            "person_required",
        )
        .await?;
    let look = &move_no_confirm_json["error"]["details"];
    assert_eq!(look["records"][0]["sensitive"], true, "{look}");

    let moved_json = alice
        .change(
            Method::PUT,
            space_path,
            shown(
                [(&document_id, 2)],
                json!({ "space": CIRCLE_NAME, "reason": "move to flow15 circle" }),
            ),
        )
        .await?;
    assert_eq!(moved_json["records"][0]["id"], document_id);
    assert_eq!(moved_json["records"][0]["changed"], true);
    let page = format!("/api/content/records/{document_id}");
    let moved = alice.get_json(&page).await?;
    assert_eq!(moved["space"], CIRCLE_NAME);
    assert_eq!(moved["sensitive"], true);
    assert_eq!(moved["my_access"], "owner");
    assert!(
        json_arr(&moved, "circles")?
            .iter()
            .any(|c| c["circle"] == CIRCLE_NAME)
    );
    let moved_revision = moved_json["records"][0]["revision"]
        .as_i64()
        .context("missing revision on space move response")?;

    alice
        .expect_err(
            Method::PUT,
            space_path,
            Some(shown(
                [(&document_id, moved_revision)],
                json!({ "space": "nonexistent-circle-xyz" }),
            )),
            StatusCode::FORBIDDEN,
            "space_access_denied",
        )
        .await?;

    // It is sensitive, so the console also asks for the own space of the person.
    let back = shown(
        [(&document_id, moved_revision)],
        json!({ "space": env.alice_role }),
    );
    alice
        .expect_err(
            Method::PUT,
            space_path,
            Some(back.clone()),
            StatusCode::CONFLICT,
            "person_required",
        )
        .await?;
    let back_json = alice.change(Method::PUT, space_path, back).await?;
    let back = alice.get_json(&page).await?;
    assert_eq!(back["space"], env.alice_role);
    let back_revision = back_json["records"][0]["revision"]
        .as_i64()
        .context("missing revision after move back")?;
    assert!(back_revision > moved_revision);
    assert!(
        !json_arr(&back, "circles")?
            .iter()
            .any(|c| c["circle"] == CIRCLE_NAME)
    );

    // An archived document cannot move: 409 record_archived
    alice
        .post_status(
            "/api/content/records/archive",
            shown([(&document_id, back_revision)], json!({})),
            StatusCode::OK,
        )
        .await?;

    alice
        .expect_err(
            Method::PUT,
            space_path,
            Some(shown(
                [(&document_id, back_revision + 1)],
                json!({ "space": CIRCLE_NAME }),
            )),
            StatusCode::CONFLICT,
            "record_archived",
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
    let save_record = |jwt: &str, title: &str, space: &str| {
        let jwt = jwt.to_string();
        let title = title.to_string();
        let space = space.to_string();
        async move {
            let res = env
                .tool_ok(
                    &jwt,
                    "save_record",
                    json!({
                        "space": space,
                        "title": title,
                        "text": format!("Summary for {title}."),
                        "tags": ["flow15e"],
                        "reason": "seed document for console document_links E2E"
                    }),
                )
                .await?;
            Ok::<String, anyhow::Error>(json_str(&res, "id")?.to_string())
        }
    };

    let src_id = save_record(alice_jwt, "Flow15e Source Doc", &env.alice_space).await?;
    let dst_id = save_record(alice_jwt, "Flow15e Target Doc", &env.alice_space).await?;
    let arch_id = save_record(alice_jwt, "Flow15e Archived Doc", &env.alice_space).await?;
    let priv_id = save_record(alice_jwt, "Flow15e Alice Private Doc", &env.alice_space).await?;
    let bob_id = save_record(bob_jwt, "Flow15e Bob Personal Doc", &env.bob_role).await?;

    for shared_id in [&src_id, &dst_id] {
        alice
            .share(
                [shared_id],
                json!({ "member": env.bob_role, "role": "read" }),
            )
            .await?;
    }
    alice
        .post_status(
            "/api/content/records/archive",
            shown([(&arch_id, 1)], json!({})),
            StatusCode::OK,
        )
        .await?;

    let src_links_path = format!("/api/content/records/{src_id}/links");

    // 2. Unauthenticated 401 & missing-CSRF 403 guards
    for method in [Method::POST, Method::DELETE] {
        assert_eq!(
            env.connected_accounts_api(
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
            env.connected_accounts_api(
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
        .get_json(&format!("/api/content/records/{src_id}/relations"))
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

    // 7. Archived source document -> 409 record_archived; hidden target -> 404 not_found
    alice
        .expect_err(
            Method::POST,
            &format!("/api/content/records/{arch_id}/links"),
            Some(json!({ "to_id": dst_id, "relation": "related_to" })),
            StatusCode::CONFLICT,
            "record_archived",
        )
        .await?;
    bob.expect_err(
        Method::POST,
        &format!("/api/content/records/{bob_id}/links"),
        Some(json!({ "to_id": priv_id, "relation": "related_to" })),
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await?;

    // A document has no link to itself, and there is none to remove.
    let itself = json!({ "to_id": src_id, "relation": "related_to" });
    for method in [Method::POST, Method::DELETE] {
        let refused = alice
            .expect_err(
                method,
                &src_links_path,
                Some(itself.clone()),
                StatusCode::BAD_REQUEST,
                "invalid_input",
            )
            .await?;
        assert!(refused.to_string().contains("to itself"), "{refused}");
    }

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
                &format!("/api/content/records/{dst_id}/links"),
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
        .get_json(&format!("/api/content/records/{src_id}/relations"))
        .await?;
    assert_eq!(json_arr(&rel_after_del, "links")?.len(), 0);

    Ok(())
}
